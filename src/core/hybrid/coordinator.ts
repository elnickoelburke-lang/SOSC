import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { CoordinationMode, HybridTopologyState, LocalSubsystemNode, PendingSyncMutation } from './types.js';

const HYBRID_NS = 'hybrid_coordination';
const HYBRID_STATE_KEY = 'topology_state';

interface PersistedHybridSnapshot {
  mode: CoordinationMode;
  centralReachable: boolean;
  centralLastHeartbeatAt: string;
  offlineSince?: string;
  localSubsystems: LocalSubsystemNode[];
  syncQueue: PendingSyncMutation[];
}

/**
 * DOMAIN 7: HybridCoordinator (Single-Node Fallback & Persistent Offline Queue)
 * Persists coordination mode, local subsystem records, and queued mutations across restarts.
 * Explicitly scoped to single-node fallback & local queue acknowledgement until remote peer
 * cluster nodes are connected.
 */
export class HybridCoordinator {
  private mode: CoordinationMode = 'hybrid';
  private centralReachable = true;
  private centralLastHeartbeatAt = new Date().toISOString();
  private offlineSince?: string;
  private verifiedPeerCount = 0;
  private localSubsystems = new Map<string, LocalSubsystemNode>();
  private syncQueue: PendingSyncMutation[] = [];
  private readonly storage: StorageAdapter;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  setVerifiedPeerCount(count: number): void {
    this.verifiedPeerCount = Math.max(0, Math.floor(count));
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.get<PersistedHybridSnapshot>(HYBRID_NS, HYBRID_STATE_KEY);
    if (!saved) return;
    this.mode = saved.mode;
    this.centralReachable = saved.centralReachable;
    this.centralLastHeartbeatAt = saved.centralLastHeartbeatAt;
    this.offlineSince = saved.offlineSince;
    this.localSubsystems.clear();
    for (const node of saved.localSubsystems ?? []) {
      this.localSubsystems.set(node.systemId, node);
    }
    this.syncQueue = Array.isArray(saved.syncQueue) ? saved.syncQueue : [];
  }

  private persist(): void {
    const snapshot: PersistedHybridSnapshot = {
      mode: this.mode,
      centralReachable: this.centralReachable,
      centralLastHeartbeatAt: this.centralLastHeartbeatAt,
      offlineSince: this.offlineSince,
      localSubsystems: Array.from(this.localSubsystems.values()),
      syncQueue: this.syncQueue.slice(-200),
    };
    void this.storage.set(HYBRID_NS, HYBRID_STATE_KEY, snapshot);
  }

  async flush(): Promise<void> {
    const snapshot: PersistedHybridSnapshot = {
      mode: this.mode,
      centralReachable: this.centralReachable,
      centralLastHeartbeatAt: this.centralLastHeartbeatAt,
      offlineSince: this.offlineSince,
      localSubsystems: Array.from(this.localSubsystems.values()),
      syncQueue: this.syncQueue.slice(-200),
    };
    await this.storage.set(HYBRID_NS, HYBRID_STATE_KEY, snapshot);
  }

  registerLocalSubsystem(systemId: string, canOperateLocally = true): LocalSubsystemNode {
    const node: LocalSubsystemNode = {
      nodeId: `local_${systemId}`,
      systemId,
      canOperateLocally,
      localStatus: this.centralReachable ? 'synced' : canOperateLocally ? 'autonomous_ready' : 'offline',
      lastSyncAt: new Date().toISOString(),
    };
    this.localSubsystems.set(systemId, node);
    this.persist();
    return node;
  }

  unregisterLocalSubsystem(systemId: string): void {
    this.localSubsystems.delete(systemId);
    this.persist();
  }

  reportCentralServiceAvailability(reachable: boolean): HybridTopologyState {
    const now = new Date().toISOString();
    this.centralReachable = reachable;

    if (!reachable) {
      this.mode = 'local_fallback';
      this.offlineSince = this.offlineSince ?? now;
      for (const node of this.localSubsystems.values()) {
        node.localStatus = node.canOperateLocally ? 'autonomous_ready' : 'offline';
      }
    } else {
      this.mode = 'hybrid';
      this.centralLastHeartbeatAt = now;
      this.offlineSince = undefined;
      for (const node of this.localSubsystems.values()) {
        node.localStatus = 'synced';
        node.lastSyncAt = now;
      }
    }

    this.persist();
    return this.getState();
  }

  enqueueOfflineMutation(
    entityType: PendingSyncMutation['entityType'],
    entityId: string,
    operation: PendingSyncMutation['operation'] = 'upsert'
  ): PendingSyncMutation {
    const mutation: PendingSyncMutation = {
      mutationId: `sync_${crypto.randomBytes(5).toString('hex')}`,
      entityType,
      entityId,
      operation,
      queuedAt: new Date().toISOString(),
      synced: this.centralReachable,
    };
    this.syncQueue.push(mutation);
    if (this.syncQueue.length > 200) {
      this.syncQueue = this.syncQueue.slice(-200);
    }
    this.persist();
    return mutation;
  }

  /**
   * Local queue reconciliation when central coordination mode is restored in single-node mode.
   */
  reconcilePendingMutations(): { reconciledCount: number; remaining: number; scope: 'single_node_local_queue' } {
    if (!this.centralReachable) {
      return {
        reconciledCount: 0,
        remaining: this.syncQueue.filter((m) => !m.synced).length,
        scope: 'single_node_local_queue',
      };
    }
    let reconciled = 0;
    const now = new Date().toISOString();
    for (const m of this.syncQueue) {
      if (!m.synced) {
        m.synced = true;
        m.replayedAt = now;
        reconciled += 1;
      }
    }
    this.persist();
    return { reconciledCount: reconciled, remaining: 0, scope: 'single_node_local_queue' };
  }

  /**
   * Federated offline-mutation replay across verified enrolled peer nodes.
   * Only marks mutations synced when at least one online peer genuinely acknowledges state sync;
   * if all peers fail or are unreachable, mutations remain pending (never simulated).
   */
  async reconcileWithPeers(
    replayFn: (
      mutations: PendingSyncMutation[]
    ) => Promise<{ syncedPeers: string[]; failedPeers: string[]; error?: string }>
  ): Promise<{
    reconciledCount: number;
    remaining: number;
    scope: 'federated_peer_replay' | 'single_node_local_queue';
    replayedToPeers: string[];
    failedPeers: string[];
  }> {
    const unsynced = this.syncQueue.filter((m) => !m.synced);
    if (!this.centralReachable) {
      return {
        reconciledCount: 0,
        remaining: unsynced.length,
        scope: this.verifiedPeerCount > 0 ? 'federated_peer_replay' : 'single_node_local_queue',
        replayedToPeers: [],
        failedPeers: [],
      };
    }

    if (this.verifiedPeerCount === 0) {
      const local = this.reconcilePendingMutations();
      return {
        ...local,
        replayedToPeers: [],
        failedPeers: [],
      };
    }

    if (unsynced.length === 0) {
      return {
        reconciledCount: 0,
        remaining: 0,
        scope: 'federated_peer_replay',
        replayedToPeers: [],
        failedPeers: [],
      };
    }

    const replayResult = await replayFn(unsynced);
    const now = new Date().toISOString();

    if (replayResult.syncedPeers.length > 0) {
      for (const m of unsynced) {
        m.synced = true;
        m.replayedToPeers = [...replayResult.syncedPeers];
        m.replayedAt = now;
        m.replayError = undefined;
      }
      await this.flush();
      return {
        reconciledCount: unsynced.length,
        remaining: 0,
        scope: 'federated_peer_replay',
        replayedToPeers: replayResult.syncedPeers,
        failedPeers: replayResult.failedPeers,
      };
    }

    // All peer sync attempts failed — keep mutations unsynced honestly
    for (const m of unsynced) {
      m.replayError = replayResult.error ?? 'No verified remote peer acknowledged synchronization.';
    }
    await this.flush();
    return {
      reconciledCount: 0,
      remaining: unsynced.length,
      scope: 'federated_peer_replay',
      replayedToPeers: [],
      failedPeers: replayResult.failedPeers,
    };
  }

  canSubsystemOperate(systemId: string): { allowed: boolean; mode: CoordinationMode; reason: string } {
    if (this.centralReachable) {
      return {
        allowed: true,
        mode: this.mode,
        reason:
          this.verifiedPeerCount > 0
            ? `UDCA federated coordination active with ${this.verifiedPeerCount} verified peer node(s).`
            : 'Single-node hybrid coordination active.',
      };
    }
    const local = this.localSubsystems.get(systemId);
    if (local && local.canOperateLocally) {
      return {
        allowed: true,
        mode: 'local_fallback',
        reason: 'Operating independently in local fallback mode.',
      };
    }
    return {
      allowed: false,
      mode: 'local_fallback',
      reason: 'Central mode unavailable and subsystem requires remote network connectivity.',
    };
  }

  getState(): HybridTopologyState {
    return {
      mode: this.mode,
      centralCoordinatorReachable: this.centralReachable,
      centralLastHeartbeatAt: this.centralLastHeartbeatAt,
      offlineSince: this.offlineSince,
      peerNodesCount: this.verifiedPeerCount,
      localSubsystems: Array.from(this.localSubsystems.values()),
      pendingSyncMutations: this.syncQueue.slice(-50).reverse(),
      implementationBoundary:
        this.verifiedPeerCount > 0
          ? `UDCA peer federation active with ${this.verifiedPeerCount} Ed25519-verified remote peer node(s) plus persistent local fallback queue.`
          : 'Single-node hybrid fallback with persistent local mutation queueing (0 verified remote UDCA peers connected).',
    };
  }
}
