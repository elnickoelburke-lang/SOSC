/**
 * DOMAIN 7: Distributed and Hybrid Coordination
 * Establishes abstractions for central coordination, local device coordination,
 * peer-to-peer routing, offline operation, reconnection, and state sync
 * without misrepresenting unimplemented distributed clustering as complete.
 */

export type CoordinationMode = 'central' | 'hybrid' | 'local_fallback';

export interface LocalSubsystemNode {
  nodeId: string;
  systemId: string;
  canOperateLocally: boolean;
  localStatus: 'autonomous_ready' | 'synced' | 'offline';
  lastSyncAt: string;
}

export interface PendingSyncMutation {
  mutationId: string;
  entityType: 'registry' | 'audit' | 'orchestration' | 'permission';
  entityId: string;
  operation: 'upsert' | 'delete';
  queuedAt: string;
  synced: boolean;
  replayedToPeers?: string[];
  replayedAt?: string;
  replayError?: string;
}

export interface HybridTopologyState {
  mode: CoordinationMode;
  centralCoordinatorReachable: boolean;
  centralLastHeartbeatAt: string;
  offlineSince?: string;
  peerNodesCount: number;
  localSubsystems: LocalSubsystemNode[];
  pendingSyncMutations: PendingSyncMutation[];
  implementationBoundary: string;
}
