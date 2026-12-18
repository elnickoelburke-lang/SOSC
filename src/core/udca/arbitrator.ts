import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import {
  ResourceAccessPolicy,
  ResourceArbitrationDecision,
  ResourceLeaseRecord,
  ResourceLeaseRequest,
  ResourcePolicyDefinition,
  ResourceWaitQueueEntry,
} from './types.js';

const LEASE_NS = 'udca_leases';
const POLICY_NS = 'udca_resource_policies';
const QUEUE_NS = 'udca_lease_queue';

/**
 * UDCA Unified Resource Coordination & Arbitration Engine.
 * Explicitly enforces whether any resource/interface (e.g., USB host, BLE radio, camera, storage lock)
 * can be:
 *  - `shared`: concurrent shared leases up to `maxSharedHolders`
 *  - `serialized`: single active holder with priority-ordered wait queue & automatic promotion on release/expiry/fault
 *  - `exclusive_reject`: immediate rejection when occupied (unless higher-priority preemption is authorized)
 */
export class ResourceArbitrator {
  private readonly storage: StorageAdapter;
  private leases = new Map<string, ResourceLeaseRecord>();
  private policies = new Map<string, ResourcePolicyDefinition>();
  private waitQueue = new Map<string, ResourceWaitQueueEntry>();
  private contendedResources = new Set<string>();

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const [savedLeases, savedPolicies, savedQueue] = await Promise.all([
      this.storage.list<ResourceLeaseRecord>(LEASE_NS),
      this.storage.list<ResourcePolicyDefinition>(POLICY_NS),
      this.storage.list<ResourceWaitQueueEntry>(QUEUE_NS),
    ]);
    this.leases.clear();
    for (const lease of savedLeases) {
      this.leases.set(lease.leaseId, lease);
    }
    this.policies.clear();
    for (const policy of savedPolicies) {
      this.policies.set(policy.resourceKey, policy);
    }
    this.waitQueue.clear();
    for (const entry of savedQueue) {
      this.waitQueue.set(entry.queueId, entry);
    }
    this.sweepExpired();
  }

  async setResourcePolicy(input: {
    resourceKey: string;
    accessPolicy: ResourceAccessPolicy;
    maxSharedHolders?: number;
    defaultTtlSeconds?: number;
    waitTimeoutSeconds?: number;
    allowPreemption?: boolean;
    description?: string;
  }): Promise<ResourcePolicyDefinition> {
    const resourceKey = input.resourceKey.trim();
    if (!resourceKey) {
      throw new Error('resourceKey is required to configure a resource policy.');
    }
    const policy: ResourcePolicyDefinition = {
      resourceKey,
      accessPolicy: input.accessPolicy,
      maxSharedHolders:
        input.accessPolicy === 'shared'
          ? Math.max(2, Math.min(64, Math.round(input.maxSharedHolders ?? 8)))
          : 1,
      defaultTtlSeconds: Math.max(5, Math.min(86400, Math.round(input.defaultTtlSeconds ?? 300))),
      waitTimeoutSeconds: Math.max(5, Math.min(3600, Math.round(input.waitTimeoutSeconds ?? 120))),
      allowPreemption: input.allowPreemption ?? true,
      description:
        input.description?.trim() ||
        `Explicit ${input.accessPolicy} arbitration policy for ${resourceKey}`,
      updatedAt: new Date().toISOString(),
    };
    this.policies.set(resourceKey, policy);
    await this.storage.set(POLICY_NS, resourceKey, policy);
    return policy;
  }

  getResourcePolicy(resourceKey: string): ResourcePolicyDefinition | undefined {
    return this.policies.get(resourceKey.trim());
  }

  listResourcePolicies(): ResourcePolicyDefinition[] {
    return Array.from(this.policies.values()).sort((a, b) =>
      a.resourceKey.localeCompare(b.resourceKey)
    );
  }

  private sweepExpiredWaitQueue(now = Date.now()): number {
    let timedOut = 0;
    for (const entry of this.waitQueue.values()) {
      if (entry.status === 'waiting' && new Date(entry.waitExpiresAt).getTime() <= now) {
        entry.status = 'timed_out';
        timedOut += 1;
        void this.storage.set(QUEUE_NS, entry.queueId, entry);
      }
    }
    return timedOut;
  }

  sweepExpired(): number {
    const now = Date.now();
    let expiredCount = 0;
    const freedKeys: Array<{ ownerSystemId: string; resourceKey: string }> = [];

    for (const lease of this.leases.values()) {
      if (lease.status === 'active' && new Date(lease.expiresAt).getTime() <= now) {
        lease.status = 'expired';
        lease.reclaimedReason = lease.reclaimedReason ?? 'Lease TTL expired';
        expiredCount += 1;
        freedKeys.push({ ownerSystemId: lease.ownerSystemId, resourceKey: lease.resourceKey });
        void this.storage.set(LEASE_NS, lease.leaseId, lease);
      }
    }

    this.sweepExpiredWaitQueue(now);
    for (const freed of freedKeys) {
      this.promoteNextQueuedSync(freed.ownerSystemId, freed.resourceKey);
    }
    this.pruneResolvedContention();
    return expiredCount;
  }

  private promoteNextQueuedSync(ownerSystemId: string, resourceKey: string): ResourceLeaseRecord[] {
    this.sweepExpiredWaitQueue();
    const active = Array.from(this.leases.values()).filter(
      (l) => l.status === 'active' && l.ownerSystemId === ownerSystemId && l.resourceKey === resourceKey
    );
    if (active.some((l) => l.mode === 'exclusive')) {
      return [];
    }

    const waiting = Array.from(this.waitQueue.values())
      .filter(
        (q) =>
          q.status === 'waiting' &&
          q.ownerSystemId === ownerSystemId &&
          q.resourceKey === resourceKey
      )
      .sort((a, b) => {
        if (b.priority !== a.priority) return b.priority - a.priority;
        return a.enqueuedAt.localeCompare(b.enqueuedAt);
      });

    if (waiting.length === 0) return [];

    const policy = this.policies.get(resourceKey);
    const maxShared = policy?.accessPolicy === 'shared' ? policy.maxSharedHolders : 1;
    const promoted: ResourceLeaseRecord[] = [];

    for (const next of waiting) {
      const currentActive = Array.from(this.leases.values()).filter(
        (l) => l.status === 'active' && l.ownerSystemId === ownerSystemId && l.resourceKey === resourceKey
      );
      if (next.mode === 'exclusive' && currentActive.length > 0) {
        break;
      }
      if (next.mode === 'shared' && currentActive.length >= maxShared) {
        break;
      }

      const nowIso = new Date().toISOString();
      const lease: ResourceLeaseRecord = {
        leaseId: `lease_${crypto.randomBytes(6).toString('hex')}`,
        resourceKey: next.resourceKey,
        ownerSystemId: next.ownerSystemId,
        holderSystemId: next.requesterSystemId,
        holderNodeId: next.holderNodeId,
        mode: next.mode,
        priority: next.priority,
        purpose: `${next.purpose} (promoted from serialized wait queue)`,
        acquiredAt: nowIso,
        expiresAt: new Date(Date.now() + next.ttlSeconds * 1000).toISOString(),
        status: 'active',
      };
      this.leases.set(lease.leaseId, lease);
      next.status = 'promoted';
      next.promotedLeaseId = lease.leaseId;
      void this.storage.set(LEASE_NS, lease.leaseId, lease);
      void this.storage.set(QUEUE_NS, next.queueId, next);
      promoted.push(lease);

      if (lease.mode === 'exclusive' || policy?.accessPolicy !== 'shared') {
        break;
      }
    }

    return promoted;
  }

  private pruneResolvedContention(): void {
    const activeKeys = new Set(
      Array.from(this.leases.values())
        .filter((l) => l.status === 'active')
        .map((l) => l.resourceKey)
    );
    const waitingKeys = new Set(
      Array.from(this.waitQueue.values())
        .filter((q) => q.status === 'waiting')
        .map((q) => q.resourceKey)
    );
    for (const key of this.contendedResources) {
      if (!activeKeys.has(key) && !waitingKeys.has(key)) {
        this.contendedResources.delete(key);
      }
    }
  }

  getContendedResourceKeys(): string[] {
    this.sweepExpired();
    return Array.from(this.contendedResources).sort();
  }

  listLeases(includeInactive = true): ResourceLeaseRecord[] {
    this.sweepExpired();
    const all = Array.from(this.leases.values()).sort((a, b) =>
      b.acquiredAt.localeCompare(a.acquiredAt)
    );
    return includeInactive ? all : all.filter((l) => l.status === 'active');
  }

  listWaitQueue(includeInactive = true): ResourceWaitQueueEntry[] {
    this.sweepExpired();
    const all = Array.from(this.waitQueue.values()).sort((a, b) => {
      if (a.status === 'waiting' && b.status !== 'waiting') return -1;
      if (a.status !== 'waiting' && b.status === 'waiting') return 1;
      if (b.priority !== a.priority) return b.priority - a.priority;
      return a.enqueuedAt.localeCompare(b.enqueuedAt);
    });
    return includeInactive ? all : all.filter((q) => q.status === 'waiting');
  }

  async cancelQueueEntry(queueId: string): Promise<ResourceWaitQueueEntry | null> {
    const entry = this.waitQueue.get(queueId);
    if (!entry) return null;
    if (entry.status === 'waiting') {
      entry.status = 'cancelled';
      await this.storage.set(QUEUE_NS, entry.queueId, entry);
      this.pruneResolvedContention();
    }
    return entry;
  }

  async requestLease(req: ResourceLeaseRequest): Promise<ResourceArbitrationDecision> {
    this.sweepExpired();

    const resourceKey = req.resourceKey.trim();
    const ownerSystemId = req.ownerSystemId.trim();
    const requesterSystemId = req.requesterSystemId.trim();
    const holderNodeId = req.holderNodeId?.trim() || undefined;
    const policy = this.policies.get(resourceKey);
    const effectivePolicy: ResourceAccessPolicy =
      policy?.accessPolicy ?? (req.queueIfBusy ? 'serialized' : req.mode === 'shared' ? 'shared' : 'exclusive_reject');

    const priority = Math.max(0, Math.min(100, Math.round(req.priority ?? 50)));
    const ttlSeconds = Math.max(
      1,
      Math.min(86400, Math.round(req.ttlSeconds ?? policy?.defaultTtlSeconds ?? 300))
    );
    const waitTimeoutSeconds = Math.max(
      5,
      Math.min(3600, Math.round(req.waitTimeoutSeconds ?? policy?.waitTimeoutSeconds ?? 120))
    );

    if (!resourceKey || !ownerSystemId || !requesterSystemId) {
      return {
        granted: false,
        outcome: 'rejected',
        effectivePolicy,
        conflictLeaseIds: [],
        preemptedLeaseIds: [],
        reason: 'resourceKey, ownerSystemId, and requesterSystemId are required.',
      };
    }

    // If policy explicitly forbids sharing (serialized / exclusive_reject), normalize mode to exclusive
    const effectiveMode =
      policy && policy.accessPolicy !== 'shared' ? 'exclusive' : req.mode;

    const activeForResource = Array.from(this.leases.values()).filter(
      (l) => l.status === 'active' && l.ownerSystemId === ownerSystemId && l.resourceKey === resourceKey
    );

    const conflicts = activeForResource.filter((existing) => {
      if (effectiveMode === 'exclusive') return true;
      if (existing.mode === 'exclusive') return true;
      if (policy?.accessPolicy === 'shared' && activeForResource.length >= policy.maxSharedHolders) {
        return true;
      }
      return false;
    });

    const preemptedLeaseIds: string[] = [];

    if (conflicts.length > 0) {
      this.contendedResources.add(resourceKey);
      const preemptionPermitted = policy ? policy.allowPreemption : true;
      const canPreemptAll =
        Boolean(req.allowPreemption) &&
        preemptionPermitted &&
        conflicts.every((c) => priority > c.priority);

      if (!canPreemptAll) {
        // Explicit exclusive_reject or shared capacity exhaustion MUST reject immediately;
        // enqueue only when policy is serialized (or unconfigured policy with queueIfBusy=true).
        const allowQueue =
          effectivePolicy === 'serialized' || (!policy && Boolean(req.queueIfBusy));
        if (allowQueue) {
          const nowMs = Date.now();
          const entry: ResourceWaitQueueEntry = {
            queueId: `queue_${crypto.randomBytes(6).toString('hex')}`,
            resourceKey,
            ownerSystemId,
            requesterSystemId,
            holderNodeId,
            mode: effectiveMode,
            priority,
            ttlSeconds,
            purpose: req.purpose.trim() || 'Serialized resource request',
            enqueuedAt: new Date(nowMs).toISOString(),
            waitExpiresAt: new Date(nowMs + waitTimeoutSeconds * 1000).toISOString(),
            status: 'waiting',
          };
          this.waitQueue.set(entry.queueId, entry);
          await this.storage.set(QUEUE_NS, entry.queueId, entry);

          const orderedQueue = this.listWaitQueue(false).filter(
            (q) => q.ownerSystemId === ownerSystemId && q.resourceKey === resourceKey
          );
          const queuePosition = orderedQueue.findIndex((q) => q.queueId === entry.queueId) + 1;

          return {
            granted: false,
            outcome: 'queued',
            effectivePolicy: 'serialized',
            queueEntry: entry,
            queuePosition,
            conflictLeaseIds: conflicts.map((c) => c.leaseId),
            preemptedLeaseIds: [],
            reason: `Resource "${ownerSystemId}::${resourceKey}" uses serialized access; request queued at position #${queuePosition} (p=${priority}, wait timeout ${waitTimeoutSeconds}s).`,
          };
        }

        return {
          granted: false,
          outcome: 'rejected',
          effectivePolicy,
          conflictLeaseIds: conflicts.map((c) => c.leaseId),
          preemptedLeaseIds: [],
          reason: `Resource "${ownerSystemId}::${resourceKey}" is currently leased (${conflicts
            .map((c) => `${c.holderSystemId} [${c.mode}, p=${c.priority}]`)
            .join(', ')}) under policy "${effectivePolicy}".`,
        };
      }

      const nowIso = new Date().toISOString();
      const newLeaseId = `lease_${crypto.randomBytes(6).toString('hex')}`;
      for (const c of conflicts) {
        c.status = 'preempted';
        c.releasedAt = nowIso;
        c.preemptedByLeaseId = newLeaseId;
        c.reclaimedReason = `Preempted by higher-priority requester "${requesterSystemId}" (p=${priority}).`;
        preemptedLeaseIds.push(c.leaseId);
        await this.storage.set(LEASE_NS, c.leaseId, c);
      }

      const lease: ResourceLeaseRecord = {
        leaseId: newLeaseId,
        resourceKey,
        ownerSystemId,
        holderSystemId: requesterSystemId,
        holderNodeId,
        mode: effectiveMode,
        priority,
        purpose: req.purpose.trim() || 'Resource arbitration lease',
        acquiredAt: nowIso,
        expiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString(),
        status: 'active',
      };
      this.leases.set(lease.leaseId, lease);
      await this.storage.set(LEASE_NS, lease.leaseId, lease);

      return {
        granted: true,
        outcome: 'granted',
        effectivePolicy,
        lease,
        conflictLeaseIds: [],
        preemptedLeaseIds,
        reason: `Granted ${effectiveMode} lease by priority preemption (p=${priority}) over ${preemptedLeaseIds.length} lower-priority lease(s).`,
      };
    }

    const nowIso = new Date().toISOString();
    const lease: ResourceLeaseRecord = {
      leaseId: `lease_${crypto.randomBytes(6).toString('hex')}`,
      resourceKey,
      ownerSystemId,
      holderSystemId: requesterSystemId,
      holderNodeId,
      mode: effectiveMode,
      priority,
      purpose: req.purpose.trim() || 'Resource arbitration lease',
      acquiredAt: nowIso,
      expiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString(),
      status: 'active',
    };

    this.leases.set(lease.leaseId, lease);
    await this.storage.set(LEASE_NS, lease.leaseId, lease);

    return {
      granted: true,
      outcome: 'granted',
      effectivePolicy,
      lease,
      conflictLeaseIds: [],
      preemptedLeaseIds: [],
      reason: `Granted ${effectiveMode} lease on "${ownerSystemId}::${resourceKey}" for ${ttlSeconds}s (policy=${effectivePolicy}).`,
    };
  }

  async releaseLeaseWithPromotion(leaseId: string): Promise<{
    released: ResourceLeaseRecord | null;
    promotedLeases: ResourceLeaseRecord[];
  }> {
    const lease = this.leases.get(leaseId);
    if (!lease) return { released: null, promotedLeases: [] };

    let promotedLeases: ResourceLeaseRecord[] = [];
    if (lease.status === 'active') {
      lease.status = 'released';
      lease.releasedAt = new Date().toISOString();
      await this.storage.set(LEASE_NS, lease.leaseId, lease);
      promotedLeases = this.promoteNextQueuedSync(lease.ownerSystemId, lease.resourceKey);
    }
    this.pruneResolvedContention();
    return { released: lease, promotedLeases };
  }

  async releaseLease(leaseId: string): Promise<ResourceLeaseRecord | null> {
    const { released } = await this.releaseLeaseWithPromotion(leaseId);
    return released;
  }

  /**
   * UDCA v1.1 Fault Tolerance: Autonomously reclaims all active leases held by an
   * unreachable or faulted remote node and immediately promotes waiting queued requests.
   */
  async reclaimLeasesForNode(nodeId: string, reason: string): Promise<ResourceLeaseRecord[]> {
    this.sweepExpired();
    const reclaimed: ResourceLeaseRecord[] = [];
    const nowIso = new Date().toISOString();

    for (const lease of this.leases.values()) {
      if (
        lease.status === 'active' &&
        (lease.holderNodeId === nodeId || lease.holderSystemId === nodeId)
      ) {
        lease.status = 'expired';
        lease.releasedAt = nowIso;
        lease.reclaimedReason = reason;
        await this.storage.set(LEASE_NS, lease.leaseId, lease);
        reclaimed.push({ ...lease });
        this.promoteNextQueuedSync(lease.ownerSystemId, lease.resourceKey);
      }
    }
    this.pruneResolvedContention();
    return reclaimed;
  }

  /**
   * UDCA v1.1 Federation Arbitration: Yields a local lease when deterministic
   * federation-wide conflict resolution awards ownership to a higher-priority remote peer.
   */
  async yieldConflictingLocalLease(
    leaseId: string,
    winningRemoteLeaseId: string,
    winningNodeId: string,
    reason: string
  ): Promise<ResourceLeaseRecord | null> {
    const lease = this.leases.get(leaseId);
    if (!lease || lease.status !== 'active') return null;

    lease.status = 'preempted';
    lease.releasedAt = new Date().toISOString();
    lease.preemptedByLeaseId = winningRemoteLeaseId;
    lease.reclaimedReason = `${reason} (winner: ${winningNodeId})`;
    this.contendedResources.add(lease.resourceKey);
    await this.storage.set(LEASE_NS, lease.leaseId, lease);
    return { ...lease };
  }

  async deleteLeaseRecord(leaseId: string): Promise<void> {
    this.leases.delete(leaseId);
    await this.storage.delete(LEASE_NS, leaseId);
    this.pruneResolvedContention();
  }
}
