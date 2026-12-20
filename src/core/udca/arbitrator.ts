import crypto from 'node:crypto';
import os from 'node:os';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import {
  FederationOwnershipRecord,
  RegisteredResourceRecord,
  ResourceAccessPolicy,
  ResourceArbitrationDecision,
  ResourceHandoffRecord,
  ResourceLeaseRecord,
  ResourceLeaseRequest,
  ResourcePolicyDefinition,
  ResourceReservationRecord,
  ResourceWaitQueueEntry,
} from './types.js';

const LEASE_NS = 'udca_leases';
const POLICY_NS = 'udca_resource_policies';
const QUEUE_NS = 'udca_lease_queue';
const RESOURCE_NS = 'udca_registered_resources';
const RESERVATION_NS = 'udca_resource_reservations';
const HANDOFF_NS = 'udca_resource_handoffs';
const FED_OWNER_NS = 'udca_federation_ownership';

export interface LeaseReleaseOptions {
  actorSystemId?: string;
  operatorOverride?: boolean;
}

export interface LeaseRenewalResult {
  allowed: boolean;
  lease?: ResourceLeaseRecord;
  errorCode?: string;
  message: string;
}

/**
 * UDCA Unified Resource Arbitration Layer (URAL) — TypeScript Core Engine.
 * Enforces resource discovery/registration, explicit access policies (`shared`, `serialized`,
 * `exclusive_reject`), caller ownership checks, lease renewal, priority-aged wait queues,
 * priority preemption, time-window reservations, cooperative handoffs, live lease migration,
 * split-brain federation fencing, and fault reclamation.
 */
export class ResourceArbitrator {
  private readonly storage: StorageAdapter;
  private leases = new Map<string, ResourceLeaseRecord>();
  private policies = new Map<string, ResourcePolicyDefinition>();
  private waitQueue = new Map<string, ResourceWaitQueueEntry>();
  private resources = new Map<string, RegisteredResourceRecord>();
  private reservations = new Map<string, ResourceReservationRecord>();
  private handoffs = new Map<string, ResourceHandoffRecord>();
  private federationOwnership = new Map<string, FederationOwnershipRecord>();
  private contendedResources = new Set<string>();
  private promotionWaiters = new Map<string, (lease: ResourceLeaseRecord | null) => void>();
  private maintenanceTimer?: ReturnType<typeof setInterval>;
  private onArbitrationEvent?: (event: {
    resourceKey: string;
    holderNodeId?: string;
    requesterSystemId: string;
    outcome: 'granted' | 'queued' | 'rejected' | 'preempted' | 'handoff' | 'migrated';
    contended: boolean;
    queueDepth: number;
  }) => void;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  setArbitrationEventListener(
    listener: (event: {
      resourceKey: string;
      holderNodeId?: string;
      requesterSystemId: string;
      outcome: 'granted' | 'queued' | 'rejected' | 'preempted' | 'handoff' | 'migrated';
      contended: boolean;
      queueDepth: number;
    }) => void
  ): void {
    this.onArbitrationEvent = listener;
  }

  async hydrate(): Promise<void> {
    const [
      savedLeases,
      savedPolicies,
      savedQueue,
      savedResources,
      savedReservations,
      savedHandoffs,
      savedFedOwners,
    ] = await Promise.all([
      this.storage.list<ResourceLeaseRecord>(LEASE_NS),
      this.storage.list<ResourcePolicyDefinition>(POLICY_NS),
      this.storage.list<ResourceWaitQueueEntry>(QUEUE_NS),
      this.storage.list<RegisteredResourceRecord>(RESOURCE_NS),
      this.storage.list<ResourceReservationRecord>(RESERVATION_NS),
      this.storage.list<ResourceHandoffRecord>(HANDOFF_NS),
      this.storage.list<FederationOwnershipRecord>(FED_OWNER_NS),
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
    this.resources.clear();
    for (const res of savedResources) {
      this.resources.set(res.resourceKey, res);
    }
    this.reservations.clear();
    for (const r of savedReservations) {
      this.reservations.set(r.reservationId, r);
    }
    this.handoffs.clear();
    for (const h of savedHandoffs) {
      this.handoffs.set(h.handoffId, h);
    }
    this.federationOwnership.clear();
    for (const fo of savedFedOwners) {
      this.federationOwnership.set(fo.resourceKey, fo);
    }
    this.sweepExpired();
  }

  startMaintenanceLoop(intervalMs = 5000): void {
    this.stopMaintenanceLoop();
    const clamped = Math.max(250, Math.min(60_000, Math.round(intervalMs)));
    this.maintenanceTimer = setInterval(() => {
      this.sweepExpired();
    }, clamped);
    if (typeof this.maintenanceTimer.unref === 'function') {
      this.maintenanceTimer.unref();
    }
  }

  stopMaintenanceLoop(): void {
    if (this.maintenanceTimer) {
      clearInterval(this.maintenanceTimer);
      this.maintenanceTimer = undefined;
    }
  }

  // --- Formal Resource Discovery & Registry ---

  async registerResource(input: {
    resourceKey: string;
    ownerNodeId: string;
    ownerSystemId: string;
    resourceClass: RegisteredResourceRecord['resourceClass'];
    displayName: string;
    accessPolicy?: ResourceAccessPolicy;
    capacity?: number;
    discoveredBy?: RegisteredResourceRecord['discoveredBy'];
    available?: boolean;
    metadata?: Record<string, unknown>;
  }): Promise<RegisteredResourceRecord> {
    const resourceKey = input.resourceKey.trim();
    if (!resourceKey) {
      throw new Error('resourceKey is required to register a resource.');
    }
    const existing = this.resources.get(resourceKey);
    const nowIso = new Date().toISOString();
    const accessPolicy = input.accessPolicy ?? existing?.accessPolicy ?? 'serialized';
    const record: RegisteredResourceRecord = {
      resourceKey,
      ownerNodeId: input.ownerNodeId.trim(),
      ownerSystemId: input.ownerSystemId.trim(),
      resourceClass: input.resourceClass,
      displayName: input.displayName.trim() || resourceKey,
      accessPolicy,
      capacity: Math.max(1, Math.round(input.capacity ?? (accessPolicy === 'shared' ? 8 : 1))),
      discoveredBy: input.discoveredBy ?? existing?.discoveredBy ?? 'explicit_registration',
      available: input.available ?? true,
      metadata: input.metadata ?? existing?.metadata,
      registeredAt: existing?.registeredAt ?? nowIso,
      updatedAt: nowIso,
    };
    this.resources.set(resourceKey, record);
    await this.storage.set(RESOURCE_NS, resourceKey.replace(/[^a-zA-Z0-9._-]/g, '_'), record);

    if (!this.policies.has(resourceKey)) {
      await this.setResourcePolicy({
        resourceKey,
        accessPolicy,
        maxSharedHolders: accessPolicy === 'shared' ? Math.max(2, record.capacity) : 1,
        description: `Auto-configured ${accessPolicy} policy for registered resource ${record.displayName}`,
      });
    }
    return record;
  }

  async discoverLocalResources(localNodeId: string): Promise<RegisteredResourceRecord[]> {
    const cpuCount = Math.max(1, os.cpus().length);
    const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));
    const discoveredDefs: Array<Parameters<ResourceArbitrator['registerResource']>[0]> = [
      {
        resourceKey: 'host.cpu.compute',
        ownerNodeId: localNodeId,
        ownerSystemId: 'sys.host.linux-runtime',
        resourceClass: 'local_cpu',
        displayName: `Host CPU Compute Pool (${cpuCount} cores)`,
        accessPolicy: 'shared',
        capacity: Math.max(2, cpuCount * 2),
        discoveredBy: 'local_host_discovery',
        metadata: { cpuCount, arch: os.arch(), platform: os.platform() },
      },
      {
        resourceKey: 'host.memory.pool',
        ownerNodeId: localNodeId,
        ownerSystemId: 'sys.host.linux-runtime',
        resourceClass: 'compute',
        displayName: `Host Memory Pool (${totalMemMb} MB)`,
        accessPolicy: 'shared',
        capacity: 8,
        discoveredBy: 'local_host_discovery',
        metadata: { totalMemMb },
      },
      {
        resourceKey: 'host.storage.workspace',
        ownerNodeId: localNodeId,
        ownerSystemId: 'sys.storage.workspace-inbox',
        resourceClass: 'filesystem_storage',
        displayName: 'Host Workspace Filesystem Channel',
        accessPolicy: 'serialized',
        capacity: 1,
        discoveredBy: 'local_host_discovery',
      },
      {
        resourceKey: 'net.transport.bus',
        ownerNodeId: localNodeId,
        ownerSystemId: 'sosc.orchestrator.core',
        resourceClass: 'network',
        displayName: 'SoSC Multi-Transport Communication Bus',
        accessPolicy: 'shared',
        capacity: 16,
        discoveredBy: 'local_host_discovery',
      },
    ];
    const results: RegisteredResourceRecord[] = [];
    for (const def of discoveredDefs) {
      results.push(await this.registerResource(def));
    }
    return results;
  }

  getResource(resourceKey: string): RegisteredResourceRecord | undefined {
    return this.resources.get(resourceKey.trim());
  }

  listResources(): RegisteredResourceRecord[] {
    return Array.from(this.resources.values()).sort((a, b) =>
      a.resourceKey.localeCompare(b.resourceKey)
    );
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
    await this.storage.set(POLICY_NS, resourceKey.replace(/[^a-zA-Z0-9._-]/g, '_'), policy);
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
        const waiter = this.promotionWaiters.get(entry.queueId);
        if (waiter) {
          this.promotionWaiters.delete(entry.queueId);
          waiter(null);
        }
      }
    }
    return timedOut;
  }

  /**
   * Computes priority with starvation-prevention aging: +5 effective priority per 30s waited (capped at 100).
   */
  private effectiveQueuePriority(entry: ResourceWaitQueueEntry, nowMs = Date.now()): number {
    const waitedSec = Math.max(0, (nowMs - Date.parse(entry.enqueuedAt)) / 1000);
    const agingBoost = Math.floor(waitedSec / 30) * 5;
    return Math.min(100, entry.priority + agingBoost);
  }

  private sweepFederationOwnership(now = Date.now()): void {
    for (const [key, rec] of this.federationOwnership.entries()) {
      const expMs = Date.parse(rec.expiresAt);
      const expired = !Number.isNaN(expMs) && expMs <= now;
      const fenceActive = Boolean(rec.fencedLocalLeaseId && !rec.fenceCleared);
      if (expired && !fenceActive) {
        this.federationOwnership.delete(key);
        void this.storage.delete(FED_OWNER_NS, key.replace(/[^a-zA-Z0-9._-]/g, '_'));
      }
    }
  }

  private sweepReservationsSync(now = Date.now()): void {
    for (const res of this.reservations.values()) {
      const startMs = Date.parse(res.startsAt);
      const endMs = Date.parse(res.endsAt);
      if (res.status === 'scheduled' && !Number.isNaN(endMs) && endMs <= now) {
        res.status = 'expired';
        void this.storage.set(RESERVATION_NS, res.reservationId, res);
        continue;
      }
      if (res.status === 'active' && !Number.isNaN(endMs) && endMs <= now) {
        res.status = 'completed';
        void this.storage.set(RESERVATION_NS, res.reservationId, res);
        continue;
      }
      if (res.status === 'scheduled' && !Number.isNaN(startMs) && startMs <= now && endMs > now) {
        // Attempt automatic activation if resource is free
        const activeConflict = Array.from(this.leases.values()).some(
          (l) =>
            l.status === 'active' &&
            l.resourceKey === res.resourceKey &&
            (res.mode === 'exclusive' || l.mode === 'exclusive')
        );
        if (!activeConflict && !this.isResourceBlockedByFederation(res.resourceKey, now)) {
          const lease: ResourceLeaseRecord = {
            leaseId: `lease_${crypto.randomBytes(6).toString('hex')}`,
            resourceKey: res.resourceKey,
            ownerSystemId: res.ownerSystemId,
            holderSystemId: res.requesterSystemId,
            holderNodeId: res.holderNodeId,
            mode: res.mode,
            priority: res.priority,
            purpose: `${res.purpose} (activated from reservation ${res.reservationId})`,
            acquiredAt: new Date(now).toISOString(),
            expiresAt: res.endsAt,
            status: 'active',
          };
          this.leases.set(lease.leaseId, lease);
          res.status = 'active';
          res.activatedLeaseId = lease.leaseId;
          void this.storage.set(LEASE_NS, lease.leaseId, lease);
          void this.storage.set(RESERVATION_NS, res.reservationId, res);
        }
      }
    }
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

    this.sweepFederationOwnership(now);
    this.sweepExpiredWaitQueue(now);
    this.sweepReservationsSync(now);
    for (const freed of freedKeys) {
      this.promoteNextQueuedSync(freed.ownerSystemId, freed.resourceKey);
    }
    this.pruneResolvedContention();
    return expiredCount;
  }

  private promoteNextQueuedSync(ownerSystemId: string, resourceKey: string): ResourceLeaseRecord[] {
    const nowMs = Date.now();
    this.sweepExpiredWaitQueue(nowMs);
    if (this.isResourceBlockedByFederation(resourceKey, nowMs)) {
      return [];
    }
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
        const effA = this.effectiveQueuePriority(a, nowMs);
        const effB = this.effectiveQueuePriority(b, nowMs);
        if (effB !== effA) return effB - effA;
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

      const waiter = this.promotionWaiters.get(next.queueId);
      if (waiter) {
        this.promotionWaiters.delete(next.queueId);
        waiter(lease);
      }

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
      const waiter = this.promotionWaiters.get(entry.queueId);
      if (waiter) {
        this.promotionWaiters.delete(entry.queueId);
        waiter(null);
      }
      this.pruneResolvedContention();
    }
    return entry;
  }

  isLeaseActive(leaseId: string): boolean {
    this.sweepExpired();
    const lease = this.leases.get(leaseId);
    return Boolean(lease && lease.status === 'active');
  }

  /**
   * Acquires a URAL resource lease, genuinely awaiting priority wait-queue promotion
   * when a serialized resource is currently occupied by another workload.
   * Supports AbortSignal cancellation, queue-entry timeout notifications, and
   * immediate fail-closed wakeups on actor revocation or device disconnect.
   */
  async acquireLeaseWithQueueWait(
    req: ResourceLeaseRequest,
    options: { maxWaitMs?: number; signal?: AbortSignal } = {}
  ): Promise<{
    granted: boolean;
    lease?: ResourceLeaseRecord;
    wasQueued: boolean;
    cancelled?: boolean;
    queueWaitMs: number;
    decision: ResourceArbitrationDecision;
  }> {
    if (options.signal?.aborted) {
      return {
        granted: false,
        wasQueued: false,
        cancelled: true,
        queueWaitMs: 0,
        decision: {
          granted: false,
          outcome: 'rejected',
          effectivePolicy: this.policies.get(req.resourceKey.trim())?.accessPolicy ?? 'serialized',
          conflictLeaseIds: [],
          preemptedLeaseIds: [],
          reason: `Lease request for "${req.resourceKey}" was cancelled before enqueueing.`,
        },
      };
    }

    const startedMs = Date.now();
    const decision = await this.requestLease(req);
    if (decision.granted && decision.lease) {
      return {
        granted: true,
        lease: decision.lease,
        wasQueued: false,
        queueWaitMs: 0,
        decision,
      };
    }

    if (decision.outcome !== 'queued' || !decision.queueEntry) {
      return {
        granted: false,
        wasQueued: false,
        queueWaitMs: 0,
        decision,
      };
    }

    const queueId = decision.queueEntry.queueId;
    const maxWaitMs = Math.max(50, Math.min(30_000, Math.round(options.maxWaitMs ?? 5000)));
    let abortedBySignal = false;

    const promotedLease = await new Promise<ResourceLeaseRecord | null>((resolve) => {
      // Check in case promotion or cancellation already happened between awaits
      const currentEntry = this.waitQueue.get(queueId);
      if (currentEntry?.status === 'promoted' && currentEntry.promotedLeaseId) {
        resolve(this.leases.get(currentEntry.promotedLeaseId) ?? null);
        return;
      }
      if (!currentEntry || currentEntry.status !== 'waiting') {
        resolve(null);
        return;
      }

      const cleanup = () => {
        clearTimeout(timer);
        if (options.signal) {
          options.signal.removeEventListener('abort', onAbort);
        }
      };

      const onAbort = () => {
        abortedBySignal = true;
        cleanup();
        this.promotionWaiters.delete(queueId);
        void this.cancelQueueEntry(queueId).finally(() => resolve(null));
      };

      const timer = setTimeout(() => {
        cleanup();
        this.promotionWaiters.delete(queueId);
        void this.cancelQueueEntry(queueId).finally(() => resolve(null));
      }, maxWaitMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }

      if (options.signal) {
        if (options.signal.aborted) {
          onAbort();
          return;
        }
        options.signal.addEventListener('abort', onAbort, { once: true });
      }

      this.promotionWaiters.set(queueId, (lease) => {
        cleanup();
        resolve(lease);
      });
    });

    const queueWaitMs = Math.max(0, Date.now() - startedMs);
    if (promotedLease) {
      return {
        granted: true,
        lease: promotedLease,
        wasQueued: true,
        queueWaitMs,
        decision: {
          ...decision,
          granted: true,
          outcome: 'granted',
          lease: promotedLease,
          reason: `Promoted from URAL wait queue after ${queueWaitMs}ms (p=${promotedLease.priority}).`,
        },
      };
    }

    const finalEntry = this.waitQueue.get(queueId);
    const wasCancelled = abortedBySignal || finalEntry?.status === 'cancelled';

    return {
      granted: false,
      wasQueued: true,
      cancelled: wasCancelled,
      queueWaitMs,
      decision: {
        ...decision,
        granted: false,
        outcome: 'rejected',
        reason: abortedBySignal
          ? `Wait-queue request for "${req.resourceKey}" was cancelled by caller after ${queueWaitMs}ms.`
          : finalEntry?.status === 'cancelled'
            ? `Wait-queue request for "${req.resourceKey}" was revoked or cancelled after ${queueWaitMs}ms.`
            : `Timed out waiting in URAL serialized queue for "${req.resourceKey}" after ${queueWaitMs}ms.`,
      },
    };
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

    // Check split-brain hardware fence and active remote federation ownership (parity with AndroidResourceArbitrator)
    const nowMs = Date.now();
    const fedOwner = this.federationOwnership.get(resourceKey);
    if (fedOwner) {
      if (fedOwner.fencedLocalLeaseId && !fedOwner.fenceCleared) {
        this.contendedResources.add(resourceKey);
        this.onArbitrationEvent?.({
          resourceKey,
          holderNodeId,
          requesterSystemId,
          outcome: 'rejected',
          contended: true,
          queueDepth: this.listWaitQueue(false).filter((q) => q.resourceKey === resourceKey).length,
        });
        return {
          granted: false,
          outcome: 'rejected',
          effectivePolicy,
          conflictLeaseIds: [fedOwner.winningLeaseId],
          preemptedLeaseIds: [],
          reason: `Resource "${resourceKey}" is hardware-fenced pending release confirmation for yielded lease "${fedOwner.fencedLocalLeaseId}" (federation winner: ${fedOwner.winningNodeId}).`,
        };
      }
      const fedExpMs = Date.parse(fedOwner.expiresAt);
      const isRemoteHolder = holderNodeId && holderNodeId === fedOwner.winningNodeId;
      if (!isRemoteHolder && !Number.isNaN(fedExpMs) && fedExpMs > nowMs) {
        this.contendedResources.add(resourceKey);
        this.onArbitrationEvent?.({
          resourceKey,
          holderNodeId,
          requesterSystemId,
          outcome: 'rejected',
          contended: true,
          queueDepth: this.listWaitQueue(false).filter((q) => q.resourceKey === resourceKey).length,
        });
        return {
          granted: false,
          outcome: 'rejected',
          effectivePolicy,
          conflictLeaseIds: [fedOwner.winningLeaseId],
          preemptedLeaseIds: [],
          reason: `Resource "${resourceKey}" is currently owned by remote federation peer "${fedOwner.winningNodeId}" until ${fedOwner.expiresAt}.`,
        };
      }
    }

    // Check active/imminent conflicting reservation windows
    const reqEndMs = nowMs + ttlSeconds * 1000;
    const conflictingReservation = Array.from(this.reservations.values()).find((r) => {
      if (r.resourceKey !== resourceKey) return false;
      if (r.status !== 'scheduled' && r.status !== 'active') return false;
      if (r.requesterSystemId === requesterSystemId) return false;
      const rStart = Date.parse(r.startsAt);
      const rEnd = Date.parse(r.endsAt);
      const overlaps = rStart < reqEndMs && rEnd > nowMs;
      return overlaps && (r.mode === 'exclusive' || req.mode === 'exclusive');
    });
    if (conflictingReservation && priority <= conflictingReservation.priority) {
      this.contendedResources.add(resourceKey);
      this.onArbitrationEvent?.({
        resourceKey,
        holderNodeId,
        requesterSystemId,
        outcome: 'rejected',
        contended: true,
        queueDepth: this.listWaitQueue(false).filter((q) => q.resourceKey === resourceKey).length,
      });
      return {
        granted: false,
        outcome: 'rejected',
        effectivePolicy,
        conflictLeaseIds: conflictingReservation.activatedLeaseId ? [conflictingReservation.activatedLeaseId] : [],
        preemptedLeaseIds: [],
        reason: `Resource "${resourceKey}" has a conflicting reservation "${conflictingReservation.reservationId}" (${conflictingReservation.requesterSystemId}, p=${conflictingReservation.priority}, ${conflictingReservation.startsAt}..${conflictingReservation.endsAt}).`,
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

          this.onArbitrationEvent?.({
            resourceKey,
            holderNodeId,
            requesterSystemId,
            outcome: 'queued',
            contended: true,
            queueDepth: orderedQueue.length,
          });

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

        this.onArbitrationEvent?.({
          resourceKey,
          holderNodeId,
          requesterSystemId,
          outcome: 'rejected',
          contended: true,
          queueDepth: this.listWaitQueue(false).filter((q) => q.resourceKey === resourceKey).length,
        });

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

      this.onArbitrationEvent?.({
        resourceKey,
        holderNodeId,
        requesterSystemId,
        outcome: 'preempted',
        contended: true,
        queueDepth: this.listWaitQueue(false).filter((q) => q.resourceKey === resourceKey).length,
      });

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

    this.onArbitrationEvent?.({
      resourceKey,
      holderNodeId,
      requesterSystemId,
      outcome: 'granted',
      contended: false,
      queueDepth: 0,
    });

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

  async releaseLeaseWithPromotion(
    leaseId: string,
    options?: LeaseReleaseOptions
  ): Promise<{
    released: ResourceLeaseRecord | null;
    promotedLeases: ResourceLeaseRecord[];
    unauthorized?: boolean;
    errorMessage?: string;
  }> {
    const lease = this.leases.get(leaseId);
    if (!lease) return { released: null, promotedLeases: [] };

    if (
      options?.actorSystemId &&
      !options.operatorOverride &&
      lease.holderSystemId !== options.actorSystemId
    ) {
      return {
        released: null,
        promotedLeases: [],
        unauthorized: true,
        errorMessage: `Actor "${options.actorSystemId}" is not the lease holder ("${lease.holderSystemId}") for lease "${leaseId}".`,
      };
    }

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

  async releaseLease(
    leaseId: string,
    options?: LeaseReleaseOptions
  ): Promise<ResourceLeaseRecord | null> {
    const { released, unauthorized, errorMessage } = await this.releaseLeaseWithPromotion(leaseId, options);
    if (unauthorized) {
      throw new Error(errorMessage ?? 'Unauthorized lease release.');
    }
    return released;
  }

  /**
   * Authorized lease renewal with strict caller ownership verification (parity with AndroidResourceArbitrator).
   */
  async renewLease(
    leaseId: string,
    options: {
      actorSystemId?: string;
      ttlSeconds?: number;
      operatorOverride?: boolean;
    } = {}
  ): Promise<LeaseRenewalResult> {
    this.sweepExpired();
    const lease = this.leases.get(leaseId);
    if (!lease) {
      return { allowed: false, errorCode: 'LEASE_NOT_FOUND', message: `Lease "${leaseId}" not found.` };
    }
    if (lease.status !== 'active') {
      return {
        allowed: false,
        errorCode: 'LEASE_NOT_ACTIVE',
        message: `Lease "${leaseId}" is ${lease.status} and cannot be renewed.`,
      };
    }
    if (!options.operatorOverride) {
      if (!options.actorSystemId || lease.holderSystemId !== options.actorSystemId) {
        return {
          allowed: false,
          errorCode: 'UNAUTHORIZED_LEASE_RENEWAL',
          message: `Actor "${options.actorSystemId ?? 'unspecified'}" is not authorized to renew lease held by "${lease.holderSystemId}".`,
        };
      }
    }
    const policy = this.policies.get(lease.resourceKey);
    const ttlSeconds = Math.max(
      1,
      Math.min(86400, Math.round(options.ttlSeconds ?? policy?.defaultTtlSeconds ?? 120))
    );
    lease.expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
    await this.storage.set(LEASE_NS, lease.leaseId, lease);
    return {
      allowed: true,
      lease: { ...lease },
      message: `Renewed lease "${leaseId}" for ${ttlSeconds}s.`,
    };
  }

  // --- Time-Window Scheduling & Reservations ---

  async scheduleReservation(input: {
    resourceKey: string;
    ownerSystemId: string;
    requesterSystemId: string;
    holderNodeId?: string;
    mode?: 'exclusive' | 'shared';
    priority?: number;
    purpose: string;
    startsAt: string;
    endsAt: string;
  }): Promise<{ accepted: boolean; reservation?: ResourceReservationRecord; reason: string }> {
    this.sweepExpired();
    const resourceKey = input.resourceKey.trim();
    const startMs = Date.parse(input.startsAt);
    const endMs = Date.parse(input.endsAt);
    if (!resourceKey || !input.ownerSystemId.trim() || !input.requesterSystemId.trim()) {
      return { accepted: false, reason: 'resourceKey, ownerSystemId, and requesterSystemId are required.' };
    }
    if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs <= startMs) {
      return { accepted: false, reason: 'Valid startsAt and endsAt timestamps (endsAt > startsAt) are required.' };
    }
    if (endMs <= Date.now()) {
      return { accepted: false, reason: 'Reservation end time must be in the future.' };
    }

    const mode = input.mode ?? 'exclusive';
    const priority = Math.max(0, Math.min(100, Math.round(input.priority ?? 50)));

    const overlap = Array.from(this.reservations.values()).find((r) => {
      if (r.resourceKey !== resourceKey) return false;
      if (r.status !== 'scheduled' && r.status !== 'active') return false;
      const rStart = Date.parse(r.startsAt);
      const rEnd = Date.parse(r.endsAt);
      const overlaps = rStart < endMs && rEnd > startMs;
      return overlaps && (mode === 'exclusive' || r.mode === 'exclusive');
    });
    if (overlap) {
      return {
        accepted: false,
        reason: `Reservation window conflicts with existing reservation "${overlap.reservationId}" (${overlap.startsAt}..${overlap.endsAt}).`,
      };
    }

    const reservation: ResourceReservationRecord = {
      reservationId: `resv_${crypto.randomBytes(6).toString('hex')}`,
      resourceKey,
      ownerSystemId: input.ownerSystemId.trim(),
      requesterSystemId: input.requesterSystemId.trim(),
      holderNodeId: input.holderNodeId?.trim() || undefined,
      mode,
      priority,
      purpose: input.purpose.trim() || 'Scheduled resource reservation',
      startsAt: new Date(startMs).toISOString(),
      endsAt: new Date(endMs).toISOString(),
      status: 'scheduled',
      createdAt: new Date().toISOString(),
    };
    this.reservations.set(reservation.reservationId, reservation);
    await this.storage.set(RESERVATION_NS, reservation.reservationId, reservation);
    this.sweepReservationsSync();
    return {
      accepted: true,
      reservation: this.reservations.get(reservation.reservationId),
      reason: `Scheduled reservation "${reservation.reservationId}" for ${resourceKey}.`,
    };
  }

  listReservations(includeInactive = true): ResourceReservationRecord[] {
    this.sweepExpired();
    const all = Array.from(this.reservations.values()).sort((a, b) =>
      a.startsAt.localeCompare(b.startsAt)
    );
    return includeInactive
      ? all
      : all.filter((r) => r.status === 'scheduled' || r.status === 'active');
  }

  async cancelReservation(reservationId: string): Promise<ResourceReservationRecord | null> {
    const res = this.reservations.get(reservationId);
    if (!res) return null;
    if (res.status === 'scheduled' || res.status === 'active') {
      res.status = 'cancelled';
      await this.storage.set(RESERVATION_NS, res.reservationId, res);
    }
    return { ...res };
  }

  // --- Cooperative Handoffs & Live Lease Migration ---

  async initiateHandoff(input: {
    leaseId: string;
    toSystemId: string;
    toNodeId?: string;
    reason: string;
  }): Promise<ResourceHandoffRecord> {
    this.sweepExpired();
    const lease = this.leases.get(input.leaseId);
    if (!lease || lease.status !== 'active') {
      throw new Error(`Active lease "${input.leaseId}" not found for cooperative handoff.`);
    }
    const handoff: ResourceHandoffRecord = {
      handoffId: `hoff_${crypto.randomBytes(6).toString('hex')}`,
      resourceKey: lease.resourceKey,
      sourceLeaseId: lease.leaseId,
      fromSystemId: lease.holderSystemId,
      fromNodeId: lease.holderNodeId,
      toSystemId: input.toSystemId.trim(),
      toNodeId: input.toNodeId?.trim() || lease.holderNodeId,
      reason: input.reason.trim() || 'Cooperative resource handoff',
      status: 'pending_drain',
      initiatedAt: new Date().toISOString(),
    };
    this.handoffs.set(handoff.handoffId, handoff);
    await this.storage.set(HANDOFF_NS, handoff.handoffId, handoff);
    return { ...handoff };
  }

  async completeHandoff(
    handoffId: string,
    drainConfirmed: boolean
  ): Promise<{ handoff: ResourceHandoffRecord; newLease?: ResourceLeaseRecord }> {
    this.sweepExpired();
    const handoff = this.handoffs.get(handoffId);
    if (!handoff) {
      throw new Error(`Handoff "${handoffId}" not found.`);
    }
    if (handoff.status !== 'pending_drain') {
      throw new Error(`Handoff "${handoffId}" is already ${handoff.status}.`);
    }
    if (!drainConfirmed) {
      handoff.status = 'cancelled';
      handoff.completedAt = new Date().toISOString();
      await this.storage.set(HANDOFF_NS, handoff.handoffId, handoff);
      return { handoff: { ...handoff } };
    }
    const sourceLease = this.leases.get(handoff.sourceLeaseId);
    if (!sourceLease || sourceLease.status !== 'active') {
      handoff.status = 'failed';
      handoff.completedAt = new Date().toISOString();
      await this.storage.set(HANDOFF_NS, handoff.handoffId, handoff);
      throw new Error(`Source lease "${handoff.sourceLeaseId}" is no longer active.`);
    }

    const nowIso = new Date().toISOString();
    sourceLease.status = 'released';
    sourceLease.releasedAt = nowIso;
    sourceLease.reclaimedReason = `Cooperative handoff ${handoffId} to ${handoff.toSystemId}`;
    await this.storage.set(LEASE_NS, sourceLease.leaseId, sourceLease);

    const newLease: ResourceLeaseRecord = {
      leaseId: `lease_${crypto.randomBytes(6).toString('hex')}`,
      resourceKey: sourceLease.resourceKey,
      ownerSystemId: sourceLease.ownerSystemId,
      holderSystemId: handoff.toSystemId,
      holderNodeId: handoff.toNodeId,
      mode: sourceLease.mode,
      priority: sourceLease.priority,
      purpose: `${sourceLease.purpose} (handoff from ${sourceLease.holderSystemId})`,
      acquiredAt: nowIso,
      expiresAt: sourceLease.expiresAt,
      status: 'active',
    };
    this.leases.set(newLease.leaseId, newLease);
    await this.storage.set(LEASE_NS, newLease.leaseId, newLease);

    handoff.status = 'completed';
    handoff.completedAt = nowIso;
    handoff.newLeaseId = newLease.leaseId;
    await this.storage.set(HANDOFF_NS, handoff.handoffId, handoff);

    this.onArbitrationEvent?.({
      resourceKey: newLease.resourceKey,
      holderNodeId: newLease.holderNodeId,
      requesterSystemId: newLease.holderSystemId,
      outcome: 'handoff',
      contended: false,
      queueDepth: this.listWaitQueue(false).filter((q) => q.resourceKey === newLease.resourceKey).length,
    });

    return { handoff: { ...handoff }, newLease: { ...newLease } };
  }

  listHandoffs(): ResourceHandoffRecord[] {
    return Array.from(this.handoffs.values()).sort((a, b) =>
      b.initiatedAt.localeCompare(a.initiatedAt)
    );
  }

  /**
   * Atomically migrates an active lease to a target system/node (preserving remaining TTL and priority).
   */
  async migrateLease(input: {
    leaseId: string;
    targetSystemId: string;
    targetNodeId: string;
    reason: string;
  }): Promise<{ previousLease: ResourceLeaseRecord; migratedLease: ResourceLeaseRecord }> {
    this.sweepExpired();
    const sourceLease = this.leases.get(input.leaseId);
    if (!sourceLease || sourceLease.status !== 'active') {
      throw new Error(`Active lease "${input.leaseId}" not found for migration.`);
    }

    const nowIso = new Date().toISOString();
    sourceLease.status = 'released';
    sourceLease.releasedAt = nowIso;
    sourceLease.reclaimedReason = `Migrated to ${input.targetNodeId}/${input.targetSystemId}: ${input.reason}`;
    await this.storage.set(LEASE_NS, sourceLease.leaseId, sourceLease);

    const migratedLease: ResourceLeaseRecord = {
      leaseId: `lease_${crypto.randomBytes(6).toString('hex')}`,
      resourceKey: sourceLease.resourceKey,
      ownerSystemId: sourceLease.ownerSystemId,
      holderSystemId: input.targetSystemId.trim(),
      holderNodeId: input.targetNodeId.trim(),
      mode: sourceLease.mode,
      priority: sourceLease.priority,
      purpose: `${sourceLease.purpose} (migrated from ${sourceLease.holderNodeId ?? sourceLease.holderSystemId})`,
      acquiredAt: nowIso,
      expiresAt: sourceLease.expiresAt,
      status: 'active',
    };
    this.leases.set(migratedLease.leaseId, migratedLease);
    await this.storage.set(LEASE_NS, migratedLease.leaseId, migratedLease);

    this.onArbitrationEvent?.({
      resourceKey: migratedLease.resourceKey,
      holderNodeId: migratedLease.holderNodeId,
      requesterSystemId: migratedLease.holderSystemId,
      outcome: 'migrated',
      contended: false,
      queueDepth: this.listWaitQueue(false).filter((q) => q.resourceKey === migratedLease.resourceKey).length,
    });

    return { previousLease: { ...sourceLease }, migratedLease: { ...migratedLease } };
  }

  // --- Split-Brain Federation Ownership & Hardware Fencing (Parity with AndroidResourceArbitrator) ---

  private isResourceBlockedByFederation(resourceKey: string, nowMs = Date.now()): boolean {
    const fed = this.federationOwnership.get(resourceKey);
    if (!fed) return false;
    if (fed.fencedLocalLeaseId && !fed.fenceCleared) return true;
    const expMs = Date.parse(fed.expiresAt);
    return !Number.isNaN(expMs) && expMs > nowMs;
  }

  isResourceFenced(resourceKey: string): boolean {
    const fed = this.federationOwnership.get(resourceKey.trim());
    return Boolean(fed && fed.fencedLocalLeaseId && !fed.fenceCleared);
  }

  listFederationOwnership(): FederationOwnershipRecord[] {
    this.sweepFederationOwnership();
    return Array.from(this.federationOwnership.values()).sort((a, b) =>
      a.resourceKey.localeCompare(b.resourceKey)
    );
  }

  async acknowledgeHardwareFence(
    resourceKey: string,
    leaseId: string,
    physicalHandleReleased: boolean
  ): Promise<boolean> {
    if (!physicalHandleReleased) return false;
    const rec = this.federationOwnership.get(resourceKey.trim());
    if (!rec || !rec.fencedLocalLeaseId || rec.fencedLocalLeaseId !== leaseId.trim()) {
      return false;
    }
    rec.fenceCleared = true;
    await this.storage.set(FED_OWNER_NS, rec.resourceKey.replace(/[^a-zA-Z0-9._-]/g, '_'), rec);
    this.sweepFederationOwnership();
    return true;
  }

  /**
   * UDCA v1.1 Fault Tolerance: Autonomously reclaims all active leases held by an
   * unreachable or faulted remote node and immediately promotes waiting queued requests.
   */
  async reclaimLeasesForNode(nodeId: string, reason: string): Promise<ResourceLeaseRecord[]> {
    this.sweepExpired();
    const reclaimed: ResourceLeaseRecord[] = [];
    const nowIso = new Date().toISOString();

    for (const [key, fed] of this.federationOwnership.entries()) {
      if (fed.winningNodeId === nodeId && (!fed.fencedLocalLeaseId || fed.fenceCleared)) {
        this.federationOwnership.delete(key);
        await this.storage.delete(FED_OWNER_NS, key.replace(/[^a-zA-Z0-9._-]/g, '_'));
      }
    }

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
   * federation-wide conflict resolution awards ownership to a higher-priority remote peer,
   * engaging a split-brain fence & recording remote ownership until expiry + release confirmation.
   */
  async yieldConflictingLocalLease(
    leaseId: string,
    winningRemoteLeaseId: string,
    winningNodeId: string,
    reason: string,
    remoteMeta?: { priority?: number; acquiredAt?: string; expiresAt?: string }
  ): Promise<ResourceLeaseRecord | null> {
    const lease = this.leases.get(leaseId);
    if (!lease || lease.status !== 'active') return null;

    const nowIso = new Date().toISOString();
    lease.status = 'preempted';
    lease.releasedAt = nowIso;
    lease.preemptedByLeaseId = winningRemoteLeaseId;
    lease.reclaimedReason = `${reason} (winner: ${winningNodeId})`;
    this.contendedResources.add(lease.resourceKey);
    await this.storage.set(LEASE_NS, lease.leaseId, lease);

    const fedRecord: FederationOwnershipRecord = {
      resourceKey: lease.resourceKey,
      winningLeaseId: winningRemoteLeaseId,
      winningNodeId,
      priority: remoteMeta?.priority ?? Math.max(lease.priority, 50),
      acquiredAt: remoteMeta?.acquiredAt ?? nowIso,
      expiresAt: remoteMeta?.expiresAt ?? lease.expiresAt,
      fencedLocalLeaseId: lease.leaseId,
      fenceCleared: false,
      recordedAt: nowIso,
    };
    this.federationOwnership.set(lease.resourceKey, fedRecord);
    await this.storage.set(FED_OWNER_NS, lease.resourceKey.replace(/[^a-zA-Z0-9._-]/g, '_'), fedRecord);

    return { ...lease };
  }

  /**
   * Reclaims all active leases (and optionally cancels queued waiters) on a specific
   * resource or resource prefix—used when a physical device disconnects or an interface
   * drops unexpectedly so no stale occupancy records or deadlocked waiters remain.
   */
  async reclaimLeasesForResource(
    resourceKeyOrPrefix: string,
    reason: string,
    options: { prefixMatch?: boolean; cancelQueued?: boolean } = {}
  ): Promise<{
    reclaimedLeases: ResourceLeaseRecord[];
    cancelledQueueEntries: ResourceWaitQueueEntry[];
    promotedLeases: ResourceLeaseRecord[];
  }> {
    this.sweepExpired();
    const target = resourceKeyOrPrefix.trim();
    const matches = (rk: string) => (options.prefixMatch ? rk.startsWith(target) || rk.includes(target) : rk === target);
    const nowIso = new Date().toISOString();
    const reclaimedLeases: ResourceLeaseRecord[] = [];
    const cancelledQueueEntries: ResourceWaitQueueEntry[] = [];
    const promotedLeases: ResourceLeaseRecord[] = [];
    const freedPairs = new Map<string, { ownerSystemId: string; resourceKey: string }>();

    if (options.cancelQueued) {
      for (const entry of this.waitQueue.values()) {
        if (entry.status === 'waiting' && matches(entry.resourceKey)) {
          entry.status = 'cancelled';
          await this.storage.set(QUEUE_NS, entry.queueId, entry);
          cancelledQueueEntries.push({ ...entry });
          const waiter = this.promotionWaiters.get(entry.queueId);
          if (waiter) {
            this.promotionWaiters.delete(entry.queueId);
            waiter(null);
          }
        }
      }
    }

    for (const lease of this.leases.values()) {
      if (lease.status === 'active' && matches(lease.resourceKey)) {
        lease.status = 'expired';
        lease.releasedAt = nowIso;
        lease.reclaimedReason = reason;
        await this.storage.set(LEASE_NS, lease.leaseId, lease);
        reclaimedLeases.push({ ...lease });
        freedPairs.set(`${lease.ownerSystemId}::${lease.resourceKey}`, {
          ownerSystemId: lease.ownerSystemId,
          resourceKey: lease.resourceKey,
        });
      }
    }

    if (!options.cancelQueued) {
      for (const pair of freedPairs.values()) {
        promotedLeases.push(...this.promoteNextQueuedSync(pair.ownerSystemId, pair.resourceKey));
      }
    }

    // Mark matching registered resource unavailable if cancelling due to disconnect
    if (options.cancelQueued) {
      for (const res of this.resources.values()) {
        if (matches(res.resourceKey)) {
          res.available = false;
          res.updatedAt = nowIso;
          await this.storage.set(RESOURCE_NS, res.resourceKey.replace(/[^a-zA-Z0-9._-]/g, '_'), res);
        }
      }
    }

    this.pruneResolvedContention();
    return { reclaimedLeases, cancelledQueueEntries, promotedLeases };
  }

  /**
   * Immediately revokes an actor/system's queued AND active URAL leases—used when
   * permissions are revoked mid-session so revoked workloads cannot wait in queue,
   * hold leases, or block legitimate queued workloads from being promoted.
   */
  async revokeActorAccess(
    actorIdentifier: string,
    reason: string
  ): Promise<{
    reclaimedLeases: ResourceLeaseRecord[];
    cancelledQueueEntries: ResourceWaitQueueEntry[];
    promotedLeases: ResourceLeaseRecord[];
  }> {
    this.sweepExpired();
    const token = actorIdentifier.trim();
    if (!token) {
      return { reclaimedLeases: [], cancelledQueueEntries: [], promotedLeases: [] };
    }
    const matchesActor = (holderOrRequester: string) =>
      holderOrRequester === token ||
      holderOrRequester.startsWith(`upf:${token}:`) ||
      holderOrRequester.startsWith(`eac:privilege:${token}:`) ||
      holderOrRequester.includes(`:${token}:`) ||
      holderOrRequester.endsWith(`:${token}`);

    const nowIso = new Date().toISOString();
    const cancelledQueueEntries: ResourceWaitQueueEntry[] = [];
    const reclaimedLeases: ResourceLeaseRecord[] = [];
    const promotedLeases: ResourceLeaseRecord[] = [];
    const freedPairs = new Map<string, { ownerSystemId: string; resourceKey: string }>();

    // 1. Cancel all queued wait entries for the revoked actor FIRST so they cannot be promoted
    for (const entry of this.waitQueue.values()) {
      if (entry.status === 'waiting' && matchesActor(entry.requesterSystemId)) {
        entry.status = 'cancelled';
        await this.storage.set(QUEUE_NS, entry.queueId, entry);
        cancelledQueueEntries.push({ ...entry });
        const waiter = this.promotionWaiters.get(entry.queueId);
        if (waiter) {
          this.promotionWaiters.delete(entry.queueId);
          waiter(null);
        }
      }
    }

    // 2. Reclaim all active leases held by the revoked actor
    for (const lease of this.leases.values()) {
      if (lease.status === 'active' && matchesActor(lease.holderSystemId)) {
        lease.status = 'expired';
        lease.releasedAt = nowIso;
        lease.reclaimedReason = reason;
        await this.storage.set(LEASE_NS, lease.leaseId, lease);
        reclaimedLeases.push({ ...lease });
        freedPairs.set(`${lease.ownerSystemId}::${lease.resourceKey}`, {
          ownerSystemId: lease.ownerSystemId,
          resourceKey: lease.resourceKey,
        });
      }
    }

    // 3. Immediately promote next legitimate waiting workload(s)
    for (const pair of freedPairs.values()) {
      promotedLeases.push(...this.promoteNextQueuedSync(pair.ownerSystemId, pair.resourceKey));
    }

    this.pruneResolvedContention();
    return { reclaimedLeases, cancelledQueueEntries, promotedLeases };
  }

  async deleteLeaseRecord(leaseId: string): Promise<void> {
    this.leases.delete(leaseId);
    await this.storage.delete(LEASE_NS, leaseId);
    this.pruneResolvedContention();
  }
}
