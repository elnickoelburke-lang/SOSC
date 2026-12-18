import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import {
  ResourceArbitrationDecision,
  ResourceLeaseRecord,
  ResourceLeaseRequest,
} from './types.js';

const LEASE_NS = 'udca_leases';

/**
 * UDCA Resource Ownership & Arbitration Engine.
 * Coordinates exclusive and shared resource leases across heterogeneous systems
 * with bounded TTLs, automatic expiry sweeping, and optional priority preemption.
 */
export class ResourceArbitrator {
  private readonly storage: StorageAdapter;
  private leases = new Map<string, ResourceLeaseRecord>();

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<ResourceLeaseRecord>(LEASE_NS);
    this.leases.clear();
    for (const lease of saved) {
      this.leases.set(lease.leaseId, lease);
    }
    this.sweepExpired();
  }

  sweepExpired(): number {
    const now = Date.now();
    let expiredCount = 0;
    for (const lease of this.leases.values()) {
      if (lease.status === 'active' && new Date(lease.expiresAt).getTime() <= now) {
        lease.status = 'expired';
        expiredCount += 1;
        void this.storage.set(LEASE_NS, lease.leaseId, lease);
      }
    }
    return expiredCount;
  }

  listLeases(includeInactive = true): ResourceLeaseRecord[] {
    this.sweepExpired();
    const all = Array.from(this.leases.values()).sort((a, b) =>
      b.acquiredAt.localeCompare(a.acquiredAt)
    );
    return includeInactive ? all : all.filter((l) => l.status === 'active');
  }

  async requestLease(req: ResourceLeaseRequest): Promise<ResourceArbitrationDecision> {
    this.sweepExpired();

    const resourceKey = req.resourceKey.trim();
    const ownerSystemId = req.ownerSystemId.trim();
    const requesterSystemId = req.requesterSystemId.trim();
    const priority = Math.max(0, Math.min(100, Math.round(req.priority ?? 50)));
    const ttlSeconds = Math.max(5, Math.min(86400, Math.round(req.ttlSeconds ?? 300)));

    if (!resourceKey || !ownerSystemId || !requesterSystemId) {
      return {
        granted: false,
        conflictLeaseIds: [],
        preemptedLeaseIds: [],
        reason: 'resourceKey, ownerSystemId, and requesterSystemId are required.',
      };
    }

    const activeForResource = Array.from(this.leases.values()).filter(
      (l) => l.status === 'active' && l.ownerSystemId === ownerSystemId && l.resourceKey === resourceKey
    );

    // Detect conflicts:
    // - An exclusive request conflicts with any active lease held by another system (or same resource).
    // - A shared request conflicts with any active exclusive lease.
    const conflicts = activeForResource.filter((existing) => {
      if (req.mode === 'exclusive') return true;
      return existing.mode === 'exclusive';
    });

    const preemptedLeaseIds: string[] = [];

    if (conflicts.length > 0) {
      const canPreemptAll =
        Boolean(req.allowPreemption) && conflicts.every((c) => priority > c.priority);

      if (!canPreemptAll) {
        return {
          granted: false,
          conflictLeaseIds: conflicts.map((c) => c.leaseId),
          preemptedLeaseIds: [],
          reason: `Resource "${ownerSystemId}::${resourceKey}" is currently leased (${conflicts
            .map((c) => `${c.holderSystemId} [${c.mode}, p=${c.priority}]`)
            .join(', ')}).`,
        };
      }

      const nowIso = new Date().toISOString();
      const newLeaseId = `lease_${crypto.randomBytes(6).toString('hex')}`;
      for (const c of conflicts) {
        c.status = 'preempted';
        c.releasedAt = nowIso;
        c.preemptedByLeaseId = newLeaseId;
        preemptedLeaseIds.push(c.leaseId);
        await this.storage.set(LEASE_NS, c.leaseId, c);
      }

      const lease: ResourceLeaseRecord = {
        leaseId: newLeaseId,
        resourceKey,
        ownerSystemId,
        holderSystemId: requesterSystemId,
        mode: req.mode,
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
        lease,
        conflictLeaseIds: [],
        preemptedLeaseIds,
        reason: `Granted ${req.mode} lease by priority preemption (p=${priority}) over ${preemptedLeaseIds.length} lower-priority lease(s).`,
      };
    }

    const nowIso = new Date().toISOString();
    const lease: ResourceLeaseRecord = {
      leaseId: `lease_${crypto.randomBytes(6).toString('hex')}`,
      resourceKey,
      ownerSystemId,
      holderSystemId: requesterSystemId,
      mode: req.mode,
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
      lease,
      conflictLeaseIds: [],
      preemptedLeaseIds: [],
      reason: `Granted ${req.mode} lease on "${ownerSystemId}::${resourceKey}" for ${ttlSeconds}s.`,
    };
  }

  async releaseLease(leaseId: string): Promise<ResourceLeaseRecord | null> {
    const lease = this.leases.get(leaseId);
    if (!lease) return null;
    if (lease.status === 'active') {
      lease.status = 'released';
      lease.releasedAt = new Date().toISOString();
      await this.storage.set(LEASE_NS, lease.leaseId, lease);
    }
    return lease;
  }

  async deleteLeaseRecord(leaseId: string): Promise<void> {
    this.leases.delete(leaseId);
    await this.storage.delete(LEASE_NS, leaseId);
  }
}
