import crypto from 'node:crypto';
import { StorageAdapter } from '../storage/storage.js';
import {
  AuthorityReferenceRecord,
  ConnectionKnowledgeRecord,
  EvidenceState,
  OperationalKnowledgeRecord,
} from './types.js';

const CONNECTION_MEMORY_NS = 'udide_connection_intelligence';
const OPERATIONAL_MEMORY_NS = 'udide_operational_intelligence';
const AUTHORITY_REFS_NS = 'udide_authority_references';

const FORBIDDEN_SECRET_KEY_REGEX =
  /(password|passwd|pwd|secret|token|apikey|api_key|private[_-]?key|authorization|bearer|credential|passcode|session[_-]?key|cookie)/i;

const FORBIDDEN_SECRET_VALUE_REGEX =
  /(-----BEGIN [A-Z ]*PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,}|Bearer\s+[A-Za-z0-9._\-]{16,})/i;

/**
 * Strips any accidental secrets/credentials from non-secret connection config maps
 * so credentials are NEVER persisted in general-purpose knowledge records.
 */
export function sanitizeNonSecretConfig(
  raw: Record<string, unknown> | undefined
): { clean: Record<string, string | number | boolean>; redactedKeys: string[] } {
  const clean: Record<string, string | number | boolean> = {};
  const redactedKeys: string[] = [];
  if (!raw || typeof raw !== 'object') return { clean, redactedKeys };

  for (const [key, val] of Object.entries(raw)) {
    if (FORBIDDEN_SECRET_KEY_REGEX.test(key)) {
      redactedKeys.push(key);
      continue;
    }
    if (typeof val === 'string') {
      if (FORBIDDEN_SECRET_VALUE_REGEX.test(val)) {
        redactedKeys.push(key);
        continue;
      }
      clean[key] = val.slice(0, 240);
    } else if (typeof val === 'number' && Number.isFinite(val)) {
      clean[key] = val;
    } else if (typeof val === 'boolean') {
      clean[key] = val;
    }
  }
  return { clean, redactedKeys };
}

/**
 * Persistent Operational Intelligence & Memory Stores:
 * - Connection Intelligence Store (reusable non-secret connection playbooks)
 * - Operational Intelligence Store (structured success & failure outcomes)
 * - Permission & Authority Reference Log (read-only audit references; never grants authority)
 */
export class PersistentOperationalMemory {
  private readonly storage: StorageAdapter;
  private readonly connections = new Map<string, ConnectionKnowledgeRecord>();
  private readonly operations = new Map<string, OperationalKnowledgeRecord>();
  private readonly authorityRefs = new Map<string, AuthorityReferenceRecord>();

  constructor(storage: StorageAdapter) {
    this.storage = storage;
  }

  async hydrate(): Promise<void> {
    const [conns, ops, auths] = await Promise.all([
      this.storage.list<ConnectionKnowledgeRecord>(CONNECTION_MEMORY_NS),
      this.storage.list<OperationalKnowledgeRecord>(OPERATIONAL_MEMORY_NS),
      this.storage.list<AuthorityReferenceRecord>(AUTHORITY_REFS_NS),
    ]);
    this.connections.clear();
    for (const c of conns) {
      if (c?.recordId) this.connections.set(c.recordId, c);
    }
    this.operations.clear();
    for (const o of ops) {
      if (o?.recordId) this.operations.set(o.recordId, o);
    }
    this.authorityRefs.clear();
    for (const a of auths) {
      if (a?.referenceId) this.authorityRefs.set(a.referenceId, a);
    }
  }

  // ---------------------------------------------------------------------------
  // 7.3 Connection Intelligence Store
  // ---------------------------------------------------------------------------
  async recordConnection(input: {
    deviceIdentityRef: string;
    entityId?: string;
    connectionMethod: string;
    transport: string;
    config?: Record<string, unknown>;
    prerequisites?: string[];
    compatibleSoftwareVersions?: string[];
    hardwareRevision?: string;
    firmwareVersion?: string;
    establishmentResult: ConnectionKnowledgeRecord['establishmentResult'];
    knownLimitations?: string[];
    approvedFallbackMethods?: string[];
    revalidationRequired?: boolean;
    revalidationReason?: string;
    reviewByIso?: string;
  }): Promise<{ record: ConnectionKnowledgeRecord; redactedSecretKeys: string[] }> {
    const deviceIdentityRef = input.deviceIdentityRef.trim();
    const connectionMethod = input.connectionMethod.trim();
    const transport = input.transport.trim();
    if (!deviceIdentityRef || !connectionMethod || !transport) {
      throw new Error('Connection knowledge requires deviceIdentityRef, connectionMethod, and transport.');
    }

    const { clean, redactedKeys } = sanitizeNonSecretConfig(input.config);
    const now = new Date().toISOString();

    const existing = Array.from(this.connections.values()).find(
      (c) =>
        !c.supersededByRecordId &&
        c.deviceIdentityRef === deviceIdentityRef &&
        c.connectionMethod.toLowerCase() === connectionMethod.toLowerCase() &&
        c.transport.toLowerCase() === transport.toLowerCase()
    );

    const nextEvidenceState: EvidenceState =
      input.establishmentResult === 'succeeded'
        ? 'VERIFIED'
        : input.establishmentResult === 'degraded'
          ? 'PARTIALLY_VERIFIED'
          : 'UNAVAILABLE';

    if (existing) {
      // Detect hardware/firmware drift -> require revalidation if changed
      const fwChanged =
        Boolean(input.firmwareVersion && existing.firmwareVersion && input.firmwareVersion !== existing.firmwareVersion);
      const revChanged =
        Boolean(input.hardwareRevision && existing.hardwareRevision && input.hardwareRevision !== existing.hardwareRevision);

      const updated: ConnectionKnowledgeRecord = {
        ...existing,
        entityId: input.entityId ?? existing.entityId,
        nonSecretConfig: { ...existing.nonSecretConfig, ...clean },
        prerequisites: Array.from(new Set([...existing.prerequisites, ...(input.prerequisites ?? [])])),
        compatibleSoftwareVersions: Array.from(
          new Set([...existing.compatibleSoftwareVersions, ...(input.compatibleSoftwareVersions ?? [])])
        ),
        hardwareRevision: input.hardwareRevision ?? existing.hardwareRevision,
        firmwareVersion: input.firmwareVersion ?? existing.firmwareVersion,
        establishmentResult: input.establishmentResult,
        knownLimitations: Array.from(new Set([...existing.knownLimitations, ...(input.knownLimitations ?? [])])),
        approvedFallbackMethods: Array.from(
          new Set([...existing.approvedFallbackMethods, ...(input.approvedFallbackMethods ?? [])])
        ),
        lastSuccessfulAt: input.establishmentResult === 'succeeded' ? now : existing.lastSuccessfulAt,
        lastAttemptAt: now,
        revalidationRequired:
          input.revalidationRequired ?? (input.establishmentResult !== 'succeeded' || fwChanged || revChanged),
        revalidationReason:
          input.revalidationReason ??
          (fwChanged
            ? `Firmware version changed (${existing.firmwareVersion} -> ${input.firmwareVersion}).`
            : revChanged
              ? `Hardware revision changed (${existing.hardwareRevision} -> ${input.hardwareRevision}).`
              : input.establishmentResult !== 'succeeded'
                ? 'Last connection attempt did not fully succeed.'
                : undefined),
        evidenceState: nextEvidenceState,
        reviewByIso: input.reviewByIso ?? existing.reviewByIso,
        version: existing.version + 1,
        updatedAt: now,
      };
      this.connections.set(updated.recordId, updated);
      await this.storage.set(CONNECTION_MEMORY_NS, updated.recordId, updated);
      return { record: updated, redactedSecretKeys: redactedKeys };
    }

    const record: ConnectionKnowledgeRecord = {
      recordId: `connmem_${crypto.randomBytes(5).toString('hex')}`,
      deviceIdentityRef,
      entityId: input.entityId,
      connectionMethod,
      transport,
      nonSecretConfig: clean,
      prerequisites: input.prerequisites ?? [],
      compatibleSoftwareVersions: input.compatibleSoftwareVersions ?? [],
      hardwareRevision: input.hardwareRevision,
      firmwareVersion: input.firmwareVersion,
      establishmentResult: input.establishmentResult,
      knownLimitations: input.knownLimitations ?? [],
      approvedFallbackMethods: input.approvedFallbackMethods ?? [],
      lastSuccessfulAt: input.establishmentResult === 'succeeded' ? now : undefined,
      lastAttemptAt: now,
      revalidationRequired: input.revalidationRequired ?? input.establishmentResult !== 'succeeded',
      revalidationReason: input.revalidationReason,
      evidenceState: nextEvidenceState,
      reviewByIso: input.reviewByIso,
      version: 1,
      createdAt: now,
      updatedAt: now,
    };
    this.connections.set(record.recordId, record);
    await this.storage.set(CONNECTION_MEMORY_NS, record.recordId, record);
    return { record, redactedSecretKeys: redactedKeys };
  }

  listConnections(filters?: { deviceIdentityRef?: string; entityId?: string; includeSuperseded?: boolean }): ConnectionKnowledgeRecord[] {
    let list = Array.from(this.connections.values());
    if (!filters?.includeSuperseded) {
      list = list.filter((c) => !c.supersededByRecordId);
    }
    if (filters?.deviceIdentityRef) {
      const ref = filters.deviceIdentityRef.toLowerCase();
      list = list.filter((c) => c.deviceIdentityRef.toLowerCase().includes(ref));
    }
    if (filters?.entityId) {
      list = list.filter((c) => c.entityId === filters.entityId);
    }
    return list.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  async markConnectionOutdated(recordId: string, reason: string, supersededByRecordId?: string): Promise<ConnectionKnowledgeRecord> {
    const existing = this.connections.get(recordId);
    if (!existing) throw new Error(`Connection knowledge record "${recordId}" not found.`);
    const updated: ConnectionKnowledgeRecord = {
      ...existing,
      evidenceState: 'OUTDATED',
      revalidationRequired: true,
      revalidationReason: reason.trim() || 'Marked outdated.',
      supersededByRecordId,
      version: existing.version + 1,
      updatedAt: new Date().toISOString(),
    };
    this.connections.set(recordId, updated);
    await this.storage.set(CONNECTION_MEMORY_NS, recordId, updated);
    return updated;
  }

  // ---------------------------------------------------------------------------
  // 7.4 Operational Intelligence Store
  // ---------------------------------------------------------------------------
  async recordOperation(input: {
    requestedOperation: string;
    deviceOrSubsystemRef: string;
    entityId?: string;
    preconditions?: string[];
    requiredCapabilities?: string[];
    requiredPermissions?: string[];
    approvedExecutionPath: string;
    outcome: OperationalKnowledgeRecord['outcome'];
    failureCategory?: string;
    errorSummary?: string;
    observedLimitations?: string[];
    recoveryOutcome?: string;
    evidenceSummary: string;
    hardwareRevision?: string;
    firmwareVersion?: string;
    softwareVersion?: string;
    reusedKnowledgeRecordIds?: string[];
    reviewByIso?: string;
  }): Promise<OperationalKnowledgeRecord> {
    const now = new Date().toISOString();
    const record: OperationalKnowledgeRecord = {
      recordId: `opmem_${crypto.randomBytes(5).toString('hex')}`,
      requestedOperation: input.requestedOperation.trim(),
      deviceOrSubsystemRef: input.deviceOrSubsystemRef.trim(),
      entityId: input.entityId,
      preconditions: input.preconditions ?? [],
      requiredCapabilities: input.requiredCapabilities ?? [],
      requiredPermissions: input.requiredPermissions ?? [],
      approvedExecutionPath: input.approvedExecutionPath.trim(),
      outcome: input.outcome,
      failureCategory: input.failureCategory?.trim() || undefined,
      errorSummary: input.errorSummary?.trim() || undefined,
      observedLimitations: input.observedLimitations ?? [],
      recoveryOutcome: input.recoveryOutcome?.trim() || undefined,
      evidenceSummary: input.evidenceSummary.trim(),
      hardwareRevision: input.hardwareRevision?.trim() || undefined,
      firmwareVersion: input.firmwareVersion?.trim() || undefined,
      softwareVersion: input.softwareVersion?.trim() || undefined,
      reusedKnowledgeRecordIds: input.reusedKnowledgeRecordIds ?? [],
      grantsFutureAuthority: false,
      evidenceState:
        input.outcome === 'succeeded'
          ? 'VERIFIED'
          : input.outcome === 'partially_succeeded'
            ? 'PARTIALLY_VERIFIED'
            : 'DOCUMENTED',
      timestamp: now,
      reviewByIso: input.reviewByIso,
    };
    this.operations.set(record.recordId, record);
    await this.storage.set(OPERATIONAL_MEMORY_NS, record.recordId, record);
    return record;
  }

  listOperations(filters?: {
    deviceOrSubsystemRef?: string;
    entityId?: string;
    outcome?: OperationalKnowledgeRecord['outcome'];
  }): OperationalKnowledgeRecord[] {
    let list = Array.from(this.operations.values());
    if (filters?.deviceOrSubsystemRef) {
      const ref = filters.deviceOrSubsystemRef.toLowerCase();
      list = list.filter((o) => o.deviceOrSubsystemRef.toLowerCase().includes(ref));
    }
    if (filters?.entityId) {
      list = list.filter((o) => o.entityId === filters.entityId);
    }
    if (filters?.outcome) {
      list = list.filter((o) => o.outcome === filters.outcome);
    }
    return list.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
  }

  // ---------------------------------------------------------------------------
  // 7.6 Permission & Authority Reference Log (Strictly Non-Granting)
  // ---------------------------------------------------------------------------
  async recordAuthorityReference(input: {
    subjectId: string;
    targetDeviceOrSystemId: string;
    permissionScopes: string[];
    status: AuthorityReferenceRecord['status'];
    expiresAt?: string;
    revokedAt?: string;
    reason?: string;
    sourceSubsystem: AuthorityReferenceRecord['sourceSubsystem'];
  }): Promise<AuthorityReferenceRecord> {
    const rec: AuthorityReferenceRecord = {
      referenceId: `authref_${crypto.randomBytes(5).toString('hex')}`,
      subjectId: input.subjectId.trim(),
      targetDeviceOrSystemId: input.targetDeviceOrSystemId.trim(),
      permissionScopes: [...input.permissionScopes],
      status: input.status,
      expiresAt: input.expiresAt,
      revokedAt: input.revokedAt,
      reason: input.reason?.trim(),
      sourceSubsystem: input.sourceSubsystem,
      grantsCurrentPermission: false,
      recordedAt: new Date().toISOString(),
    };
    this.authorityRefs.set(rec.referenceId, rec);
    await this.storage.set(AUTHORITY_REFS_NS, rec.referenceId, rec);
    return rec;
  }

  listAuthorityReferences(targetOrSubject?: string): AuthorityReferenceRecord[] {
    let list = Array.from(this.authorityRefs.values());
    if (targetOrSubject) {
      const q = targetOrSubject.toLowerCase();
      list = list.filter(
        (a) =>
          a.subjectId.toLowerCase().includes(q) ||
          a.targetDeviceOrSystemId.toLowerCase().includes(q)
      );
    }
    return list.sort((a, b) => b.recordedAt.localeCompare(a.recordedAt));
  }

  exportSnapshot() {
    return {
      connections: this.listConnections({ includeSuperseded: true }),
      operations: this.listOperations(),
      authorityReferences: this.listAuthorityReferences(),
    };
  }
}
