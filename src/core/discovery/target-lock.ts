import crypto from 'node:crypto';
import { SdimSecurityKernel } from '../sdim/engine.js';
import { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { ResourceArbitrator } from '../udca/arbitrator.js';
import { DeviceInterfaceKind, UniversalDeviceRecord } from './types.js';
import { UniversalDeviceCapabilityRegistry } from './udcr.js';

const TARGET_LOCKS_NS = 'sosc_physical_target_locks';
const EVIDENCE_LEDGER_NS = 'sosc_crypto_evidence_ledger';
const DESTRUCTIVE_APPROVALS_NS = 'sosc_destructive_approvals';
const LIFECYCLE_RECORDS_NS = 'sosc_device_lifecycle_records';

export type DestructiveOperationKind =
  | 'firmware_flash'
  | 'bootloader_unlock'
  | 'device_wipe'
  | 'recovery_restore'
  | 'edl_sahara_write'
  | 'odin_download_write'
  | 'dfu_restore'
  | 'dpm_enterprise_wipe'
  | 'privileged_admin_mutation';

export type DeviceLifecycleWorkflowKind =
  | 'preflight'
  | 'staging'
  | 'pairing'
  | 'provisioning'
  | 'recovery_triage'
  | 'health_inspection'
  | 'qc_testing'
  | 'compliance_audit';

export interface PhysicalTargetIdentity {
  deviceId: string;
  serialNumber?: string;
  usbVendorIdHex?: string;
  usbProductIdHex?: string;
  macAddress?: string;
  bluetoothAddress?: string;
  secureElementId?: string;
  identityFingerprintSha256: string;
}

export interface PhysicalTargetLock {
  lockId: string;
  actorId: string;
  target: PhysicalTargetIdentity;
  boundTransport: DeviceInterfaceKind;
  boundEndpointUri?: string;
  uralResourceKey: string;
  uralLeaseId: string;
  status: 'active' | 'released' | 'broken_target_disappeared' | 'broken_identity_mismatch';
  acquiredAt: string;
  expiresAt: string;
  lastVerifiedAt: string;
  failClosedReason?: string;
  transportFailoverHistory: Array<{
    switchedAt: string;
    fromTransport: DeviceInterfaceKind;
    toTransport: DeviceInterfaceKind;
    fromEndpointUri?: string;
    toEndpointUri?: string;
    proofMethod: string;
    identityFingerprintMatched: true;
  }>;
}

export interface DestructiveOperationApproval {
  approvalId: string;
  operationKind: DestructiveOperationKind;
  targetDeviceId: string;
  targetIdentityFingerprint: string;
  approvedByOperator: string;
  justification: string;
  approvedAt: string;
  expiresAt: string;
  consumed: boolean;
  consumedAt?: string;
  signatureBase64: string;
  signerNodeId: string;
}

export interface CryptographicEvidenceRecord {
  evidenceId: string;
  recordedAt: string;
  category:
    | 'target_lock'
    | 'destructive_operation'
    | 'lifecycle_workflow'
    | 'qc_compliance'
    | 'driver_verification'
    | 'transport_verification';
  actorId: string;
  targetDeviceId?: string;
  targetIdentityFingerprint?: string;
  action: string;
  outcome: 'verified' | 'denied' | 'failed_closed';
  payload: Record<string, unknown>;
  payloadSha256: string;
  previousEvidenceSha256: string;
  chainSha256: string;
  signerNodeId: string;
  signerPublicKeyPem: string;
  signatureBase64: string;
}

export interface DeviceLifecycleAssessment {
  recordId: string;
  deviceId: string;
  workflow: DeviceLifecycleWorkflowKind;
  executedAt: string;
  actorId: string;
  targetIdentityFingerprint: string;
  passed: boolean;
  checks: Array<{
    checkId: string;
    name: string;
    status: 'pass' | 'fail' | 'pending_physical_hardware';
    detail: string;
  }>;
  evidenceId: string;
  honestSummary: string;
}

/**
 * Computes a deterministic cryptographic fingerprint for a physical hardware target
 * from its immutable hardware identifiers. Refuses to fingerprint a device that has
 * no hardware identity evidence when `requireStrongIdentity` is enabled.
 */
export function computePhysicalTargetFingerprint(
  device: Pick<UniversalDeviceRecord, 'deviceId' | 'manufacturer' | 'model' | 'hardwareIdentifiers'>,
  requireStrongIdentity = false
): PhysicalTargetIdentity {
  const hw = device.hardwareIdentifiers;
  const hasStrongId = Boolean(
    hw.serialNumber?.trim() ||
      hw.macAddress?.trim() ||
      hw.bluetoothAddress?.trim() ||
      hw.secureElementId?.trim() ||
      (hw.usbVendorIdHex && hw.usbProductIdHex)
  );
  if (requireStrongIdentity && !hasStrongId) {
    throw new Error(
      `Cannot establish strict physical target lock for "${device.deviceId}": no verified serialNumber, MAC, Bluetooth address, Secure Element ID, or USB VID:PID present.`
    );
  }

  const canonical = JSON.stringify({
    deviceId: device.deviceId,
    serialNumber: hw.serialNumber?.trim().toLowerCase() ?? null,
    usbVendorIdHex: hw.usbVendorIdHex?.trim().toLowerCase() ?? null,
    usbProductIdHex: hw.usbProductIdHex?.trim().toLowerCase() ?? null,
    macAddress: hw.macAddress?.trim().toLowerCase() ?? null,
    bluetoothAddress: hw.bluetoothAddress?.trim().toLowerCase() ?? null,
    secureElementId: hw.secureElementId?.trim().toLowerCase() ?? null,
  });

  const digest = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  return {
    deviceId: device.deviceId,
    serialNumber: hw.serialNumber?.trim() || undefined,
    usbVendorIdHex: hw.usbVendorIdHex,
    usbProductIdHex: hw.usbProductIdHex,
    macAddress: hw.macAddress,
    bluetoothAddress: hw.bluetoothAddress,
    secureElementId: hw.secureElementId,
    identityFingerprintSha256: digest,
  };
}

/**
 * Strict Physical Target Lock, Destructive Operation Guard, Cryptographic Evidence Ledger,
 * and Device Lifecycle / Preflight / QC Engine.
 *
 * Architectural Rules Enforced:
 *  - NEVER duplicates CAB or URAL; acquires real exclusive URAL leases (`target-lock:<deviceId>`).
 *  - NEVER silently switches to another serial/device when the locked target disappears (fail-closed!).
 *  - Transport failover is ONLY allowed after cryptographically/identifiably proving the alternate
 *    transport reaches the EXACT SAME physical target identity.
 *  - Every destructive operation requires verified target lock + explicit non-expired operator approval
 *    + active exclusive URAL lease + SHA-256 hash-chained & Ed25519 signed Evidence Record.
 */
export class PhysicalTargetLockManager {
  private readonly locks = new Map<string, PhysicalTargetLock>();
  private readonly approvals = new Map<string, DestructiveOperationApproval>();
  private readonly evidenceLedger: CryptographicEvidenceRecord[] = [];
  private readonly lifecycleRecords: DeviceLifecycleAssessment[] = [];
  private readonly storage: StorageAdapter;

  constructor(
    private readonly deps: {
      udcr: UniversalDeviceCapabilityRegistry;
      arbitrator: ResourceArbitrator;
      security: SecurityEngine;
      sdim: SdimSecurityKernel;
      storage?: StorageAdapter;
    }
  ) {
    this.storage = deps.storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const [savedLocks, savedApprovals, savedEvidence, savedLifecycle] = await Promise.all([
      this.storage.list<PhysicalTargetLock>(TARGET_LOCKS_NS),
      this.storage.list<DestructiveOperationApproval>(DESTRUCTIVE_APPROVALS_NS),
      this.storage.list<CryptographicEvidenceRecord>(EVIDENCE_LEDGER_NS),
      this.storage.list<DeviceLifecycleAssessment>(LIFECYCLE_RECORDS_NS),
    ]);
    for (const l of savedLocks) this.locks.set(l.lockId, l);
    for (const a of savedApprovals) this.approvals.set(a.approvalId, a);
    this.evidenceLedger.splice(
      0,
      this.evidenceLedger.length,
      ...savedEvidence.sort((a, b) => a.recordedAt.localeCompare(b.recordedAt)).slice(-300)
    );
    this.lifecycleRecords.splice(
      0,
      this.lifecycleRecords.length,
      ...savedLifecycle.sort((a, b) => b.executedAt.localeCompare(a.executedAt)).slice(0, 200)
    );
  }

  listLocks(includeInactive = false): PhysicalTargetLock[] {
    const all = Array.from(this.locks.values()).sort((a, b) => b.acquiredAt.localeCompare(a.acquiredAt));
    return includeInactive ? all : all.filter((l) => l.status === 'active');
  }

  getLock(lockId: string): PhysicalTargetLock | undefined {
    return this.locks.get(lockId);
  }

  listApprovals(): DestructiveOperationApproval[] {
    return Array.from(this.approvals.values()).sort((a, b) => b.approvedAt.localeCompare(a.approvedAt));
  }

  listEvidence(limit = 100): CryptographicEvidenceRecord[] {
    return this.evidenceLedger.slice(-limit).reverse();
  }

  listLifecycleRecords(limit = 60): DeviceLifecycleAssessment[] {
    return this.lifecycleRecords.slice(0, limit);
  }

  getOverviewSnapshot() {
    return {
      activeLocks: this.listLocks(false),
      allLocksCount: this.locks.size,
      approvals: this.listApprovals().slice(0, 40),
      evidenceIntegrity: this.verifyEvidenceChainIntegrity(),
      recentEvidence: this.listEvidence(40),
      recentLifecycleAssessments: this.listLifecycleRecords(30),
    };
  }

  /**
   * Appends a tamper-evident, SHA-256 hash-chained & Ed25519-signed cryptographic evidence record.
   */
  async recordEvidence(params: {
    category: CryptographicEvidenceRecord['category'];
    actorId: string;
    targetDeviceId?: string;
    targetIdentityFingerprint?: string;
    action: string;
    outcome: CryptographicEvidenceRecord['outcome'];
    payload: Record<string, unknown>;
  }): Promise<CryptographicEvidenceRecord> {
    const evidenceId = `ev_${crypto.randomBytes(6).toString('hex')}`;
    const recordedAt = new Date().toISOString();
    const payloadSha256 = crypto
      .createHash('sha256')
      .update(JSON.stringify(params.payload), 'utf8')
      .digest('hex');
    const previousEvidenceSha256 =
      this.evidenceLedger.length > 0
        ? this.evidenceLedger[this.evidenceLedger.length - 1]!.chainSha256
        : '0'.repeat(64);
    const chainInput = `${evidenceId}|${recordedAt}|${params.category}|${params.action}|${params.outcome}|${payloadSha256}|${previousEvidenceSha256}`;
    const chainSha256 = crypto.createHash('sha256').update(chainInput, 'utf8').digest('hex');

    const signed = this.deps.sdim.signDomainPayload('sdim.hw.v1', {
      evidenceId,
      recordedAt,
      category: params.category,
      actorId: params.actorId,
      targetDeviceId: params.targetDeviceId ?? null,
      targetIdentityFingerprint: params.targetIdentityFingerprint ?? null,
      action: params.action,
      outcome: params.outcome,
      payloadSha256,
      chainSha256,
    });

    const record: CryptographicEvidenceRecord = {
      evidenceId,
      recordedAt,
      category: params.category,
      actorId: params.actorId,
      targetDeviceId: params.targetDeviceId,
      targetIdentityFingerprint: params.targetIdentityFingerprint,
      action: params.action,
      outcome: params.outcome,
      payload: params.payload,
      payloadSha256,
      previousEvidenceSha256,
      chainSha256,
      signerNodeId: signed.nodeId,
      signerPublicKeyPem: signed.publicKeyPem,
      signatureBase64: signed.signatureBase64,
    };

    this.evidenceLedger.push(record);
    if (this.evidenceLedger.length > 300) {
      this.evidenceLedger.splice(0, this.evidenceLedger.length - 300);
    }
    await this.storage.set(EVIDENCE_LEDGER_NS, evidenceId, record);

    await this.deps.security.recordAudit({
      category: 'authorization_check',
      actorId: params.actorId,
      targetSystemId: params.targetDeviceId,
      action: `evidence:${params.action}`,
      outcome: params.outcome === 'verified' ? 'allowed' : 'denied',
      details: {
        evidenceId,
        category: params.category,
        payloadSha256,
        chainSha256,
      },
    });

    return record;
  }

  /**
   * Verifies the entire SHA-256 hash chain integrity of recorded evidence.
   */
  verifyEvidenceChainIntegrity(): {
    valid: boolean;
    totalRecords: number;
    brokenAtEvidenceId?: string;
    reason?: string;
  } {
    let expectedPrev = '0'.repeat(64);
    for (const rec of this.evidenceLedger) {
      if (rec.previousEvidenceSha256 !== expectedPrev) {
        return {
          valid: false,
          totalRecords: this.evidenceLedger.length,
          brokenAtEvidenceId: rec.evidenceId,
          reason: `Hash chain mismatch at ${rec.evidenceId}.`,
        };
      }
      const recomputedPayload = crypto
        .createHash('sha256')
        .update(JSON.stringify(rec.payload), 'utf8')
        .digest('hex');
      if (recomputedPayload !== rec.payloadSha256) {
        return {
          valid: false,
          totalRecords: this.evidenceLedger.length,
          brokenAtEvidenceId: rec.evidenceId,
          reason: `Payload SHA-256 tampered at ${rec.evidenceId}.`,
        };
      }
      const chainInput = `${rec.evidenceId}|${rec.recordedAt}|${rec.category}|${rec.action}|${rec.outcome}|${rec.payloadSha256}|${rec.previousEvidenceSha256}`;
      const recomputedChain = crypto.createHash('sha256').update(chainInput, 'utf8').digest('hex');
      if (recomputedChain !== rec.chainSha256) {
        return {
          valid: false,
          totalRecords: this.evidenceLedger.length,
          brokenAtEvidenceId: rec.evidenceId,
          reason: `Chain SHA-256 tampered at ${rec.evidenceId}.`,
        };
      }
      expectedPrev = rec.chainSha256;
    }
    return { valid: true, totalRecords: this.evidenceLedger.length };
  }

  /**
   * Acquires a strict physical target lock bound to a specific UDCR device identity + URAL exclusive lease.
   * Refuses to lock if the device is not connected/identified or lacks verifiable hardware identity.
   */
  async acquireTargetLock(params: {
    deviceId: string;
    actorId: string;
    expectedSerialNumber?: string;
    boundTransport?: DeviceInterfaceKind;
    boundEndpointUri?: string;
    ttlSeconds?: number;
    priority?: number;
  }): Promise<PhysicalTargetLock> {
    const device = this.deps.udcr.getDevice(params.deviceId.trim());
    if (!device) {
      throw new Error(`Target lock denied: device "${params.deviceId}" is not present in UDCR.`);
    }
    if (!device.stageMatrix.identified.verified) {
      throw new Error(
        `Target lock denied: device "${device.deviceId}" has not reached stage "identified" (current=${device.highestVerifiedStage}).`
      );
    }
    if (
      params.expectedSerialNumber &&
      device.hardwareIdentifiers.serialNumber &&
      device.hardwareIdentifiers.serialNumber.trim().toLowerCase() !==
        params.expectedSerialNumber.trim().toLowerCase()
    ) {
      throw new Error(
        `Target lock denied: expected serial "${params.expectedSerialNumber}" does not match UDCR serial "${device.hardwareIdentifiers.serialNumber}".`
      );
    }

    const identity = computePhysicalTargetFingerprint(device, true);
    const uralResourceKey = `target-lock:${device.deviceId}`;
    const ttlSeconds = Math.max(15, Math.min(3600, Math.round(params.ttlSeconds ?? 300)));

    await this.deps.arbitrator.setResourcePolicy({
      resourceKey: uralResourceKey,
      accessPolicy: 'exclusive_reject',
      allowPreemption: false,
    });

    const leaseDecision = await this.deps.arbitrator.requestLease({
      resourceKey: uralResourceKey,
      ownerSystemId: device.systemId ?? device.deviceId,
      requesterSystemId: params.actorId,
      mode: 'exclusive',
      priority: params.priority ?? 80,
      ttlSeconds,
      purpose: `Strict physical target lock on ${device.deviceId} (${identity.serialNumber ?? identity.identityFingerprintSha256.slice(0, 12)})`,
      allowPreemption: false,
      queueIfBusy: false,
    });

    if (!leaseDecision.granted || !leaseDecision.lease) {
      throw new Error(
        `URAL denied exclusive physical target lock on "${device.deviceId}": ${leaseDecision.reason}`
      );
    }

    const nowIso = new Date().toISOString();
    const lock: PhysicalTargetLock = {
      lockId: `tlock_${crypto.randomBytes(6).toString('hex')}`,
      actorId: params.actorId,
      target: identity,
      boundTransport: params.boundTransport ?? device.availableInterfaces[0] ?? 'usb',
      boundEndpointUri: params.boundEndpointUri ?? device.activeCommunicationPathways[0]?.endpointUri,
      uralResourceKey,
      uralLeaseId: leaseDecision.lease.leaseId,
      status: 'active',
      acquiredAt: nowIso,
      expiresAt: leaseDecision.lease.expiresAt,
      lastVerifiedAt: nowIso,
      transportFailoverHistory: [],
    };

    this.locks.set(lock.lockId, lock);
    await this.storage.set(TARGET_LOCKS_NS, lock.lockId, lock);

    await this.recordEvidence({
      category: 'target_lock',
      actorId: params.actorId,
      targetDeviceId: device.deviceId,
      targetIdentityFingerprint: identity.identityFingerprintSha256,
      action: 'acquire_physical_target_lock',
      outcome: 'verified',
      payload: {
        lockId: lock.lockId,
        serialNumber: identity.serialNumber ?? null,
        uralLeaseId: lock.uralLeaseId,
        boundTransport: lock.boundTransport,
      },
    });

    return lock;
  }

  /**
   * Verifies that an active physical target lock is STILL bound to the exact same present physical device.
   * CRITICAL RULE 3: If the locked device disappeared, disconnected, or a different serial/identity is
   * supplied, this method FAILS CLOSED, breaks the lock, reclaims the URAL lease, and NEVER silently
   * switches to another device!
   */
  async verifyActiveLock(params: {
    lockId: string;
    observedPresentSerials?: string[];
    observedTargetIdentity?: {
      deviceId?: string;
      serialNumber?: string;
      usbVendorIdHex?: string;
      usbProductIdHex?: string;
      macAddress?: string;
    };
    requireConnectedStage?: boolean;
  }): Promise<{
    valid: boolean;
    lock?: PhysicalTargetLock;
    errorCode?:
      | 'LOCK_NOT_FOUND'
      | 'LOCK_INACTIVE'
      | 'URAL_LEASE_EXPIRED'
      | 'TARGET_DISAPPEARED_FAIL_CLOSED'
      | 'TARGET_IDENTITY_MISMATCH_FAIL_CLOSED'
      | 'TARGET_NOT_CONNECTED';
    reason: string;
  }> {
    const lock = this.locks.get(params.lockId);
    if (!lock) {
      return { valid: false, errorCode: 'LOCK_NOT_FOUND', reason: `Target lock "${params.lockId}" does not exist.` };
    }
    if (lock.status !== 'active') {
      return {
        valid: false,
        lock,
        errorCode: 'LOCK_INACTIVE',
        reason: `Target lock "${lock.lockId}" is not active (status=${lock.status}${lock.failClosedReason ? `: ${lock.failClosedReason}` : ''}).`,
      };
    }

    if (!this.deps.arbitrator.isLeaseActive(lock.uralLeaseId)) {
      lock.status = 'released';
      lock.failClosedReason = 'Associated URAL exclusive lease expired or was reclaimed.';
      await this.storage.set(TARGET_LOCKS_NS, lock.lockId, lock);
      return {
        valid: false,
        lock,
        errorCode: 'URAL_LEASE_EXPIRED',
        reason: lock.failClosedReason,
      };
    }

    const device = this.deps.udcr.getDevice(lock.target.deviceId);
    if (!device) {
      await this.breakLockFailClosed(
        lock,
        'broken_target_disappeared',
        `Locked physical target "${lock.target.deviceId}" disappeared from UDCR. Fail-closed enforced — never switching to another device.`
      );
      return {
        valid: false,
        lock,
        errorCode: 'TARGET_DISAPPEARED_FAIL_CLOSED',
        reason: lock.failClosedReason!,
      };
    }

    // Check explicit observed hardware serial presence list (e.g. from USB/ADB bus enumeration)
    if (params.observedPresentSerials && lock.target.serialNumber) {
      const normalizedSet = new Set(params.observedPresentSerials.map((s) => s.trim().toLowerCase()));
      if (!normalizedSet.has(lock.target.serialNumber.toLowerCase())) {
        await this.breakLockFailClosed(
          lock,
          'broken_target_disappeared',
          `Locked serial "${lock.target.serialNumber}" is no longer present among enumerated devices [${params.observedPresentSerials.join(', ')}]. Fail-closed enforced; automatic fallback to another serial is strictly prohibited.`
        );
        return {
          valid: false,
          lock,
          errorCode: 'TARGET_DISAPPEARED_FAIL_CLOSED',
          reason: lock.failClosedReason!,
        };
      }
    }

    // Check explicit observed identity against locked target identity
    if (params.observedTargetIdentity) {
      const obs = params.observedTargetIdentity;
      if (obs.deviceId && obs.deviceId !== lock.target.deviceId) {
        await this.breakLockFailClosed(
          lock,
          'broken_identity_mismatch',
          `Observed deviceId "${obs.deviceId}" does not match locked target "${lock.target.deviceId}". Fail-closed enforced.`
        );
        return {
          valid: false,
          lock,
          errorCode: 'TARGET_IDENTITY_MISMATCH_FAIL_CLOSED',
          reason: lock.failClosedReason!,
        };
      }
      if (
        obs.serialNumber &&
        lock.target.serialNumber &&
        obs.serialNumber.trim().toLowerCase() !== lock.target.serialNumber.toLowerCase()
      ) {
        await this.breakLockFailClosed(
          lock,
          'broken_identity_mismatch',
          `Observed serial "${obs.serialNumber}" does not match locked serial "${lock.target.serialNumber}". Fail-closed enforced.`
        );
        return {
          valid: false,
          lock,
          errorCode: 'TARGET_IDENTITY_MISMATCH_FAIL_CLOSED',
          reason: lock.failClosedReason!,
        };
      }
    }

    // Verify UDCR fingerprint has not drifted or been swapped
    const currentIdentity = computePhysicalTargetFingerprint(device, false);
    if (currentIdentity.identityFingerprintSha256 !== lock.target.identityFingerprintSha256) {
      await this.breakLockFailClosed(
        lock,
        'broken_identity_mismatch',
        `UDCR hardware identity fingerprint for "${lock.target.deviceId}" changed unexpectedly. Fail-closed enforced.`
      );
      return {
        valid: false,
        lock,
        errorCode: 'TARGET_IDENTITY_MISMATCH_FAIL_CLOSED',
        reason: lock.failClosedReason!,
      };
    }

    if (params.requireConnectedStage && !device.stageMatrix.connected.verified) {
      return {
        valid: false,
        lock,
        errorCode: 'TARGET_NOT_CONNECTED',
        reason: `Locked target "${lock.target.deviceId}" is not in verified "connected" stage (current=${device.highestVerifiedStage}).`,
      };
    }

    lock.lastVerifiedAt = new Date().toISOString();
    await this.storage.set(TARGET_LOCKS_NS, lock.lockId, lock);
    return { valid: true, lock, reason: 'Physical target identity and exclusive URAL lease verified.' };
  }

  /**
   * Controlled transport failover for a locked physical target.
   * ONLY permitted after proving the alternate transport reaches the EXACT SAME physical target identity
   * (matching serialNumber/MAC/VID:PID fingerprint). Rejects fail-closed if proof does not match!
   */
  async failoverTransportForLockedTarget(params: {
    lockId: string;
    newTransport: DeviceInterfaceKind;
    newEndpointUri: string;
    proofMethod: string;
    probedIdentity: {
      deviceId: string;
      serialNumber?: string;
      usbVendorIdHex?: string;
      usbProductIdHex?: string;
      macAddress?: string;
      bluetoothAddress?: string;
      secureElementId?: string;
    };
  }): Promise<{ switched: boolean; lock?: PhysicalTargetLock; reason: string }> {
    const verification = await this.verifyActiveLock({ lockId: params.lockId });
    if (!verification.valid || !verification.lock) {
      return { switched: false, lock: verification.lock, reason: verification.reason };
    }

    const lock = verification.lock;
    const probedFp = computePhysicalTargetFingerprint(
      {
        deviceId: params.probedIdentity.deviceId,
        manufacturer: 'probed',
        model: 'probed',
        hardwareIdentifiers: {
          serialNumber: params.probedIdentity.serialNumber,
          usbVendorIdHex: params.probedIdentity.usbVendorIdHex,
          usbProductIdHex: params.probedIdentity.usbProductIdHex,
          macAddress: params.probedIdentity.macAddress,
          bluetoothAddress: params.probedIdentity.bluetoothAddress,
          secureElementId: params.probedIdentity.secureElementId,
        },
      },
      true
    );

    if (probedFp.identityFingerprintSha256 !== lock.target.identityFingerprintSha256) {
      await this.recordEvidence({
        category: 'target_lock',
        actorId: lock.actorId,
        targetDeviceId: lock.target.deviceId,
        targetIdentityFingerprint: lock.target.identityFingerprintSha256,
        action: 'transport_failover_rejected_mismatch',
        outcome: 'failed_closed',
        payload: {
          lockId: lock.lockId,
          attemptedTransport: params.newTransport,
          attemptedEndpointUri: params.newEndpointUri,
          probedDeviceId: params.probedIdentity.deviceId,
          probedSerial: params.probedIdentity.serialNumber ?? null,
        },
      });
      return {
        switched: false,
        lock,
        reason: `Transport failover DENIED fail-closed: alternate transport "${params.newTransport}" (${params.newEndpointUri}) did not prove it reaches the exact locked physical target "${lock.target.deviceId}".`,
      };
    }

    const prevTransport = lock.boundTransport;
    const prevUri = lock.boundEndpointUri;
    lock.boundTransport = params.newTransport;
    lock.boundEndpointUri = params.newEndpointUri;
    lock.lastVerifiedAt = new Date().toISOString();
    lock.transportFailoverHistory.push({
      switchedAt: lock.lastVerifiedAt,
      fromTransport: prevTransport,
      toTransport: params.newTransport,
      fromEndpointUri: prevUri,
      toEndpointUri: params.newEndpointUri,
      proofMethod: params.proofMethod,
      identityFingerprintMatched: true,
    });
    await this.storage.set(TARGET_LOCKS_NS, lock.lockId, lock);

    await this.recordEvidence({
      category: 'target_lock',
      actorId: lock.actorId,
      targetDeviceId: lock.target.deviceId,
      targetIdentityFingerprint: lock.target.identityFingerprintSha256,
      action: 'transport_failover_verified',
      outcome: 'verified',
      payload: {
        lockId: lock.lockId,
        fromTransport: prevTransport,
        toTransport: params.newTransport,
        toEndpointUri: params.newEndpointUri,
        proofMethod: params.proofMethod,
      },
    });

    return {
      switched: true,
      lock,
      reason: `Verified identical physical target identity over "${params.newTransport}" via ${params.proofMethod}; transport switched safely.`,
    };
  }

  /**
   * Immediately breaks any active target locks for a disconnected device (called from SoSCPlatform.handleDeviceDisconnect).
   */
  async onDeviceDisconnected(deviceId: string, reason: string): Promise<string[]> {
    const brokenIds: string[] = [];
    for (const lock of this.locks.values()) {
      if (lock.status === 'active' && lock.target.deviceId === deviceId) {
        await this.breakLockFailClosed(
          lock,
          'broken_target_disappeared',
          `Physical target "${deviceId}" disconnected: ${reason}. Lock broken fail-closed.`
        );
        brokenIds.push(lock.lockId);
      }
    }
    return brokenIds;
  }

  async releaseLock(lockId: string, actorId: string): Promise<PhysicalTargetLock | null> {
    const lock = this.locks.get(lockId);
    if (!lock) return null;
    if (lock.status === 'active') {
      lock.status = 'released';
      await this.deps.arbitrator.releaseLeaseWithPromotion(lock.uralLeaseId, {
        actorSystemId: actorId,
        operatorOverride: true,
      });
      await this.storage.set(TARGET_LOCKS_NS, lock.lockId, lock);
    }
    return lock;
  }

  private async breakLockFailClosed(
    lock: PhysicalTargetLock,
    status: 'broken_target_disappeared' | 'broken_identity_mismatch',
    reason: string
  ): Promise<void> {
    lock.status = status;
    lock.failClosedReason = reason;
    await this.storage.set(TARGET_LOCKS_NS, lock.lockId, lock);
    await this.deps.arbitrator.reclaimLeasesForResource(lock.uralResourceKey, reason, {
      prefixMatch: false,
      cancelQueued: true,
    });
    await this.recordEvidence({
      category: 'target_lock',
      actorId: lock.actorId,
      targetDeviceId: lock.target.deviceId,
      targetIdentityFingerprint: lock.target.identityFingerprintSha256,
      action: status,
      outcome: 'failed_closed',
      payload: { lockId: lock.lockId, reason },
    });
  }

  /**
   * Issues a cryptographically signed, time-bounded, single-use operator approval for a destructive
   * or privileged hardware operation bound strictly to the verified physical target fingerprint.
   */
  async issueDestructiveApproval(params: {
    operationKind: DestructiveOperationKind;
    deviceId: string;
    operatorId: string;
    justification: string;
    ttlSeconds?: number;
  }): Promise<DestructiveOperationApproval> {
    const device = this.deps.udcr.getDevice(params.deviceId.trim());
    if (!device) {
      throw new Error(`Cannot issue destructive approval: device "${params.deviceId}" is not in UDCR.`);
    }
    if (!params.justification?.trim() || params.justification.trim().length < 8) {
      throw new Error('Explicit audit justification (>= 8 characters) is required for destructive approvals.');
    }

    const identity = computePhysicalTargetFingerprint(device, true);
    const approvalId = `appr_${crypto.randomBytes(6).toString('hex')}`;
    const approvedAt = new Date().toISOString();
    const ttl = Math.max(30, Math.min(900, Math.round(params.ttlSeconds ?? 300)));
    const expiresAt = new Date(Date.now() + ttl * 1000).toISOString();

    const signed = this.deps.sdim.signDomainPayload('sdim.hw.v1', {
      approvalId,
      operationKind: params.operationKind,
      targetDeviceId: device.deviceId,
      targetIdentityFingerprint: identity.identityFingerprintSha256,
      approvedByOperator: params.operatorId,
      justification: params.justification.trim(),
      approvedAt,
      expiresAt,
    });

    const approval: DestructiveOperationApproval = {
      approvalId,
      operationKind: params.operationKind,
      targetDeviceId: device.deviceId,
      targetIdentityFingerprint: identity.identityFingerprintSha256,
      approvedByOperator: params.operatorId,
      justification: params.justification.trim(),
      approvedAt,
      expiresAt,
      consumed: false,
      signatureBase64: signed.signatureBase64,
      signerNodeId: signed.nodeId,
    };

    this.approvals.set(approvalId, approval);
    await this.storage.set(DESTRUCTIVE_APPROVALS_NS, approvalId, approval);
    return approval;
  }

  /**
   * Authorizes and audits a destructive or privileged device-lifecycle operation.
   * Requires ALL FOUR conditions:
   *  1. Active verified PhysicalTargetLock (fails closed if device vanished or serial changed)
   *  2. Matching non-expired, unconsumed DestructiveOperationApproval bound to the exact target fingerprint
   *  3. Active exclusive URAL lease on the locked physical target
   *  4. Cryptographic SHA-256 + Ed25519 evidence record persisted before execution proceeds.
   */
  async authorizeDestructiveOperation(params: {
    lockId: string;
    approvalId: string;
    operationKind: DestructiveOperationKind;
    actorId: string;
    observedPresentSerials?: string[];
    artifactSha256?: string;
  }): Promise<{
    authorized: boolean;
    evidence: CryptographicEvidenceRecord;
    errorCode?: string;
    reason: string;
  }> {
    const lockCheck = await this.verifyActiveLock({
      lockId: params.lockId,
      observedPresentSerials: params.observedPresentSerials,
      requireConnectedStage: true,
    });
    if (!lockCheck.valid || !lockCheck.lock) {
      const evidence = await this.recordEvidence({
        category: 'destructive_operation',
        actorId: params.actorId,
        targetDeviceId: lockCheck.lock?.target.deviceId,
        targetIdentityFingerprint: lockCheck.lock?.target.identityFingerprintSha256,
        action: `destructive:${params.operationKind}`,
        outcome: 'failed_closed',
        payload: { lockId: params.lockId, approvalId: params.approvalId, errorCode: lockCheck.errorCode, reason: lockCheck.reason },
      });
      return {
        authorized: false,
        evidence,
        errorCode: lockCheck.errorCode ?? 'TARGET_LOCK_INVALID',
        reason: lockCheck.reason,
      };
    }

    const lock = lockCheck.lock;
    const approval = this.approvals.get(params.approvalId);
    if (!approval) {
      const evidence = await this.recordEvidence({
        category: 'destructive_operation',
        actorId: params.actorId,
        targetDeviceId: lock.target.deviceId,
        targetIdentityFingerprint: lock.target.identityFingerprintSha256,
        action: `destructive:${params.operationKind}`,
        outcome: 'denied',
        payload: { lockId: lock.lockId, approvalId: params.approvalId, reason: 'Approval not found.' },
      });
      return {
        authorized: false,
        evidence,
        errorCode: 'APPROVAL_MISSING',
        reason: `Explicit operator approval "${params.approvalId}" is required for "${params.operationKind}".`,
      };
    }

    if (approval.consumed) {
      const evidence = await this.recordEvidence({
        category: 'destructive_operation',
        actorId: params.actorId,
        targetDeviceId: lock.target.deviceId,
        targetIdentityFingerprint: lock.target.identityFingerprintSha256,
        action: `destructive:${params.operationKind}`,
        outcome: 'denied',
        payload: { approvalId: approval.approvalId, reason: 'Single-use approval already consumed.' },
      });
      return {
        authorized: false,
        evidence,
        errorCode: 'APPROVAL_ALREADY_CONSUMED',
        reason: `Approval "${approval.approvalId}" was already consumed at ${approval.consumedAt}.`,
      };
    }

    if (Date.now() > Date.parse(approval.expiresAt)) {
      const evidence = await this.recordEvidence({
        category: 'destructive_operation',
        actorId: params.actorId,
        targetDeviceId: lock.target.deviceId,
        targetIdentityFingerprint: lock.target.identityFingerprintSha256,
        action: `destructive:${params.operationKind}`,
        outcome: 'denied',
        payload: { approvalId: approval.approvalId, expiresAt: approval.expiresAt, reason: 'Approval expired.' },
      });
      return {
        authorized: false,
        evidence,
        errorCode: 'APPROVAL_EXPIRED',
        reason: `Approval "${approval.approvalId}" expired at ${approval.expiresAt}.`,
      };
    }

    if (
      approval.operationKind !== params.operationKind ||
      approval.targetDeviceId !== lock.target.deviceId ||
      approval.targetIdentityFingerprint !== lock.target.identityFingerprintSha256
    ) {
      const evidence = await this.recordEvidence({
        category: 'destructive_operation',
        actorId: params.actorId,
        targetDeviceId: lock.target.deviceId,
        targetIdentityFingerprint: lock.target.identityFingerprintSha256,
        action: `destructive:${params.operationKind}`,
        outcome: 'failed_closed',
        payload: {
          approvalId: approval.approvalId,
          expectedOp: approval.operationKind,
          requestedOp: params.operationKind,
          approvalTarget: approval.targetDeviceId,
          lockedTarget: lock.target.deviceId,
        },
      });
      return {
        authorized: false,
        evidence,
        errorCode: 'APPROVAL_SCOPE_MISMATCH',
        reason: 'Approval operationKind or physical target fingerprint does not match the active target lock.',
      };
    }

    if (params.artifactSha256 && !/^[0-9a-f]{64}$/i.test(params.artifactSha256)) {
      const evidence = await this.recordEvidence({
        category: 'destructive_operation',
        actorId: params.actorId,
        targetDeviceId: lock.target.deviceId,
        targetIdentityFingerprint: lock.target.identityFingerprintSha256,
        action: `destructive:${params.operationKind}`,
        outcome: 'denied',
        payload: { reason: 'Invalid SHA-256 firmware/artifact digest format.' },
      });
      return {
        authorized: false,
        evidence,
        errorCode: 'INVALID_ARTIFACT_SHA256',
        reason: 'Firmware/artifact SHA-256 digest must be a valid 64-character hex string.',
      };
    }

    approval.consumed = true;
    approval.consumedAt = new Date().toISOString();
    await this.storage.set(DESTRUCTIVE_APPROVALS_NS, approval.approvalId, approval);

    const evidence = await this.recordEvidence({
      category: 'destructive_operation',
      actorId: params.actorId,
      targetDeviceId: lock.target.deviceId,
      targetIdentityFingerprint: lock.target.identityFingerprintSha256,
      action: `destructive:${params.operationKind}`,
      outcome: 'verified',
      payload: {
        lockId: lock.lockId,
        uralLeaseId: lock.uralLeaseId,
        approvalId: approval.approvalId,
        approvedByOperator: approval.approvedByOperator,
        justification: approval.justification,
        artifactSha256: params.artifactSha256 ?? null,
      },
    });

    return {
      authorized: true,
      evidence,
      reason: `Authorized destructive operation "${params.operationKind}" on locked physical target "${lock.target.deviceId}" under exclusive URAL lease "${lock.uralLeaseId}".`,
    };
  }

  /**
   * Executes an auditable device lifecycle workflow (preflight, staging, pairing, provisioning,
   * recovery_triage, health_inspection, qc_testing, compliance_audit) against a real UDCR record,
   * strictly honoring the 5-stage verification matrix and producing signed compliance evidence.
   */
  async runLifecycleWorkflow(params: {
    deviceId: string;
    workflow: DeviceLifecycleWorkflowKind;
    actorId: string;
    telemetrySnapshot?: {
      batteryPct?: number;
      voltageMv?: number;
      currentUa?: number;
      temperatureC?: number;
      usbPdContractMv?: number;
      sensorCount?: number;
      cameraCount?: number;
      hapticsAvailable?: boolean;
    };
  }): Promise<DeviceLifecycleAssessment> {
    const device = this.deps.udcr.getDevice(params.deviceId.trim());
    if (!device) {
      throw new Error(`Device "${params.deviceId}" not found in UDCR.`);
    }

    const identity = computePhysicalTargetFingerprint(device, false);
    const checks: DeviceLifecycleAssessment['checks'] = [];

    checks.push({
      checkId: 'udcr_identity',
      name: 'Verified UDCR Hardware Identification',
      status: device.stageMatrix.identified.verified ? 'pass' : 'fail',
      detail: `Highest verified stage: ${device.highestVerifiedStage}; manufacturer=${device.manufacturer}, model=${device.model}.`,
    });

    checks.push({
      checkId: 'permission_boundary',
      name: 'Explicit Permission & Ownership Verification',
      status: device.stageMatrix.permitted.verified ? 'pass' : 'fail',
      detail: `Ownership scope=${device.permissionsAndOwnership.scope}; granted=${device.permissionsAndOwnership.grantedPermissions.length}, missing=${device.permissionsAndOwnership.missingPermissions.length}.`,
    });

    checks.push({
      checkId: 'transport_connectivity',
      name: 'Active Verified Communication Pathway',
      status: device.stageMatrix.connected.verified ? 'pass' : 'fail',
      detail: `Active pathways: ${device.activeCommunicationPathways.filter((p) => p.active).length}/${device.activeCommunicationPathways.length}.`,
    });

    if (params.workflow === 'recovery_triage') {
      const mode = device.hardwareIdentifiers.usbMode ?? 'unknown';
      const isRecoveryMode = ['fastboot', 'recovery', 'dfu', 'edl_9008', 'mtk_preloader'].includes(mode);
      checks.push({
        checkId: 'recovery_mode_detection',
        name: 'Bootloader / Recovery / EDL / BROM / DFU Mode Classification',
        status: isRecoveryMode ? 'pass' : 'pending_physical_hardware',
        detail: isRecoveryMode
          ? `Device classified in recovery/download mode "${mode}" (${device.hardwareIdentifiers.usbVendorIdHex ?? 'n/a'}:${device.hardwareIdentifiers.usbProductIdHex ?? 'n/a'}).`
          : `Device USB mode is "${mode}"; physical bootloader/EDL/BROM/DFU hardware state not detected.`,
      });
    }

    if (params.workflow === 'health_inspection' || params.workflow === 'qc_testing') {
      const t = params.telemetrySnapshot;
      if (t) {
        const tempOk = t.temperatureC === undefined || (t.temperatureC >= -10 && t.temperatureC <= 55);
        const batteryOk = t.batteryPct === undefined || t.batteryPct >= 15;
        checks.push({
          checkId: 'hardware_telemetry_bounds',
          name: 'Battery, Thermal, Voltage & USB-PD Hardware Telemetry',
          status: tempOk && batteryOk ? 'pass' : 'fail',
          detail: `battery=${t.batteryPct ?? 'n/a'}%, voltage=${t.voltageMv ?? 'n/a'}mV, current=${t.currentUa ?? 'n/a'}uA, temp=${t.temperatureC ?? 'n/a'}C, usbPd=${t.usbPdContractMv ?? 'n/a'}mV, sensors=${t.sensorCount ?? 'n/a'}, cameras=${t.cameraCount ?? 'n/a'}.`,
        });
      } else {
        checks.push({
          checkId: 'hardware_telemetry_bounds',
          name: 'Battery, Thermal, Voltage & USB-PD Hardware Telemetry',
          status: 'pending_physical_hardware',
          detail: 'No live Android/host hardware telemetry snapshot supplied; physical device telemetry inspection pending.',
        });
      }
    }

    if (params.workflow === 'compliance_audit') {
      const chain = this.verifyEvidenceChainIntegrity();
      checks.push({
        checkId: 'evidence_chain_integrity',
        name: 'Cryptographic SHA-256 Evidence Chain Integrity',
        status: chain.valid ? 'pass' : 'fail',
        detail: chain.valid
          ? `Verified ${chain.totalRecords} hash-chained signed evidence record(s).`
          : chain.reason ?? 'Hash chain verification failed.',
      });
    }

    const passed = checks.every((c) => c.status === 'pass');
    const recordId = `lc_${crypto.randomBytes(6).toString('hex')}`;
    const executedAt = new Date().toISOString();

    const evidence = await this.recordEvidence({
      category: params.workflow === 'qc_testing' || params.workflow === 'compliance_audit' ? 'qc_compliance' : 'lifecycle_workflow',
      actorId: params.actorId,
      targetDeviceId: device.deviceId,
      targetIdentityFingerprint: identity.identityFingerprintSha256,
      action: `lifecycle:${params.workflow}`,
      outcome: passed ? 'verified' : 'denied',
      payload: {
        recordId,
        workflow: params.workflow,
        checks,
      },
    });

    const assessment: DeviceLifecycleAssessment = {
      recordId,
      deviceId: device.deviceId,
      workflow: params.workflow,
      executedAt,
      actorId: params.actorId,
      targetIdentityFingerprint: identity.identityFingerprintSha256,
      passed,
      checks,
      evidenceId: evidence.evidenceId,
      honestSummary: passed
        ? `Lifecycle workflow "${params.workflow}" passed all ${checks.length} verified check(s) with signed evidence ${evidence.evidenceId}.`
        : `Lifecycle workflow "${params.workflow}" completed with ${checks.filter((c) => c.status !== 'pass').length} unmet or hardware-pending check(s) (evidence ${evidence.evidenceId}).`,
    };

    this.lifecycleRecords.unshift(assessment);
    if (this.lifecycleRecords.length > 200) {
      this.lifecycleRecords.splice(200);
    }
    await this.storage.set(LIFECYCLE_RECORDS_NS, recordId, assessment);
    return assessment;
  }
}
