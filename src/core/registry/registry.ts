import crypto from 'node:crypto';
import { StorageAdapter } from '../storage/storage.js';
import { checkUSICVersionCompatibility, compareSemver, validateUSICContract } from '../usic/schema.js';
import { HealthStatus, OperationalState, USICContract } from '../usic/types.js';
import {
  CapabilityVerificationStatus,
  DiscoveryEvent,
  RegisteredCapabilityRecord,
  RegisteredSystemRecord,
  RegistrySearchQuery,
} from './types.js';

const SYSTEMS_NS = 'registry_systems';
const CAPABILITIES_NS = 'registry_capabilities';
const DISCOVERY_NS = 'registry_discovery';

export interface RegisterSystemOptions {
  connectorId?: string;
  ttlSeconds?: number;
  allowUpdate?: boolean;
  connected?: boolean;
}

/**
 * DOMAIN 3: Universal Capability Discovery and Registry.
 * Supports central operation now and pluggable persistence / replication hooks
 * for distributed registry operation in future releases.
 * Never treats registration alone as proof that a capability works.
 */
export class CapabilityRegistry {
  private systems = new Map<string, RegisteredSystemRecord>();
  private capabilities = new Map<string, RegisteredCapabilityRecord>();
  private discoveryHistory: DiscoveryEvent[] = [];
  private readonly defaultTtlSeconds: number;

  constructor(private readonly storage: StorageAdapter, defaultTtlSeconds = 3600) {
    this.defaultTtlSeconds = defaultTtlSeconds;
  }

  async hydrate(): Promise<void> {
    const savedSystems = await this.storage.list<RegisteredSystemRecord>(SYSTEMS_NS);
    this.systems.clear();
    for (const s of savedSystems) {
      this.systems.set(s.systemId, s);
    }

    const savedCaps = await this.storage.list<RegisteredCapabilityRecord>(CAPABILITIES_NS);
    this.capabilities.clear();
    for (const c of savedCaps) {
      this.capabilities.set(c.recordId, c);
    }

    const savedDiscovery = await this.storage.list<DiscoveryEvent>(DISCOVERY_NS);
    this.discoveryHistory = savedDiscovery.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  }

  private computeFingerprint(contract: USICContract): string {
    const endpointKey = contract.endpoints.map((e) => `${e.protocol}:${e.uri}`).sort().join('|');
    return crypto
      .createHash('sha256')
      .update(`${contract.classification}|${contract.manufacturer.name}|${endpointKey}`)
      .digest('hex')
      .slice(0, 16);
  }

  /**
   * Registers a system after strict USIC schema & version validation,
   * duplicate detection, and initial DECLARED/AVAILABLE capability indexing.
   */
  async registerSystem(
    contract: USICContract,
    options: RegisterSystemOptions = {}
  ): Promise<{ record: RegisteredSystemRecord; capabilities: RegisteredCapabilityRecord[]; isUpdate: boolean }> {
    const validation = validateUSICContract(contract);
    if (!validation.valid) {
      throw new Error(
        `USIC validation failed for "${contract.systemId}": ${validation.issues
          .map((i) => `${i.path}: ${i.message}`)
          .join('; ')}`
      );
    }

    const fingerprint = this.computeFingerprint(contract);
    const existing = this.systems.get(contract.systemId);

    if (existing && !options.allowUpdate) {
      throw new Error(`Duplicate system registration rejected: "${contract.systemId}" is already registered.`);
    }

    // Duplicate endpoint fingerprint check across different systemIds
    for (const other of this.systems.values()) {
      if (other.systemId !== contract.systemId && other.duplicateFingerprint === fingerprint && !other.expired) {
        throw new Error(
          `Duplicate endpoint detected: "${contract.systemId}" shares endpoint fingerprint with already-registered "${other.systemId}".`
        );
      }
    }

    const now = new Date();
    const ttl = options.ttlSeconds ?? this.defaultTtlSeconds;
    const expiresAt = new Date(now.getTime() + ttl * 1000).toISOString();
    const isConnected = options.connected ?? (contract.operationalState !== 'offline');

    const record: RegisteredSystemRecord = {
      systemId: contract.systemId,
      connectorId: options.connectorId ?? existing?.connectorId,
      contract: structuredClone(contract),
      registeredAt: existing?.registeredAt ?? now.toISOString(),
      updatedAt: now.toISOString(),
      lastHeartbeatAt: now.toISOString(),
      expiresAt,
      connected: isConnected,
      expired: false,
      duplicateFingerprint: fingerprint,
      connectionHistory: [
        ...(existing?.connectionHistory ?? []),
        {
          timestamp: now.toISOString(),
          event: (existing ? 'updated' : 'registered') as 'updated' | 'registered',
          detail: existing
            ? `Updated USIC v${contract.contractVersion} registration`
            : `Registered USIC v${contract.contractVersion} (${contract.origin})`,
        },
      ].slice(-50),
    };

    this.systems.set(contract.systemId, record);
    await this.storage.set(SYSTEMS_NS, contract.systemId, record);

    // Register capabilities strictly as DECLARED (never VERIFIED on registration alone!)
    // If the system is actively connected and ready, mark AVAILABLE only when explicitly advertised as ready;
    // otherwise DECLARED. Registration NEVER assigns VERIFIED.
    const capRecords: RegisteredCapabilityRecord[] = [];
    for (const cap of contract.capabilities) {
      const recordId = `${contract.systemId}::${cap.capabilityId}`;
      const prior = this.capabilities.get(recordId);
      const initialStatus: CapabilityVerificationStatus = !isConnected
        ? 'UNAVAILABLE'
        : contract.operationalState === 'ready'
        ? 'AVAILABLE'
        : 'DECLARED';

      // Preserve VERIFIED only if capability version did not change and system remains connected
      const status: CapabilityVerificationStatus =
        prior &&
        prior.verificationStatus === 'VERIFIED' &&
        prior.capability.version === cap.version &&
        isConnected
          ? 'VERIFIED'
          : initialStatus;

      const capRecord: RegisteredCapabilityRecord = {
        recordId,
        systemId: contract.systemId,
        systemName: contract.name,
        systemClassification: contract.classification,
        systemOrigin: contract.origin,
        capability: structuredClone(cap),
        verificationStatus: status,
        verificationEvidence:
          prior?.verificationEvidence && prior.capability.version === cap.version
            ? {
                ...prior.verificationEvidence,
                contractValidated: true,
                endpointReachable: isConnected,
                capabilityAdvertised: isConnected,
              }
            : {
                contractValidated: true,
                endpointReachable: isConnected,
                capabilityAdvertised: isConnected,
                operationTested: false,
                endToEndVerified: false,
                lastEvidenceSummary: 'USIC contract validated; operation has not yet been live-tested.',
              },
        verifiedAt: status === 'VERIFIED' ? prior?.verifiedAt : undefined,
        verificationMethod: status === 'VERIFIED' ? prior?.verificationMethod : undefined,
        verificationNote:
          status === 'VERIFIED'
            ? prior?.verificationNote
            : 'Registered via USIC contract; requires live verification procedure before VERIFIED status.',
        lastCheckedAt: now.toISOString(),
      };
      this.capabilities.set(recordId, capRecord);
      await this.storage.set(CAPABILITIES_NS, recordId.replace(/:/g, '_'), capRecord);
      capRecords.push(capRecord);
    }

    return { record, capabilities: capRecords, isUpdate: Boolean(existing) };
  }

  /**
   * Explicitly updates capability verification status and 5-stage verification evidence
   * after running a live probe, operation test, or verified end-to-end orchestration run.
   */
  async setCapabilityVerificationStatus(
    systemId: string,
    capabilityId: string,
    status: CapabilityVerificationStatus,
    method: string,
    note: string,
    evidencePatch?: Partial<RegisteredCapabilityRecord['verificationEvidence']>
  ): Promise<RegisteredCapabilityRecord> {
    const recordId = `${systemId}::${capabilityId}`;
    const existing = this.capabilities.get(recordId);
    if (!existing) {
      throw new Error(`Capability "${capabilityId}" on system "${systemId}" is not registered.`);
    }

    const now = new Date().toISOString();
    const baseEvidence = existing.verificationEvidence ?? {
      contractValidated: true,
      endpointReachable: false,
      capabilityAdvertised: false,
      operationTested: false,
      endToEndVerified: false,
    };

    const updated: RegisteredCapabilityRecord = {
      ...existing,
      verificationStatus: status,
      verificationEvidence: {
        ...baseEvidence,
        ...(evidencePatch ?? {}),
        lastEvidenceSummary: note,
      },
      verifiedAt: status === 'VERIFIED' ? now : existing.verifiedAt,
      verificationMethod: method,
      verificationNote: note,
      lastCheckedAt: now,
    };
    this.capabilities.set(recordId, updated);
    await this.storage.set(CAPABILITIES_NS, recordId.replace(/:/g, '_'), updated);

    const sys = this.systems.get(systemId);
    if (sys && status === 'VERIFIED') {
      sys.connectionHistory.push({
        timestamp: now,
        event: 'verified',
        detail: `Capability ${capabilityId} verified via ${method}`,
      });
      await this.storage.set(SYSTEMS_NS, systemId, sys);
    }

    return updated;
  }

  async updateSystemHealth(
    systemId: string,
    operationalState: OperationalState,
    healthStatus: HealthStatus,
    connected?: boolean
  ): Promise<RegisteredSystemRecord> {
    const record = this.systems.get(systemId);
    if (!record) {
      throw new Error(`System "${systemId}" not found in registry.`);
    }
    const now = new Date();
    record.contract.operationalState = operationalState;
    record.contract.healthStatus = healthStatus;
    record.updatedAt = now.toISOString();
    record.lastHeartbeatAt = now.toISOString();
    record.expiresAt = new Date(now.getTime() + this.defaultTtlSeconds * 1000).toISOString();
    record.expired = false;

    if (typeof connected === 'boolean') {
      const changed = record.connected !== connected;
      record.connected = connected;
      if (changed) {
        record.connectionHistory.push({
          timestamp: now.toISOString(),
          event: connected ? 'reconnected' : 'disconnected',
          detail: `State=${operationalState}, Health=${healthStatus}`,
        });
      }
    }

    // Propagate unavailability to capability statuses when system goes offline/unhealthy
    for (const cap of this.capabilities.values()) {
      if (cap.systemId !== systemId) continue;
      if (!record.connected || operationalState === 'offline' || healthStatus === 'unhealthy') {
        cap.verificationStatus = 'UNAVAILABLE';
        cap.lastCheckedAt = now.toISOString();
        cap.verificationNote = `Marked UNAVAILABLE because system is ${operationalState} (${healthStatus}).`;
        await this.storage.set(CAPABILITIES_NS, cap.recordId.replace(/:/g, '_'), cap);
      } else if (cap.verificationStatus === 'UNAVAILABLE') {
        cap.verificationStatus = 'AVAILABLE';
        cap.lastCheckedAt = now.toISOString();
        cap.verificationNote = 'System returned online; re-verification recommended.';
        await this.storage.set(CAPABILITIES_NS, cap.recordId.replace(/:/g, '_'), cap);
      }
    }

    await this.storage.set(SYSTEMS_NS, systemId, record);
    return record;
  }

  /**
   * Scans registrations against their TTL expiry and marks stale systems expired & capabilities UNAVAILABLE.
   */
  async sweepExpiredRegistrations(referenceTimeMs = Date.now()): Promise<string[]> {
    const expiredIds: string[] = [];
    for (const record of this.systems.values()) {
      if (!record.expired && Date.parse(record.expiresAt) <= referenceTimeMs) {
        record.expired = true;
        record.connected = false;
        record.contract.operationalState = 'offline';
        record.connectionHistory.push({
          timestamp: new Date(referenceTimeMs).toISOString(),
          event: 'expired',
          detail: 'Registration TTL elapsed without heartbeat.',
        });
        await this.storage.set(SYSTEMS_NS, record.systemId, record);
        expiredIds.push(record.systemId);

        for (const cap of this.capabilities.values()) {
          if (cap.systemId === record.systemId) {
            cap.verificationStatus = 'UNAVAILABLE';
            cap.verificationNote = 'System registration expired.';
            await this.storage.set(CAPABILITIES_NS, cap.recordId.replace(/:/g, '_'), cap);
          }
        }
      }
    }
    return expiredIds;
  }

  async unregisterSystem(systemId: string): Promise<boolean> {
    if (!this.systems.has(systemId)) return false;
    this.systems.delete(systemId);
    await this.storage.delete(SYSTEMS_NS, systemId);
    for (const [id, cap] of this.capabilities.entries()) {
      if (cap.systemId === systemId) {
        this.capabilities.delete(id);
        await this.storage.delete(CAPABILITIES_NS, id.replace(/:/g, '_'));
      }
    }
    return true;
  }

  getSystem(systemId: string): RegisteredSystemRecord | undefined {
    return this.systems.get(systemId);
  }

  listSystems(includeExpired = true): RegisteredSystemRecord[] {
    return Array.from(this.systems.values()).filter((s) => includeExpired || !s.expired);
  }

  listCapabilities(): RegisteredCapabilityRecord[] {
    return Array.from(this.capabilities.values());
  }

  getCapability(systemId: string, capabilityId: string): RegisteredCapabilityRecord | undefined {
    return this.capabilities.get(`${systemId}::${capabilityId}`);
  }

  /**
   * Searches registered systems by capability, classification, status, origin,
   * verification state, and USIC version compatibility.
   */
  searchSystems(query: RegistrySearchQuery = {}): RegisteredSystemRecord[] {
    return this.listSystems(query.includeExpired ?? false).filter((sys) => {
      if (query.classification && sys.contract.classification !== query.classification) return false;
      if (query.origin && sys.contract.origin !== query.origin) return false;
      if (query.operationalState && sys.contract.operationalState !== query.operationalState) return false;
      if (query.healthStatus && sys.contract.healthStatus !== query.healthStatus) return false;

      if (query.usicMinVersion) {
        const compat = checkUSICVersionCompatibility(sys.contract.contractVersion);
        if (!compat.compatible || compareSemver(sys.contract.contractVersion, query.usicMinVersion) < 0) {
          return false;
        }
      }

      if (query.capabilityId || query.category || query.verificationStatus) {
        const sysCaps = Array.from(this.capabilities.values()).filter((c) => c.systemId === sys.systemId);
        const matchingCap = sysCaps.find((c) => {
          if (query.capabilityId && c.capability.capabilityId !== query.capabilityId) return false;
          if (query.category && c.capability.category !== query.category) return false;
          if (query.verificationStatus && c.verificationStatus !== query.verificationStatus) return false;
          return true;
        });
        if (!matchingCap) return false;
      }

      if (query.searchText) {
        const needle = query.searchText.toLowerCase();
        const hay = [
          sys.systemId,
          sys.contract.name,
          sys.contract.description,
          sys.contract.classification,
          ...sys.contract.capabilities.map((c) => `${c.capabilityId} ${c.name} ${c.category}`),
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(needle)) return false;
      }

      return true;
    });
  }

  searchCapabilities(query: RegistrySearchQuery = {}): RegisteredCapabilityRecord[] {
    return this.listCapabilities().filter((rec) => {
      const sys = this.systems.get(rec.systemId);
      if (!query.includeExpired && sys?.expired) return false;
      if (query.capabilityId && rec.capability.capabilityId !== query.capabilityId) return false;
      if (query.category && rec.capability.category !== query.category) return false;
      if (query.classification && rec.systemClassification !== query.classification) return false;
      if (query.origin && rec.systemOrigin !== query.origin) return false;
      if (query.verificationStatus && rec.verificationStatus !== query.verificationStatus) return false;
      if (query.searchText) {
        const needle = query.searchText.toLowerCase();
        const hay = `${rec.capability.capabilityId} ${rec.capability.name} ${rec.capability.description} ${rec.capability.category} ${rec.systemName} ${rec.systemId}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }

  async recordDiscoveryEvent(event: Omit<DiscoveryEvent, 'discoveryId' | 'timestamp'>): Promise<DiscoveryEvent> {
    const full: DiscoveryEvent = {
      ...event,
      discoveryId: `disc_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
    };
    this.discoveryHistory.push(full);
    if (this.discoveryHistory.length > 100) {
      this.discoveryHistory = this.discoveryHistory.slice(-100);
    }
    await this.storage.set(DISCOVERY_NS, full.discoveryId, full);
    return full;
  }

  getDiscoveryHistory(limit = 30): DiscoveryEvent[] {
    return this.discoveryHistory.slice(-limit).reverse();
  }
}
