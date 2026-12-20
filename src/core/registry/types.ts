import {
  CapabilityDeclaration,
  HealthStatus,
  IntegrationOrigin,
  OperationalState,
  SystemClassification,
  USICContract,
} from '../usic/types.js';

/**
 * DOMAIN 3: Universal Capability Discovery and Registry
 * Strict 4-state verification taxonomy: registration alone NEVER equals VERIFIED.
 */
export type CapabilityVerificationStatus = 'DECLARED' | 'AVAILABLE' | 'VERIFIED' | 'UNAVAILABLE';

/**
 * 5-stage capability verification evidence distinguishing declared contracts from
 * live-tested operations and end-to-end verified orchestration runs.
 */
export interface CapabilityVerificationEvidence {
  contractValidated: boolean;
  endpointReachable: boolean;
  capabilityAdvertised: boolean;
  operationTested: boolean;
  endToEndVerified: boolean;
  testedOperationId?: string;
  lastEvidenceSummary?: string;
}

export interface RegisteredCapabilityRecord {
  recordId: string;
  systemId: string;
  systemName: string;
  systemClassification: SystemClassification;
  systemOrigin: IntegrationOrigin;
  capability: CapabilityDeclaration;
  verificationStatus: CapabilityVerificationStatus;
  verificationEvidence: CapabilityVerificationEvidence;
  verifiedAt?: string;
  verificationMethod?: string;
  verificationNote?: string;
  lastCheckedAt: string;
}

export interface ConnectionHistoryEntry {
  timestamp: string;
  event: 'registered' | 'updated' | 'heartbeat' | 'disconnected' | 'reconnected' | 'expired' | 'verified';
  detail: string;
}

export interface RegisteredSystemRecord {
  systemId: string;
  connectorId?: string;
  contract: USICContract;
  registeredAt: string;
  updatedAt: string;
  lastHeartbeatAt: string;
  expiresAt: string;
  connected: boolean;
  expired: boolean;
  duplicateFingerprint: string;
  connectionHistory: ConnectionHistoryEntry[];
}

export interface DiscoveryEvent {
  discoveryId: string;
  mode:
    | 'local_host'
    | 'remote_http'
    | 'lan_mdns'
    | 'socket_probe'
    | 'udca_peer'
    | 'browser_hardware'
    | 'reverse_hotspot';
  source: string;
  probeSucceeded: boolean;
  discoveredSystems: Array<{
    systemId: string;
    name: string;
    classification: SystemClassification;
    origin: IntegrationOrigin;
    connectorCategory: string;
    endpointUri: string;
    alreadyRegistered: boolean;
    liveDetails?: Record<string, unknown>;
  }>;
  timestamp: string;
  notes: string;
}

export interface RegistrySearchQuery {
  capabilityId?: string;
  category?: string;
  classification?: SystemClassification;
  origin?: IntegrationOrigin;
  operationalState?: OperationalState;
  healthStatus?: HealthStatus;
  verificationStatus?: CapabilityVerificationStatus;
  usicMinVersion?: string;
  searchText?: string;
  includeExpired?: boolean;
}
