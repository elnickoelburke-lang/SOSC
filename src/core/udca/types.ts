import { PresentationEncoding, TransportProtocol } from '../messaging/types.js';
import type { SdimAssuranceTier, SdimLocator, SdimManifestExtension } from '../sdim/types.js';

export const UDCA_SPEC_VERSION = '1.1.0';
export const UDCA_SUPPORTED_VERSIONS: readonly string[] = ['1.1.0', '1.0.0'];

/**
 * Hardware-independent ecosystem domains covered by SoSC UDCA.
 * Zero dependency on any single OS, vendor, or device manufacturer.
 */
export type DeviceDomain =
  | 'mobile'
  | 'computing'
  | 'embedded'
  | 'infrastructure'
  | 'communications'
  | 'specialised_hardware';

export type RuntimeOsClass =
  | 'android'
  | 'ios'
  | 'windows'
  | 'linux'
  | 'macos'
  | 'rtos_embedded'
  | 'bare_metal'
  | 'browser_wasm'
  | 'unknown';

export type CpuArchitecture =
  | 'x86_64'
  | 'arm64'
  | 'arm32'
  | 'riscv64'
  | 'riscv32'
  | 'wasm32'
  | 'mips'
  | 'unknown';

export type NetworkMedium =
  | 'ethernet'
  | 'wifi'
  | 'cellular'
  | 'satellite'
  | 'mesh'
  | 'bluetooth_le'
  | 'usb'
  | 'serial'
  | 'loopback'
  | 'in_process';

export type HardwareInterfaceClass =
  | 'usb_host'
  | 'bluetooth_le'
  | 'wifi'
  | 'ethernet'
  | 'cellular'
  | 'satellite'
  | 'mesh_radio'
  | 'gpu_compute'
  | 'npu_accelerator'
  | 'local_cpu'
  | 'filesystem_storage'
  | 'sensor_bus'
  | 'industrial_controller';

export interface UdcaNodeManifestPayload {
  udcaVersion: string;
  nodeId: string;
  displayName: string;
  domain: DeviceDomain;
  osClass: RuntimeOsClass;
  cpuArch: CpuArchitecture;
  supportedProtocolVersions: string[];
  supportedTransports: TransportProtocol[];
  supportedEncodings: PresentationEncoding[];
  advertisedInterfaces: HardwareInterfaceClass[];
  registeredSystemCount: number;
  registeredCapabilityIds: string[];
  publicKeyPem: string;
  keyAlgorithm: 'Ed25519';
  issuedAt: string;
  sdim?: SdimManifestExtension;
}

export interface SignedUdcaNodeManifest {
  payload: UdcaNodeManifestPayload;
  signatureBase64: string;
  payloadSha256: string;
}

export type NodeHealthState = 'healthy' | 'degraded' | 'overloaded' | 'isolated';

export interface NodeCapabilityStateSummary {
  capabilityId: string;
  systemId: string;
  category: string;
  verificationStatus: 'DECLARED' | 'AVAILABLE' | 'VERIFIED' | 'UNAVAILABLE';
}

export interface NodeLeaseSummary {
  leaseId: string;
  resourceKey: string;
  ownerSystemId: string;
  holderSystemId: string;
  holderNodeId: string;
  mode: ResourceLeaseMode;
  priority: number;
  acquiredAt: string;
  expiresAt: string;
}

export interface UdcaNodeStatePayload {
  udcaVersion: string;
  nodeId: string;
  displayName: string;
  sequenceNumber: number;
  capturedAt: string;
  operatingMode: 'central' | 'hybrid' | 'local_fallback';
  health: NodeHealthState;
  workload: {
    cpuLoad1m: number;
    cpuCount: number;
    freeMemoryMb: number;
    totalMemoryMb: number;
    memoryUtilizationPct: number;
    uptimeSeconds: number;
  };
  capabilities: NodeCapabilityStateSummary[];
  activeLeases: NodeLeaseSummary[];
  contendedResources: string[];
  verifiedPeerIds: string[];
  publicKeyPem: string;
  sdimKeyVersion?: number;
  sdimRevocationEpoch?: number;
}

export interface SignedNodeStateSnapshot {
  payload: UdcaNodeStatePayload;
  signatureBase64: string;
  payloadSha256: string;
}

export interface VerifiedPeerNode {
  nodeId: string;
  endpointUrl?: string;
  manifest: SignedUdcaNodeManifest;
  signatureVerified: boolean;
  negotiatedProtocolVersion: string | null;
  compatibleTransports: TransportProtocol[];
  rttMs: number | null;
  discoveryMethod: 'http_manifest_probe' | 'direct_signed_manifest' | 'udp_lan_beacon';
  lastVerifiedAt: string;
  lastHeartbeatAt?: string;
  consecutiveFailures?: number;
  lastError?: string;
  lastStateSnapshot?: SignedNodeStateSnapshot;
  keyVersion?: number;
  previousPublicKeyPem?: string;
  assuranceTier?: SdimAssuranceTier;
  hardwareBacked?: boolean;
  revoked?: boolean;
  revokedAt?: string;
  revokedReason?: string;
  locators?: SdimLocator[];
  lastChallengeVerifiedAt?: string;
  status: 'verified_online' | 'degraded' | 'signature_invalid' | 'version_incompatible' | 'unreachable' | 'revoked';
}

export interface CapabilityNegotiationRequest {
  initiatorSystemId: string;
  targetSystemId: string;
  requiredCapabilities: string[];
  optionalCapabilities?: string[];
  preferredTransports?: TransportProtocol[];
  preferredEncodings?: PresentationEncoding[];
  supportedContractVersions?: string[];
  requireVerifiedCapabilities?: boolean;
}

export interface GracefulDegradationEntry {
  capabilityId: string;
  reason: 'not_advertised' | 'capability_unavailable' | 'permission_not_granted';
  fallbackAction: string;
}

export interface NegotiatedCapabilityDetail {
  capabilityId: string;
  verificationStatus: string;
  executionValidated: boolean;
  authorized: boolean;
}

export interface CapabilityNegotiationResult {
  negotiationId: string;
  createdAt: string;
  initiatorSystemId: string;
  targetSystemId: string;
  status: 'negotiated_verified' | 'negotiated_provisional' | 'negotiated_degraded' | 'incompatible';
  negotiatedContractVersion: string | null;
  versionCompatible: boolean;
  selectedTransport: TransportProtocol | null;
  selectedEncoding: PresentationEncoding | null;
  trustStatus: {
    initiatorTrust: string;
    targetTrust: string;
    trustedForCoordination: boolean;
  };
  matchedRequired: NegotiatedCapabilityDetail[];
  missingRequired: string[];
  unverifiedRequired: string[];
  matchedOptional: NegotiatedCapabilityDetail[];
  degradedOptional: GracefulDegradationEntry[];
  summary: string;
}

export type ResourceLeaseMode = 'exclusive' | 'shared';

export type ResourceAccessPolicy = 'shared' | 'serialized' | 'exclusive_reject';

export interface ResourcePolicyDefinition {
  resourceKey: string;
  accessPolicy: ResourceAccessPolicy;
  maxSharedHolders: number;
  defaultTtlSeconds: number;
  waitTimeoutSeconds: number;
  allowPreemption: boolean;
  description: string;
  updatedAt: string;
}

export interface ResourceWaitQueueEntry {
  queueId: string;
  resourceKey: string;
  ownerSystemId: string;
  requesterSystemId: string;
  holderNodeId?: string;
  mode: ResourceLeaseMode;
  priority: number;
  ttlSeconds: number;
  purpose: string;
  enqueuedAt: string;
  waitExpiresAt: string;
  status: 'waiting' | 'promoted' | 'timed_out' | 'cancelled';
  promotedLeaseId?: string;
}

export interface ResourceLeaseRequest {
  resourceKey: string;
  ownerSystemId: string;
  requesterSystemId: string;
  holderNodeId?: string;
  mode: ResourceLeaseMode;
  priority?: number;
  ttlSeconds?: number;
  purpose: string;
  allowPreemption?: boolean;
  queueIfBusy?: boolean;
  waitTimeoutSeconds?: number;
}

export interface ResourceLeaseRecord {
  leaseId: string;
  resourceKey: string;
  ownerSystemId: string;
  holderSystemId: string;
  holderNodeId?: string;
  mode: ResourceLeaseMode;
  priority: number;
  purpose: string;
  acquiredAt: string;
  expiresAt: string;
  status: 'active' | 'released' | 'preempted' | 'expired';
  releasedAt?: string;
  preemptedByLeaseId?: string;
  reclaimedReason?: string;
}

export interface ResourceArbitrationDecision {
  granted: boolean;
  outcome?: 'granted' | 'queued' | 'rejected';
  effectivePolicy?: ResourceAccessPolicy;
  lease?: ResourceLeaseRecord;
  queueEntry?: ResourceWaitQueueEntry;
  queuePosition?: number;
  conflictLeaseIds: string[];
  preemptedLeaseIds: string[];
  reason: string;
}

export interface RegisteredResourceRecord {
  resourceKey: string;
  ownerNodeId: string;
  ownerSystemId: string;
  resourceClass: HardwareInterfaceClass | 'compute' | 'storage' | 'network' | 'capability' | 'custom';
  displayName: string;
  accessPolicy: ResourceAccessPolicy;
  capacity: number;
  discoveredBy: 'local_host_discovery' | 'peer_snapshot' | 'explicit_registration' | 'connector_binding';
  available: boolean;
  metadata?: Record<string, unknown>;
  registeredAt: string;
  updatedAt: string;
}

export interface ResourceReservationRecord {
  reservationId: string;
  resourceKey: string;
  ownerSystemId: string;
  requesterSystemId: string;
  holderNodeId?: string;
  mode: ResourceLeaseMode;
  priority: number;
  purpose: string;
  startsAt: string;
  endsAt: string;
  status: 'scheduled' | 'active' | 'completed' | 'cancelled' | 'expired';
  activatedLeaseId?: string;
  createdAt: string;
}

export interface ResourceHandoffRecord {
  handoffId: string;
  resourceKey: string;
  sourceLeaseId: string;
  fromSystemId: string;
  fromNodeId?: string;
  toSystemId: string;
  toNodeId?: string;
  reason: string;
  status: 'pending_drain' | 'completed' | 'cancelled' | 'failed';
  initiatedAt: string;
  completedAt?: string;
  newLeaseId?: string;
}

export interface FederationOwnershipRecord {
  resourceKey: string;
  winningLeaseId: string;
  winningNodeId: string;
  priority: number;
  acquiredAt: string;
  expiresAt: string;
  fencedLocalLeaseId?: string;
  fenceCleared?: boolean;
  recordedAt: string;
}

export interface RemoteStepExecutionPayload {
  requestId: string;
  nonce: string;
  issuedAt: string;
  expiresAt: string;
  initiatorNodeId: string;
  targetNodeId: string;
  targetSystemId?: string;
  capabilityId: string;
  operationId: string;
  input: Record<string, unknown>;
  plane: 'control' | 'data';
  priority: number;
  correlationId: string;
  resourceKey?: string;
}

export interface SignedRemoteStepExecutionEnvelope {
  domain: 'sdim.fed.v1';
  nodeId: string;
  keyVersion: number;
  publicKeyPem: string;
  payload: RemoteStepExecutionPayload;
  payloadSha256: string;
  signatureBase64: string;
  hwBindingSignatureBase64?: string;
}

export interface RemoteStepExecutionResult {
  requestId: string;
  executedOnNodeId: string;
  targetSystemId: string;
  capabilityId: string;
  operationId: string;
  succeeded: boolean;
  durationMs: number;
  leaseId?: string;
  deliveryReceiptId?: string;
  output?: Record<string, unknown>;
  error?: { code: string; message: string };
}

export type CoordinationEventKind =
  | 'state_snapshot_ingested'
  | 'capability_change_detected'
  | 'lease_conflict_arbitrated'
  | 'stale_lease_reclaimed'
  | 'peer_health_degraded'
  | 'peer_unreachable_fault'
  | 'peer_recovered'
  | 'capability_failover_evaluated'
  | 'capability_failover_executed'
  | 'remote_step_dispatched'
  | 'remote_step_executed'
  | 'resource_handoff_completed'
  | 'lease_migrated'
  | 'hybrid_mutations_replayed'
  | 'federation_sync_dispatched'
  | 'workload_pressure_detected';

export interface AutonomousCoordinationEvent {
  eventId: string;
  timestamp: string;
  kind: CoordinationEventKind;
  severity: 'info' | 'warning' | 'action_taken' | 'critical';
  sourceNodeId: string;
  summary: string;
  affectedResources: string[];
  affectedCapabilities: string[];
  autonomousActionTaken: string;
  details: Record<string, unknown>;
}

export interface CapabilityFailoverPlan {
  capabilityId: string;
  unavailableNodeId: string;
  evaluatedAt: string;
  status: 'alternate_verified_found' | 'alternate_provisional_only' | 'no_alternate_peer_available';
  candidateNodeId: string | null;
  candidateSystemId: string | null;
  reason: string;
  saieCompositeScore?: number;
  sdimAssuranceTier?: SdimAssuranceTier;
  executed?: boolean;
  executedAt?: string;
  executionSucceeded?: boolean;
  executionDurationMs?: number;
  executionSummary?: string;
}

export type DiscoveryAdapterAvailability = 'active_live' | 'not_available';

export interface DiscoveryAdapterDescriptor {
  adapterId: string;
  medium: NetworkMedium;
  label: string;
  availability: DiscoveryAdapterAvailability;
  reason: string;
}

export interface NativeAgentSpecification {
  agentProfileId: string;
  domain: DeviceDomain;
  targetPlatforms: RuntimeOsClass[];
  targetArchitectures: CpuArchitecture[];
  runtimeStatusInThisHost: 'active_host_runtime' | 'specification_only_no_device_attached';
  identityRequirement: string;
  mandatoryTransports: string[];
  optionalHardwareInterfaces: HardwareInterfaceClass[];
  degradationPolicy: string;
  securityBoundary: string;
}

export interface ConformanceCheckResult {
  checkId: string;
  category:
    | 'identity'
    | 'contract'
    | 'versioning'
    | 'transport'
    | 'negotiation'
    | 'arbitration'
    | 'security'
    | 'federation';
  title: string;
  status: 'pass' | 'fail' | 'not_available';
  durationMs: number;
  evidence: string;
}

export interface ConformanceReport {
  runId: string;
  executedAt: string;
  udcaVersion: string;
  nodeId: string;
  scope?: 'single_node' | 'federation_wide';
  evaluatedPeerCount?: number;
  summary: {
    total: number;
    passed: number;
    failed: number;
    notAvailable: number;
  };
  checks: ConformanceCheckResult[];
}

