import { PresentationEncoding, TransportProtocol } from '../messaging/types.js';

export const UDCA_SPEC_VERSION = '1.0.0';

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
}

export interface SignedUdcaNodeManifest {
  payload: UdcaNodeManifestPayload;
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
  status: 'verified_online' | 'signature_invalid' | 'version_incompatible' | 'unreachable';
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

export interface ResourceLeaseRequest {
  resourceKey: string;
  ownerSystemId: string;
  requesterSystemId: string;
  mode: ResourceLeaseMode;
  priority?: number;
  ttlSeconds?: number;
  purpose: string;
  allowPreemption?: boolean;
}

export interface ResourceLeaseRecord {
  leaseId: string;
  resourceKey: string;
  ownerSystemId: string;
  holderSystemId: string;
  mode: ResourceLeaseMode;
  priority: number;
  purpose: string;
  acquiredAt: string;
  expiresAt: string;
  status: 'active' | 'released' | 'preempted' | 'expired';
  releasedAt?: string;
  preemptedByLeaseId?: string;
}

export interface ResourceArbitrationDecision {
  granted: boolean;
  lease?: ResourceLeaseRecord;
  conflictLeaseIds: string[];
  preemptedLeaseIds: string[];
  reason: string;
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
    | 'security';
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
  summary: {
    total: number;
    passed: number;
    failed: number;
    notAvailable: number;
  };
  checks: ConformanceCheckResult[];
}
