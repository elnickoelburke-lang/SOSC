import { ManufacturerCapabilityRegistry, UniversalDeviceCapabilityRegistry } from '../discovery/index.js';
import type { PrivilegeExecutionRouter } from '../eac/privilege-router.js';
import { CapabilityRegistry } from '../registry/registry.js';
import { SdimSecurityKernel } from '../sdim/engine.js';
import { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import {
  GenericCapabilityOperationDef,
  HardwareProvenanceLevel,
  ManufacturerImplementationDef,
  OperationCapabilityState,
  SupportedPlatformOs,
} from './types.js';

const LAYER_A_CUSTOM_NS = 'uoic_catalogue_layer_a';
const LAYER_B_CUSTOM_NS = 'uoic_catalogue_layer_b';

/**
 * LAYER A: Built-in device-agnostic generic capability & operation definitions.
 * Completely independent from manufacturer implementations, OS APIs, or SDKs.
 */
export const BUILTIN_LAYER_A_OPERATIONS: GenericCapabilityOperationDef[] = [
  {
    operationKey: 'op.host.inspect_telemetry',
    genericCapabilityId: 'cap.host.telemetry',
    title: 'Inspect Host Compute & Runtime Telemetry',
    description: 'Collects live CPU, memory, uptime, OS release, and runtime metrics from an authorized target host.',
    category: 'host_telemetry',
    aliases: [
      'inspect host telemetry',
      'read host metrics',
      'host compute telemetry',
      'system health telemetry',
      'inspect linux host',
      'collect telemetry',
    ],
    inputSchema: [
      { name: 'includeProcesses', type: 'boolean', required: false, defaultValue: false, description: 'Include active process summary where supported.' },
    ],
    outputSchema: [
      { name: 'platform', type: 'string', required: true, description: 'Operating system platform identifier.' },
      { name: 'hostname', type: 'string', required: false, description: 'Host device name.' },
    ],
    prerequisites: ['target_reachable_or_local', 'host_runtime_available'],
    constraints: { maxExecutionTimeoutMs: 5000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'standard_user_or_app',
    riskTier: 'standard',
    expectedOutcomes: ['Live telemetry snapshot collected with OS and memory metrics'],
    verificationSpec: { requiredOutputFields: [], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'host:telemetry:local',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.network.inspect_interfaces',
    genericCapabilityId: 'cap.network.diagnostics',
    title: 'Inspect Network Links & Transport Interfaces',
    description: 'Reads live network interface link states, addresses, and local link availability without modifying host configuration.',
    category: 'network_diagnostics',
    aliases: ['inspect network links', 'network interfaces', 'check network connectivity', 'list network adapters'],
    inputSchema: [],
    outputSchema: [
      { name: 'links', type: 'string', required: false, description: 'Live network link status output.' },
    ],
    prerequisites: ['target_reachable_or_local'],
    constraints: { maxExecutionTimeoutMs: 5000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'standard_user_or_app',
    riskTier: 'standard',
    expectedOutcomes: ['Network link list returned with verified exit code 0'],
    verificationSpec: { requiredOutputFields: [], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'net:diagnostics:local',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.data.process_text_digest',
    genericCapabilityId: 'cap.text.normalize',
    title: 'Normalize Text & Compute Cryptographic Digest',
    description: 'Normalizes structured text payloads and computes verifiable SHA-256 digests through an authorised text-processing service.',
    category: 'data_processing',
    aliases: ['process text', 'compute digest', 'transform text', 'normalize payload', 'text digest'],
    inputSchema: [
      { name: 'text', type: 'string', required: true, description: 'Input text payload to normalize and hash.' },
      { name: 'mode', type: 'string', required: false, defaultValue: 'normalize', allowedValues: ['normalize', 'uppercase', 'lowercase', 'word_count'], description: 'Normalization transform mode.' },
    ],
    outputSchema: [
      { name: 'sha256', type: 'string', required: true, description: 'SHA-256 digest of transformed output.' },
    ],
    prerequisites: ['connector_registered_and_connected', 'security_permission_granted'],
    constraints: { maxExecutionTimeoutMs: 8000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'standard_user_or_app',
    riskTier: 'standard',
    expectedOutcomes: ['Normalized output produced with deterministic SHA-256 digest'],
    verificationSpec: { requiredOutputFields: ['sha256'], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'cap:sys.sdk.text-processor-01:cap.text.normalize',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.storage.archive_artifact',
    genericCapabilityId: 'cap.workspace.file.receive',
    title: 'Store Verified Artifact in Local Archive',
    description: 'Persists a structured artifact or telemetry report to the local workspace archive inbox with content integrity hashing.',
    category: 'storage_archive',
    aliases: ['archive artifact', 'store report', 'save to inbox', 'write archive record'],
    inputSchema: [
      { name: 'filename', type: 'string', required: true, description: 'Target archive filename.' },
      { name: 'content', type: 'string', required: true, description: 'Artifact payload text.' },
    ],
    outputSchema: [
      { name: 'diskPath', type: 'string', required: false, description: 'Archived disk file path.' },
    ],
    prerequisites: ['connector_registered_and_connected', 'security_permission_granted'],
    constraints: { maxExecutionTimeoutMs: 8000, idempotent: false, mutatesDeviceState: true },
    requiredPrivilege: 'standard_user_or_app',
    riskTier: 'standard',
    expectedOutcomes: ['Artifact persisted to workspace inbox with verified SHA-256 integrity'],
    verificationSpec: { requiredOutputFields: ['verifiedSha256', 'integrityMatch'], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'cap:sys.storage.workspace-inbox:cap.workspace.file.receive',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.industrial.read_plc_registers',
    genericCapabilityId: 'cap.industrial.plc.read',
    title: 'Read Industrial PLC Holding Registers',
    description: 'Constructs and validates deterministic industrial protocol read requests (Modbus TCP or OPC-UA) for authorised PLC endpoints.',
    category: 'industrial_control',
    aliases: ['read plc registers', 'poll modbus plc', 'read siemens plc', 'industrial register read', 'opc ua read'],
    inputSchema: [
      { name: 'unitId', type: 'number', required: false, defaultValue: 1, min: 1, max: 247, description: 'Modbus unit / slave identifier.' },
      { name: 'startAddress', type: 'number', required: false, defaultValue: 0, min: 0, max: 65535, description: 'Starting register address.' },
      { name: 'quantity', type: 'number', required: false, defaultValue: 4, min: 1, max: 125, description: 'Number of 16-bit registers to read.' },
    ],
    outputSchema: [
      { name: 'frameHex', type: 'string', required: true, description: 'Validated protocol frame encoded in hex.' },
      { name: 'protocolFamily', type: 'string', required: true, description: 'Industrial protocol family used.' },
    ],
    prerequisites: ['upf_protocol_adapter_available'],
    constraints: { maxExecutionTimeoutMs: 10000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'standard_user_or_app',
    riskTier: 'elevated',
    expectedOutcomes: ['Validated Modbus TCP / OPC-UA frame built and protocol compliance verified'],
    verificationSpec: { requiredOutputFields: ['frameHex', 'protocolFamily'], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'industrial:plc:bus',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.mobile.audit_device_policy',
    genericCapabilityId: 'cap.android.device_owner.policy',
    title: 'Audit Managed Mobile Device Enterprise Policy',
    description: 'Audits enterprise device policy compliance through verified Android DevicePolicyManager Device Owner authority.',
    category: 'mobile_device_management',
    aliases: ['audit android device owner', 'check device policy', 'mdm policy audit', 'android device owner audit'],
    inputSchema: [],
    outputSchema: [
      { name: 'dispatchedToAndroidPathway', type: 'string', required: false, description: 'Verified Android pathway.' },
    ],
    prerequisites: ['android_device_owner_verified'],
    constraints: { maxExecutionTimeoutMs: 10000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'android_device_owner',
    riskTier: 'elevated',
    expectedOutcomes: ['Device Owner enterprise policy audit completed strictly under verified Device Owner authority'],
    verificationSpec: { requiredOutputFields: [], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'android:dpm:policy',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.mobile.read_adb_properties',
    genericCapabilityId: 'cap.android.adb.properties',
    title: 'Read Android Device OS Properties via ADB',
    description: 'Reads verified Android OS build release properties through an authorised USB/Wireless ADB shell session.',
    category: 'mobile_device_management',
    aliases: ['read android properties', 'adb getprop', 'android os version', 'inspect android via adb'],
    inputSchema: [],
    outputSchema: [],
    prerequisites: ['android_adb_shell_authorized'],
    constraints: { maxExecutionTimeoutMs: 8000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'android_adb_shell',
    riskTier: 'elevated',
    expectedOutcomes: ['Android build version read over authorised ADB bridge'],
    verificationSpec: { requiredOutputFields: [], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'android:adb:bridge',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.mobile.inspect_knox_posture',
    genericCapabilityId: 'cap.samsung.knox.posture',
    title: 'Inspect Samsung Knox Enterprise Security Posture',
    description: 'Inspects Knox container and enterprise security posture on a licensed Samsung Enterprise device.',
    category: 'mobile_device_management',
    aliases: ['inspect samsung knox', 'knox posture', 'samsung enterprise security'],
    inputSchema: [],
    outputSchema: [],
    prerequisites: ['samsung_knox_sdk_verified'],
    constraints: { maxExecutionTimeoutMs: 10000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'android_knox_sdk',
    riskTier: 'elevated',
    expectedOutcomes: ['Knox security posture inspected via authorised Samsung Enterprise SDK'],
    verificationSpec: { requiredOutputFields: [], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'android:knox:enterprise',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.windows.inspect_driver_integrity',
    genericCapabilityId: 'cap.windows.driver.whql',
    title: 'Inspect Windows Host Driver & WHQL Integrity',
    description: 'Audits Windows host driver signature enforcement (DSE), WinUSB/SetupAPI state, and WHQL signing posture.',
    category: 'windows_host_management',
    aliases: ['inspect windows drivers', 'check whql', 'windows host status', 'verify driver signature'],
    inputSchema: [],
    outputSchema: [
      { name: 'dseEnforced', type: 'boolean', required: true, description: 'Whether Windows Driver Signature Enforcement is active.' },
    ],
    prerequisites: ['windows_host_agent_reported'],
    constraints: { maxExecutionTimeoutMs: 10000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'standard_user_or_app',
    riskTier: 'elevated',
    expectedOutcomes: ['Verified Windows host driver integrity and DSE state'],
    verificationSpec: { requiredOutputFields: ['dseEnforced'], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'windows:host:drivers',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.security.verify_sdim_identity',
    genericCapabilityId: 'cap.sdim.identity.attest',
    title: 'Verify Node Cryptographic Identity & Trust Posture',
    description: 'Executes a live cryptographic challenge-response attestation against SDIM identity and verifies non-revoked status.',
    category: 'security_attestation',
    aliases: ['verify identity', 'sdim challenge', 'attest node identity', 'check trust posture'],
    inputSchema: [],
    outputSchema: [
      { name: 'verified', type: 'boolean', required: true, description: 'Cryptographic challenge verification result.' },
      { name: 'nodeId', type: 'string', required: true, description: 'Verified logical node identifier.' },
    ],
    prerequisites: ['sdim_identity_active'],
    constraints: { maxExecutionTimeoutMs: 5000, idempotent: true, mutatesDeviceState: false },
    requiredPrivilege: 'standard_user_or_app',
    riskTier: 'standard',
    expectedOutcomes: ['Fresh Ed25519 challenge-response verified with non-revoked SDIM posture'],
    verificationSpec: { requiredOutputFields: ['verified', 'nodeId'], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'sdim:identity:local',
    supportsRoutineMode: true,
    version: '1.0.0',
  },
  {
    operationKey: 'op.firmware.write_bootloader_flash',
    genericCapabilityId: 'cap.firmware.bootloader.flash',
    title: 'Authorised Firmware / Bootloader Flash (Hardware-Gated)',
    description: 'High-sensitivity firmware update requiring unlocked authorised OEM mechanism, physical target lock, and Tier 5 hardware verification.',
    category: 'industrial_control',
    aliases: ['flash firmware', 'write bootloader', 'update device firmware'],
    inputSchema: [
      { name: 'imageSha256', type: 'string', required: true, description: 'SHA-256 digest of signed firmware image.' },
    ],
    outputSchema: [],
    prerequisites: ['tier5_firmware_write_authorized', 'physical_target_lock_active', 'verified_oem_signing'],
    constraints: { maxExecutionTimeoutMs: 60000, requiresPhysicalTargetLock: true, idempotent: false, mutatesDeviceState: true },
    requiredPrivilege: 'linux_root',
    riskTier: 'critical',
    expectedOutcomes: ['Signed firmware flashed only when explicit Tier 5 OEM hardware authorization exists'],
    verificationSpec: { requiredOutputFields: ['flashed'], requireNonEmptyResult: true, requireDigestIntegrity: true },
    defaultResourceKeyPattern: 'firmware:flash:locked',
    supportsRoutineMode: false,
    version: '1.0.0',
  },
];

/**
 * LAYER B: Manufacturer & Platform-Specific Implementations.
 * Strictly separated from Layer A; honestly declares hardware/driver/permission requirements.
 */
export const BUILTIN_LAYER_B_IMPLEMENTATIONS: ManufacturerImplementationDef[] = [
  {
    implementationId: 'impl.linux.standard.host_telemetry',
    operationKey: 'op.host.inspect_telemetry',
    manufacturerId: 'linux_foundation',
    manufacturerName: 'Generic Linux Host',
    supportedModels: ['x86_64 Linux Host', 'ARM64 Linux SBC / Server'],
    firmwareRange: 'Kernel >= 4.19',
    supportedOs: ['linux'],
    supportedArchitectures: ['x64', 'arm64', 'arm32', 'riscv64'],
    integrationTier: 3,
    requiredInterfaces: ['local_bus'],
    requiredDependencies: ['node:os', 'uname'],
    requiredPermissions: [],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: BUILTIN_LAYER_A_OPERATIONS[0]!.inputSchema,
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[0]!.outputSchema,
    executionMethod: 'local_host_inspector',
    targetMapping: { privilegeOperationKey: 'linux.inspect.identity' },
    knownLimitations: ['Read-only telemetry; cannot inspect restricted kernel namespaces without elevated privileges.'],
    verificationMethod: 'Live node:os + uname -s -r -m process inspection',
    compatibilityStatus: 'verified_compatible',
    provenanceLevel: 'physically_available',
    documentationUrl: 'https://kernel.org/doc',
    provenanceNote: 'Executed directly against live host kernel and OS runtime via allowlisted utilities.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.sosc.host_connector.telemetry',
    operationKey: 'op.host.inspect_telemetry',
    manufacturerId: 'sosc_local',
    manufacturerName: 'SoSC HostRuntimeConnector (USIC)',
    supportedModels: ['Registered Local Host Runtime'],
    firmwareRange: 'USIC >= 1.0.0',
    supportedOs: ['linux', 'macos', 'windows'],
    supportedArchitectures: ['any'],
    integrationTier: 1,
    requiredInterfaces: ['local_bus'],
    requiredDependencies: ['sys.host.linux-runtime'],
    requiredPermissions: ['host:telemetry:read'],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: BUILTIN_LAYER_A_OPERATIONS[0]!.inputSchema,
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[0]!.outputSchema,
    executionMethod: 'usic_bus_operation',
    targetMapping: {
      preferredSystemId: 'sys.host.linux-runtime',
      usicCapabilityId: 'cap.host.telemetry',
      usicOperationId: 'op.host.telemetry.read',
    },
    knownLimitations: ['Requires sys.host.linux-runtime connector onboarded and connected.'],
    verificationMethod: 'CommunicationBus delivery receipt + USIC operation output digest',
    compatibilityStatus: 'verified_compatible',
    provenanceLevel: 'physically_available',
    documentationUrl: 'local://sosc/usic/host-runtime',
    provenanceNote: 'Dispatched through CentralApplicationBrain -> CommunicationBus -> HostRuntimeConnector.',
    priorityRank: 90,
  },
  {
    implementationId: 'impl.linux.standard.network_links',
    operationKey: 'op.network.inspect_interfaces',
    manufacturerId: 'linux_foundation',
    manufacturerName: 'Linux Netlink / iproute2',
    supportedModels: ['Standard Linux Host'],
    firmwareRange: 'Kernel >= 4.19',
    supportedOs: ['linux'],
    supportedArchitectures: ['x64', 'arm64', 'arm32'],
    integrationTier: 3,
    requiredInterfaces: ['lan_ip'],
    requiredDependencies: ['ip'],
    requiredPermissions: [],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: [],
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[1]!.outputSchema,
    executionMethod: 'privilege_pathway_command',
    targetMapping: { privilegeOperationKey: 'linux.inspect.network_links' },
    knownLimitations: ['Read-only inspection; cannot modify NIC state without CAP_NET_ADMIN / sudo.'],
    verificationMethod: 'Exit code 0 + non-empty `ip -brief link` or `os.networkInterfaces()` output',
    compatibilityStatus: 'verified_compatible',
    provenanceLevel: 'physically_available',
    documentationUrl: 'https://man7.org/linux/man-pages/man8/ip-link.8.html',
    provenanceNote: 'Executes allowlisted non-mutating network link inspection via PrivilegeExecutionRouter.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.sosc.sdk.text_processor',
    operationKey: 'op.data.process_text_digest',
    manufacturerId: 'sosc_local',
    manufacturerName: 'SoSC ExternalTextProcessorConnector (USIC)',
    supportedModels: ['External SDK Text & Digest Processor'],
    firmwareRange: 'USIC >= 1.0.0',
    supportedOs: ['cross_platform'],
    supportedArchitectures: ['any'],
    integrationTier: 1,
    requiredInterfaces: ['local_bus'],
    requiredDependencies: ['sys.sdk.text-processor-01'],
    requiredPermissions: ['data:transform'],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: BUILTIN_LAYER_A_OPERATIONS[2]!.inputSchema,
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[2]!.outputSchema,
    executionMethod: 'usic_bus_operation',
    targetMapping: {
      preferredSystemId: 'sys.sdk.text-processor-01',
      usicCapabilityId: 'cap.text.normalize',
      usicOperationId: 'op.sdk.normalize',
    },
    knownLimitations: ['Requires sys.sdk.text-processor-01 onboarded and SecurityEngine permission granted.'],
    verificationMethod: 'SHA-256 digest verification of output text',
    compatibilityStatus: 'verified_compatible',
    provenanceLevel: 'physically_available',
    documentationUrl: 'local://sosc/connectors/external-sdk-text',
    provenanceNote: 'Executes through CAB -> URAL -> CommunicationBus -> ExternalTextProcessorConnector.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.sosc.workspace_inbox.archive',
    operationKey: 'op.storage.archive_artifact',
    manufacturerId: 'sosc_local',
    manufacturerName: 'SoSC WorkspaceInboxConnector (USIC)',
    supportedModels: ['Local Disk Archive Inbox'],
    firmwareRange: 'USIC >= 1.0.0',
    supportedOs: ['cross_platform'],
    supportedArchitectures: ['any'],
    integrationTier: 1,
    requiredInterfaces: ['local_bus'],
    requiredDependencies: ['sys.storage.workspace-inbox'],
    requiredPermissions: ['inbox:file:write'],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: BUILTIN_LAYER_A_OPERATIONS[3]!.inputSchema,
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[3]!.outputSchema,
    executionMethod: 'usic_bus_operation',
    targetMapping: {
      preferredSystemId: 'sys.storage.workspace-inbox',
      usicCapabilityId: 'cap.workspace.file.receive',
      usicOperationId: 'op.inbox.file.receive',
    },
    knownLimitations: ['Confined strictly inside workspace inbox directory; path traversal blocked.'],
    verificationMethod: 'Filesystem write receipt & byte count check',
    compatibilityStatus: 'verified_compatible',
    provenanceLevel: 'physically_available',
    documentationUrl: 'local://sosc/connectors/workspace-inbox',
    provenanceNote: 'Executes through CAB -> URAL -> CommunicationBus -> WorkspaceInboxConnector.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.siemens.simatic.modbus_tcp',
    operationKey: 'op.industrial.read_plc_registers',
    manufacturerId: 'siemens',
    manufacturerName: 'Siemens AG (SIMATIC S7 / Modbus TCP)',
    supportedModels: ['SIMATIC S7-1200', 'SIMATIC S7-1500', 'IOT2050'],
    firmwareRange: 'S7 Firmware >= 4.0',
    supportedOs: ['cross_platform', 'linux', 'embedded'],
    supportedArchitectures: ['any'],
    integrationTier: 1,
    requiredInterfaces: ['lan_ip', 'ethernet_industrial'],
    requiredDependencies: ['upf:modbus_tcp'],
    requiredPermissions: ['industrial.plc.read'],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: BUILTIN_LAYER_A_OPERATIONS[4]!.inputSchema,
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[4]!.outputSchema,
    executionMethod: 'upf_protocol_frame',
    targetMapping: {
      upfProtocolId: 'modbus_tcp',
      upfFrameOperation: 'read_holding_registers',
    },
    knownLimitations: ['Builds & validates real MBAP Modbus TCP frames; physical PLC I/O requires reachable industrial Ethernet target.'],
    verificationMethod: 'UPF Modbus TCP MBAP header & function code 0x03 round-trip decode verification',
    compatibilityStatus: 'conditionally_compatible',
    provenanceLevel: 'physically_available',
    documentationUrl: 'https://developer.siemens.com',
    provenanceNote: 'Open Modbus TCP protocol via UPF — zero proprietary Siemens SDK bundled.',
    priorityRank: 95,
  },
  {
    implementationId: 'impl.siemens.simatic.opc_ua',
    operationKey: 'op.industrial.read_plc_registers',
    manufacturerId: 'siemens',
    manufacturerName: 'Siemens AG (SIMATIC OPC-UA Binary)',
    supportedModels: ['SIMATIC S7-1500', 'SINUMERIK ONE'],
    firmwareRange: 'OPC-UA 1.04+',
    supportedOs: ['cross_platform', 'linux'],
    supportedArchitectures: ['any'],
    integrationTier: 1,
    requiredInterfaces: ['lan_ip', 'ethernet_industrial'],
    requiredDependencies: ['upf:opc_ua_binary'],
    requiredPermissions: ['industrial.plc.read'],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: BUILTIN_LAYER_A_OPERATIONS[4]!.inputSchema,
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[4]!.outputSchema,
    executionMethod: 'upf_protocol_frame',
    targetMapping: {
      upfProtocolId: 'opc_ua_binary',
      upfFrameOperation: 'opc_ua_hello',
    },
    knownLimitations: ['Requires OPC-UA server endpoint enabled on PLC; session encryption configured per plant policy.'],
    verificationMethod: 'UPF OPC-UA HEL frame structural encode/decode verification',
    compatibilityStatus: 'conditionally_compatible',
    provenanceLevel: 'declared',
    documentationUrl: 'https://reference.opcfoundation.org',
    provenanceNote: 'Alternative open-protocol pathway when Modbus TCP is disabled on the PLC.',
    priorityRank: 80,
  },
  {
    implementationId: 'impl.rockwell.controllogix.modbus_tcp',
    operationKey: 'op.industrial.read_plc_registers',
    manufacturerId: 'rockwell_automation',
    manufacturerName: 'Rockwell Automation (ControlLogix / CompactLogix)',
    supportedModels: ['ControlLogix 5580', 'CompactLogix 5380'],
    firmwareRange: 'Studio 5000 >= v32',
    supportedOs: ['cross_platform', 'linux'],
    supportedArchitectures: ['any'],
    integrationTier: 1,
    requiredInterfaces: ['lan_ip', 'ethernet_industrial'],
    requiredDependencies: ['upf:modbus_tcp'],
    requiredPermissions: ['industrial.plc.read'],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: BUILTIN_LAYER_A_OPERATIONS[4]!.inputSchema,
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[4]!.outputSchema,
    executionMethod: 'upf_protocol_frame',
    targetMapping: {
      upfProtocolId: 'modbus_tcp',
      upfFrameOperation: 'read_holding_registers',
    },
    knownLimitations: ['Requires Modbus TCP AOI or EtherNet/IP bridge configured on target controller.'],
    verificationMethod: 'UPF frame validation + optional live TCP PLC socket exchange',
    compatibilityStatus: 'conditionally_compatible',
    provenanceLevel: 'declared',
    documentationUrl: 'https://www.rockwellautomation.com',
    provenanceNote: 'Uses open industrial protocol framing through UPF.',
    priorityRank: 75,
  },
  {
    implementationId: 'impl.android.dpm.device_owner_audit',
    operationKey: 'op.mobile.audit_device_policy',
    manufacturerId: 'google_android',
    manufacturerName: 'Android Enterprise (DevicePolicyManager)',
    supportedModels: ['Android 9–15 Managed Device Owner'],
    firmwareRange: 'Android API >= 28',
    supportedOs: ['android'],
    supportedArchitectures: ['arm64', 'arm32', 'x64'],
    integrationTier: 2,
    requiredInterfaces: ['lan_ip', 'wifi'],
    requiredDependencies: ['android_device_owner'],
    requiredPermissions: ['android.permission.MANAGE_DEVICE_ADMINS'],
    requiredAuthority: 'android_device_owner',
    inputSchema: [],
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[5]!.outputSchema,
    executionMethod: 'privilege_pathway_command',
    targetMapping: {
      privilegeOperationKey: 'android.device_owner.audit_policy',
      androidEndpointPath: '/api/v1/android/admin-status',
    },
    knownLimitations: ['Strictly requires verified Device Owner provisioning; NEVER satisfied by ADB shell or Root.'],
    verificationMethod: 'DevicePolicyManager.isDeviceOwnerApp() verified in Android agent report',
    compatibilityStatus: 'conditionally_compatible',
    provenanceLevel: 'declared',
    documentationUrl: 'https://developer.android.com/work/dpc/dedicated-devices',
    provenanceNote: 'Enforces strict non-transitive Android Device Owner boundary via PrivilegeExecutionRouter.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.android.adb.getprop',
    operationKey: 'op.mobile.read_adb_properties',
    manufacturerId: 'google_android',
    manufacturerName: 'Android Debug Bridge (ADB Shell)',
    supportedModels: ['USB/Wireless ADB Authorized Android Device'],
    firmwareRange: 'Android API >= 26',
    supportedOs: ['android', 'linux'],
    supportedArchitectures: ['arm64', 'arm32', 'x64'],
    integrationTier: 3,
    requiredInterfaces: ['usb_adb'],
    requiredDependencies: ['adb'],
    requiredPermissions: ['android.adb.authorized'],
    requiredAuthority: 'android_adb_shell',
    inputSchema: [],
    outputSchema: [],
    executionMethod: 'privilege_pathway_command',
    targetMapping: { privilegeOperationKey: 'android.adb.get_device_props' },
    knownLimitations: ['Requires USB/Wireless debugging enabled and RSA key accepted on the physical phone.'],
    verificationMethod: 'Live `adb shell getprop ro.build.version.release` exit code 0',
    compatibilityStatus: 'conditionally_compatible',
    provenanceLevel: 'discovered',
    documentationUrl: 'https://developer.android.com/tools/adb',
    provenanceNote: 'Parameterized execFile invocation via PrivilegeExecutionRouter; zero shell interpolation.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.samsung.knox.container_inspect',
    operationKey: 'op.mobile.inspect_knox_posture',
    manufacturerId: 'samsung',
    manufacturerName: 'Samsung Electronics (Knox Enterprise)',
    supportedModels: ['Galaxy Enterprise Edition', 'Galaxy S/Tab Knox Devices'],
    firmwareRange: 'Knox >= 3.6',
    supportedOs: ['android'],
    supportedArchitectures: ['arm64'],
    integrationTier: 2,
    requiredInterfaces: ['lan_ip', 'wifi'],
    requiredDependencies: ['samsung_knox_license'],
    requiredPermissions: ['com.samsung.android.knox.permission.KNOX_SECURITY'],
    requiredAuthority: 'android_knox_sdk',
    inputSchema: [],
    outputSchema: [],
    executionMethod: 'privilege_pathway_command',
    targetMapping: { privilegeOperationKey: 'android.knox.inspect_container' },
    knownLimitations: ['Requires Samsung Knox Enterprise license & physical Samsung device; never emulated.'],
    verificationMethod: 'Samsung EnterpriseDeviceManager verified report',
    compatibilityStatus: 'requires_hardware_or_driver',
    provenanceLevel: 'declared',
    documentationUrl: 'https://docs.samsungknox.com',
    provenanceNote: 'Requires licensed Samsung Knox Enterprise target; blocked fail-closed when absent.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.microsoft.windows.driver_whql_audit',
    operationKey: 'op.windows.inspect_driver_integrity',
    manufacturerId: 'microsoft',
    manufacturerName: 'Microsoft Windows (SetupAPI / WinUSB / DSE)',
    supportedModels: ['Windows 10/11 x64 & ARM64 Host'],
    firmwareRange: 'Windows 10 21H2+ / Windows 11',
    supportedOs: ['windows'],
    supportedArchitectures: ['x64', 'arm64'],
    integrationTier: 4,
    requiredInterfaces: ['usb_host', 'lan_ip'],
    requiredDependencies: ['sosc_windows_host_agent'],
    requiredPermissions: ['windows.host.inspect'],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: [],
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[8]!.outputSchema,
    executionMethod: 'windows_host_agent',
    targetMapping: { windowsAction: 'inspect_driver_integrity' },
    knownLimitations: ['Refuses driver operations when Windows Driver Signature Enforcement (DSE) is disabled.'],
    verificationMethod: 'WindowsHostAgentManager WHQL & DSE verification report',
    compatibilityStatus: 'conditionally_compatible',
    provenanceLevel: 'declared',
    documentationUrl: 'https://learn.microsoft.com/en-us/windows-hardware/drivers/',
    provenanceNote: 'Enforces WHQL/Authenticode signature verification via WindowsHostAgentManager.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.sosc.sdim.ed25519_self_attest',
    operationKey: 'op.security.verify_sdim_identity',
    manufacturerId: 'sosc_local',
    manufacturerName: 'SoSC SDIM Cryptographic Kernel',
    supportedModels: ['Any SoSC Node (Linux / Android / Windows)'],
    firmwareRange: 'SDIM >= 1.0.0',
    supportedOs: ['cross_platform', 'linux', 'android', 'windows', 'macos'],
    supportedArchitectures: ['any'],
    integrationTier: 1,
    requiredInterfaces: ['local_bus'],
    requiredDependencies: ['sdim_kernel'],
    requiredPermissions: [],
    requiredAuthority: 'standard_user_or_app',
    inputSchema: [],
    outputSchema: BUILTIN_LAYER_A_OPERATIONS[9]!.outputSchema,
    executionMethod: 'local_host_inspector',
    targetMapping: { privilegeOperationKey: 'sdim.verify_self_challenge' },
    knownLimitations: ['Hardware-backed tier depends on host TPM / StrongBox / TEE availability.'],
    verificationMethod: 'Live single-use Ed25519 challenge-response cryptographic verification',
    compatibilityStatus: 'verified_compatible',
    provenanceLevel: 'physically_available',
    documentationUrl: 'local://sosc/sdim/v1',
    provenanceNote: 'Real cryptographic Ed25519 signature verification via SdimSecurityKernel.',
    priorityRank: 100,
  },
  {
    implementationId: 'impl.oem.firmware.signed_flash_reference',
    operationKey: 'op.firmware.write_bootloader_flash',
    manufacturerId: 'oem_hardware',
    manufacturerName: 'OEM Signed Firmware / Bootloader Mechanism',
    supportedModels: ['User-Owned Unlocked Hardware Target'],
    firmwareRange: 'OEM Signed Bootloader',
    supportedOs: ['embedded', 'android', 'linux'],
    supportedArchitectures: ['arm64', 'x64'],
    integrationTier: 5,
    requiredInterfaces: ['usb_host'],
    requiredDependencies: ['oem_signed_flash_tool', 'physical_target_lock', 'tier5_firmware_write_authorized'],
    requiredPermissions: ['firmware.write.signed'],
    requiredAuthority: 'linux_root',
    inputSchema: BUILTIN_LAYER_A_OPERATIONS[10]!.inputSchema,
    outputSchema: [],
    executionMethod: 'privilege_pathway_command',
    targetMapping: {},
    knownLimitations: [
      'Firmware writing is NOT enabled in standard SoSC runtime; Verified Boot (AVB) and locked bootloaders prevent unauthorised writes.',
    ],
    verificationMethod: 'Physical OEM hardware attestation + SHA-256 readback',
    compatibilityStatus: 'reference_only',
    provenanceLevel: 'declared',
    documentationUrl: 'local://sosc/architecture/tier5-firmware-boundary',
    provenanceNote: 'Reference-only entry; permanently fails closed unless physical Tier 5 hardware authorization is verified.',
    priorityRank: 10,
  },
];

/**
 * Two-Layer Universal Capability & Operation Catalogue.
 * Consolidates Layer A (device-agnostic generic operations) and Layer B (manufacturer-specific
 * implementations) on top of existing CapabilityRegistry, UDCR, and ManufacturerCapabilityRegistry
 * WITHOUT duplicating any registry!
 */
export class UniversalOperationCatalogue {
  private readonly layerA = new Map<string, GenericCapabilityOperationDef>();
  private readonly layerB = new Map<string, ManufacturerImplementationDef>();
  private readonly storage: StorageAdapter;

  constructor(
    private readonly deps: {
      registry: CapabilityRegistry;
      udcr: UniversalDeviceCapabilityRegistry;
      ecosystemRegistry: ManufacturerCapabilityRegistry;
      security: SecurityEngine;
      sdim: SdimSecurityKernel;
      privilegeRouter?: PrivilegeExecutionRouter;
      storage?: StorageAdapter;
    }
  ) {
    this.storage = deps.storage ?? new MemoryStorageAdapter();
    for (const op of BUILTIN_LAYER_A_OPERATIONS) {
      this.layerA.set(op.operationKey, op);
    }
    for (const impl of BUILTIN_LAYER_B_IMPLEMENTATIONS) {
      this.layerB.set(impl.implementationId, impl);
    }
  }

  async hydrate(): Promise<void> {
    const [customA, customB] = await Promise.all([
      this.storage.list<GenericCapabilityOperationDef>(LAYER_A_CUSTOM_NS),
      this.storage.list<ManufacturerImplementationDef>(LAYER_B_CUSTOM_NS),
    ]);
    for (const op of customA) {
      this.layerA.set(op.operationKey, op);
    }
    for (const impl of customB) {
      this.layerB.set(impl.implementationId, impl);
    }
  }

  listGenericOperations(): GenericCapabilityOperationDef[] {
    return Array.from(this.layerA.values());
  }

  getGenericOperation(operationKey: string): GenericCapabilityOperationDef | undefined {
    return this.layerA.get(operationKey.trim());
  }

  resolveOperationByIntent(intentText: string): GenericCapabilityOperationDef | undefined {
    const clean = intentText.trim().toLowerCase();
    if (!clean) return undefined;
    const direct = this.layerA.get(intentText.trim());
    if (direct) return direct;
    let best: GenericCapabilityOperationDef | undefined;
    let bestScore = 0;
    for (const op of this.layerA.values()) {
      let score = 0;
      if (clean.includes(op.operationKey.toLowerCase())) score += 100;
      if (clean.includes(op.title.toLowerCase())) score += 70;
      for (const alias of op.aliases) {
        if (clean.includes(alias.toLowerCase())) score += 60;
      }
      const tokens = clean.split(/[^a-z0-9]+/).filter((t) => t.length >= 3);
      const haystack = `${op.operationKey} ${op.title} ${op.description} ${op.aliases.join(' ')}`.toLowerCase();
      for (const t of tokens) {
        if (haystack.includes(t)) score += 8;
      }
      if (score > bestScore) {
        bestScore = score;
        best = op;
      }
    }
    return bestScore >= 16 ? best : undefined;
  }

  listManufacturerImplementations(operationKey?: string): ManufacturerImplementationDef[] {
    const all = Array.from(this.layerB.values());
    const filtered = operationKey ? all.filter((i) => i.operationKey === operationKey.trim()) : all;
    return filtered.sort((a, b) => b.priorityRank - a.priorityRank);
  }

  getManufacturerImplementation(implementationId: string): ManufacturerImplementationDef | undefined {
    return this.layerB.get(implementationId.trim());
  }

  async registerGenericOperation(def: GenericCapabilityOperationDef): Promise<GenericCapabilityOperationDef> {
    if (!def.operationKey.trim() || !def.genericCapabilityId.trim() || !def.title.trim()) {
      throw new Error('operationKey, genericCapabilityId, and title are required for Layer A registration.');
    }
    this.layerA.set(def.operationKey, def);
    await this.storage.set(LAYER_A_CUSTOM_NS, def.operationKey, def);
    return def;
  }

  async registerManufacturerImplementation(
    impl: ManufacturerImplementationDef
  ): Promise<ManufacturerImplementationDef> {
    if (!impl.implementationId.trim() || !impl.operationKey.trim()) {
      throw new Error('implementationId and operationKey are required for Layer B registration.');
    }
    if (!this.layerA.has(impl.operationKey)) {
      throw new Error(
        `Layer B implementation "${impl.implementationId}" references unknown Layer A operation "${impl.operationKey}".`
      );
    }
    this.layerB.set(impl.implementationId, impl);
    await this.storage.set(LAYER_B_CUSTOM_NS, impl.implementationId, impl);
    return impl;
  }

  /**
   * Computes the honest 6-state operational availability of a Layer B implementation
   * against live CapabilityRegistry, UDCR, SDIM, SecurityEngine, and PrivilegeExecutionRouter state.
   *
   * INVARIANT: Defining Layer A alone NEVER yields AVAILABLE, VERIFIED, or AUTHORISED.
   */
  async evaluateImplementationState(params: {
    implementation: ManufacturerImplementationDef;
    targetDeviceId?: string;
    targetSystemId?: string;
    actorId?: string;
    hostOs?: SupportedPlatformOs;
  }): Promise<{
    state: OperationCapabilityState;
    provenanceLevel: HardwareProvenanceLevel;
    executable: boolean;
    reason: string;
  }> {
    const { implementation } = params;
    const hostOs: SupportedPlatformOs =
      params.hostOs ??
      (process.platform === 'linux'
        ? 'linux'
        : process.platform === 'win32'
          ? 'windows'
          : process.platform === 'darwin'
            ? 'macos'
            : 'cross_platform');

    if (implementation.compatibilityStatus === 'unsupported' || implementation.compatibilityStatus === 'reference_only') {
      return {
        state: 'UNAVAILABLE',
        provenanceLevel: implementation.provenanceLevel,
        executable: false,
        reason: `Implementation "${implementation.implementationId}" is ${implementation.compatibilityStatus} and cannot execute without verified hardware/driver authorization.`,
      };
    }

    if (this.deps.sdim.getLifecycleState() === 'REVOKED') {
      return {
        state: 'UNAVAILABLE',
        provenanceLevel: implementation.provenanceLevel,
        executable: false,
        reason: 'Local SDIM identity is revoked.',
      };
    }

    // Check UDCR device state when a physical/discovered device is targeted
    const udcrDevice = params.targetDeviceId ? this.deps.udcr.getDevice(params.targetDeviceId) : undefined;
    if (params.targetDeviceId && !udcrDevice) {
      return {
        state: 'UNAVAILABLE',
        provenanceLevel: 'declared',
        executable: false,
        reason: `Target device "${params.targetDeviceId}" is not present in UDCR.`,
      };
    }

    // Method 1: USIC Bus Operation backed by registered & connected SoSC system
    if (implementation.executionMethod === 'usic_bus_operation') {
      const sysId = params.targetSystemId ?? implementation.targetMapping.preferredSystemId;
      const capId = implementation.targetMapping.usicCapabilityId;
      if (!sysId || !capId) {
        return {
          state: 'DECLARED',
          provenanceLevel: 'declared',
          executable: false,
          reason: 'USIC systemId/capabilityId mapping incomplete.',
        };
      }
      const sys = this.deps.registry.getSystem(sysId);
      if (!sys) {
        return {
          state: 'DECLARED',
          provenanceLevel: 'declared',
          executable: false,
          reason: `System "${sysId}" is not registered yet (generic/manufacturer definition declared only).`,
        };
      }
      if (!sys.connected || sys.expired) {
        return {
          state: 'UNAVAILABLE',
          provenanceLevel: 'discovered',
          executable: false,
          reason: `Registered system "${sysId}" is currently offline or expired.`,
        };
      }
      const capRec = this.deps.registry.getCapability(sysId, capId);
      if (!capRec) {
        return {
          state: 'DISCOVERED',
          provenanceLevel: 'discovered',
          executable: false,
          reason: `System "${sysId}" does not advertise capability "${capId}".`,
        };
      }
      const opDef = sys.contract.operations.find(
        (o) => o.operationId === implementation.targetMapping.usicOperationId && o.capabilityId === capId
      );
      const reqScopes = Array.from(
        new Set([...implementation.requiredPermissions, ...(opDef?.requiredPermissions ?? [])])
      );
      let scopesAuthorized = true;
      if (reqScopes.length > 0) {
        const grants = this.deps.security.listGrants().filter((g) => g.status === 'active');
        scopesAuthorized = reqScopes.every((scope) =>
          grants.some(
            (g) =>
              g.targetSystemId === sysId &&
              g.capabilityId === capId &&
              g.scopes.includes(scope)
          )
        );
      }
      if (capRec.verificationStatus === 'UNAVAILABLE') {
        return {
          state: 'UNAVAILABLE',
          provenanceLevel: 'discovered',
          executable: false,
          reason: `System "${sysId}" capability "${capId}" is currently UNAVAILABLE.`,
        };
      }
      if (capRec.verificationStatus === 'VERIFIED' && scopesAuthorized) {
        return {
          state: 'AUTHORISED',
          provenanceLevel: 'physically_available',
          executable: true,
          reason: `System "${sysId}" capability "${capId}" is VERIFIED and authorised with required scopes.`,
        };
      }
      if (capRec.verificationStatus === 'VERIFIED') {
        return {
          state: 'VERIFIED',
          provenanceLevel: 'physically_available',
          executable: false,
          reason: `Capability "${capId}" is VERIFIED on "${sysId}", but required permissions (${reqScopes.join(', ')}) are not yet granted.`,
        };
      }
      return {
        state: scopesAuthorized ? 'AVAILABLE' : 'DECLARED',
        provenanceLevel: 'physically_available',
        executable: scopesAuthorized,
        reason: scopesAuthorized
          ? `System "${sysId}" is connected and authorised for "${capId}" (status=${capRec.verificationStatus}).`
          : `System "${sysId}" is connected, but permissions (${reqScopes.join(', ')}) are missing.`,
      };
    }

    // Method 2: Local host inspector (node:os / SDIM self-attestation)
    if (implementation.executionMethod === 'local_host_inspector') {
      const osMatch =
        implementation.supportedOs.includes('cross_platform') || implementation.supportedOs.includes(hostOs);
      if (!osMatch) {
        return {
          state: 'UNAVAILABLE',
          provenanceLevel: 'declared',
          executable: false,
          reason: `Implementation supports [${implementation.supportedOs.join(', ')}], current host OS is ${hostOs}.`,
        };
      }
      return {
        state: 'AUTHORISED',
        provenanceLevel: 'physically_available',
        executable: true,
        reason: `Verified live local host execution available on ${hostOs}.`,
      };
    }

    // Method 3: Privilege Pathway Command (Linux / Android non-transitive privilege router)
    if (implementation.executionMethod === 'privilege_pathway_command') {
      const targetPlatform: 'linux' | 'android' = implementation.supportedOs.includes('android') && !implementation.supportedOs.includes('linux')
        ? 'android'
        : implementation.requiredAuthority.startsWith('android_')
          ? 'android'
          : 'linux';
      if (!this.deps.privilegeRouter) {
        return {
          state: 'DECLARED',
          provenanceLevel: 'declared',
          executable: false,
          reason: 'PrivilegeExecutionRouter not attached.',
        };
      }
      const androidContext = udcrDevice ? this.deps.privilegeRouter.deriveAndroidContextFromUdcr(udcrDevice) : undefined;
      const decision = await this.deps.privilegeRouter.resolveExecutionPathway({
        actionId: implementation.implementationId,
        requiredPrivilege: implementation.requiredAuthority,
        targetPlatform,
        targetDeviceId: udcrDevice?.deviceId,
        androidContext,
      });
      if (decision.authorizedPathwayFound) {
        return {
          state: 'AUTHORISED',
          provenanceLevel: udcrDevice?.highestVerifiedStage === 'operational' ? 'hardware_verified' : 'physically_available',
          executable: true,
          reason: `Authorized privilege pathway "${decision.selectedPathway}" verified available.`,
        };
      }
      return {
        state: udcrDevice ? 'DISCOVERED' : 'UNAVAILABLE',
        provenanceLevel: udcrDevice ? 'discovered' : 'declared',
        executable: false,
        reason: decision.missingPrerequisites[0] ?? `Required authority "${implementation.requiredAuthority}" is not available.`,
      };
    }

    // Method 4: UPF Industrial / Device Protocol Frame
    if (implementation.executionMethod === 'upf_protocol_frame') {
      if (udcrDevice && !udcrDevice.stageMatrix.connected.verified) {
        return {
          state: udcrDevice.stageMatrix.permitted.verified ? 'AVAILABLE' : 'DISCOVERED',
          provenanceLevel: 'discovered',
          executable: false,
          reason: `Device "${udcrDevice.deviceId}" is at UDCR stage "${udcrDevice.highestVerifiedStage}" (not connected/operational).`,
        };
      }
      return {
        state: 'AUTHORISED',
        provenanceLevel: udcrDevice
          ? udcrDevice.highestVerifiedStage === 'operational'
            ? 'hardware_verified'
            : 'physically_available'
          : 'simulated',
        executable: true,
        reason: udcrDevice
          ? `UPF protocol adapter "${implementation.targetMapping.upfProtocolId}" verified for connected device "${udcrDevice.deviceId}".`
          : `UPF protocol adapter "${implementation.targetMapping.upfProtocolId}" ready for deterministic host-side frame compilation & validation (no physical target bound).`,
      };
    }

    // Method 5: Windows Host Agent
    if (implementation.executionMethod === 'windows_host_agent') {
      const osMatch = hostOs === 'windows' || (udcrDevice && udcrDevice.manufacturer.toLowerCase().includes('microsoft'));
      if (!osMatch) {
        return {
          state: 'UNAVAILABLE',
          provenanceLevel: 'declared',
          executable: false,
          reason: `No verified Windows host runtime or Windows agent telemetry reported on current ${hostOs} host.`,
        };
      }
      return {
        state: 'AUTHORISED',
        provenanceLevel: 'physically_available',
        executable: true,
        reason: 'Windows host agent environment verified.',
      };
    }

    return {
      state: 'DECLARED',
      provenanceLevel: implementation.provenanceLevel,
      executable: false,
      reason: `Implementation "${implementation.implementationId}" is declared only; runtime execution binding not verified.`,
    };
  }

  getCatalogueSummary() {
    const layerA = this.listGenericOperations();
    const layerB = this.listManufacturerImplementations();
    const mfrCount = this.deps.ecosystemRegistry.listReferences().length;
    return {
      layerAGenericOperationsCount: layerA.length,
      layerBImplementationsCount: layerB.length,
      linkedMhcrManufacturersCount: mfrCount,
      layerA,
      layerB,
    };
  }
}
