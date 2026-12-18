import {
  CapabilityDeclaration,
  HealthStatus,
  IntegrationOrigin,
  OperationalState,
  USICContract,
} from '../usic/types.js';

/**
 * DOMAIN 2: Universal Connector and Adapter Framework
 * All 14 prescribed connector categories — strictly zero simulated or emulated categories.
 */
export const CONNECTOR_CATEGORIES = [
  'windows',
  'android',
  'linux',
  'macos',
  'web_application',
  'rest_service',
  'websocket',
  'grpc_service',
  'mqtt_device',
  'bluetooth',
  'wifi',
  'ethernet',
  'cloud_service',
  'third_party',
] as const;

export type ConnectorCategory = (typeof CONNECTOR_CATEGORIES)[number];

export type ConnectorStatus =
  | 'uninitialized'
  | 'initialized'
  | 'connecting'
  | 'connected'
  | 'authenticated'
  | 'degraded'
  | 'disconnected'
  | 'error';

export interface ConnectorCategoryDescriptor {
  category: ConnectorCategory;
  label: string;
  implementationStatus: 'implemented' | 'interface_only';
  nativeAccessAvailable: boolean;
  notes: string;
}

export const CONNECTOR_CATEGORY_CATALOG: ConnectorCategoryDescriptor[] = [
  {
    category: 'windows',
    label: 'Windows',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'Requires external Windows companion agent running on a Windows host; no fake emulator is provided.',
  },
  {
    category: 'android',
    label: 'Android',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'Requires external Android companion service or ADB bridge; no fake emulator is provided.',
  },
  {
    category: 'linux',
    label: 'Linux',
    implementationStatus: 'implemented',
    nativeAccessAvailable: true,
    notes: 'Implemented via HostRuntimeConnector reading live node:os telemetry and confined host filesystem I/O.',
  },
  {
    category: 'macos',
    label: 'macOS',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'Requires external macOS host companion agent; SDK interface defined.',
  },
  {
    category: 'web_application',
    label: 'Web Applications',
    implementationStatus: 'implemented',
    nativeAccessAvailable: true,
    notes: 'Implemented via GenericRestConnector and versioned /api/v1 USIC registration endpoints.',
  },
  {
    category: 'rest_service',
    label: 'REST Services',
    implementationStatus: 'implemented',
    nativeAccessAvailable: true,
    notes: 'Implemented via GenericRestConnector performing real outbound HTTPS probes with SSRF protection.',
  },
  {
    category: 'websocket',
    label: 'WebSockets',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'Transport & connector SDK interface defined for remote WebSocket bridge integration.',
  },
  {
    category: 'grpc_service',
    label: 'gRPC Services',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'USIC protobuf encoding metadata and connector interface defined for external gRPC services.',
  },
  {
    category: 'mqtt_device',
    label: 'MQTT Devices',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'Requires connection to an actual MQTT broker; no simulated sensor is provided.',
  },
  {
    category: 'bluetooth',
    label: 'Bluetooth',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'Physical Bluetooth radio unavailable in server runtime; connector SDK interface defined.',
  },
  {
    category: 'wifi',
    label: 'Wi-Fi',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'Direct wireless NIC scanning unavailable in server runtime; connector SDK interface defined.',
  },
  {
    category: 'ethernet',
    label: 'Ethernet',
    implementationStatus: 'interface_only',
    nativeAccessAvailable: false,
    notes: 'Raw L2 interface control unavailable in server runtime; reachable IP/HTTPS endpoints use REST connector.',
  },
  {
    category: 'cloud_service',
    label: 'Cloud Services',
    implementationStatus: 'implemented',
    nativeAccessAvailable: true,
    notes: 'Implemented via GenericRestConnector for public cloud HTTPS APIs.',
  },
  {
    category: 'third_party',
    label: 'Third-Party Integrations',
    implementationStatus: 'implemented',
    nativeAccessAvailable: true,
    notes: 'Extensible via BaseConnector SDK and POST /api/v1/registry/systems without modifying core code.',
  },
];

export interface ConnectorConfig {
  endpointUri?: string;
  timeoutMs?: number;
  retryLimit?: number;
  metadata?: Record<string, unknown>;
}

export interface ConnectorAuthCredentials {
  scheme: 'session_token' | 'bearer_token' | 'api_key' | 'none';
  token?: string;
  principalId?: string;
}

export interface ConnectorOperationRequest {
  operationId: string;
  input: Record<string, unknown>;
  correlationId: string;
  callerSystemId: string;
  sessionToken?: string;
}

export interface ConnectorOperationResult {
  success: boolean;
  operationId: string;
  correlationId: string;
  output?: Record<string, unknown>;
  error?: {
    code: string;
    message: string;
    retryable: boolean;
  };
  durationMs: number;
  executedAt: string;
}

export interface ConnectorEvent {
  eventId: string;
  connectorId: string;
  systemId: string;
  type: 'state_change' | 'health_update' | 'capability_update' | 'operation_event' | 'error' | 'recovery';
  message: string;
  timestamp: string;
  data?: Record<string, unknown>;
}

export interface ConnectorLogEntry {
  id: string;
  connectorId: string;
  level: 'info' | 'warn' | 'error';
  message: string;
  timestamp: string;
  context?: Record<string, unknown>;
}

export interface ConnectorHealthReport {
  connectorId: string;
  systemId: string;
  status: ConnectorStatus;
  operationalState: OperationalState;
  healthStatus: HealthStatus;
  checkedAt: string;
  latencyMs: number;
  details: string;
}

export interface ConnectorTestReport {
  connectorId: string;
  systemId: string;
  passed: boolean;
  checks: Array<{
    name: string;
    passed: boolean;
    detail: string;
  }>;
  testedAt: string;
  durationMs: number;
}

export interface ConnectorSummary {
  connectorId: string;
  systemId: string;
  name: string;
  category: ConnectorCategory;
  origin: IntegrationOrigin;
  version: string;
  status: ConnectorStatus;
  healthStatus: HealthStatus;
  operationalState: OperationalState;
  config: ConnectorConfig;
  capabilityCount: number;
  lastActivityAt: string;
  externalSdk: boolean;
}

export interface UniversalConnector {
  readonly connectorId: string;
  readonly category: ConnectorCategory;
  readonly origin: IntegrationOrigin;
  readonly version: string;
  readonly externalSdk?: boolean;

  initialize(config?: ConnectorConfig): Promise<void>;
  connect(): Promise<void>;
  authenticate(credentials: ConnectorAuthCredentials): Promise<{ authenticated: boolean; reason?: string }>;
  identify(): Promise<USICContract>;
  discoverCapabilities(): Promise<CapabilityDeclaration[]>;
  reportState(): Promise<ConnectorHealthReport>;
  invokeOperation(request: ConnectorOperationRequest): Promise<ConnectorOperationResult>;
  onEvent(handler: (event: ConnectorEvent) => void): () => void;
  reportError(error: Error, context?: Record<string, unknown>): void;
  disconnect(): Promise<void>;
  recover(): Promise<{ recovered: boolean; detail: string }>;
  getStatus(): ConnectorStatus;
  getConfig(): ConnectorConfig;
  updateConfig(patch: Partial<ConnectorConfig>): void;
}
