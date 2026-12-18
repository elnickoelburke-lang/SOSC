/**
 * DOMAIN 1: Universal System Interface Contract (USIC v1.0)
 *
 * Foundational machine-readable specification enabling independently
 * developed systems to describe their identity, interfaces, capabilities,
 * requirements, operational state, and compatibility without sharing
 * programming languages, operating systems, or internal architectures.
 */

export const USIC_CURRENT_VERSION = '1.0.0';
export const USIC_SUPPORTED_MAJOR = 1;

export type SystemClassification =
  | 'operating_system'
  | 'software_application'
  | 'web_service'
  | 'internet_service'
  | 'communication_network'
  | 'network_interface'
  | 'computer'
  | 'mobile_device'
  | 'hardware_device'
  | 'industrial_system'
  | 'cloud_infrastructure'
  | 'third_party_technology';

/**
 * Identifies how a genuine participating system connects to SoSC.
 * No simulated or emulated origins are permitted.
 */
export type IntegrationOrigin = 'local_host' | 'remote_network' | 'external_sdk';

export type SupportedProtocol =
  | 'http'
  | 'rest'
  | 'websocket'
  | 'grpc'
  | 'mqtt'
  | 'tcp'
  | 'udp'
  | 'quic'
  | 'native_ipc'
  | 'bluetooth'
  | 'wifi'
  | 'ethernet'
  | 'in_process_bus';

export type AuthScheme =
  | 'none'
  | 'bearer_token'
  | 'mutual_tls'
  | 'api_key'
  | 'oauth2'
  | 'hmac_signature'
  | 'session_token';

export type OperationalState =
  | 'initializing'
  | 'ready'
  | 'busy'
  | 'degraded'
  | 'offline'
  | 'maintenance'
  | 'error';

export type HealthStatus = 'healthy' | 'degraded' | 'unhealthy' | 'unknown';

export type JSONSchemaObject = {
  type?: 'object' | 'array' | 'string' | 'number' | 'integer' | 'boolean' | 'null';
  properties?: Record<string, JSONSchemaObject>;
  required?: string[];
  items?: JSONSchemaObject;
  enum?: unknown[];
  description?: string;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  format?: string;
  additionalProperties?: boolean | JSONSchemaObject;
  [key: string]: unknown;
};

export interface ManufacturerMetadata {
  name: string;
  model?: string;
  vendorId?: string;
  supportUrl?: string;
}

export interface InterfaceDefinition {
  id: string;
  name: string;
  protocol: SupportedProtocol;
  version: string;
  description: string;
  encoding: 'json' | 'protobuf' | 'binary' | 'text';
}

export interface ErrorDefinition {
  code: string;
  description: string;
  retryable: boolean;
  httpStatusEquivalent?: number;
}

export interface OperationDefinition {
  operationId: string;
  name: string;
  description: string;
  capabilityId: string;
  requiredPermissions: string[];
  requiresApproval: boolean;
  idempotent: boolean;
  inputSchema: JSONSchemaObject;
  outputSchema: JSONSchemaObject;
  errorDefinitions: ErrorDefinition[];
  timeoutMs: number;
}

export interface CapabilityDeclaration {
  capabilityId: string;
  name: string;
  category: string;
  version: string;
  description: string;
  requiredPermissions: string[];
  operations: string[];
  inputSchema: JSONSchemaObject;
  outputSchema: JSONSchemaObject;
  dataPlaneSupported: boolean;
}

export interface RequiredCapability {
  capabilityId: string;
  minVersion: string;
  optional: boolean;
  reason: string;
}

export interface ResourceDeclaration {
  resourceId: string;
  type: 'filesystem' | 'storage' | 'compute' | 'network' | 'sensor' | 'actuator' | 'api_quota' | 'memory';
  description: string;
  unit?: string;
  capacity?: number;
  available?: number;
}

export interface ResourceRequirement {
  type: ResourceDeclaration['type'];
  minimumAmount?: number;
  unit?: string;
  description: string;
}

export interface CommunicationEndpoint {
  endpointId: string;
  protocol: SupportedProtocol;
  uri: string;
  plane: 'control' | 'data' | 'dual';
  tlsRequired: boolean;
}

export interface AuthenticationRequirement {
  required: boolean;
  schemes: AuthScheme[];
  tokenTtlSeconds?: number;
  description: string;
}

export interface PermissionRequirement {
  scope: string;
  description: string;
  sensitivity: 'low' | 'medium' | 'high' | 'critical';
  requiresUserApproval: boolean;
}

export interface CompatibilityInfo {
  usicMinVersion: string;
  usicMaxVersion?: string;
  compatibleClassifications?: SystemClassification[];
  requiredProtocols: SupportedProtocol[];
  platformTags: string[];
}

export interface ContractExtension {
  namespace: string;
  version: string;
  schemaUri?: string;
  data: Record<string, unknown>;
}

/**
 * Full Universal System Interface Contract (USIC v1.0).
 */
export interface USICContract {
  contractVersion: string;
  systemId: string;
  name: string;
  description: string;
  classification: SystemClassification;
  origin: IntegrationOrigin;
  manufacturer: ManufacturerMetadata;
  interfaces: InterfaceDefinition[];
  capabilities: CapabilityDeclaration[];
  requiredCapabilities: RequiredCapability[];
  resources: ResourceDeclaration[];
  resourceRequirements: ResourceRequirement[];
  endpoints: CommunicationEndpoint[];
  supportedProtocols: SupportedProtocol[];
  authentication: AuthenticationRequirement;
  permissions: PermissionRequirement[];
  operationalState: OperationalState;
  healthStatus: HealthStatus;
  operations: OperationDefinition[];
  errorDefinitions: ErrorDefinition[];
  compatibility: CompatibilityInfo;
  extensions?: Record<string, ContractExtension>;
  createdAt: string;
  updatedAt: string;
}

export interface ValidationIssue {
  path: string;
  message: string;
  keyword: string;
}

export interface ContractValidationResult {
  valid: boolean;
  contractVersion?: string;
  versionCompatible: boolean;
  issues: ValidationIssue[];
  warnings: string[];
}

export interface VersionCompatibilityReport {
  compatible: boolean;
  contractVersion: string;
  frameworkVersion: string;
  reason: string;
}
