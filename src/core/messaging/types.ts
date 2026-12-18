/**
 * DOMAIN 4: Universal Communication and Messaging — 7-Layer OSI Transport & Protocol Stack
 * Strict architectural separation between Control Plane and Data Plane.
 */

export type CommunicationPlane = 'control' | 'data';

export type OsiLayerNumber = 1 | 2 | 3 | 4 | 5 | 6 | 7;

export type TransportProtocol =
  | 'http'
  | 'rest'
  | 'websocket'
  | 'grpc'
  | 'mqtt'
  | 'tcp'
  | 'udp'
  | 'quic'
  | 'native_platform'
  | 'in_process_bus';

export type PresentationEncoding = 'json' | 'gzip+json';

export type ControlPlaneMessageType =
  | 'discovery'
  | 'registration'
  | 'identity_exchange'
  | 'capability_exchange'
  | 'permission_request'
  | 'operational_instruction'
  | 'system_state_update'
  | 'event_notification'
  | 'coordination_message';

export type DataPlanePayloadType =
  | 'file_transfer'
  | 'structured_information'
  | 'media'
  | 'application_payload'
  | 'authorised_data';

export type DeliveryStatus =
  | 'queued'
  | 'in_transit'
  | 'delivered'
  | 'acknowledged'
  | 'duplicate_ignored'
  | 'timed_out'
  | 'failed';

export interface BaseEnvelope {
  messageId: string;
  correlationId: string;
  idempotencyKey?: string;
  plane: CommunicationPlane;
  sourceSystemId: string;
  targetSystemId: string;
  transport: TransportProtocol;
  presentationEncoding?: PresentationEncoding;
  timestamp: string;
  timeoutMs: number;
  attempt: number;
  maxRetries: number;
  authSessionId?: string;
}

export interface ControlPlaneMessage extends BaseEnvelope {
  plane: 'control';
  messageType: ControlPlaneMessageType;
  payload: Record<string, unknown>;
}

export interface DataPlaneMessage extends BaseEnvelope {
  plane: 'data';
  payloadType: DataPlanePayloadType;
  contentType: string;
  sizeBytes: number;
  sha256: string;
  payload: Record<string, unknown>;
}

export type UniversalMessage = ControlPlaneMessage | DataPlaneMessage;

export interface DeliveryReceipt {
  messageId: string;
  correlationId: string;
  plane: CommunicationPlane;
  sourceSystemId: string;
  targetSystemId: string;
  transport: TransportProtocol;
  osiLayer: OsiLayerNumber;
  presentationEncoding: PresentationEncoding;
  wireBytes?: number;
  status: DeliveryStatus;
  attempts: number;
  latencyMs: number;
  responsePayload?: Record<string, unknown>;
  error?: {
    code: string;
    message: string;
    retryable: boolean;
  };
  recordedAt: string;
}

export type TransportImplementationStatus = 'active_bus_transport' | 'api_connector_only' | 'interface_ready';

export interface TransportAdapterDescriptor {
  protocol: TransportProtocol;
  label: string;
  osiLayer: OsiLayerNumber;
  status: TransportImplementationStatus;
  planesSupported: CommunicationPlane[];
  notes: string;
}

export interface OsiLayerReport {
  layer: OsiLayerNumber;
  name: 'Physical' | 'Data Link' | 'Network' | 'Transport' | 'Session' | 'Presentation' | 'Application';
  status: 'active_live' | 'active_inspection' | 'interface_only';
  protocols: string[];
  summary: string;
  liveTelemetry: Record<string, unknown>;
}

export type MessageHandler = (message: UniversalMessage) => Promise<Record<string, unknown> | void>;

export interface TransportDeliveryResult {
  responsePayload?: Record<string, unknown>;
  wireBytes?: number;
}

export interface TransportAdapter {
  readonly protocol: TransportProtocol;
  readonly descriptor: TransportAdapterDescriptor;
  registerEndpoint(systemId: string, handler: MessageHandler): void | Promise<void>;
  unregisterEndpoint(systemId: string): void | Promise<void>;
  hasEndpoint(systemId: string): boolean;
  listEndpoints(): string[];
  deliver(message: UniversalMessage): Promise<TransportDeliveryResult | Record<string, unknown> | undefined>;
  close?(): Promise<void>;
}
