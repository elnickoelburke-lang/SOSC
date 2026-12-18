import { CONNECTOR_CATEGORY_CATALOG } from '../connectors/types.js';
import { TRANSPORT_ADAPTER_CATALOG } from '../messaging/transport.js';
import { USIC_JSON_SCHEMA_V1 } from '../usic/schema.js';
import { USIC_CURRENT_VERSION, USIC_SUPPORTED_MAJOR } from '../usic/types.js';

export interface DeveloperDocumentationBundle {
  specificationVersion: string;
  usicVersion: string;
  supportedMajorVersion: number;
  usikSchema: typeof USIC_JSON_SCHEMA_V1;
  connectorLifecycle: Array<{
    phase: number;
    method: string;
    description: string;
    required: boolean;
  }>;
  authenticationRequirements: string[];
  compatibilityGuidance: string[];
  connectorCategories: typeof CONNECTOR_CATEGORY_CATALOG;
  transportProtocols: typeof TRANSPORT_ADAPTER_CATALOG;
  sampleAdapterCode: string;
}

export function getDeveloperDocumentation(): DeveloperDocumentationBundle {
  return {
    specificationVersion: 'UIF v1.0',
    usicVersion: USIC_CURRENT_VERSION,
    supportedMajorVersion: USIC_SUPPORTED_MAJOR,
    usikSchema: USIC_JSON_SCHEMA_V1,
    connectorLifecycle: [
      { phase: 1, method: 'initialize(config)', description: 'Load connector configuration and prepare internal resources without side effects.', required: true },
      { phase: 2, method: 'connect()', description: 'Establish real transport or local runtime access and transition to connected state.', required: true },
      { phase: 3, method: 'authenticate(credentials)', description: 'Verify caller or peer session token/credentials before invoking privileged operations.', required: true },
      { phase: 4, method: 'identify()', description: 'Return a strict USIC v1.0 machine-readable contract describing the real system and its origin.', required: true },
      { phase: 5, method: 'discoverCapabilities()', description: 'Expose declared capabilities; registry treats these as DECLARED/AVAILABLE until live verification succeeds.', required: true },
      { phase: 6, method: 'reportState()', description: 'Emit live operational state, health status, and measured probe latency.', required: true },
      { phase: 7, method: 'invokeOperation(request)', description: 'Validate input/output against USIC JSON schemas and execute the real operation.', required: true },
      { phase: 8, method: 'onEvent(handler) / reportError(error)', description: 'Publish real state, capability, and structured error events.', required: true },
      { phase: 9, method: 'disconnect() / recover()', description: 'Gracefully tear down sessions and reconnect on transient faults.', required: true },
    ],
    authenticationRequirements: [
      'Every participating system receives a unique cryptographic identity and HMAC-SHA256 credential hash via SecurityEngine.registerIdentity().',
      'System registration begins at "provisional" trust with zero granted permissions (least privilege).',
      'High-sensitivity scopes MUST declare requiresApproval: true in the USIC contract and pass deterministic SecurityEngine.authorize() checks.',
      'AI planners may recommend execution steps, but can never mint tokens, approve requests, or bypass SecurityEngine enforcement.',
    ],
    compatibilityGuidance: [
      'Follow SemVer (MAJOR.MINOR.PATCH) for contractVersion and capability version fields.',
      'Framework UIF v1.0 accepts USIC contracts with MAJOR version 1 and strictly rejects simulated origins.',
      'Place domain-specific metadata inside the top-level "extensions" map keyed by reverse-DNS namespace.',
      'Never modify core registry, bus, security, or orchestration files to onboard a new system; extend BaseConnector and register through ConnectorManager.registerConnector().',
    ],
    connectorCategories: CONNECTOR_CATEGORY_CATALOG,
    transportProtocols: TRANSPORT_ADAPTER_CATALOG,
    sampleAdapterCode: `import { BaseConnector, USICContract, USIC_CURRENT_VERSION } from '../src/core';

export class CustomExternalConnector extends BaseConnector {
  readonly connectorId = 'conn.sdk.custom-01';
  readonly category = 'third_party' as const;
  readonly origin = 'external_sdk' as const;
  readonly version = '1.0.0';
  readonly externalSdk = true;

  protected buildContract(): USICContract {
    return {
      contractVersion: USIC_CURRENT_VERSION,
      systemId: 'sys.sdk.custom-01',
      name: 'Custom External Adapter',
      description: 'Third-party adapter registered without modifying core modules.',
      classification: 'third_party_technology',
      origin: 'external_sdk',
      manufacturer: { name: 'External Integrator' },
      interfaces: [{ id: 'iface.1', name: 'Bus', protocol: 'in_process_bus', version: '1.0.0', description: 'Control bus', encoding: 'json' }],
      capabilities: [/* CapabilityDeclaration[] */],
      requiredCapabilities: [],
      resources: [],
      resourceRequirements: [],
      endpoints: [{ endpointId: 'ep.1', protocol: 'in_process_bus', uri: 'sdk://ext/custom-01', plane: 'control', tlsRequired: false }],
      supportedProtocols: ['in_process_bus'],
      authentication: { required: true, schemes: ['session_token'], description: 'SoSC session auth' },
      permissions: [{ scope: 'custom:run', description: 'Run custom op', sensitivity: 'low', requiresUserApproval: false }],
      operationalState: 'ready',
      healthStatus: 'healthy',
      operations: [/* OperationDefinition[] */],
      errorDefinitions: [],
      compatibility: { usicMinVersion: '1.0.0', requiredProtocols: ['in_process_bus'], platformTags: ['external-sdk'] },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
  }

  protected async executeNativeOperation(operationId: string, input: Record<string, unknown>) {
    return { echoed: input, operationId };
  }
}`,
  };
}
