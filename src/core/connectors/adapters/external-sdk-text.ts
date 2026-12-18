import crypto from 'node:crypto';
import { USICContract, USIC_CURRENT_VERSION } from '../../usic/types.js';
import { BaseConnector } from '../base-connector.js';
import { ConnectorCategory, ConnectorOperationRequest } from '../types.js';

/**
 * DOMAIN 8: Genuine Third-Party SDK Connector.
 * Performs real deterministic text normalization and SHA-256 digest computation
 * while registering through BaseConnector without modifying core framework code.
 */
export class ExternalTextProcessorConnector extends BaseConnector {
  readonly connectorId: string;
  readonly category: ConnectorCategory = 'third_party';
  readonly origin = 'external_sdk' as const;
  readonly version = '1.0.0';
  readonly externalSdk = true;

  private readonly systemId: string;

  constructor(systemId = 'sys.sdk.text-processor-01', connectorId = 'conn.sdk.text-processor-01') {
    super();
    this.systemId = systemId;
    this.connectorId = connectorId;
  }

  protected buildContract(): USICContract {
    const now = new Date().toISOString();
    return {
      contractVersion: USIC_CURRENT_VERSION,
      systemId: this.systemId,
      name: 'External SDK Text & Digest Processor',
      description:
        'Third-party SDK module built on BaseConnector. Normalizes text and computes real SHA-256 digests without modifying core modules.',
      classification: 'third_party_technology',
      origin: 'external_sdk',
      manufacturer: {
        name: 'SoSC Connector SDK Reference',
        model: 'ExternalProcessor-v1',
      },
      interfaces: [
        {
          id: 'iface.sdk.bus',
          name: 'SDK Bus Interface',
          protocol: 'in_process_bus',
          version: '1.0.0',
          description: 'Standard UIF v1.0 connector interface',
          encoding: 'json',
        },
      ],
      capabilities: [
        {
          capabilityId: 'cap.text.normalize',
          name: 'Text Normalization & SHA-256 Digest',
          category: 'data_processing',
          version: '1.0.0',
          description: 'Normalizes whitespace, counts tokens, and computes the SHA-256 digest of the output.',
          requiredPermissions: ['data:transform'],
          operations: ['op.sdk.normalize'],
          inputSchema: {
            type: 'object',
            required: ['text'],
            properties: { text: { type: 'string', minLength: 1 } },
            additionalProperties: false,
          },
          outputSchema: {
            type: 'object',
            required: ['normalized', 'wordCount', 'sha256'],
            properties: {
              normalized: { type: 'string' },
              wordCount: { type: 'integer' },
              sha256: { type: 'string', minLength: 64, maxLength: 64 },
            },
          },
          dataPlaneSupported: false,
        },
      ],
      requiredCapabilities: [],
      resources: [
        {
          resourceId: 'res.sdk.cpu',
          type: 'compute',
          description: 'In-process deterministic text and SHA-256 processor',
        },
      ],
      resourceRequirements: [],
      endpoints: [
        {
          endpointId: 'ep.sdk.local',
          protocol: 'in_process_bus',
          uri: `sdk://external/${this.systemId}`,
          plane: 'control',
          tlsRequired: false,
        },
      ],
      supportedProtocols: ['in_process_bus'],
      authentication: {
        required: true,
        schemes: ['session_token'],
        description: 'Requires SoSC session authorization.',
      },
      permissions: [
        {
          scope: 'data:transform',
          description: 'Execute text normalization and digest computation.',
          sensitivity: 'low',
          requiresUserApproval: false,
        },
      ],
      operationalState: 'ready',
      healthStatus: 'healthy',
      operations: [
        {
          operationId: 'op.sdk.normalize',
          name: 'Normalize & Hash Text',
          description: 'Normalizes whitespace and returns word count and SHA-256 hash.',
          capabilityId: 'cap.text.normalize',
          requiredPermissions: ['data:transform'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: {
            type: 'object',
            required: ['text'],
            properties: { text: { type: 'string', minLength: 1 } },
            additionalProperties: false,
          },
          outputSchema: {
            type: 'object',
            required: ['normalized', 'wordCount', 'sha256'],
            properties: {
              normalized: { type: 'string' },
              wordCount: { type: 'integer' },
              sha256: { type: 'string' },
            },
          },
          errorDefinitions: [],
          timeoutMs: 3000,
        },
      ],
      errorDefinitions: [],
      compatibility: {
        usicMinVersion: '1.0.0',
        requiredProtocols: ['in_process_bus'],
        platformTags: ['external-sdk', 'third-party'],
      },
      createdAt: now,
      updatedAt: now,
    };
  }

  protected async executeNativeOperation(
    operationId: string,
    input: Record<string, unknown>,
    _request: ConnectorOperationRequest
  ): Promise<Record<string, unknown>> {
    if (operationId !== 'op.sdk.normalize') {
      throw new Error(`Unsupported SDK operation: ${operationId}`);
    }
    const normalized = String(input.text).trim().replace(/\s+/g, ' ');
    const wordCount = normalized ? normalized.split(' ').length : 0;
    const sha256 = crypto.createHash('sha256').update(normalized, 'utf-8').digest('hex');
    return { normalized, wordCount, sha256 };
  }
}
