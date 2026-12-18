import AjvModule from 'ajv';
import addFormatsModule from 'ajv-formats';
import {
  ContractValidationResult,
  USICContract,
  USIC_CURRENT_VERSION,
  USIC_SUPPORTED_MAJOR,
  ValidationIssue,
  VersionCompatibilityReport,
} from './types.js';

const AjvCtor = (AjvModule as unknown as { default?: typeof AjvModule }).default ?? AjvModule;
const addFormats =
  (addFormatsModule as unknown as { default?: (ajv: unknown) => void }).default ??
  (addFormatsModule as unknown as (ajv: unknown) => void);

/**
 * Canonical JSON Schema Draft-07 for Universal System Interface Contract (USIC v1.0).
 */
export const USIC_JSON_SCHEMA_V1 = {
  $schema: 'http://json-schema.org/draft-07/schema#',
  $id: 'https://sosc.uif.spec/schemas/usic-v1.0.0.json',
  title: 'Universal System Interface Contract (USIC) v1.0',
  type: 'object',
  additionalProperties: false,
  required: [
    'contractVersion',
    'systemId',
    'name',
    'description',
    'classification',
    'origin',
    'manufacturer',
    'interfaces',
    'capabilities',
    'requiredCapabilities',
    'resources',
    'resourceRequirements',
    'endpoints',
    'supportedProtocols',
    'authentication',
    'permissions',
    'operationalState',
    'healthStatus',
    'operations',
    'errorDefinitions',
    'compatibility',
    'createdAt',
    'updatedAt',
  ],
  properties: {
    contractVersion: {
      type: 'string',
      pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$',
    },
    systemId: {
      type: 'string',
      minLength: 3,
      maxLength: 128,
      pattern: '^[a-zA-Z0-9._:-]+$',
    },
    name: { type: 'string', minLength: 1, maxLength: 160 },
    description: { type: 'string', minLength: 1, maxLength: 2000 },
    classification: {
      type: 'string',
      enum: [
        'operating_system',
        'software_application',
        'web_service',
        'internet_service',
        'communication_network',
        'network_interface',
        'computer',
        'mobile_device',
        'hardware_device',
        'industrial_system',
        'cloud_infrastructure',
        'third_party_technology',
      ],
    },
    origin: {
      type: 'string',
      enum: ['local_host', 'remote_network', 'external_sdk'],
    },
    manufacturer: {
      type: 'object',
      additionalProperties: false,
      required: ['name'],
      properties: {
        name: { type: 'string', minLength: 1 },
        model: { type: 'string' },
        vendorId: { type: 'string' },
        supportUrl: { type: 'string', format: 'uri' },
      },
    },
    interfaces: {
      type: 'array',
      minItems: 1,
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'name', 'protocol', 'version', 'description', 'encoding'],
        properties: {
          id: { type: 'string', minLength: 1 },
          name: { type: 'string', minLength: 1 },
          protocol: {
            type: 'string',
            enum: [
              'http',
              'rest',
              'websocket',
              'grpc',
              'mqtt',
              'tcp',
              'udp',
              'quic',
              'native_ipc',
              'bluetooth',
              'wifi',
              'ethernet',
              'in_process_bus',
            ],
          },
          version: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' },
          description: { type: 'string' },
          encoding: { type: 'string', enum: ['json', 'protobuf', 'binary', 'text'] },
        },
      },
    },
    capabilities: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: [
          'capabilityId',
          'name',
          'category',
          'version',
          'description',
          'requiredPermissions',
          'operations',
          'inputSchema',
          'outputSchema',
          'dataPlaneSupported',
        ],
        properties: {
          capabilityId: { type: 'string', minLength: 2, pattern: '^[a-zA-Z0-9._:-]+$' },
          name: { type: 'string', minLength: 1 },
          category: { type: 'string', minLength: 1 },
          version: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' },
          description: { type: 'string' },
          requiredPermissions: { type: 'array', items: { type: 'string' } },
          operations: { type: 'array', items: { type: 'string' } },
          inputSchema: { type: 'object' },
          outputSchema: { type: 'object' },
          dataPlaneSupported: { type: 'boolean' },
        },
      },
    },
    requiredCapabilities: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['capabilityId', 'minVersion', 'optional', 'reason'],
        properties: {
          capabilityId: { type: 'string', minLength: 1 },
          minVersion: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' },
          optional: { type: 'boolean' },
          reason: { type: 'string' },
        },
      },
    },
    resources: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['resourceId', 'type', 'description'],
        properties: {
          resourceId: { type: 'string', minLength: 1 },
          type: {
            type: 'string',
            enum: ['filesystem', 'storage', 'compute', 'network', 'sensor', 'actuator', 'api_quota', 'memory'],
          },
          description: { type: 'string' },
          unit: { type: 'string' },
          capacity: { type: 'number', minimum: 0 },
          available: { type: 'number', minimum: 0 },
        },
      },
    },
    resourceRequirements: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['type', 'description'],
        properties: {
          type: {
            type: 'string',
            enum: ['filesystem', 'storage', 'compute', 'network', 'sensor', 'actuator', 'api_quota', 'memory'],
          },
          minimumAmount: { type: 'number', minimum: 0 },
          unit: { type: 'string' },
          description: { type: 'string' },
        },
      },
    },
    endpoints: {
      type: 'array',
      minItems: 1,
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['endpointId', 'protocol', 'uri', 'plane', 'tlsRequired'],
        properties: {
          endpointId: { type: 'string', minLength: 1 },
          protocol: {
            type: 'string',
            enum: [
              'http',
              'rest',
              'websocket',
              'grpc',
              'mqtt',
              'tcp',
              'udp',
              'quic',
              'native_ipc',
              'bluetooth',
              'wifi',
              'ethernet',
              'in_process_bus',
            ],
          },
          uri: { type: 'string', minLength: 1 },
          plane: { type: 'string', enum: ['control', 'data', 'dual'] },
          tlsRequired: { type: 'boolean' },
        },
      },
    },
    supportedProtocols: {
      type: 'array',
      minItems: 1,
      items: {
        type: 'string',
        enum: [
          'http',
          'rest',
          'websocket',
          'grpc',
          'mqtt',
          'tcp',
          'udp',
          'quic',
          'native_ipc',
          'bluetooth',
          'wifi',
          'ethernet',
          'in_process_bus',
        ],
      },
    },
    authentication: {
      type: 'object',
      additionalProperties: false,
      required: ['required', 'schemes', 'description'],
      properties: {
        required: { type: 'boolean' },
        schemes: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'string',
            enum: ['none', 'bearer_token', 'mutual_tls', 'api_key', 'oauth2', 'hmac_signature', 'session_token'],
          },
        },
        tokenTtlSeconds: { type: 'integer', minimum: 1 },
        description: { type: 'string' },
      },
    },
    permissions: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['scope', 'description', 'sensitivity', 'requiresUserApproval'],
        properties: {
          scope: { type: 'string', minLength: 2, pattern: '^[a-zA-Z0-9._:-]+$' },
          description: { type: 'string' },
          sensitivity: { type: 'string', enum: ['low', 'medium', 'high', 'critical'] },
          requiresUserApproval: { type: 'boolean' },
        },
      },
    },
    operationalState: {
      type: 'string',
      enum: ['initializing', 'ready', 'busy', 'degraded', 'offline', 'maintenance', 'error'],
    },
    healthStatus: {
      type: 'string',
      enum: ['healthy', 'degraded', 'unhealthy', 'unknown'],
    },
    operations: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: [
          'operationId',
          'name',
          'description',
          'capabilityId',
          'requiredPermissions',
          'requiresApproval',
          'idempotent',
          'inputSchema',
          'outputSchema',
          'errorDefinitions',
          'timeoutMs',
        ],
        properties: {
          operationId: { type: 'string', minLength: 2 },
          name: { type: 'string', minLength: 1 },
          description: { type: 'string' },
          capabilityId: { type: 'string', minLength: 2 },
          requiredPermissions: { type: 'array', items: { type: 'string' } },
          requiresApproval: { type: 'boolean' },
          idempotent: { type: 'boolean' },
          inputSchema: { type: 'object' },
          outputSchema: { type: 'object' },
          errorDefinitions: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              required: ['code', 'description', 'retryable'],
              properties: {
                code: { type: 'string', minLength: 1 },
                description: { type: 'string' },
                retryable: { type: 'boolean' },
                httpStatusEquivalent: { type: 'integer', minimum: 100, maximum: 599 },
              },
            },
          },
          timeoutMs: { type: 'integer', minimum: 100, maximum: 600000 },
        },
      },
    },
    errorDefinitions: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['code', 'description', 'retryable'],
        properties: {
          code: { type: 'string', minLength: 1 },
          description: { type: 'string' },
          retryable: { type: 'boolean' },
          httpStatusEquivalent: { type: 'integer', minimum: 100, maximum: 599 },
        },
      },
    },
    compatibility: {
      type: 'object',
      additionalProperties: false,
      required: ['usicMinVersion', 'requiredProtocols', 'platformTags'],
      properties: {
        usicMinVersion: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' },
        usicMaxVersion: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' },
        compatibleClassifications: { type: 'array', items: { type: 'string' } },
        requiredProtocols: { type: 'array', items: { type: 'string' } },
        platformTags: { type: 'array', items: { type: 'string' } },
      },
    },
    extensions: {
      type: 'object',
      additionalProperties: {
        type: 'object',
        additionalProperties: false,
        required: ['namespace', 'version', 'data'],
        properties: {
          namespace: { type: 'string', minLength: 2, pattern: '^[a-zA-Z0-9._-]+$' },
          version: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+$' },
          schemaUri: { type: 'string', format: 'uri' },
          data: { type: 'object' },
        },
      },
    },
    createdAt: { type: 'string', format: 'date-time' },
    updatedAt: { type: 'string', format: 'date-time' },
  },
} as const;

const ajv = new AjvCtor({ allErrors: true, strict: false });
addFormats(ajv);
const compiledUsicValidator = ajv.compile(USIC_JSON_SCHEMA_V1);

export function parseSemver(version: string): { major: number; minor: number; patch: number } | null {
  const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version.trim());
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
  };
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  return pa.patch - pb.patch;
}

export function checkUSICVersionCompatibility(contractVersion: string): VersionCompatibilityReport {
  const parsed = parseSemver(contractVersion);
  if (!parsed) {
    return {
      compatible: false,
      contractVersion,
      frameworkVersion: USIC_CURRENT_VERSION,
      reason: `Contract version "${contractVersion}" is not valid semantic version (MAJOR.MINOR.PATCH).`,
    };
  }
  if (parsed.major !== USIC_SUPPORTED_MAJOR) {
    return {
      compatible: false,
      contractVersion,
      frameworkVersion: USIC_CURRENT_VERSION,
      reason: `Major version ${parsed.major} is incompatible with framework USIC major version ${USIC_SUPPORTED_MAJOR}.`,
    };
  }
  return {
    compatible: true,
    contractVersion,
    frameworkVersion: USIC_CURRENT_VERSION,
    reason: `Contract version ${contractVersion} is compatible with USIC ${USIC_CURRENT_VERSION}.`,
  };
}

export function validateUSICContract(candidate: unknown): ContractValidationResult {
  const issues: ValidationIssue[] = [];
  const warnings: string[] = [];

  const schemaOk = compiledUsicValidator(candidate);
  if (!schemaOk && compiledUsicValidator.errors) {
    for (const err of compiledUsicValidator.errors) {
      issues.push({
        path: err.instancePath || '/',
        message: err.message || 'Schema constraint violated',
        keyword: err.keyword,
      });
    }
  }

  let contractVersion: string | undefined;
  let versionCompatible = false;

  if (candidate && typeof candidate === 'object') {
    const obj = candidate as Partial<USICContract>;
    if (typeof obj.contractVersion === 'string') {
      contractVersion = obj.contractVersion;
      const compat = checkUSICVersionCompatibility(obj.contractVersion);
      versionCompatible = compat.compatible;
      if (!compat.compatible) {
        issues.push({
          path: '/contractVersion',
          message: compat.reason,
          keyword: 'versionCompatibility',
        });
      }
    }

    if (Array.isArray(obj.capabilities) && Array.isArray(obj.operations)) {
      const capIds = new Set(obj.capabilities.map((c) => c.capabilityId));
      const permScopes = new Set((obj.permissions ?? []).map((p) => p.scope));

      for (let i = 0; i < obj.operations.length; i++) {
        const op = obj.operations[i];
        if (op && !capIds.has(op.capabilityId)) {
          issues.push({
            path: `/operations/${i}/capabilityId`,
            message: `Operation "${op.operationId}" references undeclared capability "${op.capabilityId}".`,
            keyword: 'referentialIntegrity',
          });
        }
        if (op && Array.isArray(op.requiredPermissions)) {
          for (const scope of op.requiredPermissions) {
            if (!permScopes.has(scope)) {
              issues.push({
                path: `/operations/${i}/requiredPermissions`,
                message: `Operation "${op.operationId}" requires permission scope "${scope}" not declared in contract permissions.`,
                keyword: 'referentialIntegrity',
              });
            }
          }
        }
      }
    }

    if (obj.extensions && typeof obj.extensions === 'object') {
      for (const [extKey, extVal] of Object.entries(obj.extensions)) {
        if (extVal && extVal.namespace !== extKey) {
          issues.push({
            path: `/extensions/${extKey}/namespace`,
            message: `Extension key "${extKey}" must match its namespace "${extVal.namespace}".`,
            keyword: 'extensionConsistency',
          });
        }
      }
    }
  }

  return {
    valid: issues.length === 0 && versionCompatible,
    contractVersion,
    versionCompatible,
    issues,
    warnings,
  };
}

export function validatePayloadAgainstSchema(
  payload: unknown,
  schema: Record<string, unknown>
): { valid: boolean; errors: string[] } {
  try {
    const validate = ajv.compile(schema);
    const ok = validate(payload);
    if (ok) return { valid: true, errors: [] };
    return {
      valid: false,
      errors: (validate.errors ?? []).map((e) => `${e.instancePath || '/'}: ${e.message ?? 'invalid'}`),
    };
  } catch (err) {
    return {
      valid: false,
      errors: [`Schema compilation error: ${(err as Error).message}`],
    };
  }
}
