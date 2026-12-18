import os from 'node:os';
import { USICContract, USIC_CURRENT_VERSION } from './types.js';

/**
 * Genuine USIC v1.0 contract definitions representing real local runtime,
 * real filesystem storage, real HTTP/REST services, and real third-party SDK modules.
 */
export function createHostRuntimeContract(systemId = 'sys.host.linux-runtime'): USICContract {
  const now = new Date().toISOString();
  const totalMemMb = Math.round(os.totalmem() / (1024 * 1024));
  const freeMemMb = Math.round(os.freemem() / (1024 * 1024));

  return {
    contractVersion: USIC_CURRENT_VERSION,
    systemId,
    name: `Local Host Runtime (${os.hostname()})`,
    description:
      'Genuine local server operating system connector reading live Node.js OS/process metrics and reading/writing real files inside the confined server workspace.',
    classification: 'operating_system',
    origin: 'local_host',
    manufacturer: {
      name: `${os.type()} (${os.platform()})`,
      model: `${os.release()} / ${os.arch()}`,
    },
    interfaces: [
      {
        id: 'iface.host.control',
        name: 'Host Control Interface',
        protocol: 'in_process_bus',
        version: '1.0.0',
        description: 'Live host metrics, workspace file listing, and state checks.',
        encoding: 'json',
      },
      {
        id: 'iface.host.fs',
        name: 'Confined Disk Export Channel',
        protocol: 'in_process_bus',
        version: '1.0.0',
        description: 'Reads real files from disk inside .sosc-workspace/exports with SHA-256 checksums.',
        encoding: 'json',
      },
    ],
    capabilities: [
      {
        capabilityId: 'cap.host.telemetry',
        name: 'Live Host OS Telemetry',
        category: 'system_telemetry',
        version: '1.0.0',
        description: 'Queries genuine OS uptime, CPU count, load average, and memory usage directly from node:os.',
        requiredPermissions: ['host:telemetry:read'],
        operations: ['op.host.telemetry.read'],
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
        outputSchema: {
          type: 'object',
          required: ['hostname', 'platform', 'arch', 'cpuCount', 'totalMemMb', 'freeMemMb', 'uptimeSeconds'],
          properties: {
            hostname: { type: 'string' },
            platform: { type: 'string' },
            arch: { type: 'string' },
            cpuCount: { type: 'integer' },
            totalMemMb: { type: 'integer' },
            freeMemMb: { type: 'integer' },
            uptimeSeconds: { type: 'number' },
          },
        },
        dataPlaneSupported: false,
      },
      {
        capabilityId: 'cap.workspace.file.export',
        name: 'Confined Disk File Export',
        category: 'file_transfer',
        version: '1.0.0',
        description: 'Reads an actual file from .sosc-workspace/exports on disk and computes its live SHA-256 digest.',
        requiredPermissions: ['workspace:file:read', 'workspace:file:export'],
        operations: ['op.host.file.list', 'op.host.file.write', 'op.host.file.export'],
        inputSchema: {
          type: 'object',
          required: ['fileName'],
          properties: {
            fileName: { type: 'string', minLength: 1 },
          },
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          required: ['fileName', 'sizeBytes', 'sha256', 'contentBase64', 'diskPath'],
          properties: {
            fileName: { type: 'string' },
            sizeBytes: { type: 'integer', minimum: 0 },
            sha256: { type: 'string', minLength: 64, maxLength: 64 },
            contentBase64: { type: 'string' },
            diskPath: { type: 'string' },
          },
        },
        dataPlaneSupported: true,
      },
    ],
    requiredCapabilities: [],
    resources: [
      {
        resourceId: 'res.host.memory',
        type: 'memory',
        description: 'Live host physical memory reported by node:os',
        unit: 'MB',
        capacity: totalMemMb,
        available: freeMemMb,
      },
      {
        resourceId: 'res.host.workspace_exports',
        type: 'filesystem',
        description: 'Confined host filesystem directory (.sosc-workspace/exports)',
      },
    ],
    resourceRequirements: [],
    endpoints: [
      {
        endpointId: 'ep.host.local',
        protocol: 'in_process_bus',
        uri: `local://host/${systemId}`,
        plane: 'dual',
        tlsRequired: false,
      },
    ],
    supportedProtocols: ['in_process_bus', 'rest', 'http'],
    authentication: {
      required: true,
      schemes: ['session_token', 'bearer_token'],
      tokenTtlSeconds: 3600,
      description: 'Requires authenticated SoSC cryptographic session and explicit capability scopes.',
    },
    permissions: [
      {
        scope: 'host:telemetry:read',
        description: 'Read live OS CPU, memory, and uptime telemetry.',
        sensitivity: 'low',
        requiresUserApproval: false,
      },
      {
        scope: 'workspace:file:read',
        description: 'List and read files inside the confined .sosc-workspace/exports directory.',
        sensitivity: 'medium',
        requiresUserApproval: false,
      },
      {
        scope: 'workspace:file:export',
        description: 'Export real files from disk over the Data Plane to another authorised endpoint.',
        sensitivity: 'high',
        requiresUserApproval: true,
      },
    ],
    operationalState: 'ready',
    healthStatus: 'healthy',
    operations: [
      {
        operationId: 'op.host.telemetry.read',
        name: 'Read Live Host OS Telemetry',
        description: 'Returns live node:os hardware and memory readings.',
        capabilityId: 'cap.host.telemetry',
        requiredPermissions: ['host:telemetry:read'],
        requiresApproval: false,
        idempotent: true,
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
        outputSchema: {
          type: 'object',
          required: ['hostname', 'platform', 'arch', 'cpuCount', 'totalMemMb', 'freeMemMb', 'uptimeSeconds'],
          properties: {
            hostname: { type: 'string' },
            platform: { type: 'string' },
            arch: { type: 'string' },
            cpuCount: { type: 'integer' },
            totalMemMb: { type: 'integer' },
            freeMemMb: { type: 'integer' },
            uptimeSeconds: { type: 'number' },
          },
        },
        errorDefinitions: [],
        timeoutMs: 5000,
      },
      {
        operationId: 'op.host.file.list',
        name: 'List Real Workspace Export Files',
        description: 'Lists actual files currently stored on disk inside .sosc-workspace/exports.',
        capabilityId: 'cap.workspace.file.export',
        requiredPermissions: ['workspace:file:read'],
        requiresApproval: false,
        idempotent: true,
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
        outputSchema: {
          type: 'object',
          required: ['files'],
          properties: { files: { type: 'array', items: { type: 'object' } } },
        },
        errorDefinitions: [],
        timeoutMs: 5000,
      },
      {
        operationId: 'op.host.file.write',
        name: 'Write Real File to Workspace Exports',
        description: 'Writes UTF-8 content to a real file inside .sosc-workspace/exports and returns its SHA-256 hash.',
        capabilityId: 'cap.workspace.file.export',
        requiredPermissions: ['workspace:file:export'],
        requiresApproval: true,
        idempotent: true,
        inputSchema: {
          type: 'object',
          required: ['fileName', 'content'],
          properties: {
            fileName: { type: 'string', minLength: 1 },
            content: { type: 'string' },
          },
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          required: ['fileName', 'sizeBytes', 'sha256', 'diskPath'],
          properties: {
            fileName: { type: 'string' },
            sizeBytes: { type: 'integer' },
            sha256: { type: 'string' },
            diskPath: { type: 'string' },
          },
        },
        errorDefinitions: [],
        timeoutMs: 5000,
      },
      {
        operationId: 'op.host.file.export',
        name: 'Export Real File from Disk',
        description: 'Reads an actual file from disk and encodes it with a computed SHA-256 digest.',
        capabilityId: 'cap.workspace.file.export',
        requiredPermissions: ['workspace:file:read', 'workspace:file:export'],
        requiresApproval: true,
        idempotent: true,
        inputSchema: {
          type: 'object',
          required: ['fileName'],
          properties: { fileName: { type: 'string', minLength: 1 } },
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          required: ['fileName', 'sizeBytes', 'sha256', 'contentBase64', 'diskPath'],
          properties: {
            fileName: { type: 'string' },
            sizeBytes: { type: 'integer' },
            sha256: { type: 'string' },
            contentBase64: { type: 'string' },
            diskPath: { type: 'string' },
          },
        },
        errorDefinitions: [
          { code: 'FILE_NOT_FOUND', description: 'Requested file does not exist on disk', retryable: false, httpStatusEquivalent: 404 },
        ],
        timeoutMs: 10000,
      },
    ],
    errorDefinitions: [],
    compatibility: {
      usicMinVersion: '1.0.0',
      requiredProtocols: ['in_process_bus'],
      platformTags: [os.platform(), os.arch(), 'local-host', 'disk-io'],
    },
    createdAt: now,
    updatedAt: now,
  };
}

export function createWorkspaceInboxContract(systemId = 'sys.storage.workspace-inbox'): USICContract {
  const now = new Date().toISOString();
  return {
    contractVersion: USIC_CURRENT_VERSION,
    systemId,
    name: 'Local Disk Archive Inbox',
    description:
      'Genuine filesystem receiver endpoint writing verified payloads to disk inside .sosc-workspace/inbox and validating SHA-256 integrity directly from stored files.',
    classification: 'software_application',
    origin: 'local_host',
    manufacturer: {
      name: 'Node.js Filesystem Storage Service',
      model: `Node ${process.version}`,
    },
    interfaces: [
      {
        id: 'iface.inbox.data',
        name: 'Disk Inbox Data Channel',
        protocol: 'in_process_bus',
        version: '1.0.0',
        description: 'Receives and verifies file payloads on real host disk storage.',
        encoding: 'json',
      },
    ],
    capabilities: [
      {
        capabilityId: 'cap.workspace.file.receive',
        name: 'Disk File Reception & SHA-256 Verification',
        category: 'file_transfer',
        version: '1.0.0',
        description: 'Commits incoming file bytes to .sosc-workspace/inbox on disk and verifies SHA-256 integrity by reading back from disk.',
        requiredPermissions: ['inbox:file:write', 'inbox:file:verify'],
        operations: ['op.inbox.file.receive', 'op.inbox.file.verify', 'op.inbox.file.list'],
        inputSchema: {
          type: 'object',
          required: ['fileName', 'contentBase64', 'expectedSha256'],
          properties: {
            fileName: { type: 'string', minLength: 1 },
            contentBase64: { type: 'string', minLength: 1 },
            expectedSha256: { type: 'string', minLength: 64, maxLength: 64 },
            sourceSystemId: { type: 'string' },
          },
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          required: ['diskPath', 'sizeBytes', 'verifiedSha256', 'integrityMatch'],
          properties: {
            diskPath: { type: 'string' },
            sizeBytes: { type: 'integer' },
            verifiedSha256: { type: 'string' },
            integrityMatch: { type: 'boolean' },
          },
        },
        dataPlaneSupported: true,
      },
    ],
    requiredCapabilities: [],
    resources: [
      {
        resourceId: 'res.inbox.disk',
        type: 'storage',
        description: 'Confined real disk directory (.sosc-workspace/inbox)',
      },
    ],
    resourceRequirements: [],
    endpoints: [
      {
        endpointId: 'ep.inbox.local',
        protocol: 'in_process_bus',
        uri: `local://storage/${systemId}`,
        plane: 'dual',
        tlsRequired: false,
      },
    ],
    supportedProtocols: ['in_process_bus', 'rest'],
    authentication: {
      required: true,
      schemes: ['session_token', 'bearer_token'],
      tokenTtlSeconds: 3600,
      description: 'Requires authenticated session and explicit write authorization.',
    },
    permissions: [
      {
        scope: 'inbox:file:write',
        description: 'Write verified files to .sosc-workspace/inbox on host disk.',
        sensitivity: 'high',
        requiresUserApproval: true,
      },
      {
        scope: 'inbox:file:verify',
        description: 'Read stored files from .sosc-workspace/inbox to verify SHA-256 digests.',
        sensitivity: 'low',
        requiresUserApproval: false,
      },
    ],
    operationalState: 'ready',
    healthStatus: 'healthy',
    operations: [
      {
        operationId: 'op.inbox.file.receive',
        name: 'Commit File to Disk Inbox',
        description: 'Validates SHA-256 and writes real bytes to .sosc-workspace/inbox.',
        capabilityId: 'cap.workspace.file.receive',
        requiredPermissions: ['inbox:file:write'],
        requiresApproval: true,
        idempotent: false,
        inputSchema: {
          type: 'object',
          required: ['fileName', 'contentBase64', 'expectedSha256'],
          properties: {
            fileName: { type: 'string', minLength: 1 },
            contentBase64: { type: 'string', minLength: 1 },
            expectedSha256: { type: 'string', minLength: 64, maxLength: 64 },
            sourceSystemId: { type: 'string' },
          },
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          required: ['diskPath', 'sizeBytes', 'verifiedSha256', 'integrityMatch'],
          properties: {
            diskPath: { type: 'string' },
            sizeBytes: { type: 'integer' },
            verifiedSha256: { type: 'string' },
            integrityMatch: { type: 'boolean' },
          },
        },
        errorDefinitions: [
          { code: 'CHECKSUM_MISMATCH', description: 'SHA-256 digest did not match expectedSha256', retryable: true, httpStatusEquivalent: 422 },
        ],
        timeoutMs: 10000,
      },
      {
        operationId: 'op.inbox.file.verify',
        name: 'Verify File SHA-256 on Disk',
        description: 'Re-reads file from disk and verifies SHA-256 digest.',
        capabilityId: 'cap.workspace.file.receive',
        requiredPermissions: ['inbox:file:verify'],
        requiresApproval: false,
        idempotent: true,
        inputSchema: {
          type: 'object',
          required: ['fileName', 'expectedSha256'],
          properties: {
            fileName: { type: 'string', minLength: 1 },
            expectedSha256: { type: 'string', minLength: 64, maxLength: 64 },
          },
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          required: ['exists', 'verifiedSha256', 'integrityMatch'],
          properties: {
            exists: { type: 'boolean' },
            verifiedSha256: { type: 'string' },
            integrityMatch: { type: 'boolean' },
          },
        },
        errorDefinitions: [
          { code: 'FILE_NOT_FOUND', description: 'File not found on disk in inbox', retryable: false, httpStatusEquivalent: 404 },
        ],
        timeoutMs: 5000,
      },
      {
        operationId: 'op.inbox.file.list',
        name: 'List Stored Disk Inbox Files',
        description: 'Lists real files committed to .sosc-workspace/inbox.',
        capabilityId: 'cap.workspace.file.receive',
        requiredPermissions: ['inbox:file:verify'],
        requiresApproval: false,
        idempotent: true,
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
        outputSchema: {
          type: 'object',
          required: ['files'],
          properties: { files: { type: 'array', items: { type: 'object' } } },
        },
        errorDefinitions: [],
        timeoutMs: 5000,
      },
    ],
    errorDefinitions: [],
    compatibility: {
      usicMinVersion: '1.0.0',
      requiredProtocols: ['in_process_bus'],
      platformTags: ['storage', 'local-host', 'disk-io'],
    },
    createdAt: now,
    updatedAt: now,
  };
}

export function createGenericRestServiceContract(
  systemId = 'sys.rest.external-http-01',
  baseUrl = 'https://httpbin.org'
): USICContract {
  const now = new Date().toISOString();
  return {
    contractVersion: USIC_CURRENT_VERSION,
    systemId,
    name: `HTTP/REST Service (${new URL(baseUrl).hostname})`,
    description:
      'Genuine outbound HTTP/HTTPS REST adapter issuing real network probes and GET requests to validated public endpoints with SSRF protection.',
    classification: 'web_service',
    origin: 'remote_network',
    manufacturer: {
      name: 'Standard HTTP/REST Service',
      model: 'Generic REST v1',
    },
    interfaces: [
      {
        id: 'iface.rest.http',
        name: 'HTTP/HTTPS REST Interface',
        protocol: 'rest',
        version: '1.0.0',
        description: 'Standard JSON over HTTPS REST interface.',
        encoding: 'json',
      },
    ],
    capabilities: [
      {
        capabilityId: 'cap.http.probe',
        name: 'Live HTTP Endpoint Probe',
        category: 'web_service',
        version: '1.0.0',
        description: 'Performs a real outbound HTTP GET request to a validated public URL and returns status, content-type, size, and latency.',
        requiredPermissions: ['http:outbound:read'],
        operations: ['op.rest.get'],
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string' },
          },
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          required: ['statusCode', 'ok', 'latencyMs', 'url', 'contentType', 'byteLength'],
          properties: {
            statusCode: { type: 'integer' },
            ok: { type: 'boolean' },
            latencyMs: { type: 'number' },
            url: { type: 'string' },
            contentType: { type: 'string' },
            byteLength: { type: 'integer' },
          },
        },
        dataPlaneSupported: true,
      },
    ],
    requiredCapabilities: [],
    resources: [
      {
        resourceId: 'res.http.outbound',
        type: 'network',
        description: 'Real outbound HTTPS network client with SSRF private-IP protection',
      },
    ],
    resourceRequirements: [],
    endpoints: [
      {
        endpointId: 'ep.rest.primary',
        protocol: 'rest',
        uri: baseUrl,
        plane: 'dual',
        tlsRequired: baseUrl.startsWith('https://'),
      },
    ],
    supportedProtocols: ['http', 'rest'],
    authentication: {
      required: true,
      schemes: ['bearer_token', 'session_token'],
      description: 'Requires SoSC session authorization before issuing outbound HTTP requests.',
    },
    permissions: [
      {
        scope: 'http:outbound:read',
        description: 'Issue read-only HTTP GET requests to the configured public endpoint.',
        sensitivity: 'medium',
        requiresUserApproval: false,
      },
    ],
    operationalState: 'ready',
    healthStatus: 'unknown',
    operations: [
      {
        operationId: 'op.rest.get',
        name: 'Execute Live HTTP GET',
        description: 'Issues a live HTTP GET request to the configured base URL + optional path.',
        capabilityId: 'cap.http.probe',
        requiredPermissions: ['http:outbound:read'],
        requiresApproval: false,
        idempotent: true,
        inputSchema: {
          type: 'object',
          properties: { path: { type: 'string' } },
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          required: ['statusCode', 'ok', 'latencyMs', 'url', 'contentType', 'byteLength'],
          properties: {
            statusCode: { type: 'integer' },
            ok: { type: 'boolean' },
            latencyMs: { type: 'number' },
            url: { type: 'string' },
            contentType: { type: 'string' },
            byteLength: { type: 'integer' },
          },
        },
        errorDefinitions: [
          { code: 'SSRF_BLOCKED', description: 'Target URL targets a blocked private/loopback address', retryable: false, httpStatusEquivalent: 403 },
          { code: 'HTTP_NETWORK_ERROR', description: 'Outbound network request failed or timed out', retryable: true, httpStatusEquivalent: 502 },
        ],
        timeoutMs: 8000,
      },
    ],
    errorDefinitions: [],
    compatibility: {
      usicMinVersion: '1.0.0',
      requiredProtocols: ['rest'],
      platformTags: ['http', 'rest', 'web-service', 'remote-network'],
    },
    createdAt: now,
    updatedAt: now,
  };
}

export const EXAMPLE_CONTRACTS: Record<string, () => USICContract> = {
  host_runtime: () => createHostRuntimeContract(),
  workspace_inbox: () => createWorkspaceInboxContract(),
  rest_service: () => createGenericRestServiceContract(),
};
