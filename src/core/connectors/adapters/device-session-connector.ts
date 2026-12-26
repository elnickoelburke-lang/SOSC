import { execFile } from 'node:child_process';
import net from 'node:net';
import { promisify } from 'node:util';
import { OperationDefinition, USICContract } from '../../usic/types.js';
import { fetchPeerEndpoint } from '../../udca/federation.js';
import { BaseConnector } from '../base-connector.js';
import { ConnectorCategory, ConnectorOperationRequest } from '../types.js';
import { safeOutboundFetch } from './generic-rest.js';

const execFileAsync = promisify(execFile);

export type DeviceSessionTransportKind =
  | 'udca_peer_http'
  | 'http_endpoint'
  | 'tcp_socket'
  | 'adb_android'
  | 'detected_only';

export type CapabilityExecutionReadiness =
  | 'executable'
  | 'connected_unverified'
  | 'detected_only'
  | 'requires_bridge';

export interface DeviceSessionSpec {
  systemId: string;
  name: string;
  classification: USICContract['classification'];
  transportKind: DeviceSessionTransportKind;
  endpointUri: string;
  connectorId?: string;
  manufacturerName?: string;
  adbSerial?: string;
  authBearerToken?: string;
  discoveredVia?: string;
  allowPrivateLanFederation?: boolean;
  liveDetails?: Record<string, unknown>;
}

function sanitizeId(raw: string): string {
  return (
    raw
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 64) || 'device'
  );
}

function parseTcpTarget(endpointUri: string): { host: string; port: number } | null {
  try {
    const normalized = endpointUri.includes('://') ? endpointUri : `tcp://${endpointUri}`;
    const u = new URL(normalized);
    const port = Number(u.port || (u.protocol === 'https:' || u.protocol === 'wss:' ? 443 : 80));
    if (!u.hostname || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host: u.hostname, port };
  } catch {
    return null;
  }
}

async function probeTcpSocket(
  host: string,
  port: number,
  timeoutMs = 3000,
  payload?: Buffer
): Promise<{
  reachable: boolean;
  latencyMs: number;
  responseBytes: number;
  responseUtf8Preview: string;
  responseHexPreview: string;
  error?: string;
}> {
  const started = Date.now();
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const chunks: Buffer[] = [];

    const finish = (reachable: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // Ignore cleanup errors
      }
      const combined = Buffer.concat(chunks);
      resolve({
        reachable,
        latencyMs: Math.max(1, Date.now() - started),
        responseBytes: combined.byteLength,
        responseUtf8Preview: combined.subarray(0, 512).toString('utf8').replace(/[^\x20-\x7e\r\n\t]/g, '.'),
        responseHexPreview: combined.subarray(0, 128).toString('hex'),
        error,
      });
    };

    socket.setTimeout(timeoutMs);
    socket.once('timeout', () => {
      if (payload && chunks.length > 0) {
        finish(true);
      } else {
        finish(false, `TCP connection to ${host}:${port} timed out after ${timeoutMs}ms.`);
      }
    });
    socket.once('error', (err) => finish(false, err.message));

    socket.connect(port, host, () => {
      if (!payload || payload.byteLength === 0) {
        finish(true);
        return;
      }
      socket.write(payload);
      // Give the remote device a brief window to respond before closing if it stays open
      setTimeout(() => {
        if (!settled) finish(true);
      }, Math.min(800, timeoutMs));
    });

    socket.on('data', (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      if (chunks.reduce((sum, b) => sum + b.byteLength, 0) >= 4096) {
        finish(true);
      }
    });

    socket.once('end', () => finish(true));
  });
}

async function runAdbSafe(serial: string, args: string[], timeoutMs = 4000): Promise<string> {
  if (!/^[a-zA-Z0-9.:_-]+$/.test(serial)) {
    throw new Error(`Invalid ADB device serial "${serial}".`);
  }
  const { stdout } = await execFileAsync('adb', ['-s', serial, ...args], {
    timeout: timeoutMs,
    maxBuffer: 256 * 1024,
  });
  return stdout.trim();
}

/**
 * Genuine transport-backed DeviceSessionConnector for discovered external devices.
 *
 * Unlike a static discovery stub, this connector:
 * - Opens and verifies a real communication session matching the device's actual transport
 *   (`udca_peer_http`, `http_endpoint`, `tcp_socket`, `adb_android`, or honest `detected_only`).
 * - Exposes device-specific executable operations tailored to that transport's real capabilities.
 * - Executes live operations over the real transport and fails closed when a bridge/device is unavailable.
 */
export class DeviceSessionConnector extends BaseConnector {
  readonly connectorId: string;
  readonly category: ConnectorCategory;
  readonly origin = 'remote_network' as const;
  readonly version = '1.0.0';

  private readonly spec: DeviceSessionSpec;
  private lastVerifiedAt: string | null = null;
  private sessionVerified = false;
  private sessionNote = 'Not yet connected.';

  constructor(spec: DeviceSessionSpec) {
    super();
    this.spec = { ...spec };
    this.connectorId = spec.connectorId || `conn.device.${sanitizeId(spec.systemId)}`;
    this.category = this.mapCategory(spec.transportKind);
    this.config = {
      endpointUri: spec.endpointUri,
      timeoutMs: 6000,
      retryLimit: 1,
      metadata: {
        connectorKind: 'device_session',
        transportKind: spec.transportKind,
        discoveredVia: spec.discoveredVia ?? spec.transportKind,
        adbSerial: spec.adbSerial,
        allowPrivateLanFederation: Boolean(spec.allowPrivateLanFederation),
        deviceSessionSpec: {
          systemId: spec.systemId,
          name: spec.name,
          classification: spec.classification,
          transportKind: spec.transportKind,
          endpointUri: spec.endpointUri,
          manufacturerName: spec.manufacturerName,
          adbSerial: spec.adbSerial,
          discoveredVia: spec.discoveredVia,
          allowPrivateLanFederation: Boolean(spec.allowPrivateLanFederation),
          liveDetails: spec.liveDetails,
        },
      },
    };
  }

  private mapCategory(kind: DeviceSessionTransportKind): ConnectorCategory {
    switch (kind) {
      case 'adb_android':
        return 'android';
      case 'udca_peer_http':
      case 'http_endpoint':
        return 'rest_service';
      case 'tcp_socket':
        return 'ethernet';
      default:
        return 'third_party';
    }
  }

  getTransportKind(): DeviceSessionTransportKind {
    return this.spec.transportKind;
  }

  getExecutionReadiness(): CapabilityExecutionReadiness {
    if (this.spec.transportKind === 'detected_only') return 'requires_bridge';
    if (this.sessionVerified && (this.status === 'connected' || this.status === 'authenticated')) {
      return 'executable';
    }
    if (this.status === 'connected' || this.status === 'authenticated') {
      return 'connected_unverified';
    }
    return 'detected_only';
  }

  getSessionSummary() {
    return {
      connectorId: this.connectorId,
      systemId: this.spec.systemId,
      transportKind: this.spec.transportKind,
      endpointUri: this.spec.endpointUri,
      status: this.status,
      sessionVerified: this.sessionVerified,
      executionReadiness: this.getExecutionReadiness(),
      lastVerifiedAt: this.lastVerifiedAt,
      sessionNote: this.sessionNote,
    };
  }

  override async connect(): Promise<void> {
    await super.connect();
    // Perform real live session verification according to transport
    const verified = await this.verifyLiveSession();
    this.sessionVerified = verified.ok;
    this.sessionNote = verified.note;
    if (verified.ok) {
      this.lastVerifiedAt = new Date().toISOString();
      this.healthStatus = 'healthy';
      this.operationalState = 'ready';
    } else if (this.spec.transportKind === 'detected_only') {
      this.healthStatus = 'degraded';
      this.operationalState = 'degraded';
    } else {
      this.healthStatus = 'degraded';
      this.operationalState = 'degraded';
    }
  }

  private async verifyLiveSession(): Promise<{ ok: boolean; note: string }> {
    const timeoutMs = this.config.timeoutMs ?? 5000;
    try {
      if (this.spec.transportKind === 'udca_peer_http') {
        const base = this.spec.endpointUri.replace(/\/+$/, '');
        const headers: Record<string, string> = {
          Accept: 'application/json',
          ...(this.spec.authBearerToken ? { Authorization: `Bearer ${this.spec.authBearerToken}` } : {}),
        };
        const res = await fetchPeerEndpoint(`${base}/api/v1/udca/node-manifest`, {
          method: 'GET',
          timeoutMs,
          headers,
          allowPrivateLanFederation: Boolean(this.spec.allowPrivateLanFederation),
        });
        if (res.ok) {
          return { ok: true, note: `Verified live UDCA peer HTTP session (${res.status}) at ${base}.` };
        }
        const fallback = await fetchPeerEndpoint(`${base}/api/v1/overview`, {
          method: 'GET',
          timeoutMs,
          headers: { Accept: 'application/json' },
          allowPrivateLanFederation: Boolean(this.spec.allowPrivateLanFederation),
        });
        if (fallback.ok) {
          return { ok: true, note: `Verified live SoSC HTTP session (${fallback.status}) at ${base}.` };
        }
        return { ok: false, note: `Peer at ${base} responded with HTTP ${res.status}.` };
      }

      if (this.spec.transportKind === 'http_endpoint') {
        const { response, finalUrl } = await safeOutboundFetch(this.spec.endpointUri, { timeoutMs });
        return {
          ok: response.status < 500,
          note: `Verified live HTTP session (${response.status}) at ${finalUrl}.`,
        };
      }

      if (this.spec.transportKind === 'tcp_socket') {
        const target = parseTcpTarget(this.spec.endpointUri);
        if (!target) {
          return { ok: false, note: `Invalid TCP endpoint "${this.spec.endpointUri}".` };
        }
        const probe = await probeTcpSocket(target.host, target.port, timeoutMs);
        return {
          ok: probe.reachable,
          note: probe.reachable
            ? `Verified live TCP session to ${target.host}:${target.port} (${probe.latencyMs}ms).`
            : probe.error || `TCP endpoint ${target.host}:${target.port} unreachable.`,
        };
      }

      if (this.spec.transportKind === 'adb_android') {
        const serial = this.spec.adbSerial || '';
        if (!serial) {
          return { ok: false, note: 'ADB serial not specified; cannot establish ADB bridge session.' };
        }
        const state = await runAdbSafe(serial, ['get-state'], timeoutMs);
        const ok = state === 'device';
        return {
          ok,
          note: ok
            ? `Verified live USB/TCP ADB session with Android device "${serial}".`
            : `ADB device "${serial}" state is "${state}" (must be authorized "device").`,
        };
      }

      return {
        ok: false,
        note: 'Device was detected via browser/passive scan only; no server-side command execution bridge is attached.',
      };
    } catch (err) {
      return {
        ok: false,
        note: `Session verification failed: ${(err as Error).message}`,
      };
    }
  }

  protected buildContract(): USICContract {
    const nowIso = new Date().toISOString();
    const proto =
      this.spec.transportKind === 'tcp_socket'
        ? 'tcp'
        : this.spec.transportKind === 'adb_android'
        ? 'native_ipc'
        : 'http';

    const capabilities: USICContract['capabilities'] = [];
    const operations: OperationDefinition[] = [];
    const permissions: USICContract['permissions'] = [];

    if (this.spec.transportKind === 'udca_peer_http') {
      capabilities.push(
        {
          capabilityId: 'cap.peer.identity',
          name: 'Device Information',
          category: 'device_info',
          version: '1.0.0',
          description: 'Read verified node identity, platform details, and hardware summary from the connected SoSC device.',
          requiredPermissions: ['peer.device.read'],
          operations: ['op.peer.device_info'],
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: { nodeId: { type: 'string' }, platform: { type: 'string' } } },
          dataPlaneSupported: false,
        },
        {
          capabilityId: 'cap.peer.status',
          name: 'System Status',
          category: 'telemetry',
          version: '1.0.0',
          description: 'Inspect live resources, connected devices, memory, and operational readiness.',
          requiredPermissions: ['peer.status.read'],
          operations: ['op.peer.system_status', 'op.peer.list_capabilities'],
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: { status: { type: 'string' } } },
          dataPlaneSupported: false,
        },
        {
          capabilityId: 'cap.peer.control',
          name: 'Authorized Device Operations',
          category: 'execution',
          version: '1.0.0',
          description: 'Send an authorized operation or message to the connected SoSC peer device.',
          requiredPermissions: ['peer.action.execute'],
          operations: ['op.peer.execute_action'],
          inputSchema: {
            type: 'object',
            properties: {
              actionId: { type: 'string' },
              parameters: { type: 'object' },
            },
          },
          outputSchema: { type: 'object', properties: { delivered: { type: 'boolean' } } },
          dataPlaneSupported: true,
        }
      );

      permissions.push(
        {
          scope: 'peer.device.read',
          description: 'Read verified identity and hardware details from the connected device.',
          sensitivity: 'low',
          requiresUserApproval: false,
        },
        {
          scope: 'peer.status.read',
          description: 'Read live operational status and capabilities from the connected device.',
          sensitivity: 'low',
          requiresUserApproval: false,
        },
        {
          scope: 'peer.action.execute',
          description: 'Execute an authorized operation on the connected device.',
          sensitivity: 'high',
          requiresUserApproval: true,
        }
      );

      operations.push(
        {
          operationId: 'op.peer.device_info',
          name: 'Device information',
          description: 'Read verified device identity, operating system, and platform details.',
          capabilityId: 'cap.peer.identity',
          requiredPermissions: ['peer.device.read'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'PEER_UNREACHABLE', description: 'Device did not respond.', retryable: true }],
          timeoutMs: 5000,
        },
        {
          operationId: 'op.peer.system_status',
          name: 'System status',
          description: 'Inspect live memory, battery, health, and resource availability.',
          capabilityId: 'cap.peer.status',
          requiredPermissions: ['peer.status.read'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'PEER_UNREACHABLE', description: 'Device did not respond.', retryable: true }],
          timeoutMs: 5000,
        },
        {
          operationId: 'op.peer.list_capabilities',
          name: 'Inspect device features',
          description: 'Read the live list of features and capabilities offered by this device.',
          capabilityId: 'cap.peer.status',
          requiredPermissions: ['peer.status.read'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'PEER_UNREACHABLE', description: 'Device did not respond.', retryable: true }],
          timeoutMs: 5000,
        },
        {
          operationId: 'op.peer.execute_action',
          name: 'Run device command',
          description: 'Send an authorized command to the connected device over its verified session.',
          capabilityId: 'cap.peer.control',
          requiredPermissions: ['peer.action.execute'],
          requiresApproval: true,
          idempotent: false,
          inputSchema: {
            type: 'object',
            properties: {
              actionId: { type: 'string' },
              parameters: { type: 'object' },
            },
          },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'PEER_EXECUTION_FAILED', description: 'Remote command rejected or failed.', retryable: false }],
          timeoutMs: 8000,
        }
      );
    } else if (this.spec.transportKind === 'adb_android') {
      capabilities.push(
        {
          capabilityId: 'cap.android.device_info',
          name: 'Device Information',
          category: 'android',
          version: '1.0.0',
          description: 'Read model, Android version, ABI, and build properties via Android Debug Bridge.',
          requiredPermissions: ['android.adb.read'],
          operations: ['op.adb.device_info'],
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          dataPlaneSupported: false,
        },
        {
          capabilityId: 'cap.android.system_status',
          name: 'System Status',
          category: 'android',
          version: '1.0.0',
          description: 'Inspect live battery level, charging state, and memory usage.',
          requiredPermissions: ['android.adb.read'],
          operations: ['op.adb.system_status'],
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          dataPlaneSupported: false,
        },
        {
          capabilityId: 'cap.android.files',
          name: 'File Operations',
          category: 'android',
          version: '1.0.0',
          description: 'List permitted files in the Android device Download directory.',
          requiredPermissions: ['android.adb.files.read'],
          operations: ['op.adb.list_files'],
          inputSchema: { type: 'object', properties: { directory: { type: 'string' } } },
          outputSchema: { type: 'object', properties: {} },
          dataPlaneSupported: true,
        }
      );

      permissions.push(
        {
          scope: 'android.adb.read',
          description: 'Read device model, OS version, battery, and memory via authorized ADB session.',
          sensitivity: 'low',
          requiresUserApproval: false,
        },
        {
          scope: 'android.adb.files.read',
          description: 'Inspect permitted user directories on the connected Android device.',
          sensitivity: 'medium',
          requiresUserApproval: true,
        }
      );

      operations.push(
        {
          operationId: 'op.adb.device_info',
          name: 'Device information',
          description: 'Read model, manufacturer, Android version, and CPU ABI via USB/TCP ADB.',
          capabilityId: 'cap.android.device_info',
          requiredPermissions: ['android.adb.read'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'ADB_BRIDGE_UNAVAILABLE', description: 'ADB binary or device authorization unavailable.', retryable: true }],
          timeoutMs: 5000,
        },
        {
          operationId: 'op.adb.system_status',
          name: 'System status',
          description: 'Inspect live battery percentage, temperature, and available RAM.',
          capabilityId: 'cap.android.system_status',
          requiredPermissions: ['android.adb.read'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'ADB_BRIDGE_UNAVAILABLE', description: 'ADB bridge unavailable.', retryable: true }],
          timeoutMs: 5000,
        },
        {
          operationId: 'op.adb.list_files',
          name: 'File operations',
          description: 'List permitted files in /sdcard/Download on the connected Android device.',
          capabilityId: 'cap.android.files',
          requiredPermissions: ['android.adb.files.read'],
          requiresApproval: true,
          idempotent: true,
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'ADB_BRIDGE_UNAVAILABLE', description: 'ADB bridge unavailable.', retryable: true }],
          timeoutMs: 5000,
        }
      );
    } else if (this.spec.transportKind === 'tcp_socket') {
      capabilities.push(
        {
          capabilityId: 'cap.socket.session',
          name: 'Network Connection Check',
          category: 'network',
          version: '1.0.0',
          description: 'Verify live TCP connectivity and response latency to this network device.',
          requiredPermissions: ['socket.session.read'],
          operations: ['op.socket.ping_session'],
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          dataPlaneSupported: false,
        },
        {
          capabilityId: 'cap.socket.exchange',
          name: 'Send Device Command Frame',
          category: 'network',
          version: '1.0.0',
          description: 'Send an authorized UTF-8 or hexadecimal command payload over the live TCP session.',
          requiredPermissions: ['socket.exchange.write'],
          operations: ['op.socket.exchange_frame'],
          inputSchema: {
            type: 'object',
            properties: {
              payloadUtf8: { type: 'string' },
              payloadHex: { type: 'string' },
            },
          },
          outputSchema: { type: 'object', properties: {} },
          dataPlaneSupported: true,
        }
      );

      permissions.push(
        {
          scope: 'socket.session.read',
          description: 'Check live TCP reachability and latency.',
          sensitivity: 'low',
          requiresUserApproval: false,
        },
        {
          scope: 'socket.exchange.write',
          description: 'Send a live command frame over the TCP socket.',
          sensitivity: 'high',
          requiresUserApproval: true,
        }
      );

      operations.push(
        {
          operationId: 'op.socket.ping_session',
          name: 'Check connection',
          description: 'Open a live TCP connection and verify device reachability and response time.',
          capabilityId: 'cap.socket.session',
          requiredPermissions: ['socket.session.read'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'TCP_UNREACHABLE', description: 'Endpoint did not accept TCP connection.', retryable: true }],
          timeoutMs: 4000,
        },
        {
          operationId: 'op.socket.exchange_frame',
          name: 'Send command payload',
          description: 'Transmit an authorized payload to the network device and capture its live response.',
          capabilityId: 'cap.socket.exchange',
          requiredPermissions: ['socket.exchange.write'],
          requiresApproval: true,
          idempotent: false,
          inputSchema: {
            type: 'object',
            properties: {
              payloadUtf8: { type: 'string' },
              payloadHex: { type: 'string' },
            },
          },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'TCP_EXCHANGE_FAILED', description: 'Socket exchange failed.', retryable: true }],
          timeoutMs: 5000,
        }
      );
    } else if (this.spec.transportKind === 'http_endpoint') {
      capabilities.push({
        capabilityId: 'cap.http.endpoint',
        name: 'HTTP Device Inspection',
        category: 'rest_service',
        version: '1.0.0',
        description: 'Inspect live status, headers, and readable paths on this HTTP/HTTPS device or service.',
        requiredPermissions: ['http.endpoint.read'],
        operations: ['op.http.device_info', 'op.http.read_resource'],
        inputSchema: { type: 'object', properties: { path: { type: 'string' } } },
        outputSchema: { type: 'object', properties: {} },
        dataPlaneSupported: true,
      });

      permissions.push({
        scope: 'http.endpoint.read',
        description: 'Send SSRF-protected HTTP GET requests to this endpoint.',
        sensitivity: 'low',
        requiresUserApproval: false,
      });

      operations.push(
        {
          operationId: 'op.http.device_info',
          name: 'Device information',
          description: 'Check live HTTP reachability, status code, response latency, and server headers.',
          capabilityId: 'cap.http.endpoint',
          requiredPermissions: ['http.endpoint.read'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: { type: 'object', properties: {} },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'HTTP_UNREACHABLE', description: 'Endpoint unreachable.', retryable: true }],
          timeoutMs: 6000,
        },
        {
          operationId: 'op.http.read_resource',
          name: 'Read endpoint data',
          description: 'Fetch live data from a relative path on this HTTP endpoint.',
          capabilityId: 'cap.http.endpoint',
          requiredPermissions: ['http.endpoint.read'],
          requiresApproval: false,
          idempotent: true,
          inputSchema: { type: 'object', properties: { path: { type: 'string' } } },
          outputSchema: { type: 'object', properties: {} },
          errorDefinitions: [{ code: 'HTTP_UNREACHABLE', description: 'Endpoint unreachable.', retryable: true }],
          timeoutMs: 6000,
        }
      );
    } else {
      // Honest detected_only: clearly communicates no execution bridge is attached
      capabilities.push({
        capabilityId: 'cap.device.detected_metadata',
        name: 'Detected Device Record (Bridge Required)',
        category: 'hardware_device',
        version: '1.0.0',
        description:
          'Device was detected passively or via browser prompt. Attach a compatible host/agent bridge before executing device commands.',
        requiredPermissions: ['device.metadata.read'],
        operations: ['op.device.read_metadata'],
        inputSchema: { type: 'object', properties: {} },
        outputSchema: { type: 'object', properties: {} },
        dataPlaneSupported: false,
      });
      permissions.push({
        scope: 'device.metadata.read',
        description: 'Read recorded discovery metadata for this detected device.',
        sensitivity: 'low',
        requiresUserApproval: false,
      });
      operations.push({
        operationId: 'op.device.read_metadata',
        name: 'Inspect recorded details',
        description: 'View verified discovery details and bridge requirements (cannot execute remote commands without a bridge).',
        capabilityId: 'cap.device.detected_metadata',
        requiredPermissions: ['device.metadata.read'],
        requiresApproval: false,
        idempotent: true,
        inputSchema: { type: 'object', properties: {} },
        outputSchema: { type: 'object', properties: {} },
        errorDefinitions: [],
        timeoutMs: 2000,
      });
    }

    return {
      contractVersion: '1.0.0',
      systemId: this.spec.systemId,
      name: this.spec.name,
      description: `Live ${this.spec.transportKind} device session (${this.spec.endpointUri}).`,
      classification: this.spec.classification,
      origin: 'remote_network',
      manufacturer: {
        name: this.spec.manufacturerName || this.spec.discoveredVia || 'Connected Device',
      },
      interfaces: [
        {
          id: 'iface.session',
          name: `${this.spec.name} Session Interface`,
          protocol: proto,
          version: '1.0.0',
          description: `Transport-backed ${this.spec.transportKind} session.`,
          encoding: 'json',
        },
      ],
      capabilities,
      requiredCapabilities: [],
      resources: [
        {
          resourceId: `res.session.${sanitizeId(this.spec.systemId)}`,
          type: 'network',
          description: `Session channel for ${this.spec.name}`,
        },
      ],
      resourceRequirements: [],
      endpoints: [
        {
          endpointId: 'ep.session',
          protocol: proto,
          uri: this.spec.endpointUri,
          plane: 'dual',
          tlsRequired: this.spec.endpointUri.startsWith('https://'),
        },
      ],
      supportedProtocols: [proto],
      authentication: {
        required: true,
        schemes: ['session_token'],
        description: 'Enforced by SoSC SDIM, SecurityEngine permissions, and URAL arbitration.',
      },
      permissions,
      operationalState: this.operationalState,
      healthStatus: this.healthStatus,
      operations,
      errorDefinitions: [
        { code: 'DEVICE_SESSION_UNAVAILABLE', description: 'Live device session unreachable.', retryable: true },
      ],
      compatibility: {
        usicMinVersion: '1.0.0',
        requiredProtocols: [proto],
        platformTags: ['device_session_connector', this.spec.transportKind],
      },
      extensions: {
        deviceSession: {
          namespace: 'deviceSession',
          version: '1.0.0',
          data: {
            transportKind: this.spec.transportKind,
            executionReadiness: this.getExecutionReadiness(),
            sessionVerified: this.sessionVerified,
            sessionNote: this.sessionNote,
            adbSerial: this.spec.adbSerial,
            discoveredVia: this.spec.discoveredVia,
            liveDetails: this.spec.liveDetails ?? {},
          },
        },
      },
      createdAt: nowIso,
      updatedAt: nowIso,
    };
  }

  protected async executeNativeOperation(
    operationId: string,
    input: Record<string, unknown>,
    _request: ConnectorOperationRequest
  ): Promise<Record<string, unknown>> {
    const timeoutMs = this.config.timeoutMs ?? 6000;

    // 1. UDCA / SoSC HTTP Peer Device Operations (real HTTP calls to external SoSC / Android / Windows agent)
    if (this.spec.transportKind === 'udca_peer_http') {
      const base = this.spec.endpointUri.replace(/\/+$/, '');
      const headers: Record<string, string> = {
        Accept: 'application/json',
        ...(this.spec.authBearerToken ? { Authorization: `Bearer ${this.spec.authBearerToken}` } : {}),
      };

      const fetchPeerJson = async (relPath: string, method: 'GET' | 'POST' = 'GET', body?: unknown) => {
        const started = Date.now();
        const res = await fetchPeerEndpoint(`${base}${relPath}`, {
          method,
          timeoutMs,
          headers: body ? { ...headers, 'Content-Type': 'application/json' } : headers,
          body: body ? JSON.stringify(body) : undefined,
          allowPrivateLanFederation: Boolean(this.spec.allowPrivateLanFederation),
        });
        const text = await res.text();
        let json: unknown = null;
        try {
          json = text ? JSON.parse(text) : null;
        } catch {
          json = { rawPreview: text.slice(0, 400) };
        }
        if (!res.ok) {
          throw new Error(`Peer ${base}${relPath} returned HTTP ${res.status}: ${text.slice(0, 200)}`);
        }
        return {
          statusCode: res.status,
          latencyMs: Math.max(1, Date.now() - started),
          endpoint: `${base}${relPath}`,
          data: json,
        };
      };

      if (operationId === 'op.peer.device_info') {
        const res = await fetchPeerJson('/api/v1/udca/node-manifest', 'GET');
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'udca_peer_http',
          ...res,
        };
      }

      if (operationId === 'op.peer.system_status') {
        const res = await fetchPeerJson('/api/v1/overview', 'GET');
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'udca_peer_http',
          ...res,
        };
      }

      if (operationId === 'op.peer.list_capabilities') {
        const res = await fetchPeerJson('/api/v1/capabilities', 'GET');
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'udca_peer_http',
          ...res,
        };
      }

      if (operationId === 'op.peer.execute_action') {
        const actionId =
          typeof input.actionId === 'string' && input.actionId.trim()
            ? input.actionId.trim()
            : 'eac.device.discover_local_host';
        const parameters =
          input.parameters && typeof input.parameters === 'object'
            ? (input.parameters as Record<string, unknown>)
            : {};
        const res = await fetchPeerJson('/api/v1/eac/commands', 'POST', {
          title: `Remote coordinated action: ${actionId}`,
          steps: [{ actionId, parameters }],
          source: 'device_operations',
        });
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'udca_peer_http',
          executedActionId: actionId,
          ...res,
        };
      }
    }

    // 2. Android Debug Bridge (ADB) Real USB/TCP Device Operations
    if (this.spec.transportKind === 'adb_android') {
      const serial = this.spec.adbSerial || '';
      if (!serial) {
        throw new Error('ADB_BRIDGE_UNAVAILABLE: No ADB device serial bound to this session.');
      }

      if (operationId === 'op.adb.device_info') {
        const [model, manufacturer, release, abi] = await Promise.all([
          runAdbSafe(serial, ['shell', 'getprop', 'ro.product.model'], timeoutMs),
          runAdbSafe(serial, ['shell', 'getprop', 'ro.product.manufacturer'], timeoutMs),
          runAdbSafe(serial, ['shell', 'getprop', 'ro.build.version.release'], timeoutMs),
          runAdbSafe(serial, ['shell', 'getprop', 'ro.product.cpu.abi'], timeoutMs),
        ]);
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'adb_android',
          serial,
          manufacturer,
          model,
          androidRelease: release,
          cpuAbi: abi,
        };
      }

      if (operationId === 'op.adb.system_status') {
        const batteryRaw = await runAdbSafe(serial, ['shell', 'dumpsys', 'battery'], timeoutMs);
        const levelMatch = /level:\s*(\d+)/i.exec(batteryRaw);
        const tempMatch = /temperature:\s*(\d+)/i.exec(batteryRaw);
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'adb_android',
          serial,
          batteryPct: levelMatch ? Number(levelMatch[1]) : null,
          temperatureC: tempMatch ? Number(tempMatch[1]) / 10 : null,
        };
      }

      if (operationId === 'op.adb.list_files') {
        const out = await runAdbSafe(serial, ['shell', 'ls', '-la', '/sdcard/Download'], timeoutMs);
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'adb_android',
          serial,
          directory: '/sdcard/Download',
          entries: out.split('\n').filter(Boolean).slice(0, 60),
        };
      }
    }

    // 3. Real TCP Socket Device Operations
    if (this.spec.transportKind === 'tcp_socket') {
      const target = parseTcpTarget(this.spec.endpointUri);
      if (!target) {
        throw new Error(`Invalid TCP socket target "${this.spec.endpointUri}".`);
      }

      if (operationId === 'op.socket.ping_session') {
        const probe = await probeTcpSocket(target.host, target.port, timeoutMs);
        if (!probe.reachable) {
          throw new Error(probe.error || `TCP endpoint ${target.host}:${target.port} unreachable.`);
        }
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'tcp_socket',
          host: target.host,
          port: target.port,
          reachable: true,
          latencyMs: probe.latencyMs,
        };
      }

      if (operationId === 'op.socket.exchange_frame') {
        let buf: Buffer;
        if (typeof input.payloadHex === 'string' && input.payloadHex.trim()) {
          const clean = input.payloadHex.replace(/[\s:-]+/g, '');
          if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
            throw new Error('payloadHex must be an even-length hexadecimal string.');
          }
          buf = Buffer.from(clean, 'hex');
        } else {
          const text = typeof input.payloadUtf8 === 'string' && input.payloadUtf8.length > 0 ? input.payloadUtf8 : 'PING\r\n';
          buf = Buffer.from(text, 'utf8');
        }
        const probe = await probeTcpSocket(target.host, target.port, timeoutMs, buf);
        if (!probe.reachable) {
          throw new Error(probe.error || `TCP exchange to ${target.host}:${target.port} failed.`);
        }
        this.sessionVerified = true;
        this.lastVerifiedAt = new Date().toISOString();
        return {
          verifiedLiveExecution: true,
          transport: 'tcp_socket',
          host: target.host,
          port: target.port,
          bytesSent: buf.byteLength,
          responseBytes: probe.responseBytes,
          responseUtf8Preview: probe.responseUtf8Preview,
          responseHexPreview: probe.responseHexPreview,
          latencyMs: probe.latencyMs,
        };
      }
    }

    // 4. Real SSRF-protected HTTP Endpoint Device Operations
    if (this.spec.transportKind === 'http_endpoint') {
      const subPath =
        operationId === 'op.http.read_resource' && typeof input.path === 'string' && input.path.trim()
          ? input.path.trim()
          : '/';
      const targetUrl = new URL(subPath, this.spec.endpointUri).toString();
      const started = Date.now();
      const { response, finalUrl, redirectCount } = await safeOutboundFetch(targetUrl, { timeoutMs });
      const buf = Buffer.from(await response.arrayBuffer());
      this.sessionVerified = response.status < 500;
      this.lastVerifiedAt = new Date().toISOString();
      return {
        verifiedLiveExecution: true,
        transport: 'http_endpoint',
        url: finalUrl,
        statusCode: response.status,
        ok: response.ok,
        redirectCount,
        latencyMs: Math.max(1, Date.now() - started),
        contentType: response.headers.get('content-type') ?? 'unknown',
        byteLength: buf.byteLength,
        preview: buf.subarray(0, 512).toString('utf8'),
      };
    }

    // 5. Detected-only fallback (honestly reports bridge requirement)
    if (operationId === 'op.device.read_metadata') {
      return {
        verifiedLiveExecution: false,
        executionReadiness: 'requires_bridge',
        systemId: this.spec.systemId,
        name: this.spec.name,
        discoveredVia: this.spec.discoveredVia ?? 'passive',
        liveDetails: this.spec.liveDetails ?? {},
        note: 'Device metadata inspected. Install/pair the SoSC device agent or attach a supported host bridge (UDCA HTTP, ADB, TCP, or UPF) to execute device commands.',
      };
    }

    throw new Error(`Unsupported operation "${operationId}" for transport "${this.spec.transportKind}".`);
  }
}
