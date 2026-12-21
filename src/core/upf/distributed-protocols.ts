import crypto from 'node:crypto';
import { DecodedProtocolFrame, ProtocolReceiverAdapter, UniversalNormalizedMessage } from './types.js';

// ============================================================================
// 1. CloudEvents v1.0 Structured JSON Envelope Adapter
// ============================================================================

export interface CloudEventEnvelope {
  specversion: '1.0';
  id: string;
  source: string;
  type: string;
  time: string;
  datacontenttype?: string;
  subject?: string;
  data?: unknown;
}

export function createCloudEventEnvelope(params: {
  source: string;
  type: string;
  data?: unknown;
  subject?: string;
  id?: string;
}): CloudEventEnvelope {
  return {
    specversion: '1.0',
    id: params.id ?? `ce_${crypto.randomBytes(8).toString('hex')}`,
    source: params.source,
    type: params.type,
    time: new Date().toISOString(),
    datacontenttype: 'application/json',
    ...(params.subject ? { subject: params.subject } : {}),
    data: params.data ?? {},
  };
}

export const cloudEventsProtocolAdapter: ProtocolReceiverAdapter = {
  protocolId: 'cloudevents_v1',
  name: 'CloudEvents v1.0 Event Envelope',
  osiLayer: 7,
  spannedLayers: [6, 7],
  version: '1.0',
  supportsEncode: true,
  declaredCapabilities: ['cloudevents_pub_sub', 'event_interoperability'],
  requiredPermissions: ['messaging_publish'],
  hardwareRequirementNote: 'Pure protocol codec active in UPF; transport-agnostic across HTTP, WebSocket, NATS, and MQTT.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    try {
      const parsed = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
      if (
        parsed.specversion !== '1.0' ||
        typeof parsed.id !== 'string' ||
        typeof parsed.source !== 'string' ||
        typeof parsed.type !== 'string'
      ) {
        return null;
      }
      return {
        identified: true,
        protocolId: 'cloudevents_v1',
        protocolName: 'CloudEvents v1.0 Event Envelope',
        osiLayer: 7,
        spannedLayers: [6, 7],
        protocolVersion: '1.0',
        confidence: 0.99,
        framingType: 'cloudevents_json_v1',
        encoding: 'json',
        fields: {
          id: parsed.id,
          source: parsed.source,
          type: parsed.type,
          subject: parsed.subject,
          time: parsed.time,
          data: parsed.data,
        },
        payloadBytesHex: raw.toString('hex'),
        inferredCapabilities: ['cloudevents_pub_sub'],
        requiredPermissions: ['messaging_publish'],
        hardwareRequirementNote: 'Software protocol active.',
      };
    } catch {
      return null;
    }
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const env = createCloudEventEnvelope({
      id: msg.universalId,
      source: `urn:sosc:device:${msg.sourceDeviceId}`,
      type: `org.sosc.${msg.messageClass}.${msg.action}`,
      subject: msg.topicOrTarget,
      data: msg.attributes,
    });
    return Buffer.from(JSON.stringify(env), 'utf8');
  },
};

// ============================================================================
// 2. NATS / JetStream Wire Protocol (PUB / MSG / HPUB / SUB)
// ============================================================================

export const natsJetStreamProtocolAdapter: ProtocolReceiverAdapter = {
  protocolId: 'nats_jetstream',
  name: 'NATS / JetStream Messaging Protocol',
  osiLayer: 7,
  spannedLayers: [4, 7],
  version: 'NATS v2',
  supportsEncode: true,
  declaredCapabilities: ['nats_pubsub', 'jetstream_durable_events'],
  requiredPermissions: ['messaging_publish'],
  hardwareRequirementNote: 'Wire codec active in UPF; external NATS server is optional.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    const text = raw.toString('utf8');
    const crlf = text.indexOf('\r\n');
    if (crlf < 4) return null;
    const headerLine = text.slice(0, crlf);
    const pubMatch = headerLine.match(/^PUB\s+([^\s]+)\s+(?:([^\s]+)\s+)?(\d+)$/);
    const msgMatch = headerLine.match(/^MSG\s+([^\s]+)\s+([^\s]+)\s+(?:([^\s]+)\s+)?(\d+)$/);
    if (!pubMatch && !msgMatch) return null;
    const subject = pubMatch ? pubMatch[1]! : msgMatch![1]!;
    const byteLen = Number(pubMatch ? pubMatch[3] : msgMatch![4]);
    const bodyBuf = raw.subarray(crlf + 2, crlf + 2 + byteLen);
    return {
      identified: true,
      protocolId: 'nats_jetstream',
      protocolName: 'NATS / JetStream Messaging Protocol',
      osiLayer: 7,
      spannedLayers: [4, 7],
      protocolVersion: 'NATS v2',
      confidence: 0.96,
      framingType: 'nats_crlf_wire_frame',
      encoding: 'mixed',
      fields: {
        verb: pubMatch ? 'PUB' : 'MSG',
        subject,
        replyTo: pubMatch ? pubMatch[2] : msgMatch?.[3],
        payloadBytes: byteLen,
        payloadUtf8: bodyBuf.toString('utf8'),
      },
      payloadBytesHex: bodyBuf.toString('hex'),
      inferredCapabilities: ['nats_pubsub'],
      requiredPermissions: ['messaging_publish'],
      hardwareRequirementNote: 'Optional external NATS broker.',
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const subject = (msg.topicOrTarget || 'sosc.events').replace(/\s+/g, '.');
    const payload = Buffer.from(msg.payloadUtf8 ?? JSON.stringify(msg.attributes), 'utf8');
    return Buffer.concat([Buffer.from(`PUB ${subject} ${payload.length}\r\n`, 'utf8'), payload, Buffer.from('\r\n', 'utf8')]);
  },
};

// ============================================================================
// 3. gRPC Length-Prefixed Message Framing (1-byte compression flag + 4-byte BE length)
// ============================================================================

export const grpcFrameProtocolAdapter: ProtocolReceiverAdapter = {
  protocolId: 'grpc_http2_frame',
  name: 'gRPC Length-Prefixed Binary Framing',
  osiLayer: 6,
  spannedLayers: [5, 6, 7],
  version: 'gRPC over HTTP/2',
  supportsEncode: true,
  declaredCapabilities: ['grpc_rpc_framing'],
  requiredPermissions: ['rpc_invoke'],
  hardwareRequirementNote: 'Binary gRPC framing active in UPF.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 6) return null;
    const compressed = raw.readUInt8(0);
    if (compressed !== 0 && compressed !== 1) return null;
    const len = raw.readUInt32BE(1);
    if (len === 0 || raw.length !== 5 + len) return null;
    const payload = raw.subarray(5);
    // Avoid false positives on plain ASCII protocols unless payload looks protobuf/structured
    if (payload.subarray(0, 4).toString('ascii') === 'SMBP' || payload.subarray(0, 4).toString('ascii') === 'DCMV') {
      return null;
    }
    return {
      identified: true,
      protocolId: 'grpc_http2_frame',
      protocolName: 'gRPC Length-Prefixed Binary Framing',
      osiLayer: 6,
      spannedLayers: [5, 6, 7],
      protocolVersion: 'gRPC over HTTP/2',
      confidence: 0.72,
      framingType: 'grpc_u8flag_u32be_len',
      encoding: 'binary',
      fields: { compressed: compressed === 1, messageLength: len },
      payloadBytesHex: payload.toString('hex'),
      inferredCapabilities: ['grpc_rpc_framing'],
      requiredPermissions: ['rpc_invoke'],
      hardwareRequirementNote: 'Software framing ready.',
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const payload = msg.payloadHex
      ? Buffer.from(msg.payloadHex, 'hex')
      : Buffer.from(msg.payloadUtf8 ?? JSON.stringify(msg.attributes), 'utf8');
    const hdr = Buffer.alloc(5);
    hdr.writeUInt8(0, 0);
    hdr.writeUInt32BE(payload.length >>> 0, 1);
    return Buffer.concat([hdr, payload]);
  },
};

// ============================================================================
// 4. RFC 9171 DTN Bundle Protocol v7 (BPv7 Compact Binary Envelope)
// ============================================================================

export const dtnBundleProtocolAdapter: ProtocolReceiverAdapter = {
  protocolId: 'dtn_bpv7',
  name: 'DTN Bundle Protocol v7 (RFC 9171)',
  osiLayer: 7,
  spannedLayers: [4, 5, 7],
  version: 'BPv7 (RFC 9171)',
  supportsEncode: true,
  declaredCapabilities: ['dtn_store_and_forward', 'intermittent_link_delivery'],
  requiredPermissions: ['dtn_bundle_relay'],
  hardwareRequirementNote: 'DTN BPv7 framing and store-and-forward queue active for intermittent/offline links.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 10 || raw.subarray(0, 4).toString('ascii') !== 'BP7\x07') return null;
    try {
      const jsonLen = raw.readUInt32BE(4);
      if (raw.length < 8 + jsonLen) return null;
      const header = JSON.parse(raw.subarray(8, 8 + jsonLen).toString('utf8')) as {
        version: number;
        sourceEid: string;
        destinationEid: string;
        creationTimestampMs: number;
        lifetimeMs: number;
      };
      if (header.version !== 7 || !header.sourceEid || !header.destinationEid) return null;
      const payload = raw.subarray(8 + jsonLen);
      return {
        identified: true,
        protocolId: 'dtn_bpv7',
        protocolName: 'DTN Bundle Protocol v7 (RFC 9171)',
        osiLayer: 7,
        spannedLayers: [4, 5, 7],
        protocolVersion: 'BPv7 (RFC 9171)',
        confidence: 0.98,
        framingType: 'bpv7_bundle_envelope',
        encoding: 'mixed',
        fields: {
          version: header.version,
          sourceEid: header.sourceEid,
          destinationEid: header.destinationEid,
          creationTimestampMs: header.creationTimestampMs,
          lifetimeMs: header.lifetimeMs,
          payloadLength: payload.length,
        },
        payloadBytesHex: payload.toString('hex'),
        inferredCapabilities: ['dtn_store_and_forward'],
        requiredPermissions: ['dtn_bundle_relay'],
        hardwareRequirementNote: 'Software bundle relay operational.',
      };
    } catch {
      return null;
    }
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const headerJson = Buffer.from(
      JSON.stringify({
        version: 7,
        sourceEid: `dtn://${msg.sourceDeviceId}/sosc`,
        destinationEid: `dtn://${msg.topicOrTarget || 'broadcast'}/sosc`,
        creationTimestampMs: Date.now(),
        lifetimeMs: 3_600_000,
      }),
      'utf8'
    );
    const payload = msg.payloadHex
      ? Buffer.from(msg.payloadHex, 'hex')
      : Buffer.from(msg.payloadUtf8 ?? JSON.stringify(msg.attributes), 'utf8');
    const prefix = Buffer.alloc(8);
    prefix.write('BP7\x07', 0, 4, 'latin1');
    prefix.writeUInt32BE(headerJson.length >>> 0, 4);
    return Buffer.concat([prefix, headerJson, payload]);
  },
};

// ============================================================================
// 5. HMAC-SHA256 Replay-Protected Signed Webhooks
// ============================================================================

export function signWebhookPayload(
  payload: string | Buffer,
  secret: string,
  timestampSec = Math.floor(Date.now() / 1000)
): { signatureHeader: string; timestampSec: number } {
  const body = Buffer.isBuffer(payload) ? payload.toString('utf8') : payload;
  const mac = crypto.createHmac('sha256', secret).update(`${timestampSec}.${body}`, 'utf8').digest('hex');
  return { signatureHeader: `t=${timestampSec},v1=${mac}`, timestampSec };
}

export function verifyWebhookPayload(
  payload: string | Buffer,
  signatureHeader: string,
  secret: string,
  options: { maxSkewSeconds?: number; nowSec?: number } = {}
): { valid: boolean; reason?: string } {
  const maxSkew = options.maxSkewSeconds ?? 300;
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const parts = Object.fromEntries(
    signatureHeader
      .split(',')
      .map((p) => p.trim().split('='))
      .filter((kv) => kv.length === 2)
  );
  const ts = Number(parts.t);
  const sigHex = parts.v1;
  if (!Number.isFinite(ts) || !sigHex || !/^[0-9a-f]{64}$/i.test(sigHex)) {
    return { valid: false, reason: 'Malformed webhook signature header.' };
  }
  if (Math.abs(nowSec - ts) > maxSkew) {
    return { valid: false, reason: `Webhook timestamp outside allowed replay window (${maxSkew}s).` };
  }
  const body = Buffer.isBuffer(payload) ? payload.toString('utf8') : payload;
  const expectedHex = crypto.createHmac('sha256', secret).update(`${ts}.${body}`, 'utf8').digest('hex');
  const a = Buffer.from(sigHex, 'hex');
  const b = Buffer.from(expectedHex, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, reason: 'Webhook HMAC-SHA256 signature mismatch.' };
  }
  return { valid: true };
}

export function createDistributedNetworkingProtocolAdapters(): ProtocolReceiverAdapter[] {
  return [
    cloudEventsProtocolAdapter,
    natsJetStreamProtocolAdapter,
    grpcFrameProtocolAdapter,
    dtnBundleProtocolAdapter,
  ];
}
