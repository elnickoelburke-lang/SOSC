import crypto from 'node:crypto';
import {
  CustomBinaryProtocolSpec,
  DecodedProtocolFrame,
  ProtocolReceiverAdapter,
  UniversalNormalizedMessage,
  UnknownProtocolStructuralProfile,
} from './types.js';
import { createIndustrialProtocolAdapters } from './industrial-protocols.js';
import { createDeviceConnectivityProtocolAdapters } from './device-protocols.js';
import {
  cloudEventsProtocolAdapter,
  dtnBundleProtocolAdapter,
  grpcFrameProtocolAdapter,
  natsJetStreamProtocolAdapter,
} from './distributed-protocols.js';

/**
 * Genuine CRC-16/MODBUS calculation (polynomial 0xA001, init 0xFFFF).
 */
export function computeCrc16Modbus(buf: Buffer): number {
  let crc = 0xffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i]!;
    for (let b = 0; b < 8; b++) {
      if ((crc & 0x0001) !== 0) {
        crc = (crc >>> 1) ^ 0xa001;
      } else {
        crc >>>= 1;
      }
    }
  }
  return crc & 0xffff;
}

export function computeXor8(buf: Buffer): number {
  let x = 0;
  for (let i = 0; i < buf.length; i++) {
    x ^= buf[i]!;
  }
  return x & 0xff;
}

function encodeVarint(value: number): number[] {
  const out: number[] = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v > 0) byte |= 0x80;
    out.push(byte);
  } while (v > 0);
  return out;
}

function decodeVarint(buf: Buffer, start: number): { value: number; nextOffset: number } | null {
  let value = 0;
  let shift = 0;
  let offset = start;
  while (offset < buf.length && shift < 35) {
    const b = buf[offset++]!;
    value |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return { value: value >>> 0, nextOffset: offset };
    }
    shift += 7;
  }
  return null;
}

/**
 * Honest structural profiler for UNRECOGNIZED binary frames.
 * Never guesses protocol semantics — only extracts verifiable byte-level structural evidence.
 */
export function analyzeUnknownBinaryFrame(
  raw: Buffer,
  sourceDeviceId = 'unknown_device'
): UnknownProtocolStructuralProfile {
  const byteLength = raw.length;
  const magicPrefixHex = raw.subarray(0, Math.min(8, byteLength)).toString('hex').toUpperCase();

  let printable = 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < byteLength; i++) {
    const b = raw[i]!;
    counts[b]!++;
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) {
      printable++;
    }
  }
  const printableAsciiRatio = byteLength > 0 ? Number((printable / byteLength).toFixed(3)) : 0;

  let entropy = 0;
  if (byteLength > 0) {
    for (let i = 0; i < 256; i++) {
      const c = counts[i]!;
      if (c > 0) {
        const p = c / byteLength;
        entropy -= p * Math.log2(p);
      }
    }
  }
  const shannonEntropyBits = Number(entropy.toFixed(3));

  const detectedDelimiters: string[] = [];
  if (raw.includes(Buffer.from('\r\n'))) detectedDelimiters.push('CRLF (0x0D0A)');
  else if (raw.includes(0x0a)) detectedDelimiters.push('LF (0x0A)');
  if (raw.includes(0x00)) detectedDelimiters.push('NUL (0x00)');
  if (raw.includes(0x7e)) detectedDelimiters.push('HDLC_FLAG (0x7E)');

  let candidateLengthPrefix: UnknownProtocolStructuralProfile['candidateLengthPrefix'];
  if (byteLength >= 3) {
    if (raw[0] === byteLength - 1) {
      candidateLengthPrefix = { offset: 0, encoding: 'uint8', value: raw[0]! };
    } else if (raw[1] === byteLength - 2) {
      candidateLengthPrefix = { offset: 1, encoding: 'uint8', value: raw[1]! };
    } else if (raw.readUInt16BE(0) === byteLength - 2) {
      candidateLengthPrefix = { offset: 0, encoding: 'uint16be', value: raw.readUInt16BE(0) };
    } else if (raw.readUInt16LE(0) === byteLength - 2) {
      candidateLengthPrefix = { offset: 0, encoding: 'uint16le', value: raw.readUInt16LE(0) };
    }
  }

  let candidateChecksum: UnknownProtocolStructuralProfile['candidateChecksum'];
  if (byteLength >= 4) {
    const expectedCrc = computeCrc16Modbus(raw.subarray(0, byteLength - 2));
    const trailerLE = raw.readUInt16LE(byteLength - 2);
    if (expectedCrc === trailerLE) {
      candidateChecksum = { kind: 'crc16_modbus', valid: true };
    } else {
      const xor = computeXor8(raw.subarray(0, byteLength - 1));
      if (xor === raw[byteLength - 1]) {
        candidateChecksum = { kind: 'xor8', valid: true };
      }
    }
  }

  return {
    sampleId: `unk_${crypto.randomBytes(6).toString('hex')}`,
    capturedAt: new Date().toISOString(),
    sourceDeviceId,
    byteLength,
    magicPrefixHex,
    printableAsciiRatio,
    shannonEntropyBits,
    detectedDelimiters,
    candidateLengthPrefix,
    candidateChecksum,
    honestAssessment:
      'Protocol is UNRECOGNIZED. SoSC will NOT guess unknown semantics. Register a validated CustomBinaryProtocolSpec adapter with verified framing and permissions to decode this protocol.',
  };
}

// ============================================================================
// BUILT-IN MULTI-RECEIVER PROTOCOL ADAPTERS (OSI LAYERS 2 THROUGH 7)
// ============================================================================

const httpTextAdapter: ProtocolReceiverAdapter = {
  protocolId: 'http_text',
  name: 'HTTP/1.1 Application Message',
  osiLayer: 7,
  spannedLayers: [7, 6, 4],
  version: '1.1.0',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.http.decode', 'cap.upf.http.encode'],
  requiredPermissions: ['network:http'],
  hardwareRequirementNote: 'Software TCP/IP stack (active on Node host and Android).',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    const text = raw.toString('utf8');
    const reqMatch = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP\/(1\.[01]|2)\r?\n/.exec(text);
    const resMatch = /^HTTP\/(1\.[01]|2)\s+(\d{3})\s+([^\r\n]*)\r?\n/.exec(text);
    if (!reqMatch && !resMatch) return null;

    const splitIdx = text.indexOf('\r\n\r\n');
    const headStr = splitIdx >= 0 ? text.slice(0, splitIdx) : text;
    const bodyStr = splitIdx >= 0 ? text.slice(splitIdx + 4) : '';
    const headers: Record<string, string> = {};
    for (const line of headStr.split(/\r?\n/).slice(1)) {
      const colon = line.indexOf(':');
      if (colon > 0) {
        headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
      }
    }
    let parsedBody: unknown = bodyStr;
    if (bodyStr.trim().startsWith('{') || bodyStr.trim().startsWith('[')) {
      try {
        parsedBody = JSON.parse(bodyStr);
      } catch {
        parsedBody = bodyStr;
      }
    }

    return {
      identified: true,
      protocolId: 'http_text',
      protocolName: 'HTTP/1.1 Application Message',
      osiLayer: 7,
      spannedLayers: [7, 6, 4],
      protocolVersion: reqMatch ? reqMatch[3]! : resMatch![1]!,
      confidence: 0.98,
      framingType: 'crlf_header_body',
      encoding: 'text',
      fields: reqMatch
        ? { kind: 'request', method: reqMatch[1], path: reqMatch[2], headers, body: parsedBody }
        : { kind: 'response', statusCode: Number(resMatch![2]), reasonPhrase: resMatch![3], headers, body: parsedBody },
      payloadBytesHex: Buffer.from(bodyStr, 'utf8').toString('hex'),
      inferredCapabilities: ['cap.upf.http.decode', 'cap.remote.rest'],
      requiredPermissions: ['network:http'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const body = JSON.stringify({
      universalId: msg.universalId,
      sourceDeviceId: msg.sourceDeviceId,
      action: msg.action,
      attributes: msg.attributes,
    });
    const path = msg.topicOrTarget.startsWith('/') ? msg.topicOrTarget : `/sosc/bridge/${encodeURIComponent(msg.topicOrTarget)}`;
    const frame =
      `POST ${path} HTTP/1.1\r\n` +
      `Host: sosc.bridge.local\r\n` +
      `Content-Type: application/json\r\n` +
      `Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n` +
      `X-SoSC-Source-Protocol: ${msg.sourceProtocolId}\r\n\r\n` +
      body;
    return Buffer.from(frame, 'utf8');
  },
};

const mqttV311Adapter: ProtocolReceiverAdapter = {
  protocolId: 'mqtt_v311',
  name: 'MQTT v3.1.1 Binary Control Packet',
  osiLayer: 7,
  spannedLayers: [7, 5, 4],
  version: '3.1.1',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.mqtt.decode', 'cap.upf.mqtt.publish'],
  requiredPermissions: ['network:mqtt'],
  hardwareRequirementNote: 'Software TCP/IP socket (port 1883/8883). Broker connectivity required for live pub/sub.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 4) return null;
    const firstByte = raw[0]!;
    const packetType = (firstByte >> 4) & 0x0f;
    // Support PUBLISH (3) and CONNECT (1) with exact Remaining Length match
    if (packetType !== 3 && packetType !== 1) return null;

    const remLen = decodeVarint(raw, 1);
    if (!remLen) return null;
    if (remLen.nextOffset + remLen.value !== raw.length) return null;

    if (packetType === 1) {
      // MQTT CONNECT must start with length-prefixed "MQTT" (00 04 4D 51 54 54)
      if (raw.length < remLen.nextOffset + 6) return null;
      const protoLen = raw.readUInt16BE(remLen.nextOffset);
      const protoName = raw.subarray(remLen.nextOffset + 2, remLen.nextOffset + 2 + protoLen).toString('utf8');
      if (protoName !== 'MQTT' && protoName !== 'MQIsdp') return null;
      const protoLevel = raw[remLen.nextOffset + 2 + protoLen] ?? 4;
      return {
        identified: true,
        protocolId: 'mqtt_v311',
        protocolName: 'MQTT v3.1.1 Binary Control Packet',
        osiLayer: 7,
        spannedLayers: [7, 5, 4],
        protocolVersion: protoLevel === 5 ? '5.0.0' : '3.1.1',
        confidence: 0.99,
        framingType: 'mqtt_fixed_variable_header',
        encoding: 'binary',
        fields: { packetType: 'CONNECT', protocolName: protoName, protocolLevel: protoLevel },
        payloadBytesHex: raw.subarray(remLen.nextOffset).toString('hex'),
        inferredCapabilities: ['cap.upf.mqtt.decode'],
        requiredPermissions: ['network:mqtt'],
        hardwareRequirementNote: this.hardwareRequirementNote,
      };
    }

    // MQTT PUBLISH (type 3)
    const qos = (firstByte >> 1) & 0x03;
    if (qos === 3) return null; // invalid QoS in MQTT spec
    const retain = (firstByte & 0x01) === 1;
    const dup = ((firstByte >> 3) & 0x01) === 1;
    if (remLen.nextOffset + 2 > raw.length) return null;
    const topicLen = raw.readUInt16BE(remLen.nextOffset);
    const topicStart = remLen.nextOffset + 2;
    if (topicLen === 0 || topicStart + topicLen > raw.length) return null;
    const topic = raw.subarray(topicStart, topicStart + topicLen).toString('utf8');
    // Require valid printable MQTT topic path to avoid false positives on random binary
    if (!/^[a-zA-Z0-9/_.:+-]+$/.test(topic) || (!topic.includes('/') && topic.length < 3)) {
      return null;
    }

    let cursor = topicStart + topicLen;
    let packetId: number | undefined;
    if (qos > 0) {
      if (cursor + 2 > raw.length) return null;
      packetId = raw.readUInt16BE(cursor);
      cursor += 2;
    }
    const payloadBuf = raw.subarray(cursor);
    const payloadText = payloadBuf.toString('utf8');
    let parsedPayload: unknown = payloadText;
    if (payloadText.trim().startsWith('{') || payloadText.trim().startsWith('[')) {
      try {
        parsedPayload = JSON.parse(payloadText);
      } catch {
        parsedPayload = payloadText;
      }
    }

    return {
      identified: true,
      protocolId: 'mqtt_v311',
      protocolName: 'MQTT v3.1.1 Binary Control Packet',
      osiLayer: 7,
      spannedLayers: [7, 5, 4],
      protocolVersion: '3.1.1',
      confidence: 0.96,
      framingType: 'mqtt_publish_v311',
      encoding: 'binary',
      fields: {
        packetType: 'PUBLISH',
        topic,
        qos,
        retain,
        dup,
        packetId,
        payload: parsedPayload,
      },
      payloadBytesHex: payloadBuf.toString('hex'),
      inferredCapabilities: ['cap.upf.mqtt.decode', 'cap.telemetry.pubsub'],
      requiredPermissions: ['network:mqtt'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const topicStr = (msg.topicOrTarget || `sosc/${msg.sourceDeviceId}/${msg.action}`).replace(/^\//, '');
    const topicBuf = Buffer.from(topicStr, 'utf8');
    const payloadBuf = Buffer.from(
      JSON.stringify({
        source: msg.sourceDeviceId,
        protocol: msg.sourceProtocolId,
        action: msg.action,
        attributes: msg.attributes,
      }),
      'utf8'
    );
    const bodyLen = 2 + topicBuf.length + payloadBuf.length;
    const remLenBytes = Buffer.from(encodeVarint(bodyLen));
    const fixedHeader = Buffer.from([0x30]); // PUBLISH QoS 0
    const topicLenBuf = Buffer.alloc(2);
    topicLenBuf.writeUInt16BE(topicBuf.length, 0);
    return Buffer.concat([fixedHeader, remLenBytes, topicLenBuf, topicBuf, payloadBuf]);
  },
};

const coapRfc7252Adapter: ProtocolReceiverAdapter = {
  protocolId: 'coap_rfc7252',
  name: 'CoAP RFC 7252 Binary Datagram',
  osiLayer: 7,
  spannedLayers: [7, 4],
  version: '1.0.0',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.coap.decode', 'cap.upf.coap.encode'],
  requiredPermissions: ['network:udp'],
  hardwareRequirementNote: 'Software UDP datagram stack (RFC 7252 port 5683/5684).',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 4) return null;
    const b0 = raw[0]!;
    const version = (b0 >> 6) & 0x03;
    const msgTypeNum = (b0 >> 4) & 0x03;
    const tkl = b0 & 0x0f;
    if (version !== 1 || tkl > 8 || raw.length < 4 + tkl) return null;

    const code = raw[1]!;
    const codeClass = (code >> 5) & 0x07;
    const codeDetail = code & 0x1f;
    // Valid CoAP code classes: 0 (Method/Empty), 2 (Success), 4 (Client Err), 5 (Server Err)
    if (![0, 2, 4, 5].includes(codeClass)) return null;
    if (codeClass === 0 && codeDetail > 4) return null;

    const messageId = raw.readUInt16BE(2);
    const tokenHex = raw.subarray(4, 4 + tkl).toString('hex');

    // Parse options up to 0xFF payload marker
    let cursor = 4 + tkl;
    let optionNumber = 0;
    const uriPaths: string[] = [];
    let hasPayloadMarker = false;
    while (cursor < raw.length) {
      const optByte = raw[cursor]!;
      if (optByte === 0xff) {
        hasPayloadMarker = true;
        cursor += 1;
        break;
      }
      const delta = (optByte >> 4) & 0x0f;
      const len = optByte & 0x0f;
      if (delta === 15 || len === 15) return null;
      cursor += 1;
      let extDelta = delta;
      if (delta === 13) {
        if (cursor >= raw.length) return null;
        extDelta = 13 + raw[cursor++]!;
      } else if (delta === 14) {
        if (cursor + 1 >= raw.length) return null;
        extDelta = 269 + raw.readUInt16BE(cursor);
        cursor += 2;
      }
      let extLen = len;
      if (len === 13) {
        if (cursor >= raw.length) return null;
        extLen = 13 + raw[cursor++]!;
      } else if (len === 14) {
        if (cursor + 1 >= raw.length) return null;
        extLen = 269 + raw.readUInt16BE(cursor);
        cursor += 2;
      }
      if (cursor + extLen > raw.length) return null;
      optionNumber += extDelta;
      const optVal = raw.subarray(cursor, cursor + extLen);
      if (optionNumber === 11) {
        uriPaths.push(optVal.toString('utf8'));
      }
      cursor += extLen;
    }

    // Require either a parsed Uri-Path or explicit 0xFF payload marker to avoid colliding with arbitrary bytes
    if (uriPaths.length === 0 && !hasPayloadMarker) return null;
    const payload = hasPayloadMarker ? raw.subarray(cursor) : Buffer.alloc(0);
    const msgTypes = ['CON', 'NON', 'ACK', 'RST'];
    const methods = ['EMPTY', 'GET', 'POST', 'PUT', 'DELETE'];

    return {
      identified: true,
      protocolId: 'coap_rfc7252',
      protocolName: 'CoAP RFC 7252 Binary Datagram',
      osiLayer: 7,
      spannedLayers: [7, 4],
      protocolVersion: '1.0.0',
      confidence: 0.94,
      framingType: 'coap_binary_datagram',
      encoding: 'binary',
      fields: {
        type: msgTypes[msgTypeNum],
        code: `${codeClass}.${String(codeDetail).padStart(2, '0')}`,
        method: codeClass === 0 ? methods[codeDetail] : undefined,
        messageId,
        tokenHex,
        uriPath: uriPaths.length > 0 ? `/${uriPaths.join('/')}` : '/',
        payloadUtf8: payload.toString('utf8'),
      },
      payloadBytesHex: payload.toString('hex'),
      inferredCapabilities: ['cap.upf.coap.decode', 'cap.iot.constrained'],
      requiredPermissions: ['network:udp'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const header = Buffer.alloc(4);
    header[0] = 0x40; // Ver=1, Type=CON (0), TKL=0
    header[1] = 0x02; // Code 0.02 = POST
    header.writeUInt16BE(Math.floor(Math.random() * 65535), 2);

    const segments = (msg.topicOrTarget || 'sosc/event')
      .split('/')
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 4);
    const optBufs: Buffer[] = [];
    let prevOpt = 0;
    for (const seg of segments) {
      const segBuf = Buffer.from(seg.slice(0, 12), 'utf8');
      const delta = 11 - prevOpt;
      prevOpt = 11;
      optBufs.push(Buffer.from([(delta << 4) | segBuf.length]), segBuf);
    }

    const payload = Buffer.from(
      JSON.stringify({ action: msg.action, attrs: msg.attributes }),
      'utf8'
    );
    return Buffer.concat([header, ...optBufs, Buffer.from([0xff]), payload]);
  },
};

const dnsRfc1035Adapter: ProtocolReceiverAdapter = {
  protocolId: 'dns_rfc1035',
  name: 'DNS RFC 1035 Binary Message',
  osiLayer: 7,
  spannedLayers: [7, 4],
  version: '1.0.0',
  supportsEncode: false,
  declaredCapabilities: ['cap.upf.dns.decode'],
  requiredPermissions: ['network:dns'],
  hardwareRequirementNote: 'Software UDP/TCP DNS resolver & mDNS multicast sockets.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 17) return null;
    const txId = raw.readUInt16BE(0);
    const flags = raw.readUInt16BE(2);
    const qdCount = raw.readUInt16BE(4);
    const anCount = raw.readUInt16BE(6);
    if (qdCount < 1 || qdCount > 8 || anCount > 32) return null;

    let offset = 12;
    const labels: string[] = [];
    while (offset < raw.length) {
      const len = raw[offset++]!;
      if (len === 0) break;
      if (len > 63 || offset + len > raw.length) return null;
      const label = raw.subarray(offset, offset + len).toString('ascii');
      if (!/^[a-zA-Z0-9_-]+$/.test(label)) return null;
      labels.push(label);
      offset += len;
    }
    if (labels.length < 2 || offset + 4 > raw.length) return null;
    const qtype = raw.readUInt16BE(offset);
    const qclass = raw.readUInt16BE(offset + 2);
    if (qtype === 0 || qtype > 255 || (qclass !== 1 && qclass !== 255 && qclass !== 0x8001)) return null;

    return {
      identified: true,
      protocolId: 'dns_rfc1035',
      protocolName: 'DNS RFC 1035 Binary Message',
      osiLayer: 7,
      spannedLayers: [7, 4],
      protocolVersion: '1.0.0',
      confidence: 0.92,
      framingType: 'dns_header_qname',
      encoding: 'binary',
      fields: {
        transactionId: txId,
        isResponse: ((flags >> 15) & 1) === 1,
        qdCount,
        anCount,
        qname: labels.join('.'),
        qtype,
        qclass,
      },
      payloadBytesHex: raw.subarray(12).toString('hex'),
      inferredCapabilities: ['cap.upf.dns.decode', 'cap.discovery.mdns'],
      requiredPermissions: ['network:dns'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
};

const jsonPresentationAdapter: ProtocolReceiverAdapter = {
  protocolId: 'json_utf8',
  name: 'JSON UTF-8 Presentation Payload',
  osiLayer: 6,
  spannedLayers: [6],
  version: '1.0.0',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.presentation.json'],
  requiredPermissions: ['data:decode'],
  hardwareRequirementNote: 'Pure software presentation codec.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    const trimmed = raw.toString('utf8').trim();
    if (!((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')))) {
      return null;
    }
    try {
      const parsed = JSON.parse(trimmed);
      return {
        identified: true,
        protocolId: 'json_utf8',
        protocolName: 'JSON UTF-8 Presentation Payload',
        osiLayer: 6,
        spannedLayers: [6],
        protocolVersion: 'RFC-8259',
        confidence: 0.95,
        framingType: 'utf8_json',
        encoding: 'json',
        fields: typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : { items: parsed },
        payloadBytesHex: raw.toString('hex'),
        inferredCapabilities: ['cap.upf.presentation.json'],
        requiredPermissions: ['data:decode'],
        hardwareRequirementNote: this.hardwareRequirementNote,
      };
    } catch {
      return null;
    }
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    return Buffer.from(
      JSON.stringify(
        {
          universalId: msg.universalId,
          sourceDeviceId: msg.sourceDeviceId,
          sourceProtocolId: msg.sourceProtocolId,
          messageClass: msg.messageClass,
          target: msg.topicOrTarget,
          action: msg.action,
          attributes: msg.attributes,
        },
        null,
        2
      ),
      'utf8'
    );
  },
};

const xmlPresentationAdapter: ProtocolReceiverAdapter = {
  protocolId: 'xml_text',
  name: 'XML Presentation Document',
  osiLayer: 6,
  spannedLayers: [6],
  version: '1.0.0',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.presentation.xml'],
  requiredPermissions: ['data:decode'],
  hardwareRequirementNote: 'Pure software presentation codec.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    const trimmed = raw.toString('utf8').trim();
    if (!trimmed.startsWith('<') || !trimmed.endsWith('>')) return null;
    const rootMatch = /^(?:<\?xml[^?]*\?>\s*)?<([a-zA-Z_][\w:.-]*)([^>]*)>([\s\S]*)<\/\1>$/.exec(trimmed);
    if (!rootMatch) return null;
    const rootTag = rootMatch[1]!;
    const inner = rootMatch[3]!;
    const childFields: Record<string, string> = {};
    const tagRe = /<([a-zA-Z_][\w:.-]*)>([^<]*)<\/\1>/g;
    let m: RegExpExecArray | null;
    while ((m = tagRe.exec(inner)) !== null) {
      childFields[m[1]!] = m[2]!.trim();
    }
    return {
      identified: true,
      protocolId: 'xml_text',
      protocolName: 'XML Presentation Document',
      osiLayer: 6,
      spannedLayers: [6],
      protocolVersion: '1.0',
      confidence: 0.93,
      framingType: 'xml_document',
      encoding: 'xml',
      fields: { rootTag, elements: childFields },
      payloadBytesHex: raw.toString('hex'),
      inferredCapabilities: ['cap.upf.presentation.xml'],
      requiredPermissions: ['data:decode'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const esc = (v: unknown) =>
      String(v ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    const attrXml = Object.entries(msg.attributes)
      .map(([k, v]) => `  <${k.replace(/[^a-zA-Z0-9_.-]/g, '_')}>${esc(typeof v === 'object' ? JSON.stringify(v) : v)}</${k.replace(/[^a-zA-Z0-9_.-]/g, '_')}>`)
      .join('\n');
    const doc =
      `<?xml version="1.0" encoding="UTF-8"?>\n` +
      `<SoSCMessage sourceDevice="${esc(msg.sourceDeviceId)}" sourceProtocol="${esc(msg.sourceProtocolId)}">\n` +
      `  <Action>${esc(msg.action)}</Action>\n` +
      `  <Target>${esc(msg.topicOrTarget)}</Target>\n` +
      `${attrXml}\n` +
      `</SoSCMessage>`;
    return Buffer.from(doc, 'utf8');
  },
};

const asn1DerAdapter: ProtocolReceiverAdapter = {
  protocolId: 'asn1_der_tlv',
  name: 'ASN.1 DER Tag-Length-Value',
  osiLayer: 6,
  spannedLayers: [6],
  version: 'X.690',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.presentation.asn1'],
  requiredPermissions: ['data:decode'],
  hardwareRequirementNote: 'Pure software ASN.1 DER codec (used in X.509, UICC/SIM, and ECDSA signatures).',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 4 || raw[0] !== 0x30) return null; // DER SEQUENCE
    let len = raw[1]!;
    let offset = 2;
    if ((len & 0x80) !== 0) {
      const numBytes = len & 0x7f;
      if (numBytes === 0 || numBytes > 2 || offset + numBytes > raw.length) return null;
      len = 0;
      for (let i = 0; i < numBytes; i++) {
        len = (len << 8) | raw[offset++]!;
      }
    }
    if (offset + len !== raw.length) return null;

    const items: Array<{ tagHex: string; length: number; valueHex: string; utf8?: string }> = [];
    let cursor = offset;
    while (cursor < raw.length && items.length < 32) {
      if (cursor + 2 > raw.length) return null;
      const tag = raw[cursor++]!;
      let itemLen = raw[cursor++]!;
      if ((itemLen & 0x80) !== 0) {
        const nb = itemLen & 0x7f;
        if (nb === 0 || nb > 2 || cursor + nb > raw.length) return null;
        itemLen = 0;
        for (let i = 0; i < nb; i++) itemLen = (itemLen << 8) | raw[cursor++]!;
      }
      if (cursor + itemLen > raw.length) return null;
      const val = raw.subarray(cursor, cursor + itemLen);
      items.push({
        tagHex: `0x${tag.toString(16).padStart(2, '0').toUpperCase()}`,
        length: itemLen,
        valueHex: val.toString('hex'),
        utf8: tag === 0x0c || tag === 0x13 || tag === 0x16 ? val.toString('utf8') : undefined,
      });
      cursor += itemLen;
    }
    if (cursor !== raw.length || items.length === 0) return null;

    return {
      identified: true,
      protocolId: 'asn1_der_tlv',
      protocolName: 'ASN.1 DER Tag-Length-Value',
      osiLayer: 6,
      spannedLayers: [6],
      protocolVersion: 'X.690',
      confidence: 0.91,
      framingType: 'asn1_der_sequence',
      encoding: 'tlv',
      fields: { sequenceLength: len, elementCount: items.length, elements: items },
      payloadBytesHex: raw.subarray(offset).toString('hex'),
      inferredCapabilities: ['cap.upf.presentation.asn1'],
      requiredPermissions: ['data:decode'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const tlvUtf8 = (s: string) => {
      const b = Buffer.from(s.slice(0, 120), 'utf8');
      return Buffer.concat([Buffer.from([0x0c, b.length]), b]);
    };
    const inner = Buffer.concat([
      tlvUtf8(msg.action),
      tlvUtf8(msg.topicOrTarget),
      tlvUtf8(JSON.stringify(msg.attributes).slice(0, 120)),
    ]);
    if (inner.length < 128) {
      return Buffer.concat([Buffer.from([0x30, inner.length]), inner]);
    }
    return Buffer.concat([Buffer.from([0x30, 0x81, inner.length & 0xff]), inner]);
  },
};

const protobufWireAdapter: ProtocolReceiverAdapter = {
  protocolId: 'protobuf_wire',
  name: 'Protocol Buffers Binary Wire Format',
  osiLayer: 6,
  spannedLayers: [6],
  version: 'proto3',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.presentation.protobuf'],
  requiredPermissions: ['data:decode'],
  hardwareRequirementNote: 'Pure software wire codec.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 4) return null;
    // Walk exact protobuf wire tags to confirm complete frame consumption without leftover garbage
    let cursor = 0;
    const fields: Record<string, unknown> = {};
    let fieldCount = 0;
    let hasStringField = false;

    while (cursor < raw.length && fieldCount < 32) {
      const tagRes = decodeVarint(raw, cursor);
      if (!tagRes) return null;
      const fieldNum = tagRes.value >>> 3;
      const wireType = tagRes.value & 0x07;
      if (fieldNum < 1 || fieldNum > 64) return null;
      cursor = tagRes.nextOffset;

      if (wireType === 0) {
        const valRes = decodeVarint(raw, cursor);
        if (!valRes) return null;
        fields[`f${fieldNum}`] = valRes.value;
        cursor = valRes.nextOffset;
      } else if (wireType === 2) {
        const lenRes = decodeVarint(raw, cursor);
        if (!lenRes || cursor + lenRes.value > raw.length) return null;
        cursor = lenRes.nextOffset;
        const slice = raw.subarray(cursor, cursor + lenRes.value);
        const asUtf8 = slice.toString('utf8');
        const isPrintable = slice.length > 0 && /^[\x20-\x7E]+$/.test(asUtf8);
        if (isPrintable) hasStringField = true;
        fields[`f${fieldNum}`] = isPrintable ? asUtf8 : slice.toString('hex');
        cursor += lenRes.value;
      } else if (wireType === 5) {
        if (cursor + 4 > raw.length) return null;
        fields[`f${fieldNum}`] = raw.readUInt32LE(cursor);
        cursor += 4;
      } else {
        return null;
      }
      fieldCount++;
    }
    if (cursor !== raw.length || fieldCount < 2 || !hasStringField) return null;

    return {
      identified: true,
      protocolId: 'protobuf_wire',
      protocolName: 'Protocol Buffers Binary Wire Format',
      osiLayer: 6,
      spannedLayers: [6],
      protocolVersion: 'proto3',
      confidence: 0.84,
      framingType: 'protobuf_varint_wire',
      encoding: 'binary',
      fields,
      payloadBytesHex: raw.toString('hex'),
      inferredCapabilities: ['cap.upf.presentation.protobuf'],
      requiredPermissions: ['data:decode'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const encodeStr = (fieldNum: number, str: string) => {
      const b = Buffer.from(str, 'utf8');
      return Buffer.concat([Buffer.from(encodeVarint((fieldNum << 3) | 2)), Buffer.from(encodeVarint(b.length)), b]);
    };
    return Buffer.concat([
      encodeStr(1, msg.action),
      encodeStr(2, msg.topicOrTarget),
      encodeStr(3, JSON.stringify(msg.attributes)),
    ]);
  },
};

const iso7816ApduAdapter: ProtocolReceiverAdapter = {
  protocolId: 'iso7816_apdu_nfc',
  name: 'ISO/IEC 7816-4 APDU / UICC & NFC Smartcard',
  osiLayer: 2,
  spannedLayers: [7, 2, 1],
  version: '7816-4',
  supportsEncode: true,
  declaredCapabilities: ['cap.security.secure_element_uicc', 'cap.upf.nfc.apdu'],
  requiredPermissions: ['security:secure_element'],
  hardwareRequirementNote: 'Software APDU codec active; physical UICC/NFC exchange requires Android OMAPI/NFC or PC/SC reader.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 4) return null;
    const cla = raw[0]!;
    const ins = raw[1]!;
    const p1 = raw[2]!;
    const p2 = raw[3]!;
    // Match ISO 7816-4 SELECT (00 A4 04 00 ...) or SoSC CLA 0x80 commands (INS 0x10..0x60)
    const isSelect = cla === 0x00 && ins === 0xa4 && p1 === 0x04;
    const isSosc = (cla & 0xfc) === 0x80 && [0x10, 0x12, 0x20, 0x30, 0x40, 0x50, 0x60].includes(ins);
    if (!isSelect && !isSosc) return null;

    let data: Buffer = Buffer.alloc(0);
    let le: number | undefined;
    if (raw.length === 5) {
      le = raw[4]!;
    } else if (raw.length > 5) {
      const lc = raw[4]!;
      if (raw.length === 5 + lc) {
        data = raw.subarray(5, 5 + lc);
      } else if (raw.length === 6 + lc) {
        data = raw.subarray(5, 5 + lc);
        le = raw[5 + lc]!;
      } else {
        return null;
      }
    }

    return {
      identified: true,
      protocolId: 'iso7816_apdu_nfc',
      protocolName: 'ISO/IEC 7816-4 APDU / UICC & NFC Smartcard',
      osiLayer: 2,
      spannedLayers: [7, 2, 1],
      protocolVersion: '7816-4',
      confidence: 0.97,
      framingType: 'iso7816_short_apdu',
      encoding: 'binary',
      fields: {
        claHex: `0x${cla.toString(16).padStart(2, '0').toUpperCase()}`,
        insHex: `0x${ins.toString(16).padStart(2, '0').toUpperCase()}`,
        p1,
        p2,
        lc: data.length,
        le,
        dataHex: data.toString('hex').toUpperCase(),
      },
      payloadBytesHex: data.toString('hex'),
      inferredCapabilities: ['cap.security.secure_element_uicc', 'cap.upf.nfc.apdu'],
      requiredPermissions: ['security:secure_element'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const payload = Buffer.from(
      String(msg.attributes.digestHex ?? msg.payloadUtf8 ?? msg.action).slice(0, 128),
      'utf8'
    );
    return Buffer.concat([Buffer.from([0x80, 0x30, 0x00, 0x00, payload.length]), payload, Buffer.from([0x00])]);
  },
};

const bleGattAdvAdapter: ProtocolReceiverAdapter = {
  protocolId: 'ble_gatt_adv',
  name: 'Bluetooth Low Energy (BLE) AD-Structure / GATT',
  osiLayer: 2,
  spannedLayers: [7, 2, 1],
  version: 'BLE-5.x',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.ble.decode', 'cap.device.ble_gatt'],
  requiredPermissions: ['hardware:bluetooth'],
  hardwareRequirementNote: 'Software BLE AD/GATT decoder active; live BLE radio requires Web Bluetooth (Chrome/Edge HTTPS) or Android/Linux HCI adapter.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 5) return null;
    // Parse exact BLE Core Spec AD-Structures: [len][adType][value...]
    let cursor = 0;
    let adCount = 0;
    let flags: number | undefined;
    let localName: string | undefined;
    const serviceUuids16: string[] = [];
    let manufacturerDataHex: string | undefined;

    while (cursor < raw.length && adCount < 16) {
      const len = raw[cursor++]!;
      if (len === 0) break;
      if (cursor + len > raw.length) return null;
      const adType = raw[cursor]!;
      const val = raw.subarray(cursor + 1, cursor + len);
      if (adType === 0x01 && val.length === 1) {
        flags = val[0]!;
      } else if ((adType === 0x08 || adType === 0x09) && val.length >= 1) {
        localName = val.toString('utf8');
      } else if ((adType === 0x02 || adType === 0x03) && val.length >= 2 && val.length % 2 === 0) {
        for (let i = 0; i < val.length; i += 2) {
          serviceUuids16.push(`0x${val.readUInt16LE(i).toString(16).padStart(4, '0').toUpperCase()}`);
        }
      } else if (adType === 0xff && val.length >= 2) {
        manufacturerDataHex = val.toString('hex').toUpperCase();
      } else {
        return null; // Reject non-standard AD types so random bytes never false-match
      }
      cursor += len;
      adCount++;
    }
    if (cursor !== raw.length || adCount < 2 || (flags === undefined && !localName)) return null;

    return {
      identified: true,
      protocolId: 'ble_gatt_adv',
      protocolName: 'Bluetooth Low Energy (BLE) AD-Structure / GATT',
      osiLayer: 2,
      spannedLayers: [7, 2, 1],
      protocolVersion: 'BLE-5.x',
      confidence: 0.95,
      framingType: 'ble_ad_ltv',
      encoding: 'tlv',
      fields: {
        flags,
        localName,
        serviceUuids16,
        manufacturerDataHex,
      },
      payloadBytesHex: raw.toString('hex'),
      inferredCapabilities: ['cap.upf.ble.decode', 'cap.device.ble_gatt'],
      requiredPermissions: ['hardware:bluetooth'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const flagsAd = Buffer.from([0x02, 0x01, 0x06]); // LE General Discoverable + BR/EDR Not Supported
    const nameBuf = Buffer.from((msg.topicOrTarget || msg.sourceDeviceId).slice(0, 20), 'utf8');
    const nameAd = Buffer.concat([Buffer.from([1 + nameBuf.length, 0x09]), nameBuf]);
    const payloadBuf = Buffer.from(msg.action.slice(0, 16), 'utf8');
    const mfgAd = Buffer.concat([Buffer.from([3 + payloadBuf.length, 0xff, 0xff, 0xff]), payloadBuf]);
    return Buffer.concat([flagsAd, nameAd, mfgAd]);
  },
};

const serialModbusRtuAdapter: ProtocolReceiverAdapter = {
  protocolId: 'serial_modbus_rtu',
  name: 'Serial Modbus-RTU Binary Frame (CRC-16 Verified)',
  osiLayer: 2,
  spannedLayers: [7, 2, 1],
  version: 'RTU-1.1b3',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.serial.modbus', 'cap.industrial.plc'],
  requiredPermissions: ['hardware:serial'],
  hardwareRequirementNote: 'Software Modbus-RTU CRC-16 codec active; live RS-485/UART requires Web Serial or Linux/Android serial port.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 6 || raw.length > 256) return null;
    const slaveAddr = raw[0]!;
    const funcCode = raw[1]!;
    if (slaveAddr === 0 || slaveAddr > 247) return null;
    // Standard Modbus RTU function codes: 0x01..0x06, 0x0F, 0x10
    if (![1, 2, 3, 4, 5, 6, 15, 16].includes(funcCode)) return null;

    const expectedCrc = computeCrc16Modbus(raw.subarray(0, raw.length - 2));
    const frameCrc = raw.readUInt16LE(raw.length - 2);
    if (expectedCrc !== frameCrc) return null;

    const data = raw.subarray(2, raw.length - 2);
    const fields: Record<string, unknown> = {
      slaveAddress: slaveAddr,
      functionCode: funcCode,
      crc16Hex: `0x${frameCrc.toString(16).padStart(4, '0').toUpperCase()}`,
    };
    if ((funcCode === 3 || funcCode === 4) && data.length === 4) {
      fields.startRegister = data.readUInt16BE(0);
      fields.registerCount = data.readUInt16BE(2);
    } else if (funcCode === 6 && data.length === 4) {
      fields.registerAddress = data.readUInt16BE(0);
      fields.registerValue = data.readUInt16BE(2);
    } else {
      fields.dataHex = data.toString('hex').toUpperCase();
    }

    return {
      identified: true,
      protocolId: 'serial_modbus_rtu',
      protocolName: 'Serial Modbus-RTU Binary Frame (CRC-16 Verified)',
      osiLayer: 2,
      spannedLayers: [7, 2, 1],
      protocolVersion: 'RTU-1.1b3',
      confidence: 0.98,
      framingType: 'modbus_rtu_crc16',
      encoding: 'binary',
      checksumValid: true,
      fields,
      payloadBytesHex: data.toString('hex'),
      inferredCapabilities: ['cap.upf.serial.modbus', 'cap.industrial.plc'],
      requiredPermissions: ['hardware:serial'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const slave = Math.max(1, Math.min(247, Number(msg.attributes.slaveAddress ?? 1)));
    const reg = Math.max(0, Math.min(65535, Number(msg.attributes.registerAddress ?? 0)));
    const val = Math.max(0, Math.min(65535, Number(msg.attributes.registerValue ?? msg.attributes.value ?? 1)));
    const body = Buffer.alloc(6);
    body[0] = slave;
    body[1] = 0x06; // Write Single Register
    body.writeUInt16BE(reg, 2);
    body.writeUInt16BE(val, 4);
    const crc = computeCrc16Modbus(body);
    const crcBuf = Buffer.alloc(2);
    crcBuf.writeUInt16LE(crc, 0);
    return Buffer.concat([body, crcBuf]);
  },
};

const canFrameAdapter: ProtocolReceiverAdapter = {
  protocolId: 'can_frame',
  name: 'CAN 2.0 / CAN-FD Automotive Bus Frame',
  osiLayer: 2,
  spannedLayers: [2, 1],
  version: 'ISO-11898',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.can.decode', 'cap.automotive.can_bus'],
  requiredPermissions: ['hardware:can'],
  hardwareRequirementNote: 'Software SocketCAN/ISO-11898 frame codec active; physical CAN bus requires CAN transceiver + SocketCAN interface.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    // Canonical SoSC/SocketCAN tagged envelope: Magic 'CANF' (4 bytes) + 4-byte canId BE + 1-byte DLC + payload[DLC]
    if (raw.length < 9 || raw.subarray(0, 4).toString('ascii') !== 'CANF') return null;
    const rawId = raw.readUInt32BE(4);
    const dlc = raw[8]!;
    if (dlc > 64 || raw.length !== 9 + dlc) return null;
    const extended = (rawId & 0x80000000) !== 0;
    const rtr = (rawId & 0x40000000) !== 0;
    const arbitrationId = extended ? rawId & 0x1fffffff : rawId & 0x7ff;
    const payload = raw.subarray(9);

    return {
      identified: true,
      protocolId: 'can_frame',
      protocolName: 'CAN 2.0 / CAN-FD Automotive Bus Frame',
      osiLayer: 2,
      spannedLayers: [2, 1],
      protocolVersion: dlc > 8 ? 'CAN-FD' : 'CAN-2.0',
      confidence: 0.99,
      framingType: 'socketcan_binary_frame',
      encoding: 'binary',
      fields: {
        arbitrationIdHex: `0x${arbitrationId.toString(16).toUpperCase()}`,
        extended,
        rtr,
        dlc,
        dataHex: payload.toString('hex').toUpperCase(),
      },
      payloadBytesHex: payload.toString('hex'),
      inferredCapabilities: ['cap.upf.can.decode', 'cap.automotive.can_bus'],
      requiredPermissions: ['hardware:can'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const arbId = Math.max(0, Math.min(0x7ff, Number(msg.attributes.arbitrationId ?? 0x120)));
    const payload = Buffer.from(
      String(msg.attributes.dataHex ?? Buffer.from(msg.action.slice(0, 8), 'utf8').toString('hex')),
      'hex'
    ).subarray(0, 8);
    const hdr = Buffer.alloc(9);
    hdr.write('CANF', 0, 'ascii');
    hdr.writeUInt32BE(arbId, 4);
    hdr[8] = payload.length;
    return Buffer.concat([hdr, payload]);
  },
};

const usbHidAdapter: ProtocolReceiverAdapter = {
  protocolId: 'usb_hid_report',
  name: 'USB HID Binary Report Frame',
  osiLayer: 2,
  spannedLayers: [2, 1],
  version: 'HID-1.11',
  supportsEncode: true,
  declaredCapabilities: ['cap.upf.usb.hid'],
  requiredPermissions: ['hardware:usb'],
  hardwareRequirementNote: 'Software USB HID report codec active; physical USB requires WebUSB/WebHID (Chrome/Edge HTTPS) or OS USB driver.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    // Framed USB HID capture header: Magic 'UHID' (4 bytes) + 1-byte reportId + 2-byte usagePage BE + 1-byte len + data
    if (raw.length < 8 || raw.subarray(0, 4).toString('ascii') !== 'UHID') return null;
    const reportId = raw[4]!;
    const usagePage = raw.readUInt16BE(5);
    const len = raw[7]!;
    if (raw.length !== 8 + len) return null;
    const data = raw.subarray(8);
    return {
      identified: true,
      protocolId: 'usb_hid_report',
      protocolName: 'USB HID Binary Report Frame',
      osiLayer: 2,
      spannedLayers: [2, 1],
      protocolVersion: 'HID-1.11',
      confidence: 0.99,
      framingType: 'usb_hid_report',
      encoding: 'binary',
      fields: {
        reportId,
        usagePageHex: `0x${usagePage.toString(16).padStart(4, '0').toUpperCase()}`,
        reportLength: len,
        reportDataHex: data.toString('hex').toUpperCase(),
      },
      payloadBytesHex: data.toString('hex'),
      inferredCapabilities: ['cap.upf.usb.hid'],
      requiredPermissions: ['hardware:usb'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
  encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
    const reportId = Math.max(0, Math.min(255, Number(msg.attributes.reportId ?? 1)));
    const payload = Buffer.from(msg.action.slice(0, 32), 'utf8');
    const hdr = Buffer.alloc(8);
    hdr.write('UHID', 0, 'ascii');
    hdr[4] = reportId;
    hdr.writeUInt16BE(0xff00, 5); // Vendor-defined usage page
    hdr[7] = payload.length;
    return Buffer.concat([hdr, payload]);
  },
};

const ipv4HeaderAdapter: ProtocolReceiverAdapter = {
  protocolId: 'ipv4_header',
  name: 'IPv4 Network Layer Packet (RFC 791)',
  osiLayer: 3,
  spannedLayers: [3],
  version: '4.0.0',
  supportsEncode: false,
  declaredCapabilities: ['cap.upf.network.ipv4'],
  requiredPermissions: ['network:inspect'],
  hardwareRequirementNote: 'Software IPv4 header parser active; raw L3 socket capture requires root/CAP_NET_RAW.',
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
    if (raw.length < 20) return null;
    const version = (raw[0]! >> 4) & 0x0f;
    const ihl = (raw[0]! & 0x0f) * 4;
    if (version !== 4 || ihl < 20 || ihl > raw.length) return null;
    const totalLength = raw.readUInt16BE(2);
    if (totalLength !== raw.length) return null;
    const ttl = raw[8]!;
    const proto = raw[9]!;
    if (![1, 6, 17, 132].includes(proto)) return null; // ICMP, TCP, UDP, SCTP
    const srcIp = `${raw[12]}.${raw[13]}.${raw[14]}.${raw[15]}`;
    const dstIp = `${raw[16]}.${raw[17]}.${raw[18]}.${raw[19]}`;
    return {
      identified: true,
      protocolId: 'ipv4_header',
      protocolName: 'IPv4 Network Layer Packet (RFC 791)',
      osiLayer: 3,
      spannedLayers: [3],
      protocolVersion: '4.0.0',
      confidence: 0.94,
      framingType: 'ipv4_rfc791',
      encoding: 'binary',
      fields: {
        ihlBytes: ihl,
        totalLength,
        ttl,
        protocolNumber: proto,
        srcIp,
        dstIp,
      },
      payloadBytesHex: raw.subarray(ihl).toString('hex'),
      inferredCapabilities: ['cap.upf.network.ipv4'],
      requiredPermissions: ['network:inspect'],
      hardwareRequirementNote: this.hardwareRequirementNote,
    };
  },
};

export function createBuiltInProtocolLibrary(): ProtocolReceiverAdapter[] {
  return [
    httpTextAdapter,
    mqttV311Adapter,
    coapRfc7252Adapter,
    dnsRfc1035Adapter,
    iso7816ApduAdapter,
    ...createDeviceConnectivityProtocolAdapters(),
    ...createIndustrialProtocolAdapters(),
    natsJetStreamProtocolAdapter,
    dtnBundleProtocolAdapter,
    canFrameAdapter,
    usbHidAdapter,
    bleGattAdvAdapter,
    ipv4HeaderAdapter,
    cloudEventsProtocolAdapter,
    jsonPresentationAdapter,
    xmlPresentationAdapter,
    asn1DerAdapter,
    grpcFrameProtocolAdapter,
    protobufWireAdapter,
  ];
}

/**
 * Dynamically builds a validated, runtime-extensible binary receiver & encoder from an
 * operator-supplied `CustomBinaryProtocolSpec` without rebuilding SoSC.
 */
export function buildCustomBinaryAdapter(spec: CustomBinaryProtocolSpec): ProtocolReceiverAdapter {
  const magicBuf = Buffer.from(spec.magicHex.replace(/\s+/g, ''), 'hex');
  if (magicBuf.length < 2) {
    throw new Error('Custom binary protocol spec must specify at least a 2-byte magicHex header.');
  }

  return {
    protocolId: spec.protocolId,
    name: spec.name,
    osiLayer: spec.osiLayer,
    spannedLayers: [spec.osiLayer],
    version: spec.version,
    supportsEncode: true,
    declaredCapabilities: spec.declaredCapabilities,
    requiredPermissions: spec.requiredPermissions,
    hardwareRequirementNote: `Dynamically registered specification adapter (${spec.protocolId} v${spec.version}).`,
    customRegistered: true,
    detectAndDecode(raw: Buffer): DecodedProtocolFrame | null {
      if (raw.length < Math.max(spec.minLength, magicBuf.length)) return null;
      if (!raw.subarray(0, magicBuf.length).equals(magicBuf)) return null;

      let checksumValid: boolean | undefined;
      if (spec.checksum === 'xor8') {
        if (raw.length < magicBuf.length + 1) return null;
        checksumValid = computeXor8(raw.subarray(0, raw.length - 1)) === raw[raw.length - 1];
        if (!checksumValid) return null;
      } else if (spec.checksum === 'crc16_modbus') {
        if (raw.length < magicBuf.length + 2) return null;
        checksumValid = computeCrc16Modbus(raw.subarray(0, raw.length - 2)) === raw.readUInt16LE(raw.length - 2);
        if (!checksumValid) return null;
      }

      const fields: Record<string, unknown> = {};
      for (const f of spec.fields) {
        if (f.offset >= raw.length) continue;
        switch (f.type) {
          case 'uint8':
            fields[f.name] = raw[f.offset]!;
            break;
          case 'uint16be':
            if (f.offset + 2 <= raw.length) fields[f.name] = raw.readUInt16BE(f.offset);
            break;
          case 'uint16le':
            if (f.offset + 2 <= raw.length) fields[f.name] = raw.readUInt16LE(f.offset);
            break;
          case 'uint32be':
            if (f.offset + 4 <= raw.length) fields[f.name] = raw.readUInt32BE(f.offset);
            break;
          case 'utf8': {
            const end = f.length ? Math.min(raw.length, f.offset + f.length) : raw.length;
            fields[f.name] = raw.subarray(f.offset, end).toString('utf8').replace(/\0+$/, '');
            break;
          }
          case 'hex': {
            const end = f.length ? Math.min(raw.length, f.offset + f.length) : raw.length;
            fields[f.name] = raw.subarray(f.offset, end).toString('hex').toUpperCase();
            break;
          }
        }
      }

      return {
        identified: true,
        protocolId: spec.protocolId,
        protocolName: spec.name,
        osiLayer: spec.osiLayer,
        spannedLayers: [spec.osiLayer],
        protocolVersion: spec.version,
        confidence: 0.99,
        framingType: `custom_spec_${spec.protocolId}`,
        encoding: 'binary',
        checksumValid,
        fields,
        payloadBytesHex: raw.subarray(magicBuf.length).toString('hex'),
        inferredCapabilities: spec.declaredCapabilities,
        requiredPermissions: spec.requiredPermissions,
        hardwareRequirementNote: `Dynamically registered specification adapter (${spec.protocolId} v${spec.version}).`,
      };
    },
    encodeFromUniversal(msg: UniversalNormalizedMessage): Buffer {
      const trailerLen = spec.checksum === 'crc16_modbus' ? 2 : spec.checksum === 'xor8' ? 1 : 0;
      const bodySize = Math.max(spec.minLength - trailerLen, magicBuf.length);
      const out = Buffer.alloc(bodySize);
      magicBuf.copy(out, 0);
      for (const f of spec.fields) {
        const rawVal = msg.attributes[f.name];
        if (rawVal === undefined || f.offset >= out.length) continue;
        if (f.type === 'uint8') out[f.offset] = Number(rawVal) & 0xff;
        else if (f.type === 'uint16be' && f.offset + 2 <= out.length) out.writeUInt16BE(Number(rawVal) & 0xffff, f.offset);
        else if (f.type === 'uint16le' && f.offset + 2 <= out.length) out.writeUInt16LE(Number(rawVal) & 0xffff, f.offset);
        else if (f.type === 'uint32be' && f.offset + 4 <= out.length) out.writeUInt32BE(Number(rawVal) >>> 0, f.offset);
        else if (f.type === 'utf8') {
          const b = Buffer.from(String(rawVal), 'utf8');
          b.copy(out, f.offset, 0, Math.min(b.length, f.length ?? out.length - f.offset));
        }
      }
      if (spec.checksum === 'xor8') {
        return Buffer.concat([out, Buffer.from([computeXor8(out)])]);
      }
      if (spec.checksum === 'crc16_modbus') {
        const crcBuf = Buffer.alloc(2);
        crcBuf.writeUInt16LE(computeCrc16Modbus(out), 0);
        return Buffer.concat([out, crcBuf]);
      }
      return out;
    },
  };
}
