import crypto from 'node:crypto';
import dgram from 'node:dgram';
import http from 'node:http';
import net from 'node:net';
import zlib from 'node:zlib';
import {
  MessageHandler,
  PresentationEncoding,
  TransportAdapter,
  TransportAdapterDescriptor,
  TransportDeliveryResult,
  TransportProtocol,
  UniversalMessage,
} from './types.js';

/**
 * LAYER 6 (Presentation): Genuine payload encoding/decoding with optional gzip compression
 * and SHA-256 wire-integrity tagging.
 */
export function encodePresentationFrame(
  data: unknown,
  encoding: PresentationEncoding = 'json'
): { buffer: Buffer; sha256: string; encoding: PresentationEncoding } {
  const jsonBuf = Buffer.from(JSON.stringify(data), 'utf8');
  const wireBuf = encoding === 'gzip+json' ? zlib.gzipSync(jsonBuf) : jsonBuf;
  const sha256 = crypto.createHash('sha256').update(wireBuf).digest('hex');
  return { buffer: wireBuf, sha256, encoding };
}

export function decodePresentationFrame<T = unknown>(
  buffer: Buffer,
  encoding: PresentationEncoding = 'json'
): T {
  const raw = encoding === 'gzip+json' ? zlib.gunzipSync(buffer) : buffer;
  return JSON.parse(raw.toString('utf8')) as T;
}

/**
 * LAYER 4 (Transport): Real TCP Socket Transport Adapter (`node:net`).
 * Each registered endpoint binds a genuine loopback TCP server (`127.0.0.1:0`).
 * Messages use a 4-byte unsigned big-endian length prefix + Layer 6 Presentation frame.
 */
export class TcpSocketTransport implements TransportAdapter {
  readonly protocol: TransportProtocol = 'tcp';
  readonly descriptor: TransportAdapterDescriptor = {
    protocol: 'tcp',
    label: 'TCP Socket Transport (OSI Layer 4 · node:net)',
    osiLayer: 4,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Genuine node:net TCP servers & clients with 4-byte length-prefixed binary framing and Layer 6 encoding.',
  };

  private servers = new Map<string, { server: net.Server; port: number; handler: MessageHandler }>();

  async registerEndpoint(systemId: string, handler: MessageHandler): Promise<void> {
    await this.unregisterEndpoint(systemId);

    const server = net.createServer((socket) => {
      let incoming = Buffer.alloc(0);
      socket.on('data', (chunk) => {
        incoming = Buffer.concat([incoming, chunk]);
        if (incoming.length < 4) return;
        const expectedLen = incoming.readUInt32BE(0);
        if (incoming.length < 4 + expectedLen) return;

        const frameBuf = incoming.subarray(4, 4 + expectedLen);
        incoming = incoming.subarray(4 + expectedLen);

        void (async () => {
          try {
            const envelope = JSON.parse(frameBuf.toString('utf8')) as {
              encoding: PresentationEncoding;
              payloadBase64: string;
            };
            const msg = decodePresentationFrame<UniversalMessage>(
              Buffer.from(envelope.payloadBase64, 'base64'),
              envelope.encoding
            );
            const result = await handler(msg);
            const resp = encodePresentationFrame({ ok: true, result: result ?? {} }, envelope.encoding);
            const respEnvelope = Buffer.from(
              JSON.stringify({ encoding: resp.encoding, payloadBase64: resp.buffer.toString('base64') }),
              'utf8'
            );
            const header = Buffer.alloc(4);
            header.writeUInt32BE(respEnvelope.length, 0);
            socket.end(Buffer.concat([header, respEnvelope]));
          } catch (err) {
            const errBody = Buffer.from(
              JSON.stringify({
                encoding: 'json',
                payloadBase64: Buffer.from(
                  JSON.stringify({ ok: false, error: (err as Error).message }),
                  'utf8'
                ).toString('base64'),
              }),
              'utf8'
            );
            const header = Buffer.alloc(4);
            header.writeUInt32BE(errBody.length, 0);
            socket.end(Buffer.concat([header, errBody]));
          }
        })();
      });
    });

    const port = await new Promise<number>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          resolve(addr.port);
        } else {
          reject(new Error('Failed to bind TCP server port.'));
        }
      });
    });

    server.unref();
    this.servers.set(systemId, { server, port, handler });
  }

  async unregisterEndpoint(systemId: string): Promise<void> {
    const existing = this.servers.get(systemId);
    if (!existing) return;
    this.servers.delete(systemId);
    await new Promise<void>((resolve) => existing.server.close(() => resolve()));
  }

  hasEndpoint(systemId: string): boolean {
    return this.servers.has(systemId);
  }

  listEndpoints(): string[] {
    return Array.from(this.servers.keys());
  }

  getBindings(): Array<{ systemId: string; host: string; port: number }> {
    return Array.from(this.servers.entries()).map(([systemId, entry]) => ({
      systemId,
      host: '127.0.0.1',
      port: entry.port,
    }));
  }

  async deliver(message: UniversalMessage): Promise<TransportDeliveryResult> {
    const entry = this.servers.get(message.targetSystemId);
    if (!entry) {
      const err = new Error(`Target endpoint "${message.targetSystemId}" is not bound on TCP transport.`) as Error & {
        code: string;
        retryable: boolean;
      };
      err.code = 'ENDPOINT_UNREACHABLE';
      err.retryable = true;
      throw err;
    }

    const encoding: PresentationEncoding = message.presentationEncoding ?? 'json';
    const encoded = encodePresentationFrame(message, encoding);
    const wireEnvelope = Buffer.from(
      JSON.stringify({ encoding: encoded.encoding, payloadBase64: encoded.buffer.toString('base64') }),
      'utf8'
    );
    const header = Buffer.alloc(4);
    header.writeUInt32BE(wireEnvelope.length, 0);
    const frame = Buffer.concat([header, wireEnvelope]);

    return new Promise<TransportDeliveryResult>((resolve, reject) => {
      const socket = net.createConnection({ host: '127.0.0.1', port: entry.port });
      let chunks = Buffer.alloc(0);
      let settled = false;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        socket.destroy();
        const err = new Error(`TCP delivery to "${message.targetSystemId}" timed out after ${message.timeoutMs}ms.`) as Error & {
          code: string;
          retryable: boolean;
        };
        err.code = 'DELIVERY_TIMEOUT';
        err.retryable = true;
        reject(err);
      }, message.timeoutMs);
      timer.unref?.();

      socket.once('connect', () => {
        socket.write(frame);
      });

      socket.on('data', (chunk) => {
        chunks = Buffer.concat([chunks, chunk]);
      });

      socket.once('end', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          if (chunks.length < 4) {
            throw new Error('Empty TCP response frame.');
          }
          const len = chunks.readUInt32BE(0);
          const body = chunks.subarray(4, 4 + len);
          const env = JSON.parse(body.toString('utf8')) as {
            encoding: PresentationEncoding;
            payloadBase64: string;
          };
          const decoded = decodePresentationFrame<{ ok: boolean; result?: Record<string, unknown>; error?: string }>(
            Buffer.from(env.payloadBase64, 'base64'),
            env.encoding
          );
          if (!decoded.ok) {
            reject(new Error(decoded.error || 'TCP handler rejected message.'));
            return;
          }
          resolve({ responsePayload: decoded.result, wireBytes: frame.length });
        } catch (err) {
          reject(err);
        }
      });

      socket.once('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  async close(): Promise<void> {
    for (const systemId of Array.from(this.servers.keys())) {
      await this.unregisterEndpoint(systemId);
    }
  }
}

/**
 * LAYER 4 (Transport): Real UDP Datagram Transport Adapter (`node:dgram`).
 * Each registered endpoint binds a genuine IPv4 UDP socket (`127.0.0.1:0`).
 */
export class UdpDatagramTransport implements TransportAdapter {
  readonly protocol: TransportProtocol = 'udp';
  readonly descriptor: TransportAdapterDescriptor = {
    protocol: 'udp',
    label: 'UDP Datagram Transport (OSI Layer 4 · node:dgram)',
    osiLayer: 4,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Genuine node:dgram IPv4 UDP sockets with Layer 6 presentation framing and datagram ACK replies.',
  };

  private sockets = new Map<string, { socket: dgram.Socket; port: number; handler: MessageHandler }>();

  async registerEndpoint(systemId: string, handler: MessageHandler): Promise<void> {
    await this.unregisterEndpoint(systemId);
    const socket = dgram.createSocket('udp4');

    socket.on('message', (rawBuf, rinfo) => {
      void (async () => {
        try {
          const env = JSON.parse(rawBuf.toString('utf8')) as {
            encoding: PresentationEncoding;
            payloadBase64: string;
          };
          const msg = decodePresentationFrame<UniversalMessage>(
            Buffer.from(env.payloadBase64, 'base64'),
            env.encoding
          );
          const result = await handler(msg);
          const resp = encodePresentationFrame({ ok: true, result: result ?? {} }, env.encoding);
          const replyBuf = Buffer.from(
            JSON.stringify({ encoding: resp.encoding, payloadBase64: resp.buffer.toString('base64') }),
            'utf8'
          );
          socket.send(replyBuf, rinfo.port, rinfo.address);
        } catch (err) {
          const errBuf = Buffer.from(
            JSON.stringify({
              encoding: 'json',
              payloadBase64: Buffer.from(
                JSON.stringify({ ok: false, error: (err as Error).message }),
                'utf8'
              ).toString('base64'),
            }),
            'utf8'
          );
          socket.send(errBuf, rinfo.port, rinfo.address);
        }
      })();
    });

    const port = await new Promise<number>((resolve, reject) => {
      socket.once('error', reject);
      socket.bind(0, '127.0.0.1', () => {
        resolve(socket.address().port);
      });
    });

    socket.unref();
    this.sockets.set(systemId, { socket, port, handler });
  }

  async unregisterEndpoint(systemId: string): Promise<void> {
    const existing = this.sockets.get(systemId);
    if (!existing) return;
    this.sockets.delete(systemId);
    await new Promise<void>((resolve) => existing.socket.close(() => resolve()));
  }

  hasEndpoint(systemId: string): boolean {
    return this.sockets.has(systemId);
  }

  listEndpoints(): string[] {
    return Array.from(this.sockets.keys());
  }

  getBindings(): Array<{ systemId: string; host: string; port: number }> {
    return Array.from(this.sockets.entries()).map(([systemId, entry]) => ({
      systemId,
      host: '127.0.0.1',
      port: entry.port,
    }));
  }

  async deliver(message: UniversalMessage): Promise<TransportDeliveryResult> {
    const entry = this.sockets.get(message.targetSystemId);
    if (!entry) {
      const err = new Error(`Target endpoint "${message.targetSystemId}" is not bound on UDP transport.`) as Error & {
        code: string;
        retryable: boolean;
      };
      err.code = 'ENDPOINT_UNREACHABLE';
      err.retryable = true;
      throw err;
    }

    const encoding: PresentationEncoding = message.presentationEncoding ?? 'json';
    const encoded = encodePresentationFrame(message, encoding);
    const datagram = Buffer.from(
      JSON.stringify({ encoding: encoded.encoding, payloadBase64: encoded.buffer.toString('base64') }),
      'utf8'
    );

    if (datagram.length > 60000) {
      const err = new Error(`UDP datagram size (${datagram.length} bytes) exceeds safe IPv4 UDP payload limit.`) as Error & {
        code: string;
        retryable: boolean;
      };
      err.code = 'UDP_DATAGRAM_TOO_LARGE';
      err.retryable = false;
      throw err;
    }

    return new Promise<TransportDeliveryResult>((resolve, reject) => {
      const client = dgram.createSocket('udp4');
      let settled = false;

      const finish = () => {
        try {
          client.close();
        } catch {
          // ignore already closed
        }
      };

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        finish();
        const err = new Error(`UDP datagram to "${message.targetSystemId}" timed out after ${message.timeoutMs}ms.`) as Error & {
          code: string;
          retryable: boolean;
        };
        err.code = 'DELIVERY_TIMEOUT';
        err.retryable = true;
        reject(err);
      }, message.timeoutMs);
      timer.unref?.();

      client.once('message', (reply) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        finish();
        try {
          const env = JSON.parse(reply.toString('utf8')) as {
            encoding: PresentationEncoding;
            payloadBase64: string;
          };
          const decoded = decodePresentationFrame<{ ok: boolean; result?: Record<string, unknown>; error?: string }>(
            Buffer.from(env.payloadBase64, 'base64'),
            env.encoding
          );
          if (!decoded.ok) {
            reject(new Error(decoded.error || 'UDP endpoint handler failed.'));
            return;
          }
          resolve({ responsePayload: decoded.result, wireBytes: datagram.length });
        } catch (err) {
          reject(err);
        }
      });

      client.once('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        finish();
        reject(err);
      });

      client.send(datagram, entry.port, '127.0.0.1');
    });
  }

  async close(): Promise<void> {
    for (const systemId of Array.from(this.sockets.keys())) {
      await this.unregisterEndpoint(systemId);
    }
  }
}

/**
 * LAYER 7 (Application): Real HTTP/1.1 & REST Bus Transport Adapter (`node:http`).
 * Runs a single lightweight loopback HTTP listener routing `/endpoints/:systemId`
 * with real HTTP POST requests, Content-Encoding headers, and JSON/Gzip responses.
 */
export class HttpBusTransport implements TransportAdapter {
  readonly protocol: TransportProtocol;
  readonly descriptor: TransportAdapterDescriptor;

  private handlers = new Map<string, MessageHandler>();
  private server: http.Server | null = null;
  private port: number | null = null;

  constructor(protocol: 'http' | 'rest' = 'http') {
    this.protocol = protocol;
    this.descriptor = {
      protocol,
      label:
        protocol === 'rest'
          ? 'REST over HTTP Transport (OSI Layer 7 · node:http)'
          : 'HTTP/1.1 Bus Transport (OSI Layer 7 · node:http)',
      osiLayer: 7,
      status: 'active_bus_transport',
      planesSupported: ['control', 'data'],
      notes: 'Genuine node:http endpoint-to-endpoint bus transport with Content-Encoding presentation negotiation.',
    };
  }

  private async ensureServer(): Promise<number> {
    if (this.port !== null && this.server) return this.port;

    const server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const match = /^\/endpoints\/(.+)$/.exec(url.pathname);
      const systemId = match ? decodeURIComponent(match[1]) : '';
      const handler = this.handlers.get(systemId);
      if (!handler || req.method !== 'POST') {
        res.statusCode = 404;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ ok: false, error: `Endpoint "${systemId}" not found` }));
        return;
      }

      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        void (async () => {
          try {
            const encoding: PresentationEncoding =
              req.headers['content-encoding'] === 'gzip' ? 'gzip+json' : 'json';
            const bodyBuf = Buffer.concat(chunks);
            const msg = decodePresentationFrame<UniversalMessage>(bodyBuf, encoding);
            const result = await handler(msg);
            const resp = encodePresentationFrame({ ok: true, result: result ?? {} }, encoding);
            res.statusCode = 200;
            res.setHeader('Content-Type', 'application/json');
            if (encoding === 'gzip+json') {
              res.setHeader('Content-Encoding', 'gzip');
            }
            res.end(resp.buffer);
          } catch (err) {
            res.statusCode = 500;
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify({ ok: false, error: (err as Error).message }));
          }
        })();
      });
    });

    this.port = await new Promise<number>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          resolve(addr.port);
        } else {
          reject(new Error('Failed to bind HTTP bus transport port.'));
        }
      });
    });
    server.unref();
    this.server = server;
    return this.port;
  }

  async registerEndpoint(systemId: string, handler: MessageHandler): Promise<void> {
    await this.ensureServer();
    this.handlers.set(systemId, handler);
  }

  unregisterEndpoint(systemId: string): void {
    this.handlers.delete(systemId);
  }

  hasEndpoint(systemId: string): boolean {
    return this.handlers.has(systemId);
  }

  listEndpoints(): string[] {
    return Array.from(this.handlers.keys());
  }

  getPort(): number | null {
    return this.port;
  }

  async deliver(message: UniversalMessage): Promise<TransportDeliveryResult> {
    if (!this.handlers.has(message.targetSystemId) || this.port === null) {
      const err = new Error(`Target endpoint "${message.targetSystemId}" is not registered on ${this.protocol} transport.`) as Error & {
        code: string;
        retryable: boolean;
      };
      err.code = 'ENDPOINT_UNREACHABLE';
      err.retryable = true;
      throw err;
    }

    const encoding: PresentationEncoding = message.presentationEncoding ?? 'json';
    const encoded = encodePresentationFrame(message, encoding);

    return new Promise<TransportDeliveryResult>((resolve, reject) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: this.port!,
          path: `/endpoints/${encodeURIComponent(message.targetSystemId)}`,
          method: 'POST',
          timeout: message.timeoutMs,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': encoded.buffer.length,
            ...(encoding === 'gzip+json' ? { 'Content-Encoding': 'gzip' } : {}),
            'X-SoSC-Correlation-Id': message.correlationId,
          },
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => {
            try {
              const respBuf = Buffer.concat(chunks);
              const respEnc: PresentationEncoding =
                res.headers['content-encoding'] === 'gzip' ? 'gzip+json' : 'json';
              const parsed = decodePresentationFrame<{ ok: boolean; result?: Record<string, unknown>; error?: string }>(
                respBuf,
                respEnc
              );
              if (res.statusCode !== 200 || !parsed.ok) {
                reject(new Error(parsed.error || `HTTP bus error ${res.statusCode}`));
                return;
              }
              resolve({ responsePayload: parsed.result, wireBytes: encoded.buffer.length });
            } catch (err) {
              reject(err);
            }
          });
        }
      );

      req.once('timeout', () => {
        req.destroy();
        const err = new Error(`HTTP delivery to "${message.targetSystemId}" timed out after ${message.timeoutMs}ms.`) as Error & {
          code: string;
          retryable: boolean;
        };
        err.code = 'DELIVERY_TIMEOUT';
        err.retryable = true;
        reject(err);
      });

      req.once('error', reject);
      req.write(encoded.buffer);
      req.end();
    });
  }

  async close(): Promise<void> {
    this.handlers.clear();
    if (this.server) {
      const srv = this.server;
      this.server = null;
      this.port = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }
}

// --- RFC 6455 WebSocket Frame Codec (Zero external dependencies) ---
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function buildWsFrame(payload: Buffer, mask: boolean, opcode = 0x2): Buffer {
  const len = payload.length;
  const maskBit = mask ? 0x80 : 0x00;
  let header: Buffer;

  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = maskBit | len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = maskBit | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = maskBit | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  if (!mask) {
    return Buffer.concat([header, payload]);
  }

  const maskKey = crypto.randomBytes(4);
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) {
    masked[i] = payload[i] ^ maskKey[i % 4];
  }
  return Buffer.concat([header, maskKey, masked]);
}

function tryParseWsFrame(buffer: Buffer): { opcode: number; payload: Buffer; consumed: number } | null {
  if (buffer.length < 2) return null;
  const opcode = buffer[0] & 0x0f;
  const masked = (buffer[1] & 0x80) !== 0;
  let payloadLen = buffer[1] & 0x7f;
  let offset = 2;

  if (payloadLen === 126) {
    if (buffer.length < 4) return null;
    payloadLen = buffer.readUInt16BE(2);
    offset = 4;
  } else if (payloadLen === 127) {
    if (buffer.length < 10) return null;
    payloadLen = Number(buffer.readBigUInt64BE(2));
    offset = 10;
  }

  const maskLen = masked ? 4 : 0;
  if (buffer.length < offset + maskLen + payloadLen) return null;

  let payload = buffer.subarray(offset + maskLen, offset + maskLen + payloadLen);
  if (masked) {
    const maskKey = buffer.subarray(offset, offset + 4);
    const unmasked = Buffer.alloc(payloadLen);
    for (let i = 0; i < payloadLen; i++) {
      unmasked[i] = payload[i] ^ maskKey[i % 4];
    }
    payload = unmasked;
  } else {
    payload = Buffer.from(payload);
  }

  return { opcode, payload, consumed: offset + maskLen + payloadLen };
}

/**
 * LAYER 7 (Application): Genuine RFC 6455 WebSocket Transport Adapter.
 * Performs real HTTP/1.1 `Upgrade: websocket` + `Sec-WebSocket-Accept` SHA-1 handshake
 * and masked/unmasked binary RFC 6455 framing over real loopback TCP sockets.
 */
export class WebSocketBusTransport implements TransportAdapter {
  readonly protocol: TransportProtocol = 'websocket';
  readonly descriptor: TransportAdapterDescriptor = {
    protocol: 'websocket',
    label: 'WebSocket Transport (OSI Layer 7 · RFC 6455)',
    osiLayer: 7,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Genuine RFC 6455 WebSocket upgrade handshake and masked binary framing over node:http TCP sockets.',
  };

  private handlers = new Map<string, MessageHandler>();
  private server: http.Server | null = null;
  private port: number | null = null;

  private async ensureServer(): Promise<number> {
    if (this.port !== null && this.server) return this.port;

    const server = http.createServer((_req, res) => {
      res.statusCode = 426;
      res.end('Upgrade Required');
    });

    server.on('upgrade', (req, socket) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const match = /^\/ws\/(.+)$/.exec(url.pathname);
      const systemId = match ? decodeURIComponent(match[1]) : '';
      const handler = this.handlers.get(systemId);
      const wsKey = req.headers['sec-websocket-key'];

      if (!handler || typeof wsKey !== 'string') {
        socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        socket.destroy();
        return;
      }

      const accept = crypto
        .createHash('sha1')
        .update(wsKey + WS_GUID)
        .digest('base64');

      socket.write(
        [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Accept: ${accept}`,
          '\r\n',
        ].join('\r\n')
      );

      let buf = Buffer.alloc(0);
      socket.on('data', (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        const frame = tryParseWsFrame(buf);
        if (!frame) return;
        buf = buf.subarray(frame.consumed);

        if (frame.opcode === 0x8) {
          socket.end();
          return;
        }

        void (async () => {
          try {
            const env = JSON.parse(frame.payload.toString('utf8')) as {
              encoding: PresentationEncoding;
              payloadBase64: string;
            };
            const msg = decodePresentationFrame<UniversalMessage>(
              Buffer.from(env.payloadBase64, 'base64'),
              env.encoding
            );
            const result = await handler(msg);
            const resp = encodePresentationFrame({ ok: true, result: result ?? {} }, env.encoding);
            const respEnv = Buffer.from(
              JSON.stringify({ encoding: resp.encoding, payloadBase64: resp.buffer.toString('base64') }),
              'utf8'
            );
            socket.write(buildWsFrame(respEnv, false, 0x2));
            socket.end(buildWsFrame(Buffer.alloc(0), false, 0x8));
          } catch (err) {
            const errEnv = Buffer.from(
              JSON.stringify({
                encoding: 'json',
                payloadBase64: Buffer.from(
                  JSON.stringify({ ok: false, error: (err as Error).message }),
                  'utf8'
                ).toString('base64'),
              }),
              'utf8'
            );
            socket.write(buildWsFrame(errEnv, false, 0x2));
            socket.end(buildWsFrame(Buffer.alloc(0), false, 0x8));
          }
        })();
      });
    });

    this.port = await new Promise<number>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          resolve(addr.port);
        } else {
          reject(new Error('Failed to bind WebSocket server port.'));
        }
      });
    });
    server.unref();
    this.server = server;
    return this.port;
  }

  async registerEndpoint(systemId: string, handler: MessageHandler): Promise<void> {
    await this.ensureServer();
    this.handlers.set(systemId, handler);
  }

  unregisterEndpoint(systemId: string): void {
    this.handlers.delete(systemId);
  }

  hasEndpoint(systemId: string): boolean {
    return this.handlers.has(systemId);
  }

  listEndpoints(): string[] {
    return Array.from(this.handlers.keys());
  }

  getPort(): number | null {
    return this.port;
  }

  async deliver(message: UniversalMessage): Promise<TransportDeliveryResult> {
    if (!this.handlers.has(message.targetSystemId) || this.port === null) {
      const err = new Error(`Target endpoint "${message.targetSystemId}" is not registered on WebSocket transport.`) as Error & {
        code: string;
        retryable: boolean;
      };
      err.code = 'ENDPOINT_UNREACHABLE';
      err.retryable = true;
      throw err;
    }

    const encoding: PresentationEncoding = message.presentationEncoding ?? 'json';
    const encoded = encodePresentationFrame(message, encoding);
    const envBuf = Buffer.from(
      JSON.stringify({ encoding: encoded.encoding, payloadBase64: encoded.buffer.toString('base64') }),
      'utf8'
    );
    const wsKey = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto
      .createHash('sha1')
      .update(wsKey + WS_GUID)
      .digest('base64');

    return new Promise<TransportDeliveryResult>((resolve, reject) => {
      let settled = false;
      const req = http.request({
        hostname: '127.0.0.1',
        port: this.port!,
        path: `/ws/${encodeURIComponent(message.targetSystemId)}`,
        headers: {
          Connection: 'Upgrade',
          Upgrade: 'websocket',
          'Sec-WebSocket-Version': '13',
          'Sec-WebSocket-Key': wsKey,
        },
      });

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        req.destroy();
        const err = new Error(`WebSocket delivery to "${message.targetSystemId}" timed out after ${message.timeoutMs}ms.`) as Error & {
          code: string;
          retryable: boolean;
        };
        err.code = 'DELIVERY_TIMEOUT';
        err.retryable = true;
        reject(err);
      }, message.timeoutMs);
      timer.unref?.();

      req.once('upgrade', (res, socket, head) => {
        if (res.headers['sec-websocket-accept'] !== expectedAccept) {
          settled = true;
          clearTimeout(timer);
          socket.destroy();
          reject(new Error('Invalid RFC 6455 Sec-WebSocket-Accept handshake response.'));
          return;
        }

        const wsFrame = buildWsFrame(envBuf, true, 0x2);
        socket.write(wsFrame);

        let rxBuf = Buffer.from(head);
        const processBuffer = () => {
          const parsedFrame = tryParseWsFrame(rxBuf);
          if (!parsedFrame) return;
          rxBuf = rxBuf.subarray(parsedFrame.consumed);
          if (parsedFrame.opcode === 0x8) return;
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          socket.end();
          try {
            const env = JSON.parse(parsedFrame.payload.toString('utf8')) as {
              encoding: PresentationEncoding;
              payloadBase64: string;
            };
            const decoded = decodePresentationFrame<{ ok: boolean; result?: Record<string, unknown>; error?: string }>(
              Buffer.from(env.payloadBase64, 'base64'),
              env.encoding
            );
            if (!decoded.ok) {
              reject(new Error(decoded.error || 'WebSocket endpoint handler failed.'));
              return;
            }
            resolve({ responsePayload: decoded.result, wireBytes: wsFrame.length });
          } catch (err) {
            reject(err);
          }
        };

        if (rxBuf.length > 0) processBuffer();
        socket.on('data', (chunk: Buffer) => {
          rxBuf = Buffer.concat([rxBuf, chunk]);
          processBuffer();
        });
        socket.once('error', (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        });
      });

      req.once('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      });

      req.end();
    });
  }

  async close(): Promise<void> {
    this.handlers.clear();
    if (this.server) {
      const srv = this.server;
      this.server = null;
      this.port = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }
}
