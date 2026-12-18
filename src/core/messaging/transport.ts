import {
  MessageHandler,
  TransportAdapter,
  TransportAdapterDescriptor,
  TransportDeliveryResult,
  TransportProtocol,
  UniversalMessage,
} from './types.js';
import { decodePresentationFrame, encodePresentationFrame } from './osi-transports.js';

/**
 * Functioning In-Process Bus Transport Adapter (OSI Layer 7 / Local Process)
 * used for deterministic endpoint-to-endpoint control-plane and data-plane delivery.
 */
export class InProcessBusTransport implements TransportAdapter {
  readonly protocol: TransportProtocol = 'in_process_bus';
  readonly descriptor: TransportAdapterDescriptor = {
    protocol: 'in_process_bus',
    label: 'In-Process Coordinated Bus (OSI Layer 7)',
    osiLayer: 7,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Working deterministic endpoint-to-endpoint transport used by registered local, remote, and external SDK adapters.',
  };

  private handlers = new Map<string, MessageHandler>();

  registerEndpoint(systemId: string, handler: MessageHandler): void {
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

  async deliver(message: UniversalMessage): Promise<TransportDeliveryResult> {
    const handler = this.handlers.get(message.targetSystemId);
    if (!handler) {
      const err = new Error(`Target endpoint "${message.targetSystemId}" is not reachable on in_process_bus.`) as Error & {
        code: string;
        retryable: boolean;
      };
      err.code = 'ENDPOINT_UNREACHABLE';
      err.retryable = true;
      throw err;
    }

    const encoding = message.presentationEncoding ?? 'json';
    const encoded = encodePresentationFrame(message, encoding);
    const decodedMsg = decodePresentationFrame<UniversalMessage>(encoded.buffer, encoding);

    const result = await Promise.race([
      handler(decodedMsg),
      new Promise<never>((_, reject) => {
        const timer = setTimeout(() => {
          const timeoutErr = new Error(
            `Message "${message.messageId}" to "${message.targetSystemId}" timed out after ${message.timeoutMs}ms.`
          ) as Error & { code: string; retryable: boolean };
          timeoutErr.code = 'DELIVERY_TIMEOUT';
          timeoutErr.retryable = true;
          reject(timeoutErr);
        }, message.timeoutMs);
        timer.unref?.();
      }),
    ]);

    return {
      responsePayload: result ?? undefined,
      wireBytes: encoded.buffer.length,
    };
  }
}

/**
 * Baseline transport descriptor catalog covering all specified protocols.
 * At runtime, CommunicationBus dynamically overlays actual registered adapters so
 * status reporting ALWAYS matches live registered bus transports accurately.
 */
export const TRANSPORT_ADAPTER_CATALOG: TransportAdapterDescriptor[] = [
  {
    protocol: 'in_process_bus',
    label: 'In-Process Bus (Local Coordinated Bus)',
    osiLayer: 7,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Active in-process bus transport with Layer 6 JSON/Gzip presentation framing.',
  },
  {
    protocol: 'tcp',
    label: 'TCP Socket Transport (node:net)',
    osiLayer: 4,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Active Layer 4 TCP socket transport with 4-byte length-prefixed binary framing.',
  },
  {
    protocol: 'udp',
    label: 'UDP Datagram Transport (node:dgram)',
    osiLayer: 4,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Active Layer 4 IPv4 UDP datagram transport for low-latency control & telemetry.',
  },
  {
    protocol: 'http',
    label: 'HTTP/1.1 Bus Transport (node:http)',
    osiLayer: 7,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Active Layer 7 HTTP/1.1 endpoint-to-endpoint transport with Content-Encoding negotiation.',
  },
  {
    protocol: 'rest',
    label: 'REST over HTTP/HTTPS',
    osiLayer: 7,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Active Layer 7 REST bus transport plus SSRF-hardened outbound GenericRestConnector.',
  },
  {
    protocol: 'websocket',
    label: 'WebSocket (RFC 6455)',
    osiLayer: 7,
    status: 'active_bus_transport',
    planesSupported: ['control', 'data'],
    notes: 'Active Layer 7 RFC 6455 WebSocket transport with SHA-1 Upgrade handshake and masked binary frames.',
  },
  {
    protocol: 'grpc',
    label: 'gRPC / HTTP2 Protobuf',
    osiLayer: 7,
    status: 'interface_ready',
    planesSupported: ['control', 'data'],
    notes: 'TransportAdapter interface ready; requires external HTTP/2 Protobuf gRPC service runtime.',
  },
  {
    protocol: 'mqtt',
    label: 'MQTT v5 Broker Transport',
    osiLayer: 7,
    status: 'interface_ready',
    planesSupported: ['control'],
    notes: 'TransportAdapter interface ready; requires connection to an external MQTT broker.',
  },
  {
    protocol: 'quic',
    label: 'QUIC / HTTP3',
    osiLayer: 4,
    status: 'interface_ready',
    planesSupported: ['control', 'data'],
    notes: 'TransportAdapter interface specified; requires Node QUIC experimental or external proxy runtime.',
  },
  {
    protocol: 'native_platform',
    label: 'Native Platform IPC (Win32 / Android Binder / D-Bus / XPC)',
    osiLayer: 7,
    status: 'interface_ready',
    planesSupported: ['control', 'data'],
    notes: 'Requires host-installed native daemon outside browser/cloud sandbox.',
  },
];
