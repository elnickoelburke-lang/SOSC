import crypto from 'node:crypto';
import { StorageAdapter } from '../storage/storage.js';
import { TRANSPORT_ADAPTER_CATALOG } from './transport.js';
import {
  ControlPlaneMessage,
  ControlPlaneMessageType,
  DataPlaneMessage,
  DataPlanePayloadType,
  DeliveryReceipt,
  MessageHandler,
  OsiLayerNumber,
  PresentationEncoding,
  TransportAdapter,
  TransportAdapterDescriptor,
  TransportDeliveryResult,
  TransportProtocol,
  UniversalMessage,
} from './types.js';

const MESSAGES_NS = 'messaging_history';
const RECEIPTS_NS = 'messaging_receipts';

export interface SendControlOptions {
  sourceSystemId: string;
  targetSystemId: string;
  messageType: ControlPlaneMessageType;
  payload: Record<string, unknown>;
  correlationId?: string;
  idempotencyKey?: string;
  transport?: TransportProtocol;
  presentationEncoding?: PresentationEncoding;
  timeoutMs?: number;
  maxRetries?: number;
  authSessionId?: string;
}

export interface SendDataOptions {
  sourceSystemId: string;
  targetSystemId: string;
  payloadType: DataPlanePayloadType;
  contentType: string;
  payload: Record<string, unknown>;
  sizeBytes?: number;
  sha256?: string;
  correlationId?: string;
  idempotencyKey?: string;
  transport?: TransportProtocol;
  presentationEncoding?: PresentationEncoding;
  timeoutMs?: number;
  maxRetries?: number;
  authSessionId?: string;
}

function isTransportDeliveryResult(value: unknown): value is TransportDeliveryResult {
  return (
    Boolean(value) &&
    typeof value === 'object' &&
    ('responsePayload' in (value as Record<string, unknown>) || 'wireBytes' in (value as Record<string, unknown>))
  );
}

/**
 * DOMAIN 4: Protocol-Independent Communication Bus.
 * Supports multi-transport routing across OSI Layer 4 (TCP, UDP) and Layer 7
 * (HTTP, REST, WebSocket, In-Process Bus), Layer 6 presentation encoding (JSON / Gzip),
 * strict Control vs. Data Plane separation, correlation IDs, duplicate detection,
 * bounded retries, timeout handling, and verifiable delivery receipts.
 */
export class CommunicationBus {
  private transports = new Map<TransportProtocol, TransportAdapter>();
  private seenMessageIds = new Set<string>();
  private seenIdempotencyKeys = new Map<string, DeliveryReceipt>();
  private messages: UniversalMessage[] = [];
  private receipts: DeliveryReceipt[] = [];

  constructor(private readonly storage: StorageAdapter) {}

  async hydrate(): Promise<void> {
    this.messages = (await this.storage.list<UniversalMessage>(MESSAGES_NS)).sort((a, b) =>
      a.timestamp.localeCompare(b.timestamp)
    );
    this.receipts = (await this.storage.list<DeliveryReceipt>(RECEIPTS_NS)).sort((a, b) =>
      a.recordedAt.localeCompare(b.recordedAt)
    );
    for (const m of this.messages) {
      this.seenMessageIds.add(m.messageId);
    }
  }

  registerTransport(adapter: TransportAdapter): void {
    this.transports.set(adapter.protocol, adapter);
  }

  getTransport(protocol: TransportProtocol): TransportAdapter | undefined {
    return this.transports.get(protocol);
  }

  listTransports(): TransportAdapter[] {
    return Array.from(this.transports.values());
  }

  /**
   * Produces an honest transport descriptor catalog reflecting ONLY what is
   * genuinely registered on this CommunicationBus instance.
   */
  getLiveTransportCatalog(): TransportAdapterDescriptor[] {
    return TRANSPORT_ADAPTER_CATALOG.map((entry) => {
      const registered = this.transports.get(entry.protocol);
      if (registered) {
        return { ...registered.descriptor, status: 'active_bus_transport' };
      }
      if (entry.status === 'active_bus_transport') {
        return {
          ...entry,
          status: 'interface_ready',
          notes: `${entry.notes} (Adapter not registered on this bus instance.)`,
        };
      }
      return { ...entry };
    });
  }

  /**
   * Registers an endpoint handler on a single transport OR across ALL registered transports
   * when protocol === 'all'.
   */
  async registerEndpoint(
    systemId: string,
    handler: MessageHandler,
    protocol: TransportProtocol | 'all' = 'all'
  ): Promise<void> {
    if (protocol === 'all') {
      for (const adapter of this.transports.values()) {
        await adapter.registerEndpoint(systemId, handler);
      }
      return;
    }
    const adapter = this.transports.get(protocol);
    if (!adapter) {
      throw new Error(`Transport "${protocol}" is not registered.`);
    }
    await adapter.registerEndpoint(systemId, handler);
  }

  async unregisterEndpoint(systemId: string, protocol: TransportProtocol | 'all' = 'all'): Promise<void> {
    if (protocol === 'all') {
      for (const adapter of this.transports.values()) {
        await adapter.unregisterEndpoint(systemId);
      }
      return;
    }
    await this.transports.get(protocol)?.unregisterEndpoint(systemId);
  }

  async close(): Promise<void> {
    for (const adapter of this.transports.values()) {
      if (adapter.close) {
        await adapter.close();
      }
    }
  }

  getDedupKeyCount(): number {
    return this.seenIdempotencyKeys.size;
  }

  async sendControlMessage(options: SendControlOptions): Promise<{ message: ControlPlaneMessage; receipt: DeliveryReceipt }> {
    const message: ControlPlaneMessage = {
      messageId: `msg_ctl_${crypto.randomBytes(6).toString('hex')}`,
      correlationId: options.correlationId ?? `corr_${crypto.randomBytes(6).toString('hex')}`,
      idempotencyKey: options.idempotencyKey,
      plane: 'control',
      messageType: options.messageType,
      sourceSystemId: options.sourceSystemId,
      targetSystemId: options.targetSystemId,
      transport: options.transport ?? 'in_process_bus',
      presentationEncoding: options.presentationEncoding ?? 'json',
      timestamp: new Date().toISOString(),
      timeoutMs: options.timeoutMs ?? 5000,
      attempt: 1,
      maxRetries: options.maxRetries ?? 2,
      authSessionId: options.authSessionId,
      payload: options.payload,
    };

    const receipt = await this.dispatch(message);
    return { message, receipt };
  }

  async sendDataMessage(options: SendDataOptions): Promise<{ message: DataPlaneMessage; receipt: DeliveryReceipt }> {
    const serialized = JSON.stringify(options.payload);
    const computedSize = options.sizeBytes ?? Buffer.byteLength(serialized, 'utf-8');
    const computedSha = options.sha256 ?? crypto.createHash('sha256').update(serialized).digest('hex');

    const message: DataPlaneMessage = {
      messageId: `msg_dat_${crypto.randomBytes(6).toString('hex')}`,
      correlationId: options.correlationId ?? `corr_${crypto.randomBytes(6).toString('hex')}`,
      idempotencyKey: options.idempotencyKey,
      plane: 'data',
      payloadType: options.payloadType,
      contentType: options.contentType,
      sizeBytes: computedSize,
      sha256: computedSha,
      sourceSystemId: options.sourceSystemId,
      targetSystemId: options.targetSystemId,
      transport: options.transport ?? 'in_process_bus',
      presentationEncoding: options.presentationEncoding ?? 'json',
      timestamp: new Date().toISOString(),
      timeoutMs: options.timeoutMs ?? 10000,
      attempt: 1,
      maxRetries: options.maxRetries ?? 2,
      authSessionId: options.authSessionId,
      payload: options.payload,
    };

    const receipt = await this.dispatch(message);
    return { message, receipt };
  }

  private getOsiLayerForProtocol(protocol: TransportProtocol): OsiLayerNumber {
    const registered = this.transports.get(protocol);
    if (registered) return registered.descriptor.osiLayer;
    const cat = TRANSPORT_ADAPTER_CATALOG.find((c) => c.protocol === protocol);
    return cat?.osiLayer ?? 7;
  }

  async dispatch(message: UniversalMessage): Promise<DeliveryReceipt> {
    const started = Date.now();
    const encoding: PresentationEncoding = message.presentationEncoding ?? 'json';
    const osiLayer = this.getOsiLayerForProtocol(message.transport);

    if (this.seenMessageIds.has(message.messageId)) {
      return this.recordReceipt({
        messageId: message.messageId,
        correlationId: message.correlationId,
        plane: message.plane,
        sourceSystemId: message.sourceSystemId,
        targetSystemId: message.targetSystemId,
        transport: message.transport,
        osiLayer,
        presentationEncoding: encoding,
        status: 'duplicate_ignored',
        attempts: 0,
        latencyMs: 0,
        recordedAt: new Date().toISOString(),
      });
    }

    if (message.idempotencyKey && this.seenIdempotencyKeys.has(message.idempotencyKey)) {
      const prior = this.seenIdempotencyKeys.get(message.idempotencyKey)!;
      return this.recordReceipt({
        ...prior,
        messageId: message.messageId,
        status: 'duplicate_ignored',
        recordedAt: new Date().toISOString(),
      });
    }

    this.seenMessageIds.add(message.messageId);
    this.messages.push(message);
    if (this.messages.length > 300) {
      this.messages = this.messages.slice(-300);
    }
    await this.storage.set(MESSAGES_NS, message.messageId, message);

    const adapter = this.transports.get(message.transport);
    if (!adapter) {
      return this.recordReceipt({
        messageId: message.messageId,
        correlationId: message.correlationId,
        plane: message.plane,
        sourceSystemId: message.sourceSystemId,
        targetSystemId: message.targetSystemId,
        transport: message.transport,
        osiLayer,
        presentationEncoding: encoding,
        status: 'failed',
        attempts: 1,
        latencyMs: Math.max(1, Date.now() - started),
        error: {
          code: 'TRANSPORT_NOT_REGISTERED',
          message: `No active transport adapter registered for protocol "${message.transport}".`,
          retryable: false,
        },
        recordedAt: new Date().toISOString(),
      });
    }

    let attempts = 0;
    let lastErr: (Error & { code?: string; retryable?: boolean }) | null = null;
    const maxAttempts = Math.max(1, message.maxRetries + 1);

    while (attempts < maxAttempts) {
      attempts += 1;
      message.attempt = attempts;
      try {
        const rawResult = await adapter.deliver(message);
        const responsePayload = isTransportDeliveryResult(rawResult)
          ? rawResult.responsePayload
          : (rawResult as Record<string, unknown> | undefined);
        const wireBytes = isTransportDeliveryResult(rawResult) ? rawResult.wireBytes : undefined;

        const receipt = await this.recordReceipt({
          messageId: message.messageId,
          correlationId: message.correlationId,
          plane: message.plane,
          sourceSystemId: message.sourceSystemId,
          targetSystemId: message.targetSystemId,
          transport: message.transport,
          osiLayer: adapter.descriptor.osiLayer,
          presentationEncoding: encoding,
          wireBytes,
          status: 'acknowledged',
          attempts,
          latencyMs: Math.max(1, Date.now() - started),
          responsePayload,
          recordedAt: new Date().toISOString(),
        });
        if (message.idempotencyKey) {
          this.seenIdempotencyKeys.set(message.idempotencyKey, receipt);
        }
        return receipt;
      } catch (err) {
        lastErr = err as Error & { code?: string; retryable?: boolean };
        if (!lastErr.retryable || attempts >= maxAttempts) {
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 15 * attempts));
      }
    }

    const isTimeout = lastErr?.code === 'DELIVERY_TIMEOUT';
    return this.recordReceipt({
      messageId: message.messageId,
      correlationId: message.correlationId,
      plane: message.plane,
      sourceSystemId: message.sourceSystemId,
      targetSystemId: message.targetSystemId,
      transport: message.transport,
      osiLayer,
      presentationEncoding: encoding,
      status: isTimeout ? 'timed_out' : 'failed',
      attempts,
      latencyMs: Math.max(1, Date.now() - started),
      error: {
        code: lastErr?.code ?? 'DELIVERY_ERROR',
        message: lastErr?.message ?? 'Unknown delivery error',
        retryable: Boolean(lastErr?.retryable),
      },
      recordedAt: new Date().toISOString(),
    });
  }

  private async recordReceipt(receipt: DeliveryReceipt): Promise<DeliveryReceipt> {
    this.receipts.push(receipt);
    if (this.receipts.length > 300) {
      this.receipts = this.receipts.slice(-300);
    }
    await this.storage.set(RECEIPTS_NS, `${receipt.messageId}_${receipt.status}`, receipt);
    return receipt;
  }

  getMessages(plane?: 'control' | 'data', limit = 100): UniversalMessage[] {
    const filtered = plane ? this.messages.filter((m) => m.plane === plane) : this.messages;
    return filtered.slice(-limit).reverse();
  }

  getReceipts(limit = 100): DeliveryReceipt[] {
    return this.receipts.slice(-limit).reverse();
  }

  getErrors(limit = 50): DeliveryReceipt[] {
    return this.receipts
      .filter((r) => r.status === 'failed' || r.status === 'timed_out')
      .slice(-limit)
      .reverse();
  }

  getStats() {
    const controlCount = this.messages.filter((m) => m.plane === 'control').length;
    const dataCount = this.messages.filter((m) => m.plane === 'data').length;
    const acknowledged = this.receipts.filter((r) => r.status === 'acknowledged').length;
    const failed = this.receipts.filter((r) => r.status === 'failed' || r.status === 'timed_out').length;
    const duplicatesIgnored = this.receipts.filter((r) => r.status === 'duplicate_ignored').length;
    const activeChannels = Array.from(this.transports.values()).flatMap((t) =>
      t.listEndpoints().map((endpoint) => ({ protocol: t.protocol, osiLayer: t.descriptor.osiLayer, endpoint }))
    );

    return {
      totalMessages: this.messages.length,
      controlPlaneMessages: controlCount,
      dataPlaneMessages: dataCount,
      acknowledgedDeliveries: acknowledged,
      failedDeliveries: failed,
      duplicatesIgnored,
      activeTransports: Array.from(this.transports.keys()),
      activeChannels,
    };
  }
}
