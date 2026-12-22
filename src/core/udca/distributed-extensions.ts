import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';

const CRDT_STATE_NS = 'sosc_dist_crdt_state';
const TUPLE_SPACE_NS = 'sosc_dist_tuple_space';
const DTN_BUNDLES_NS = 'sosc_dist_dtn_bundles';

// ============================================================================
// 1. CRDT (Conflict-Free Replicated Data Types) — LWW-Element-Map + PN-Counter
// ============================================================================

export interface LwwMapEntry<T = unknown> {
  key: string;
  value: T;
  timestampMs: number;
  nodeId: string;
  deleted: boolean;
}

export class CrdtReplicatedStateStore {
  private readonly lwwMap = new Map<string, LwwMapEntry>();
  private readonly pnPos = new Map<string, Record<string, number>>();
  private readonly pnNeg = new Map<string, Record<string, number>>();
  private readonly storage: StorageAdapter;

  constructor(private readonly localNodeIdProvider: () => string, storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<LwwMapEntry>(CRDT_STATE_NS);
    for (const e of saved) this.lwwMap.set(e.key, e);
  }

  async setRegister(key: string, value: unknown, timestampMs = Date.now()): Promise<LwwMapEntry> {
    const nodeId = this.localNodeIdProvider();
    return this.mergeRegister({ key, value, timestampMs, nodeId, deleted: false });
  }

  async deleteRegister(key: string, timestampMs = Date.now()): Promise<LwwMapEntry> {
    const nodeId = this.localNodeIdProvider();
    return this.mergeRegister({ key, value: null, timestampMs, nodeId, deleted: true });
  }

  async mergeRegister(incoming: LwwMapEntry): Promise<LwwMapEntry> {
    const existing = this.lwwMap.get(incoming.key);
    const shouldReplace =
      !existing ||
      incoming.timestampMs > existing.timestampMs ||
      (incoming.timestampMs === existing.timestampMs && incoming.nodeId > existing.nodeId);
    if (shouldReplace) {
      this.lwwMap.set(incoming.key, incoming);
      await this.storage.set(CRDT_STATE_NS, incoming.key, incoming);
      return incoming;
    }
    return existing;
  }

  async mergeSnapshot(remoteEntries: LwwMapEntry[]): Promise<{ mergedCount: number; totalKeys: number }> {
    let mergedCount = 0;
    for (const entry of remoteEntries) {
      const before = this.lwwMap.get(entry.key);
      const after = await this.mergeRegister(entry);
      if (after !== before) mergedCount++;
    }
    return { mergedCount, totalKeys: this.lwwMap.size };
  }

  incrementCounter(counterKey: string, delta: number, actorNodeId?: string): number {
    const node = actorNodeId ?? this.localNodeIdProvider();
    if (delta >= 0) {
      const map = this.pnPos.get(counterKey) ?? {};
      map[node] = (map[node] ?? 0) + delta;
      this.pnPos.set(counterKey, map);
    } else {
      const map = this.pnNeg.get(counterKey) ?? {};
      map[node] = (map[node] ?? 0) + Math.abs(delta);
      this.pnNeg.set(counterKey, map);
    }
    return this.getCounterValue(counterKey);
  }

  mergeCounterState(counterKey: string, remotePos: Record<string, number>, remoteNeg: Record<string, number>): number {
    const p = this.pnPos.get(counterKey) ?? {};
    for (const [node, val] of Object.entries(remotePos)) p[node] = Math.max(p[node] ?? 0, val);
    this.pnPos.set(counterKey, p);

    const n = this.pnNeg.get(counterKey) ?? {};
    for (const [node, val] of Object.entries(remoteNeg)) n[node] = Math.max(n[node] ?? 0, val);
    this.pnNeg.set(counterKey, n);
    return this.getCounterValue(counterKey);
  }

  getCounterValue(counterKey: string): number {
    const pSum = Object.values(this.pnPos.get(counterKey) ?? {}).reduce((a, b) => a + b, 0);
    const nSum = Object.values(this.pnNeg.get(counterKey) ?? {}).reduce((a, b) => a + b, 0);
    return pSum - nSum;
  }

  exportSnapshot(): LwwMapEntry[] {
    return Array.from(this.lwwMap.values());
  }

  getActiveValues(): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of this.lwwMap.entries()) {
      if (!v.deleted) out[k] = v.value;
    }
    return out;
  }
}

// ============================================================================
// 2. Linda-Inspired Tuple Space Coordination (`out`, `rd`, `take`)
// ============================================================================

export interface CoordinationTuple {
  tupleId: string;
  space: string;
  fields: Record<string, unknown>;
  publishedBy: string;
  ownerId: string;
  correlationId?: string;
  idempotencyKey?: string;
  allowedReaders?: string[];
  allowedConsumers?: string[];
  requiredScope?: string;
  status: 'active' | 'claimed';
  claimedBy?: string;
  claimedAt?: string;
  publishedAt: string;
  expiresAt?: string;
}

export interface TuplePublishOptions {
  ownerId?: string;
  correlationId?: string;
  idempotencyKey?: string;
  allowedReaders?: string[];
  allowedConsumers?: string[];
  requiredScope?: string;
}

export interface TupleAccessOptions {
  actorId?: string;
  correlationId?: string;
  includeClaimed?: boolean;
}

export class LindaTupleSpace {
  private readonly tuples = new Map<string, CoordinationTuple>();
  private readonly storage: StorageAdapter;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<CoordinationTuple>(TUPLE_SPACE_NS);
    for (const t of saved) {
      if (!t?.tupleId) continue;
      this.tuples.set(t.tupleId, {
        ...t,
        ownerId: t.ownerId ?? t.publishedBy,
        status: t.status ?? 'active',
      });
    }
    await this.pruneExpiredNow();
  }

  private pruneExpired(): string[] {
    const now = Date.now();
    const expiredIds: string[] = [];
    for (const [id, t] of this.tuples.entries()) {
      if (t.expiresAt && now > Date.parse(t.expiresAt)) {
        this.tuples.delete(id);
        expiredIds.push(id);
      }
    }
    return expiredIds;
  }

  async pruneExpiredNow(): Promise<number> {
    const expiredIds = this.pruneExpired();
    for (const id of expiredIds) {
      await this.storage.delete(TUPLE_SPACE_NS, id);
    }
    return expiredIds.length;
  }

  private canRead(tuple: CoordinationTuple, actorId?: string): boolean {
    if (!tuple.allowedReaders || tuple.allowedReaders.length === 0) return true;
    if (!actorId) return false;
    return (
      actorId === tuple.ownerId ||
      actorId === tuple.publishedBy ||
      tuple.allowedReaders.includes(actorId) ||
      tuple.allowedReaders.includes('*')
    );
  }

  private canConsume(tuple: CoordinationTuple, actorId?: string): boolean {
    if (!tuple.allowedConsumers || tuple.allowedConsumers.length === 0) return true;
    if (!actorId) return false;
    return (
      actorId === tuple.ownerId ||
      actorId === tuple.publishedBy ||
      tuple.allowedConsumers.includes(actorId) ||
      tuple.allowedConsumers.includes('*')
    );
  }

  private matchesTemplate(
    tuple: CoordinationTuple,
    space: string,
    template: Record<string, unknown>,
    opts?: TupleAccessOptions
  ): boolean {
    if (tuple.space !== space) return false;
    if (opts?.correlationId && tuple.correlationId !== opts.correlationId) return false;
    if (!opts?.includeClaimed && tuple.status === 'claimed') return false;
    for (const [k, expected] of Object.entries(template)) {
      if (expected === '*' || expected === undefined) continue;
      if (tuple.fields[k] !== expected) return false;
    }
    return true;
  }

  async out(
    space: string,
    fields: Record<string, unknown>,
    publishedBy: string,
    ttlSeconds?: number,
    options?: TuplePublishOptions
  ): Promise<CoordinationTuple> {
    const res = await this.outWithMetadata(space, fields, publishedBy, ttlSeconds, options);
    return res.tuple;
  }

  async outWithMetadata(
    space: string,
    fields: Record<string, unknown>,
    publishedBy: string,
    ttlSeconds?: number,
    options?: TuplePublishOptions
  ): Promise<{ tuple: CoordinationTuple; deduplicated: boolean }> {
    await this.pruneExpiredNow();
    const normalizedSpace = space.trim() || 'default';

    // Stage 7 duplicate handling via idempotencyKey within the same space
    if (options?.idempotencyKey) {
      for (const existing of this.tuples.values()) {
        if (existing.space === normalizedSpace && existing.idempotencyKey === options.idempotencyKey) {
          return { tuple: existing, deduplicated: true };
        }
      }
    }

    const tuple: CoordinationTuple = {
      tupleId: `tup_${crypto.randomBytes(6).toString('hex')}`,
      space: normalizedSpace,
      fields: { ...fields },
      publishedBy,
      ownerId: options?.ownerId ?? publishedBy,
      correlationId: options?.correlationId,
      idempotencyKey: options?.idempotencyKey,
      allowedReaders: options?.allowedReaders ? [...options.allowedReaders] : undefined,
      allowedConsumers: options?.allowedConsumers ? [...options.allowedConsumers] : undefined,
      requiredScope: options?.requiredScope,
      status: 'active',
      publishedAt: new Date().toISOString(),
      expiresAt: ttlSeconds ? new Date(Date.now() + ttlSeconds * 1000).toISOString() : undefined,
    };
    this.tuples.set(tuple.tupleId, tuple);
    await this.storage.set(TUPLE_SPACE_NS, tuple.tupleId, tuple);
    return { tuple, deduplicated: false };
  }

  rd(
    space: string,
    template: Record<string, unknown> = {},
    options?: TupleAccessOptions
  ): CoordinationTuple[] {
    this.pruneExpired();
    return Array.from(this.tuples.values()).filter(
      (t) => this.matchesTemplate(t, space, template, options) && this.canRead(t, options?.actorId)
    );
  }

  async claim(
    space: string,
    template: Record<string, unknown>,
    actorId: string,
    options?: Omit<TupleAccessOptions, 'actorId'>
  ): Promise<{ claimed: boolean; tuple: CoordinationTuple | null; deniedCount: number }> {
    await this.pruneExpiredNow();
    let deniedCount = 0;
    for (const t of this.tuples.values()) {
      if (!this.matchesTemplate(t, space, template, { ...options, includeClaimed: false })) continue;
      if (!this.canConsume(t, actorId)) {
        deniedCount++;
        continue;
      }
      t.status = 'claimed';
      t.claimedBy = actorId;
      t.claimedAt = new Date().toISOString();
      await this.storage.set(TUPLE_SPACE_NS, t.tupleId, t);
      return { claimed: true, tuple: { ...t }, deniedCount };
    }
    return { claimed: false, tuple: null, deniedCount };
  }

  async releaseClaim(tupleId: string, actorId: string): Promise<boolean> {
    const t = this.tuples.get(tupleId);
    if (!t || t.status !== 'claimed') return false;
    if (t.claimedBy !== actorId && t.ownerId !== actorId) {
      throw new Error(`Actor "${actorId}" is not authorized to release claim on tuple "${tupleId}".`);
    }
    t.status = 'active';
    t.claimedBy = undefined;
    t.claimedAt = undefined;
    await this.storage.set(TUPLE_SPACE_NS, t.tupleId, t);
    return true;
  }

  async take(
    space: string,
    template: Record<string, unknown> = {},
    options?: TupleAccessOptions
  ): Promise<CoordinationTuple | null> {
    await this.pruneExpiredNow();
    for (const t of this.tuples.values()) {
      if (!this.matchesTemplate(t, space, template, options)) continue;
      if (!this.canConsume(t, options?.actorId)) continue;
      this.tuples.delete(t.tupleId);
      await this.storage.delete(TUPLE_SPACE_NS, t.tupleId);
      return t;
    }
    return null;
  }

  listSpaces(): string[] {
    this.pruneExpired();
    return Array.from(new Set(Array.from(this.tuples.values()).map((t) => t.space)));
  }

  size(): number {
    this.pruneExpired();
    return this.tuples.size;
  }
}

// ============================================================================
// 3. Delay-Tolerant Networking (DTN) Store-and-Forward Bundle Queue
// ============================================================================

export interface StoredDtnBundle {
  bundleId: string;
  sourceEid: string;
  destinationEid: string;
  payloadBase64: string;
  payloadSha256: string;
  createdAt: string;
  expiresAt: string;
  status: 'queued_for_link' | 'delivered' | 'expired';
  attempts: number;
  deliveredAt?: string;
}

export class DtnStoreAndForwardQueue {
  private readonly bundles = new Map<string, StoredDtnBundle>();
  private readonly storage: StorageAdapter;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<StoredDtnBundle>(DTN_BUNDLES_NS);
    for (const b of saved) {
      if (b?.bundleId) this.bundles.set(b.bundleId, b);
    }
  }

  async enqueue(params: {
    sourceEid: string;
    destinationEid: string;
    payload: Buffer;
    ttlSeconds?: number;
  }): Promise<StoredDtnBundle> {
    const bundle: StoredDtnBundle = {
      bundleId: `dtn_${crypto.randomBytes(6).toString('hex')}`,
      sourceEid: params.sourceEid,
      destinationEid: params.destinationEid,
      payloadBase64: params.payload.toString('base64'),
      payloadSha256: crypto.createHash('sha256').update(params.payload).digest('hex'),
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + Math.max(10, params.ttlSeconds ?? 3600) * 1000).toISOString(),
      status: 'queued_for_link',
      attempts: 0,
    };
    this.bundles.set(bundle.bundleId, bundle);
    await this.storage.set(DTN_BUNDLES_NS, bundle.bundleId, bundle);
    return bundle;
  }

  async flushForDestination(
    destinationEid: string,
    deliverFn: (bundle: StoredDtnBundle) => Promise<boolean>
  ): Promise<{ deliveredCount: number; failedCount: number }> {
    let deliveredCount = 0;
    let failedCount = 0;
    const now = Date.now();
    for (const b of this.bundles.values()) {
      if (b.status !== 'queued_for_link') continue;
      if (destinationEid !== '*' && b.destinationEid !== destinationEid) continue;
      if (now > Date.parse(b.expiresAt)) {
        b.status = 'expired';
        await this.storage.set(DTN_BUNDLES_NS, b.bundleId, b);
        continue;
      }
      b.attempts += 1;
      const ok = await deliverFn(b);
      if (ok) {
        b.status = 'delivered';
        b.deliveredAt = new Date().toISOString();
        deliveredCount++;
      } else {
        failedCount++;
      }
      await this.storage.set(DTN_BUNDLES_NS, b.bundleId, b);
    }
    return { deliveredCount, failedCount };
  }

  listBundles(): StoredDtnBundle[] {
    return Array.from(this.bundles.values());
  }
}

// ============================================================================
// 4. Erlang/OTP-Inspired Supervision Tree (`one_for_one`, `one_for_all`, `rest_for_one`)
// ============================================================================

export type OtpRestartStrategy = 'one_for_one' | 'one_for_all' | 'rest_for_one';

export interface SupervisedWorkerSpec {
  workerId: string;
  maxRestarts: number;
  windowMs: number;
  onRestart?: () => Promise<void> | void;
}

export interface SupervisedWorkerStatus {
  workerId: string;
  state: 'running' | 'restarting' | 'escalated_stopped';
  restarts: number;
  crashTimestampsMs: number[];
  lastError?: string;
  lastRecoveredAt?: string;
}

export class OtpSupervisionTree {
  private readonly workers = new Map<string, { spec: SupervisedWorkerSpec; status: SupervisedWorkerStatus }>();

  constructor(public readonly strategy: OtpRestartStrategy = 'one_for_one') {}

  registerWorker(spec: SupervisedWorkerSpec): SupervisedWorkerStatus {
    const status: SupervisedWorkerStatus = {
      workerId: spec.workerId,
      state: 'running',
      restarts: 0,
      crashTimestampsMs: [],
    };
    this.workers.set(spec.workerId, { spec, status });
    return { ...status };
  }

  async reportWorkerCrash(
    workerId: string,
    errorMessage: string
  ): Promise<{ action: 'restarted' | 'escalated'; affectedWorkers: string[]; status: SupervisedWorkerStatus }> {
    const entry = this.workers.get(workerId);
    if (!entry) throw new Error(`Supervised worker "${workerId}" not registered.`);
    const now = Date.now();
    entry.status.lastError = errorMessage;
    entry.status.crashTimestampsMs = entry.status.crashTimestampsMs.filter((t) => now - t <= entry.spec.windowMs);
    entry.status.crashTimestampsMs.push(now);

    if (entry.status.crashTimestampsMs.length > entry.spec.maxRestarts) {
      entry.status.state = 'escalated_stopped';
      return { action: 'escalated', affectedWorkers: [workerId], status: { ...entry.status } };
    }

    const keys = Array.from(this.workers.keys());
    const idx = keys.indexOf(workerId);
    const toRestart =
      this.strategy === 'one_for_all'
        ? keys
        : this.strategy === 'rest_for_one'
          ? keys.slice(idx)
          : [workerId];

    for (const id of toRestart) {
      const target = this.workers.get(id)!;
      target.status.state = 'restarting';
      target.status.restarts += 1;
      await target.spec.onRestart?.();
      target.status.state = 'running';
      target.status.lastRecoveredAt = new Date().toISOString();
    }

    return { action: 'restarted', affectedWorkers: toRestart, status: { ...entry.status } };
  }

  listWorkers(): SupervisedWorkerStatus[] {
    return Array.from(this.workers.values()).map((w) => ({ ...w.status }));
  }
}

// ============================================================================
// 5. OpenTelemetry-Compatible Trace Span & Metric Collector (OTLP JSON export)
// ============================================================================

export interface OtelSpanRecord {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  durationMs: number;
  status: 'OK' | 'ERROR';
  attributes: Record<string, string | number | boolean>;
}

export class OpenTelemetryCollector {
  private readonly spans: OtelSpanRecord[] = [];
  private readonly counters = new Map<string, number>();

  startSpan(
    name: string,
    attributes: Record<string, string | number | boolean> = {},
    traceId?: string,
    parentSpanId?: string
  ) {
    const tid = traceId ?? crypto.randomBytes(16).toString('hex');
    const sid = crypto.randomBytes(8).toString('hex');
    const startMs = Date.now();
    const startNano = BigInt(startMs) * 1_000_000n;

    return {
      traceId: tid,
      spanId: sid,
      end: (status: 'OK' | 'ERROR' = 'OK', extraAttrs: Record<string, string | number | boolean> = {}): OtelSpanRecord => {
        const endMs = Date.now();
        const span: OtelSpanRecord = {
          traceId: tid,
          spanId: sid,
          parentSpanId,
          name,
          startTimeUnixNano: startNano.toString(),
          endTimeUnixNano: (BigInt(endMs) * 1_000_000n).toString(),
          durationMs: Math.max(0, endMs - startMs),
          status,
          attributes: { ...attributes, ...extraAttrs },
        };
        this.spans.unshift(span);
        if (this.spans.length > 250) this.spans.splice(250);
        return span;
      },
    };
  }

  incrementMetric(name: string, delta = 1): number {
    const next = (this.counters.get(name) ?? 0) + delta;
    this.counters.set(name, next);
    return next;
  }

  exportOtlpSnapshot() {
    return {
      schemaUrl: 'https://opentelemetry.io/schemas/1.26.0',
      serviceName: 'sosc-platform',
      totalSpansRecorded: this.spans.length,
      metrics: Object.fromEntries(this.counters.entries()),
      recentSpans: this.spans.slice(0, 50),
    };
  }
}

// ============================================================================
// 6. Optional Module Catalog & DistributedExtensionsHub
// ============================================================================

export interface OptionalDistributedExtensionDescriptor {
  extensionId: string;
  name: string;
  category: 'messaging_broker' | 'future_networking' | 'coordination_consistency' | 'observability' | 'ai_mcp_optional';
  status: 'implemented_tested' | 'protocol_codec_tested_external_daemon_optional' | 'documented_optional_adapter';
  coreDependency: false;
  summary: string;
  activationRequirement: string;
}

export const OPTIONAL_DISTRIBUTED_EXTENSIONS: OptionalDistributedExtensionDescriptor[] = [
  {
    extensionId: 'ext.nats_jetstream',
    name: 'NATS JetStream Durable Messaging',
    category: 'messaging_broker',
    status: 'protocol_codec_tested_external_daemon_optional',
    coreDependency: false,
    summary: 'UPF NATS wire codec active & tested; optional external NATS JetStream cluster connector.',
    activationRequirement: 'Configure SOSC_NATS_URL to connect to a live NATS JetStream broker.',
  },
  {
    extensionId: 'ext.cloudevents_grpc_webhooks',
    name: 'CloudEvents v1.0, gRPC Framing & HMAC-SHA256 Signed Webhooks',
    category: 'messaging_broker',
    status: 'implemented_tested',
    coreDependency: false,
    summary: 'CloudEvents v1.0, gRPC length-prefixed framing, and replay-window signed webhooks active & tested.',
    activationRequirement: 'Ready in UPF without external broker dependencies.',
  },
  {
    extensionId: 'ext.crdt_linda_otp_dtn',
    name: 'CRDTs (LWW-Map/PN-Counter), Linda Tuple Space, DTN BPv7 & OTP Supervision',
    category: 'coordination_consistency',
    status: 'implemented_tested',
    coreDependency: false,
    summary: 'Optional coordination primitives complementing UDCA/CAB without duplicating authoritative arbitration.',
    activationRequirement: 'Active in DistributedExtensionsHub.',
  },
  {
    extensionId: 'ext.zenoh_ndn_scion_olsrv2',
    name: 'Eclipse Zenoh, Named Data Networking (NDN), SCION & OLSRv2 Mesh',
    category: 'future_networking',
    status: 'documented_optional_adapter',
    coreDependency: false,
    summary: 'Catalogued as optional future-networking external daemon adapters; never forced as mandatory SoSC core dependencies.',
    activationRequirement: 'Requires respective external Zenoh/NFD/SCION/OLSRv2 daemon on host.',
  },
  {
    extensionId: 'ext.temporal_qdrant_mcp',
    name: 'Temporal Durable Workflows, Qdrant Vector Memory & MCP Tool Export',
    category: 'ai_mcp_optional',
    status: 'documented_optional_adapter',
    coreDependency: false,
    summary: 'MCP tool descriptor exporter active over verified USIC capabilities; Temporal & Qdrant remain optional external connectors.',
    activationRequirement: 'Configure optional Temporal/Qdrant endpoints when needed.',
  },
];

export class DistributedExtensionsHub {
  readonly crdt: CrdtReplicatedStateStore;
  readonly tupleSpace: LindaTupleSpace;
  readonly dtnQueue: DtnStoreAndForwardQueue;
  readonly supervisor: OtpSupervisionTree;
  readonly telemetry: OpenTelemetryCollector;

  constructor(localNodeIdProvider: () => string, storage?: StorageAdapter) {
    this.crdt = new CrdtReplicatedStateStore(localNodeIdProvider, storage);
    this.tupleSpace = new LindaTupleSpace(storage);
    this.dtnQueue = new DtnStoreAndForwardQueue(storage);
    this.supervisor = new OtpSupervisionTree('one_for_one');
    this.telemetry = new OpenTelemetryCollector();
  }

  async hydrate(): Promise<void> {
    await Promise.all([
      this.crdt.hydrate(),
      this.tupleSpace.hydrate(),
      this.dtnQueue.hydrate(),
    ]);
  }

  exportMcpToolDescriptors(
    capabilities: Array<{
      systemId: string;
      capabilityId: string;
      description: string;
      verificationStatus: string;
      operations: Array<{ operationId: string; description: string }>;
    }>
  ) {
    const tools = capabilities.flatMap((cap) =>
      cap.operations.map((op) => ({
        name: `${cap.systemId.replace(/[^a-zA-Z0-9_]/g, '_')}__${op.operationId.replace(/[^a-zA-Z0-9_]/g, '_')}`,
        description: `[${cap.verificationStatus}] ${op.description || cap.description}`,
        inputSchema: {
          type: 'object',
          properties: {
            input: { type: 'object', description: `Typed input parameters for ${op.operationId}` },
          },
        },
        soscMetadata: {
          systemId: cap.systemId,
          capabilityId: cap.capabilityId,
          operationId: op.operationId,
          verificationStatus: cap.verificationStatus,
        },
      }))
    );
    return {
      protocolVersion: '2025-03-26',
      serverInfo: { name: 'sosc-coordination-platform', version: '1.0.0' },
      tools,
    };
  }

  getOverviewSnapshot() {
    return {
      crdtActiveKeys: Object.keys(this.crdt.getActiveValues()).length,
      tupleSpaceSize: this.tupleSpace.size(),
      dtnQueuedBundles: this.dtnQueue.listBundles().filter((b) => b.status === 'queued_for_link').length,
      supervisedWorkers: this.supervisor.listWorkers(),
      otel: this.telemetry.exportOtlpSnapshot(),
      optionalExtensionsCatalog: OPTIONAL_DISTRIBUTED_EXTENSIONS,
    };
  }
}
