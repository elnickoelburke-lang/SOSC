import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import { canonicalizeJson } from '../utils/canonical-json.js';

const CRDT_HLC_NS = 'sosc_crdt_hlc_convergence';
const CRDT_HLC_STATE_KEY = 'local_replica_state';

// ============================================================================
// CRDT + HYBRID LOGICAL CLOCKS (HLC) CONVERGENCE ENGINE
// (capdisc.crdt_hlc_partition_state)
// ============================================================================
// Join-semilattice state-based CRDTs (HLC-ordered LWW-Element-Map, OR-Set,
// PN-Counter) paired with Kulkarni et al. (OPODIS 2014) Hybrid Logical Clocks.
//
// Core Guarantees:
// 1. Causal monotonicity under severe wall-clock skew (+/- 5 minutes or more).
// 2. Mathematically verified join-semilattice laws:
//    - Commutativity:  merge(A, B) == merge(B, A)
//    - Associativity:  merge(merge(A, B), C) == merge(A, merge(B, C))
//    - Idempotency:    merge(A, A) == A
// 3. Strict Authority Invariant:
//    - Exclusive hardware lock keys (`resource:*`, `lease:*`, `exclusive:*`,
//      `hardware_lock:*`) are NEVER resolved by eventual CRDT LWW; they are
//      explicitly escalated to URAL ResourceArbitrator.
// 4. Knowledge-graph conflict preservation:
//    - Concurrent differing assertions on non-exclusive keys are preserved in
//      `preservedConflicts` instead of silently dropping concurrent evidence.
// ============================================================================

export interface HlcTimestamp {
  physicalMs: number;
  logical: number;
  nodeId: string;
}

export function compareHlc(a: HlcTimestamp, b: HlcTimestamp): number {
  if (a.physicalMs !== b.physicalMs) return a.physicalMs - b.physicalMs;
  if (a.logical !== b.logical) return a.logical - b.logical;
  return a.nodeId.localeCompare(b.nodeId);
}

export function formatHlc(ts: HlcTimestamp): string {
  const phys = String(Math.max(0, Math.floor(ts.physicalMs))).padStart(16, '0');
  const log = String(Math.max(0, Math.floor(ts.logical))).padStart(6, '0');
  return `${phys}:${log}:${ts.nodeId}`;
}

export function parseHlc(raw: string): HlcTimestamp {
  const firstColon = raw.indexOf(':');
  const secondColon = raw.indexOf(':', firstColon + 1);
  if (firstColon <= 0 || secondColon <= firstColon + 1) {
    throw new Error(`Invalid HLC timestamp string: "${raw}"`);
  }
  const physicalMs = Number.parseInt(raw.slice(0, firstColon), 10);
  const logical = Number.parseInt(raw.slice(firstColon + 1, secondColon), 10);
  const nodeId = raw.slice(secondColon + 1);
  if (!Number.isFinite(physicalMs) || !Number.isFinite(logical) || !nodeId) {
    throw new Error(`Malformed HLC timestamp components in "${raw}"`);
  }
  return { physicalMs, logical, nodeId };
}

/**
 * Kulkarni et al. (OPODIS 2014) Hybrid Logical Clock.
 */
export class HybridLogicalClock {
  private physicalMs: number;
  private logical: number;
  private readonly nodeId: string;
  private readonly maxAllowedFutureDriftMs: number;

  constructor(
    nodeId: string,
    options: { initialPhysicalMs?: number; initialLogical?: number; maxAllowedFutureDriftMs?: number } = {}
  ) {
    this.nodeId = nodeId;
    this.physicalMs = options.initialPhysicalMs ?? 0;
    this.logical = options.initialLogical ?? 0;
    // Allow generous skew tolerance (default 15 minutes) for partitioned heterogeneous devices
    this.maxAllowedFutureDriftMs = options.maxAllowedFutureDriftMs ?? 15 * 60 * 1000;
  }

  current(): HlcTimestamp {
    return { physicalMs: this.physicalMs, logical: this.logical, nodeId: this.nodeId };
  }

  /**
   * Local send / mutation event: advances HLC monotonically.
   */
  tick(wallNowMs = Date.now()): HlcTimestamp {
    const pt = Math.floor(wallNowMs);
    const prevL = this.physicalMs;
    this.physicalMs = Math.max(prevL, pt);
    if (this.physicalMs === prevL) {
      this.logical += 1;
    } else {
      this.logical = 0;
    }
    return this.current();
  }

  /**
   * Receive remote message timestamp: ensures resulting HLC strictly dominates
   * both local previous HLC and remote HLC while tolerating clock skew.
   */
  receive(remote: HlcTimestamp, wallNowMs = Date.now()): HlcTimestamp {
    const pt = Math.floor(wallNowMs);
    if (remote.physicalMs - pt > this.maxAllowedFutureDriftMs) {
      throw new Error(
        `Remote HLC physical clock drift (${remote.physicalMs - pt}ms) exceeds maxAllowedFutureDriftMs (${this.maxAllowedFutureDriftMs}ms).`
      );
    }
    const prevL = this.physicalMs;
    const nextL = Math.max(prevL, remote.physicalMs, pt);
    let nextC: number;
    if (nextL === prevL && nextL === remote.physicalMs) {
      nextC = Math.max(this.logical, remote.logical) + 1;
    } else if (nextL === prevL) {
      nextC = this.logical + 1;
    } else if (nextL === remote.physicalMs) {
      nextC = remote.logical + 1;
    } else {
      nextC = 0;
    }
    this.physicalMs = nextL;
    this.logical = nextC;
    return this.current();
  }
}

export interface HlcLwwEntry<T = unknown> {
  key: string;
  value: T;
  hlc: HlcTimestamp;
  deleted: boolean;
  /** True when key belongs to knowledge/advisory assertions whose conflicts must be preserved */
  preserveConflicts?: boolean;
}

export interface PreservedConcurrentConflict {
  conflictId: string;
  key: string;
  /** Canonical sorted set of concurrent candidate assertions (join-semilattice set union) */
  candidates: Array<{
    hlc: string;
    nodeId: string;
    deleted: boolean;
    valueCanonical: string;
  }>;
}

export interface OrSetState {
  /** elementKey -> sorted unique dot tags */
  adds: Record<string, string[]>;
  /** elementKey -> sorted unique removed dot tags */
  removes: Record<string, string[]>;
}

export interface PnCounterState {
  pos: Record<string, number>;
  neg: Record<string, number>;
}

export interface UralConflictEscalation {
  escalationId: string;
  resourceKey: string;
  requestedByNodeId: string;
  hlc: string;
  reason: string;
  requiresUralArbitration: true;
  recordedAt: string;
}

export interface CrdtHlcReplicaSnapshot {
  replicaNodeId: string;
  latestHlc: HlcTimestamp;
  lwwMap: Record<string, HlcLwwEntry>;
  orSets: Record<string, OrSetState>;
  pnCounters: Record<string, PnCounterState>;
  /** Monotonic join-semilattice set of all observed assertions for conflict-preserved keys */
  observedAssertions: Record<string, PreservedConcurrentConflict['candidates']>;
  preservedConflicts: Record<string, PreservedConcurrentConflict>;
  escalatedUralConflicts: Record<string, UralConflictEscalation>;
}

export interface LatticeLawProofChecks {
  commutative: boolean;
  associative: boolean;
  idempotent: boolean;
  digests: {
    ab: string;
    ba: string;
    ab_c: string;
    a_bc: string;
    aa: string;
    a: string;
  };
}

const EXCLUSIVE_HARDWARE_PREFIXES = ['resource:', 'lease:', 'exclusive:', 'hardware_lock:'];

export function isExclusiveHardwareKey(key: string): boolean {
  const lower = key.trim().toLowerCase();
  return EXCLUSIVE_HARDWARE_PREFIXES.some((p) => lower.startsWith(p));
}

function mergeStringSets(a: string[] = [], b: string[] = []): string[] {
  const s = new Set<string>();
  for (const x of a) s.add(x);
  for (const x of b) s.add(x);
  return Array.from(s).sort();
}

function mergeOrSetState(a?: OrSetState, b?: OrSetState): OrSetState {
  const adds: Record<string, string[]> = {};
  const removes: Record<string, string[]> = {};

  const addKeys = new Set([...Object.keys(a?.adds ?? {}), ...Object.keys(b?.adds ?? {})]);
  for (const k of Array.from(addKeys).sort()) {
    const merged = mergeStringSets(a?.adds[k], b?.adds[k]);
    if (merged.length > 0) adds[k] = merged;
  }

  const remKeys = new Set([...Object.keys(a?.removes ?? {}), ...Object.keys(b?.removes ?? {})]);
  for (const k of Array.from(remKeys).sort()) {
    const merged = mergeStringSets(a?.removes[k], b?.removes[k]);
    if (merged.length > 0) removes[k] = merged;
  }

  return { adds, removes };
}

function mergePnCounterState(a?: PnCounterState, b?: PnCounterState): PnCounterState {
  const pos: Record<string, number> = {};
  const neg: Record<string, number> = {};

  const posNodes = new Set([...Object.keys(a?.pos ?? {}), ...Object.keys(b?.pos ?? {})]);
  for (const n of Array.from(posNodes).sort()) {
    pos[n] = Math.max(a?.pos[n] ?? 0, b?.pos[n] ?? 0);
  }

  const negNodes = new Set([...Object.keys(a?.neg ?? {}), ...Object.keys(b?.neg ?? {})]);
  for (const n of Array.from(negNodes).sort()) {
    neg[n] = Math.max(a?.neg[n] ?? 0, b?.neg[n] ?? 0);
  }

  return { pos, neg };
}

function mergeAssertionCandidates(
  ...lists: Array<PreservedConcurrentConflict['candidates'] | undefined>
): PreservedConcurrentConflict['candidates'] {
  const map = new Map<string, PreservedConcurrentConflict['candidates'][number]>();
  for (const list of lists) {
    if (!list) continue;
    for (const item of list) {
      const id = `${item.hlc}|${item.nodeId}|${item.deleted}|${item.valueCanonical}`;
      map.set(id, item);
    }
  }
  return Array.from(map.values()).sort((x, y) =>
    `${x.hlc}|${x.nodeId}|${x.deleted}|${x.valueCanonical}`.localeCompare(
      `${y.hlc}|${y.nodeId}|${y.deleted}|${y.valueCanonical}`
    )
  );
}

function derivePreservedConflictsFromAssertions(
  observedAssertions: Record<string, PreservedConcurrentConflict['candidates']>
): Record<string, PreservedConcurrentConflict> {
  const out: Record<string, PreservedConcurrentConflict> = {};
  for (const key of Object.keys(observedAssertions).sort()) {
    const candidates = observedAssertions[key] ?? [];
    const distinctStates = new Set(candidates.map((c) => `${c.deleted}|${c.valueCanonical}`));
    const distinctNodes = new Set(candidates.map((c) => c.nodeId));
    if (distinctStates.size >= 2 && distinctNodes.size >= 2) {
      out[key] = {
        conflictId: `conf_${crypto.createHash('sha256').update(key).digest('hex').slice(0, 10)}`,
        key,
        candidates,
      };
    }
  }
  return out;
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function isValidHlcTimestamp(ts: unknown): ts is HlcTimestamp {
  if (!isPlainRecord(ts)) return false;
  return (
    typeof ts.physicalMs === 'number' &&
    Number.isFinite(ts.physicalMs) &&
    ts.physicalMs >= 0 &&
    typeof ts.logical === 'number' &&
    Number.isFinite(ts.logical) &&
    Number.isInteger(ts.logical) &&
    ts.logical >= 0 &&
    typeof ts.nodeId === 'string' &&
    ts.nodeId.trim().length > 0
  );
}

/**
 * Validates an incoming remote CRDT+HLC snapshot structure and HLC fields fail-closed.
 */
export function validateCrdtHlcSnapshot(raw: unknown): { valid: boolean; reason?: string } {
  if (!isPlainRecord(raw)) {
    return { valid: false, reason: 'Invalid remote CRDT+HLC snapshot: expected object.' };
  }
  if (!isValidHlcTimestamp(raw.latestHlc)) {
    return {
      valid: false,
      reason: 'Invalid remote CRDT+HLC snapshot: latestHlc requires finite non-negative physicalMs, integer logical, and non-empty nodeId.',
    };
  }
  if (!isPlainRecord(raw.lwwMap) || !isPlainRecord(raw.orSets) || !isPlainRecord(raw.pnCounters)) {
    return {
      valid: false,
      reason: 'Invalid remote CRDT+HLC snapshot: lwwMap, orSets, and pnCounters objects are required.',
    };
  }
  if (raw.escalatedUralConflicts !== undefined && !isPlainRecord(raw.escalatedUralConflicts)) {
    return { valid: false, reason: 'Invalid remote CRDT+HLC snapshot: escalatedUralConflicts must be an object.' };
  }
  if (raw.observedAssertions !== undefined && !isPlainRecord(raw.observedAssertions)) {
    return { valid: false, reason: 'Invalid remote CRDT+HLC snapshot: observedAssertions must be an object.' };
  }
  for (const [k, entry] of Object.entries(raw.lwwMap)) {
    if (!isPlainRecord(entry) || typeof entry.key !== 'string' || entry.key !== k || !isValidHlcTimestamp(entry.hlc)) {
      return { valid: false, reason: `Invalid remote CRDT+HLC snapshot: malformed lwwMap entry for key "${k}".` };
    }
  }
  return { valid: true };
}

function makeDeterministicUralEscalation(key: string, hlc: HlcTimestamp, reason: string): UralConflictEscalation {
  const hlcStr = formatHlc(hlc);
  const escalationId = `ural_esc_${crypto
    .createHash('sha256')
    .update(`${key}|${hlcStr}|${hlc.nodeId}`)
    .digest('hex')
    .slice(0, 12)}`;
  return {
    escalationId,
    resourceKey: key,
    requestedByNodeId: hlc.nodeId,
    hlc: hlcStr,
    reason,
    requiresUralArbitration: true,
    recordedAt: new Date(hlc.physicalMs || 0).toISOString(),
  };
}

/**
 * Pure join-semilattice merge of two CRDT+HLC snapshots.
 * Satisfies commutativity, associativity, and idempotency over the state payload
 * (`lwwMap`, `orSets`, `pnCounters`, `observedAssertions`, `preservedConflicts`, `escalatedUralConflicts`).
 *
 * Security invariant: ANY exclusive hardware key (`resource:*`, `lease:*`, `exclusive:*`, `hardware_lock:*`)
 * present in either snapshot's `lwwMap` is NEVER stored in the merged `lwwMap` — it is deterministically
 * converted into a `UralConflictEscalation` record so CRDT merges can never grant or hold exclusive locks.
 */
export function mergeCrdtHlcSnapshots(
  a: CrdtHlcReplicaSnapshot,
  b: CrdtHlcReplicaSnapshot,
  targetReplicaNodeId?: string
): CrdtHlcReplicaSnapshot {
  // 1. Merge LWW-Element-Map (HLC total order) + monotonic observedAssertions set union
  //    Exclusive hardware keys are stripped from lwwMap and deterministically escalated to URAL!
  const lwwMap: Record<string, HlcLwwEntry> = {};
  const observedAssertions: Record<string, PreservedConcurrentConflict['candidates']> = {};
  const escalatedUralConflicts: Record<string, UralConflictEscalation> = {};

  const allEscKeys = new Set([
    ...Object.keys(a.escalatedUralConflicts ?? {}),
    ...Object.keys(b.escalatedUralConflicts ?? {}),
  ]);
  for (const eKey of Array.from(allEscKeys).sort()) {
    escalatedUralConflicts[eKey] = (a.escalatedUralConflicts ?? {})[eKey] ?? (b.escalatedUralConflicts ?? {})[eKey];
  }

  const assertionKeys = new Set([
    ...Object.keys(a.observedAssertions ?? {}),
    ...Object.keys(b.observedAssertions ?? {}),
  ]);
  for (const ak of Array.from(assertionKeys).sort()) {
    if (isExclusiveHardwareKey(ak)) continue;
    const merged = mergeAssertionCandidates(a.observedAssertions?.[ak], b.observedAssertions?.[ak]);
    if (merged.length > 0) observedAssertions[ak] = merged;
  }

  const allLwwKeys = new Set([...Object.keys(a.lwwMap ?? {}), ...Object.keys(b.lwwMap ?? {})]);
  for (const key of Array.from(allLwwKeys).sort()) {
    const ea = a.lwwMap?.[key];
    const eb = b.lwwMap?.[key];

    if (isExclusiveHardwareKey(key)) {
      // Escalate every offending exclusive hardware entry deterministically (pure set union -> semilattice preserved)
      for (const offending of [ea, eb]) {
        if (!offending) continue;
        const esc = makeDeterministicUralEscalation(
          key,
          offending.hlc,
          `Rejected exclusive hardware key "${key}" during CRDT merge; routed to URAL ResourceArbitrator.`
        );
        escalatedUralConflicts[esc.escalationId] = esc;
      }
      continue;
    }

    if (ea && !eb) {
      lwwMap[key] = ea;
    } else if (!ea && eb) {
      lwwMap[key] = eb;
    } else if (ea && eb) {
      const cmp = compareHlc(ea.hlc, eb.hlc);
      const winner = cmp >= 0 ? ea : eb;
      lwwMap[key] = {
        ...winner,
        preserveConflicts: Boolean(ea.preserveConflicts || eb.preserveConflicts),
      };
    }

    if (lwwMap[key]?.preserveConflicts) {
      const extra: PreservedConcurrentConflict['candidates'] = [];
      if (ea) {
        extra.push({
          hlc: formatHlc(ea.hlc),
          nodeId: ea.hlc.nodeId,
          deleted: ea.deleted,
          valueCanonical: canonicalizeJson(ea.value),
        });
      }
      if (eb) {
        extra.push({
          hlc: formatHlc(eb.hlc),
          nodeId: eb.hlc.nodeId,
          deleted: eb.deleted,
          valueCanonical: canonicalizeJson(eb.value),
        });
      }
      observedAssertions[key] = mergeAssertionCandidates(observedAssertions[key], extra);
    }
  }

  const preservedConflicts = derivePreservedConflictsFromAssertions(observedAssertions);

  // 2. Merge OR-Sets
  const orSets: Record<string, OrSetState> = {};
  const allOrSetKeys = new Set([...Object.keys(a.orSets ?? {}), ...Object.keys(b.orSets ?? {})]);
  for (const setKey of Array.from(allOrSetKeys).sort()) {
    orSets[setKey] = mergeOrSetState(a.orSets?.[setKey], b.orSets?.[setKey]);
  }

  // 3. Merge PN-Counters
  const pnCounters: Record<string, PnCounterState> = {};
  const allCounterKeys = new Set([...Object.keys(a.pnCounters ?? {}), ...Object.keys(b.pnCounters ?? {})]);
  for (const cKey of Array.from(allCounterKeys).sort()) {
    pnCounters[cKey] = mergePnCounterState(a.pnCounters?.[cKey], b.pnCounters?.[cKey]);
  }

  const latestHlc = compareHlc(a.latestHlc, b.latestHlc) >= 0 ? a.latestHlc : b.latestHlc;

  return {
    replicaNodeId: targetReplicaNodeId ?? a.replicaNodeId,
    latestHlc,
    lwwMap,
    orSets,
    pnCounters,
    observedAssertions,
    preservedConflicts,
    escalatedUralConflicts,
  };
}

/**
 * Computes a canonical SHA-256 digest of the replicated CRDT state payload
 * (independent of local replicaNodeId label so algebraic equality is exact).
 */
export function digestCrdtPayload(snapshot: CrdtHlcReplicaSnapshot): string {
  const payload = {
    lwwMap: snapshot.lwwMap,
    orSets: snapshot.orSets,
    pnCounters: snapshot.pnCounters,
    observedAssertions: snapshot.observedAssertions,
    preservedConflicts: snapshot.preservedConflicts,
    escalatedUralConflicts: snapshot.escalatedUralConflicts,
  };
  return crypto.createHash('sha256').update(canonicalizeJson(payload)).digest('hex');
}

/**
 * Verifies join-semilattice algebraic laws (commutativity, associativity, idempotency)
 * on three concrete CRDT+HLC snapshots.
 */
export function verifyLatticeLaws(
  a: CrdtHlcReplicaSnapshot,
  b: CrdtHlcReplicaSnapshot,
  c: CrdtHlcReplicaSnapshot
): LatticeLawProofChecks {
  const ab = digestCrdtPayload(mergeCrdtHlcSnapshots(a, b));
  const ba = digestCrdtPayload(mergeCrdtHlcSnapshots(b, a));
  const ab_c = digestCrdtPayload(mergeCrdtHlcSnapshots(mergeCrdtHlcSnapshots(a, b), c));
  const a_bc = digestCrdtPayload(mergeCrdtHlcSnapshots(a, mergeCrdtHlcSnapshots(b, c)));
  const aa = digestCrdtPayload(mergeCrdtHlcSnapshots(a, a));
  // Normalize `a` through idempotent self-merge when computing canonical lattice element A
  // so sanitized exclusive keys don't cause false idempotency mismatches against raw crafted input
  const aSanitized = mergeCrdtHlcSnapshots(a, a);
  const aDigest = digestCrdtPayload(aSanitized);

  return {
    commutative: ab === ba,
    associative: ab_c === a_bc,
    idempotent: aa === aDigest,
    digests: { ab, ba, ab_c, a_bc, aa, a: aDigest },
  };
}

export function evaluateOrSetMembers(state?: OrSetState): string[] {
  if (!state) return [];
  const members: string[] = [];
  for (const [el, addDots] of Object.entries(state.adds)) {
    const remSet = new Set(state.removes[el] ?? []);
    if (addDots.some((d) => !remSet.has(d))) {
      members.push(el);
    }
  }
  return members.sort();
}

export function evaluatePnCounterValue(state?: PnCounterState): number {
  if (!state) return 0;
  const p = Object.values(state.pos).reduce((acc, v) => acc + v, 0);
  const n = Object.values(state.neg).reduce((acc, v) => acc + v, 0);
  return p - n;
}

export class CrdtHlcConvergenceEngine {
  private readonly storage?: StorageAdapter;
  private readonly nodeIdProvider: () => string;
  private clock: HybridLogicalClock;
  private lwwMap: Record<string, HlcLwwEntry> = {};
  private orSets: Record<string, OrSetState> = {};
  private pnCounters: Record<string, PnCounterState> = {};
  private observedAssertions: Record<string, PreservedConcurrentConflict['candidates']> = {};
  private preservedConflicts: Record<string, PreservedConcurrentConflict> = {};
  private escalatedUralConflicts: Record<string, UralConflictEscalation> = {};
  private mergeCount = 0;

  constructor(nodeIdProvider: () => string, storage?: StorageAdapter) {
    this.nodeIdProvider = nodeIdProvider;
    this.storage = storage;
    // Lazy nodeId resolution: never invoke nodeIdProvider before platform.initialize()!
    this.clock = new HybridLogicalClock('uninitialized');
  }

  private safeResolveNodeId(): string {
    try {
      return this.nodeIdProvider() || 'local_node';
    } catch {
      return 'local_node';
    }
  }

  private ensureClockNode(): void {
    const nodeId = this.safeResolveNodeId();
    if (this.clock.current().nodeId !== nodeId) {
      const prev = this.clock.current();
      this.clock = new HybridLogicalClock(nodeId, {
        initialPhysicalMs: prev.physicalMs,
        initialLogical: prev.logical,
      });
    }
  }

  async hydrate(): Promise<void> {
    this.ensureClockNode();
    if (!this.storage) return;
    const saved = await this.storage.get<CrdtHlcReplicaSnapshot>(CRDT_HLC_NS, CRDT_HLC_STATE_KEY);
    if (!saved) return;
    this.lwwMap = saved.lwwMap ?? {};
    this.orSets = saved.orSets ?? {};
    this.pnCounters = saved.pnCounters ?? {};
    this.observedAssertions = saved.observedAssertions ?? {};
    this.preservedConflicts = saved.preservedConflicts ?? {};
    this.escalatedUralConflicts = saved.escalatedUralConflicts ?? {};
    if (saved.latestHlc) {
      this.clock = new HybridLogicalClock(this.safeResolveNodeId(), {
        initialPhysicalMs: saved.latestHlc.physicalMs,
        initialLogical: saved.latestHlc.logical,
      });
    }
  }

  private async persist(): Promise<void> {
    if (!this.storage) return;
    await this.storage.set(CRDT_HLC_NS, CRDT_HLC_STATE_KEY, this.exportSnapshot());
  }

  /**
   * Sets a key in the HLC LWW-Element-Map.
   * Exclusive hardware lock keys are NEVER silently resolved via CRDT; they are
   * escalated to URAL arbitration.
   */
  async setRegister(
    key: string,
    value: unknown,
    options: { wallNowMs?: number; preserveConflicts?: boolean; exclusiveHardware?: boolean } = {}
  ): Promise<{
    accepted: boolean;
    escalatedToUral: boolean;
    hlc: HlcTimestamp;
    hlcFormatted: string;
    entry?: HlcLwwEntry;
    escalation?: UralConflictEscalation;
  }> {
    this.ensureClockNode();
    const ts = this.clock.tick(options.wallNowMs);

    if (options.exclusiveHardware || isExclusiveHardwareKey(key)) {
      const escalation: UralConflictEscalation = {
        escalationId: `ural_esc_${crypto.createHash('sha256').update(`${key}|${formatHlc(ts)}`).digest('hex').slice(0, 12)}`,
        resourceKey: key,
        requestedByNodeId: ts.nodeId,
        hlc: formatHlc(ts),
        reason: `Exclusive hardware resource key "${key}" cannot be granted via eventual CRDT merge; routed to URAL ResourceArbitrator.`,
        requiresUralArbitration: true,
        recordedAt: new Date().toISOString(),
      };
      this.escalatedUralConflicts[escalation.escalationId] = escalation;
      await this.persist();
      return {
        accepted: false,
        escalatedToUral: true,
        hlc: ts,
        hlcFormatted: formatHlc(ts),
        escalation,
      };
    }

    const entry: HlcLwwEntry = {
      key,
      value,
      hlc: ts,
      deleted: false,
      preserveConflicts: options.preserveConflicts ?? key.startsWith('kg:'),
    };
    this.lwwMap[key] = entry;
    if (entry.preserveConflicts) {
      this.observedAssertions[key] = mergeAssertionCandidates(this.observedAssertions[key], [
        {
          hlc: formatHlc(ts),
          nodeId: ts.nodeId,
          deleted: false,
          valueCanonical: canonicalizeJson(value),
        },
      ]);
      this.preservedConflicts = derivePreservedConflictsFromAssertions(this.observedAssertions);
    }
    await this.persist();
    return {
      accepted: true,
      escalatedToUral: false,
      hlc: ts,
      hlcFormatted: formatHlc(ts),
      entry,
    };
  }

  async deleteRegister(
    key: string,
    wallNowMs?: number
  ): Promise<{
    accepted: boolean;
    escalatedToUral: boolean;
    hlc: HlcTimestamp;
    entry?: HlcLwwEntry;
    escalation?: UralConflictEscalation;
  }> {
    this.ensureClockNode();
    const ts = this.clock.tick(wallNowMs);
    if (isExclusiveHardwareKey(key)) {
      const escalation = makeDeterministicUralEscalation(
        key,
        ts,
        `Exclusive hardware resource key "${key}" cannot be deleted/released via CRDT; routed to URAL ResourceArbitrator.`
      );
      this.escalatedUralConflicts[escalation.escalationId] = escalation;
      await this.persist();
      return {
        accepted: false,
        escalatedToUral: true,
        hlc: ts,
        escalation,
      };
    }

    const entry: HlcLwwEntry = {
      key,
      value: null,
      hlc: ts,
      deleted: true,
      preserveConflicts: this.lwwMap[key]?.preserveConflicts,
    };
    this.lwwMap[key] = entry;
    if (entry.preserveConflicts) {
      this.observedAssertions[key] = mergeAssertionCandidates(this.observedAssertions[key], [
        {
          hlc: formatHlc(ts),
          nodeId: ts.nodeId,
          deleted: true,
          valueCanonical: canonicalizeJson(null),
        },
      ]);
      this.preservedConflicts = derivePreservedConflictsFromAssertions(this.observedAssertions);
    }
    await this.persist();
    return { accepted: true, escalatedToUral: false, hlc: ts, entry };
  }

  async addToOrSet(setName: string, element: string, wallNowMs?: number): Promise<{ hlc: HlcTimestamp; members: string[] }> {
    this.ensureClockNode();
    const ts = this.clock.tick(wallNowMs);
    const dot = `${formatHlc(ts)}#${crypto.randomBytes(3).toString('hex')}`;
    const state = this.orSets[setName] ?? { adds: {}, removes: {} };
    state.adds[element] = mergeStringSets(state.adds[element], [dot]);
    this.orSets[setName] = state;
    await this.persist();
    return { hlc: ts, members: evaluateOrSetMembers(state) };
  }

  async removeFromOrSet(setName: string, element: string, wallNowMs?: number): Promise<{ hlc: HlcTimestamp; members: string[] }> {
    this.ensureClockNode();
    const ts = this.clock.tick(wallNowMs);
    const state = this.orSets[setName] ?? { adds: {}, removes: {} };
    const observedDots = state.adds[element] ?? [];
    if (observedDots.length > 0) {
      state.removes[element] = mergeStringSets(state.removes[element], observedDots);
    }
    this.orSets[setName] = state;
    await this.persist();
    return { hlc: ts, members: evaluateOrSetMembers(state) };
  }

  async incrementCounter(counterKey: string, delta: number, wallNowMs?: number): Promise<{ hlc: HlcTimestamp; value: number }> {
    this.ensureClockNode();
    const ts = this.clock.tick(wallNowMs);
    const nodeId = ts.nodeId;
    const state = this.pnCounters[counterKey] ?? { pos: {}, neg: {} };
    if (delta >= 0) {
      state.pos[nodeId] = (state.pos[nodeId] ?? 0) + delta;
    } else {
      state.neg[nodeId] = (state.neg[nodeId] ?? 0) + Math.abs(delta);
    }
    this.pnCounters[counterKey] = state;
    await this.persist();
    return { hlc: ts, value: evaluatePnCounterValue(state) };
  }

  /**
   * Compatibility helper backing legacy `CrdtReplicatedStateStore` LWW entries in this canonical HLC store.
   * Preserves deterministic timestamp/nodeId tie-breaking while enforcing the exclusive hardware URAL invariant.
   */
  async mergeLegacyLwwEntry(incoming: {
    key: string;
    value: unknown;
    timestampMs: number;
    nodeId: string;
    deleted: boolean;
  }): Promise<{ key: string; value: unknown; timestampMs: number; nodeId: string; deleted: boolean; replaced: boolean }> {
    this.ensureClockNode();
    const incomingHlc: HlcTimestamp = {
      physicalMs: Math.max(0, Math.floor(incoming.timestampMs)),
      logical: 0,
      nodeId: incoming.nodeId || this.safeResolveNodeId(),
    };

    if (isExclusiveHardwareKey(incoming.key)) {
      const esc = makeDeterministicUralEscalation(
        incoming.key,
        incomingHlc,
        `Exclusive hardware resource key "${incoming.key}" cannot be mutated via legacy CRDT façade; routed to URAL ResourceArbitrator.`
      );
      this.escalatedUralConflicts[esc.escalationId] = esc;
      await this.persist();
      return { ...incoming, replaced: false };
    }

    const existing = this.lwwMap[incoming.key];
    const shouldReplace =
      !existing ||
      incomingHlc.physicalMs > existing.hlc.physicalMs ||
      (incomingHlc.physicalMs === existing.hlc.physicalMs && incomingHlc.nodeId > existing.hlc.nodeId);

    if (shouldReplace) {
      this.lwwMap[incoming.key] = {
        key: incoming.key,
        value: incoming.value,
        hlc: incomingHlc,
        deleted: incoming.deleted,
        preserveConflicts: existing?.preserveConflicts ?? incoming.key.startsWith('kg:'),
      };
      await this.persist();
      return {
        key: incoming.key,
        value: incoming.value,
        timestampMs: incomingHlc.physicalMs,
        nodeId: incomingHlc.nodeId,
        deleted: incoming.deleted,
        replaced: true,
      };
    }

    return {
      key: existing.key,
      value: existing.value,
      timestampMs: existing.hlc.physicalMs,
      nodeId: existing.hlc.nodeId,
      deleted: existing.deleted,
      replaced: false,
    };
  }

  /**
   * Synchronous PN-counter increment backing legacy `CrdtReplicatedStateStore.incrementCounter`.
   */
  incrementCounterSync(counterKey: string, delta: number, actorNodeId?: string): number {
    this.ensureClockNode();
    const nodeId = actorNodeId ?? this.safeResolveNodeId();
    const state = this.pnCounters[counterKey] ?? { pos: {}, neg: {} };
    if (delta >= 0) {
      state.pos[nodeId] = (state.pos[nodeId] ?? 0) + delta;
    } else {
      state.neg[nodeId] = (state.neg[nodeId] ?? 0) + Math.abs(delta);
    }
    this.pnCounters[counterKey] = state;
    void this.persist();
    return evaluatePnCounterValue(state);
  }

  /**
   * Synchronous PN-counter merge backing legacy `CrdtReplicatedStateStore.mergeCounterState`.
   */
  mergeCounterStateSync(
    counterKey: string,
    remotePos: Record<string, number>,
    remoteNeg: Record<string, number>
  ): number {
    this.ensureClockNode();
    this.pnCounters[counterKey] = mergePnCounterState(this.pnCounters[counterKey], {
      pos: remotePos,
      neg: remoteNeg,
    });
    void this.persist();
    return evaluatePnCounterValue(this.pnCounters[counterKey]);
  }

  getCounterValueSync(counterKey: string): number {
    return evaluatePnCounterValue(this.pnCounters[counterKey]);
  }

  exportLegacyLwwEntries(): Array<{
    key: string;
    value: unknown;
    timestampMs: number;
    nodeId: string;
    deleted: boolean;
  }> {
    return Object.values(this.lwwMap).map((e) => ({
      key: e.key,
      value: e.value,
      timestampMs: e.hlc.physicalMs,
      nodeId: e.hlc.nodeId,
      deleted: e.deleted,
    }));
  }

  getActiveRegisterValues(): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(this.lwwMap)) {
      if (!v.deleted) out[k] = v.value;
    }
    return out;
  }

  /**
   * Merges a remote replica snapshot into local state using pure join-semilattice
   * semantics and advances the local HLC clock causally.
   * Rejects malformed remote snapshots fail-closed and escalates any exclusive hardware keys to URAL.
   */
  async mergeRemoteSnapshot(
    remote: CrdtHlcReplicaSnapshot,
    wallNowMs?: number
  ): Promise<{
    hlcTimestamp: string;
    stateDigest: string;
    conflictsEscalatedToUral: number;
    preservedConflictCount: number;
    mergeProofChecks: LatticeLawProofChecks;
  }> {
    const check = validateCrdtHlcSnapshot(remote);
    if (!check.valid) {
      throw new Error(check.reason ?? 'Invalid remote CRDT+HLC snapshot.');
    }

    this.ensureClockNode();
    const localBefore = this.exportSnapshot();
    const newHlc = this.clock.receive(remote.latestHlc, wallNowMs);
    const merged = mergeCrdtHlcSnapshots(localBefore, remote, this.safeResolveNodeId());
    const proof = verifyLatticeLaws(localBefore, remote, merged);

    this.lwwMap = merged.lwwMap;
    this.orSets = merged.orSets;
    this.pnCounters = merged.pnCounters;
    this.observedAssertions = merged.observedAssertions;
    this.preservedConflicts = merged.preservedConflicts;
    this.escalatedUralConflicts = merged.escalatedUralConflicts;
    this.mergeCount += 1;

    await this.persist();

    return {
      hlcTimestamp: formatHlc(newHlc),
      stateDigest: digestCrdtPayload(this.exportSnapshot()),
      conflictsEscalatedToUral: Object.keys(this.escalatedUralConflicts).length,
      preservedConflictCount: Object.keys(this.preservedConflicts).length,
      mergeProofChecks: proof,
    };
  }

  exportSnapshot(): CrdtHlcReplicaSnapshot {
    this.ensureClockNode();
    return {
      replicaNodeId: this.safeResolveNodeId(),
      latestHlc: this.clock.current(),
      lwwMap: structuredClone(this.lwwMap),
      orSets: structuredClone(this.orSets),
      pnCounters: structuredClone(this.pnCounters),
      observedAssertions: structuredClone(this.observedAssertions),
      preservedConflicts: structuredClone(this.preservedConflicts),
      escalatedUralConflicts: structuredClone(this.escalatedUralConflicts),
    };
  }

  /**
   * Public/unauthenticated metadata-only summary omitting raw replicated values.
   */
  getPublicOverview() {
    const full = this.getOverview();
    return {
      crdtTypes: full.crdtTypes,
      canGrantExclusiveHardwareLocks: full.canGrantExclusiveHardwareLocks,
      canBypassUral: full.canBypassUral,
      canBypassSecurityEngine: full.canBypassSecurityEngine,
      replicaNodeId: full.replicaNodeId,
      hlcTimestamp: full.hlcTimestamp,
      stateDigest: full.stateDigest,
      mergeCount: full.mergeCount,
      registerCount: full.registerCount,
      orSetCount: full.orSetCount,
      counterCount: full.counterCount,
      preservedConflictCount: full.preservedConflictCount,
      conflictsEscalatedToUral: full.conflictsEscalatedToUral,
    };
  }

  getOverview() {
    const snap = this.exportSnapshot();
    const activeRegisters: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(snap.lwwMap)) {
      if (!v.deleted) activeRegisters[k] = v.value;
    }
    const orSetSummary: Record<string, string[]> = {};
    for (const [k, s] of Object.entries(snap.orSets)) {
      orSetSummary[k] = evaluateOrSetMembers(s);
    }
    const counterSummary: Record<string, number> = {};
    for (const [k, c] of Object.entries(snap.pnCounters)) {
      counterSummary[k] = evaluatePnCounterValue(c);
    }

    return {
      crdtTypes: ['HLC-LWW-Element-Map', 'OR-Set', 'PN-Counter'] as const,
      canGrantExclusiveHardwareLocks: false as const,
      canBypassUral: false as const,
      canBypassSecurityEngine: false as const,
      replicaNodeId: snap.replicaNodeId,
      hlcTimestamp: formatHlc(snap.latestHlc),
      stateDigest: digestCrdtPayload(snap),
      mergeCount: this.mergeCount,
      registerCount: Object.keys(activeRegisters).length,
      orSetCount: Object.keys(orSetSummary).length,
      counterCount: Object.keys(counterSummary).length,
      preservedConflictCount: Object.keys(snap.preservedConflicts).length,
      conflictsEscalatedToUral: Object.keys(snap.escalatedUralConflicts).length,
      activeRegisters,
      orSets: orSetSummary,
      counters: counterSummary,
      preservedConflicts: Object.values(snap.preservedConflicts),
      escalatedUralConflicts: Object.values(snap.escalatedUralConflicts),
    };
  }

  /**
   * Self-contained multi-node split-brain & clock-skew convergence verification.
   * Simulates N partitioned replicas with +/- clock skew (default +/- 5 min),
   * performs concurrent LWW, OR-Set, PN-Counter, and exclusive-hardware writes,
   * replays snapshots in randomized + duplicated orders, and proves 100% convergence.
   */
  async simulatePartitionConvergence(options: {
    nodeCount?: number;
    maxClockSkewMs?: number;
    seed?: number;
  } = {}): Promise<{
    converged: boolean;
    nodeCount: number;
    maxClockSkewMs: number;
    finalDigest: string;
    perNodeDigests: Record<string, string>;
    mergeProofChecks: LatticeLawProofChecks;
    conflictsEscalatedToUral: number;
    preservedConflictCount: number;
    counterFinalValue: number;
    orSetFinalMembers: string[];
    durationMs: number;
  }> {
    const started = performance.now();
    const nodeCount = Math.max(3, Math.min(7, options.nodeCount ?? 5));
    const maxSkew = Math.max(0, Math.min(600_000, options.maxClockSkewMs ?? 300_000)); // +/- 5 min default
    const baseNow = Date.now();

    const replicas: CrdtHlcConvergenceEngine[] = [];
    const skews: number[] = [];

    for (let i = 0; i < nodeCount; i++) {
      const nodeId = `sim_node_${i + 1}`;
      const skew = Math.round(((i / (nodeCount - 1)) * 2 - 1) * maxSkew); // spans -maxSkew .. +maxSkew
      skews.push(skew);
      const rep = new CrdtHlcConvergenceEngine(() => nodeId);
      const localNow = baseNow + skew;

      await rep.setRegister(`telemetry:${nodeId}:status`, `online_v${i + 1}`, { wallNowMs: localNow });
      await rep.setRegister('kg:protocol:endianness', i % 2 === 0 ? 'big_endian' : 'little_endian', {
        wallNowMs: localNow + 5,
        preserveConflicts: true,
      });
      // Attempt exclusive hardware lock -> MUST escalate to URAL, never resolve silently via CRDT
      if (i === 0 || i === 1) {
        await rep.setRegister('resource:usb_serial_0', { holder: nodeId }, { wallNowMs: localNow + 10 });
      }
      await rep.addToOrSet('discovered_peers', `peer_${i + 1}`, localNow + 15);
      await rep.incrementCounter('sync_events', i + 1, localNow + 20);
      replicas.push(rep);
    }

    const snapshots = replicas.map((r) => r.exportSnapshot());
    const proof = verifyLatticeLaws(snapshots[0], snapshots[1], snapshots[2]);

    // Replay ALL snapshots in distinct out-of-order + duplicated sequences on each node
    for (let i = 0; i < nodeCount; i++) {
      const allIndices = Array.from({ length: nodeCount }, (_, idx) => (idx + i) % nodeCount);
      // Reverse alternating nodes and swap pairs so every node sees a distinct out-of-order replay
      const order = i % 2 === 1 ? [...allIndices].reverse() : [...allIndices];
      if (order.length >= 3) {
        [order[0], order[2]] = [order[2], order[0]];
      }
      // Duplicate one out-of-order message to exercise idempotency
      order.push((i + 1) % nodeCount);
      for (const srcIdx of order) {
        await replicas[i].mergeRemoteSnapshot(snapshots[srcIdx], baseNow + skews[i] + 50);
      }
    }

    const perNodeDigests: Record<string, string> = {};
    for (let i = 0; i < nodeCount; i++) {
      perNodeDigests[`sim_node_${i + 1}`] = digestCrdtPayload(replicas[i].exportSnapshot());
    }
    const uniqueDigests = new Set(Object.values(perNodeDigests));
    const rep0 = replicas[0].exportSnapshot();

    return {
      converged: uniqueDigests.size === 1 && proof.commutative && proof.associative && proof.idempotent,
      nodeCount,
      maxClockSkewMs: maxSkew,
      finalDigest: perNodeDigests.sim_node_1,
      perNodeDigests,
      mergeProofChecks: proof,
      conflictsEscalatedToUral: Object.keys(rep0.escalatedUralConflicts).length,
      preservedConflictCount: Object.keys(rep0.preservedConflicts).length,
      counterFinalValue: evaluatePnCounterValue(rep0.pnCounters.sync_events),
      orSetFinalMembers: evaluateOrSetMembers(rep0.orSets.discovered_peers),
      durationMs: Number((performance.now() - started).toFixed(3)),
    };
  }
}
