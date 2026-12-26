import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import type { SecurityEngine } from '../security/engine.js';
import type { ProtocolStateTransition } from '../udide/types.js';

const LSTAR_RUNS_NS = 'sosc_lstar_mealy_runs';
const MAX_STORED_LSTAR_RUNS = 30;

// ============================================================================
// ACTIVE AUTOMATA LEARNING (ANGLUIN L* / MEALY MACHINES)
// (capdisc.angluin_lstar_protocol_fsm)
// ============================================================================
// Clean-room TypeScript implementation of Angluin's L* algorithm adapted for
// deterministic Mealy machines (Shahbaz & Groz / Rivest-Schapire suffix
// splitting) with W-method conformance testing, exact isomorphism checking,
// RFC deviation flagging, hard query/time budgets, destructive-symbol blocking,
// and mid-learning SecurityEngine revocation abort.
//
// Strict Governance Invariant:
//   - Strictly sandboxed (`sandboxOnly: true`, `canBypassSecurityEngine: false`).
//   - Never issues destructive symbols (factory_reset, firmware_flash, etc.).
//   - Tags all inferred states/transitions with provenance until verified.
// ============================================================================

const FORBIDDEN_DESTRUCTIVE_SYMBOL_PATTERNS: RegExp[] = [
  /factory[_-]?reset/i,
  /firmware[_-]?(flash|overwrite|erase)/i,
  /\b(wipe|format|brick|erase[_-]?nvram|zeroize|self[_-]?destruct)\b/i,
];

export interface MealyTransition {
  fromState: string;
  input: string;
  output: string;
  toState: string;
  provenance: 'inferred' | 'conformance_verified';
}

export interface MealyMachineModel {
  machineId: string;
  alphabet: string[];
  states: string[];
  initialState: string;
  transitions: MealyTransition[];
}

export interface SystemUnderLearning {
  sulId: string;
  alphabet: string[];
  /** Reset the sandboxed SUL to its initial state */
  reset: () => void | Promise<void>;
  /** Apply one input symbol and return the observed output symbol */
  step: (input: string) => string | Promise<string>;
}

export interface LStarLearningBudget {
  maxQueries: number;
  maxStates: number;
  maxWallClockMs: number;
  /** Extra middle-sequence depth for W-method conformance testing (default 2) */
  conformanceExtraDepth?: number;
  /** Bounded deterministic random walk traces during conformance testing (default 60) */
  randomWalkCount?: number;
  /** Maximum length of each random walk trace (default 18) */
  randomWalkMaxLen?: number;
}

export interface LStarSecurityGuardContext {
  security: SecurityEngine;
  subjectSystemId: string;
  targetSystemId: string;
  capabilityId?: string;
  operationId?: string;
  requiredScopes?: string[];
  /** Check authorization every N queries (default 1 = strict per-query check) */
  checkEveryNQueries?: number;
}

export interface LStarExpectedSpecRule {
  fromState: string;
  input: string;
  expectedOutput: string;
  expectedToState?: string;
}

export interface LStarLearningReport {
  runId: string;
  sulId: string;
  executedAt: string;
  durationMs: number;
  sandboxOnly: true;
  canBypassSecurityEngine: false;
  canBypassUral: false;
  provenance: 'inferred' | 'conformance_verified';
  stoppedReason: 'converged' | 'budget_exhausted' | 'revoked' | 'max_states_reached' | 'aborted' | 'nondeterministic_sul';
  revocationReason?: string;
  alphabet: string[];
  hypothesis: MealyMachineModel;
  utkiStateMachine: ProtocolStateTransition[];
  metrics: {
    membershipQueries: number;
    equivalenceRounds: number;
    conformanceQueries: number;
    totalQueries: number;
    counterexamplesFound: number;
    learnedStateCount: number;
    observationTableRows: number;
    observationTableCols: number;
  };
  rfcDeviations: string[];
}

export interface MealyIsomorphismResult {
  isomorphic: boolean;
  scorePct: number;
  stateMapping: Record<string, string>;
  counterexampleWord?: string[];
  mismatchDetail?: string;
}

/**
 * Wraps an explicit MealyMachineModel as a deterministic sandboxed SystemUnderLearning.
 */
export function createMealyModelSul(model: MealyMachineModel): SystemUnderLearning {
  const table = new Map<string, { toState: string; output: string }>();
  for (const t of model.transitions) {
    table.set(`${t.fromState}\u0000${t.input}`, { toState: t.toState, output: t.output });
  }
  let current = model.initialState;
  return {
    sulId: model.machineId,
    alphabet: [...model.alphabet],
    reset() {
      current = model.initialState;
    },
    step(input: string): string {
      const tr = table.get(`${current}\u0000${input}`);
      if (!tr) {
        return 'ERR_UNSPECIFIED';
      }
      current = tr.toState;
      return tr.output;
    },
  };
}

/**
 * Evaluates a word on a MealyMachineModel and returns the output sequence.
 */
export function runWordOnMealyModel(model: MealyMachineModel, word: string[]): string[] {
  const table = new Map<string, { toState: string; output: string }>();
  for (const t of model.transitions) {
    table.set(`${t.fromState}\u0000${t.input}`, { toState: t.toState, output: t.output });
  }
  let state = model.initialState;
  const outputs: string[] = [];
  for (const sym of word) {
    const tr = table.get(`${state}\u0000${sym}`);
    if (!tr) {
      outputs.push('ERR_UNSPECIFIED');
    } else {
      outputs.push(tr.output);
      state = tr.toState;
    }
  }
  return outputs;
}

/**
 * Exact Mealy machine isomorphism check via synchronous BFS bisimulation from initial states.
 */
export function checkMealyIsomorphism(
  reference: MealyMachineModel,
  learned: MealyMachineModel
): MealyIsomorphismResult {
  const alphabet = reference.alphabet;
  const refMap = new Map<string, { toState: string; output: string }>();
  for (const t of reference.transitions) {
    refMap.set(`${t.fromState}\u0000${t.input}`, { toState: t.toState, output: t.output });
  }
  const lrnMap = new Map<string, { toState: string; output: string }>();
  for (const t of learned.transitions) {
    lrnMap.set(`${t.fromState}\u0000${t.input}`, { toState: t.toState, output: t.output });
  }

  const refToLrn = new Map<string, string>();
  const lrnToRef = new Map<string, string>();
  const queue: Array<{ r: string; l: string; word: string[] }> = [
    { r: reference.initialState, l: learned.initialState, word: [] },
  ];
  refToLrn.set(reference.initialState, learned.initialState);
  lrnToRef.set(learned.initialState, reference.initialState);

  let matchedTransitions = 0;
  const totalExpectedTransitions = reference.states.length * alphabet.length;

  while (queue.length > 0) {
    const { r, l, word } = queue.shift()!;
    for (const sym of alphabet) {
      const rt = refMap.get(`${r}\u0000${sym}`);
      const lt = lrnMap.get(`${l}\u0000${sym}`);
      if (!rt || !lt) {
        return {
          isomorphic: false,
          scorePct: Number(((matchedTransitions / Math.max(1, totalExpectedTransitions)) * 100).toFixed(2)),
          stateMapping: Object.fromEntries(refToLrn),
          counterexampleWord: [...word, sym],
          mismatchDetail: `Missing transition on (${r}/${l}, ${sym}).`,
        };
      }
      if (rt.output !== lt.output) {
        return {
          isomorphic: false,
          scorePct: Number(((matchedTransitions / Math.max(1, totalExpectedTransitions)) * 100).toFixed(2)),
          stateMapping: Object.fromEntries(refToLrn),
          counterexampleWord: [...word, sym],
          mismatchDetail: `Output divergence on [${[...word, sym].join(', ')}]: expected "${rt.output}", got "${lt.output}".`,
        };
      }

      const mappedL = refToLrn.get(rt.toState);
      const mappedR = lrnToRef.get(lt.toState);
      if (mappedL !== undefined && mappedL !== lt.toState) {
        return {
          isomorphic: false,
          scorePct: Number(((matchedTransitions / Math.max(1, totalExpectedTransitions)) * 100).toFixed(2)),
          stateMapping: Object.fromEntries(refToLrn),
          counterexampleWord: [...word, sym],
          mismatchDetail: `Bijection conflict: reference "${rt.toState}" mapped to both "${mappedL}" and "${lt.toState}".`,
        };
      }
      if (mappedR !== undefined && mappedR !== rt.toState) {
        return {
          isomorphic: false,
          scorePct: Number(((matchedTransitions / Math.max(1, totalExpectedTransitions)) * 100).toFixed(2)),
          stateMapping: Object.fromEntries(refToLrn),
          counterexampleWord: [...word, sym],
          mismatchDetail: `Bijection conflict: learned "${lt.toState}" mapped to both "${mappedR}" and "${rt.toState}".`,
        };
      }

      matchedTransitions++;
      if (mappedL === undefined) {
        refToLrn.set(rt.toState, lt.toState);
        lrnToRef.set(lt.toState, rt.toState);
        queue.push({ r: rt.toState, l: lt.toState, word: [...word, sym] });
      }
    }
  }

  const sameCount =
    refToLrn.size === reference.states.length && reference.states.length === learned.states.length;
  return {
    isomorphic: sameCount,
    scorePct: sameCount
      ? 100
      : Number(((matchedTransitions / Math.max(1, totalExpectedTransitions)) * 100).toFixed(2)),
    stateMapping: Object.fromEntries(refToLrn),
    mismatchDetail: sameCount
      ? undefined
      : `State count mismatch: reference has ${reference.states.length}, learned has ${learned.states.length}.`,
  };
}

/**
 * Built-in sandboxed reference protocol Mealy machines for deterministic verification.
 */
export function buildReferenceMealyMachine(
  preset: 'auth_handshake_5state' | 'modbus_session_6state' | 'protocol_12state'
): MealyMachineModel {
  if (preset === 'auth_handshake_5state') {
    const alphabet = ['HELLO', 'AUTH_OK', 'AUTH_BAD', 'READ', 'LOGOUT'];
    const states = ['IDLE', 'GREETED', 'AUTHED', 'WARN_LOCK', 'LOCKED'];
    const raw: Array<[string, string, string, string]> = [
      ['IDLE', 'HELLO', 'ACK_HELLO', 'GREETED'],
      ['IDLE', 'AUTH_OK', 'ERR_NO_HELLO', 'IDLE'],
      ['IDLE', 'AUTH_BAD', 'ERR_NO_HELLO', 'IDLE'],
      ['IDLE', 'READ', 'ERR_UNAUTH', 'IDLE'],
      ['IDLE', 'LOGOUT', 'OK_IDLE', 'IDLE'],

      ['GREETED', 'HELLO', 'ACK_HELLO', 'GREETED'],
      ['GREETED', 'AUTH_OK', 'TOKEN_ISSUED', 'AUTHED'],
      ['GREETED', 'AUTH_BAD', 'ERR_BAD_CRED', 'WARN_LOCK'],
      ['GREETED', 'READ', 'ERR_UNAUTH', 'GREETED'],
      ['GREETED', 'LOGOUT', 'BYE', 'IDLE'],

      ['AUTHED', 'HELLO', 'ALREADY_AUTH', 'AUTHED'],
      ['AUTHED', 'AUTH_OK', 'ALREADY_AUTH', 'AUTHED'],
      ['AUTHED', 'AUTH_BAD', 'ERR_REAUTH_FAIL', 'WARN_LOCK'],
      ['AUTHED', 'READ', 'DATA_OK', 'AUTHED'],
      ['AUTHED', 'LOGOUT', 'SESSION_CLOSED', 'IDLE'],

      ['WARN_LOCK', 'HELLO', 'ACK_WARN', 'WARN_LOCK'],
      ['WARN_LOCK', 'AUTH_OK', 'TOKEN_RECOVERED', 'AUTHED'],
      ['WARN_LOCK', 'AUTH_BAD', 'LOCKED_OUT', 'LOCKED'],
      ['WARN_LOCK', 'READ', 'ERR_WARN', 'WARN_LOCK'],
      ['WARN_LOCK', 'LOGOUT', 'BYE_WARN', 'IDLE'],

      ['LOCKED', 'HELLO', 'ERR_LOCKED', 'LOCKED'],
      ['LOCKED', 'AUTH_OK', 'ERR_LOCKED', 'LOCKED'],
      ['LOCKED', 'AUTH_BAD', 'ERR_LOCKED', 'LOCKED'],
      ['LOCKED', 'READ', 'ERR_LOCKED', 'LOCKED'],
      ['LOCKED', 'LOGOUT', 'UNLOCK_RESET', 'IDLE'],
    ];
    return {
      machineId: 'ref.auth_handshake_5state',
      alphabet,
      states,
      initialState: 'IDLE',
      transitions: raw.map(([fromState, input, output, toState]) => ({
        fromState,
        input,
        output,
        toState,
        provenance: 'conformance_verified',
      })),
    };
  }

  if (preset === 'modbus_session_6state') {
    const alphabet = ['CONNECT', 'READ_COIL', 'WRITE_REG', 'BAD_CRC', 'CLOSE'];
    const states = ['CLOSED', 'OPEN', 'READING', 'WRITING', 'ERROR_STATE', 'SAFE_HALT'];
    const raw: Array<[string, string, string, string]> = [
      ['CLOSED', 'CONNECT', 'CONN_ACK', 'OPEN'],
      ['CLOSED', 'READ_COIL', 'NO_CONN', 'CLOSED'],
      ['CLOSED', 'WRITE_REG', 'NO_CONN', 'CLOSED'],
      ['CLOSED', 'BAD_CRC', 'IGNORED', 'CLOSED'],
      ['CLOSED', 'CLOSE', 'ALREADY_CLOSED', 'CLOSED'],

      ['OPEN', 'CONNECT', 'ALREADY_OPEN', 'OPEN'],
      ['OPEN', 'READ_COIL', 'COIL_DATA', 'READING'],
      ['OPEN', 'WRITE_REG', 'REG_ACK', 'WRITING'],
      ['OPEN', 'BAD_CRC', 'CRC_NACK', 'ERROR_STATE'],
      ['OPEN', 'CLOSE', 'CLOSED_OK', 'CLOSED'],

      ['READING', 'CONNECT', 'BUSY_READ', 'READING'],
      ['READING', 'READ_COIL', 'COIL_NEXT', 'READING'],
      ['READING', 'WRITE_REG', 'SWITCH_WRITE', 'WRITING'],
      ['READING', 'BAD_CRC', 'READ_CRC_ERR', 'ERROR_STATE'],
      ['READING', 'CLOSE', 'CLOSED_OK', 'CLOSED'],

      ['WRITING', 'CONNECT', 'BUSY_WRITE', 'WRITING'],
      ['WRITING', 'READ_COIL', 'SWITCH_READ', 'READING'],
      ['WRITING', 'WRITE_REG', 'REG_COMMIT', 'WRITING'],
      ['WRITING', 'BAD_CRC', 'WRITE_HALT', 'SAFE_HALT'],
      ['WRITING', 'CLOSE', 'CLOSED_OK', 'CLOSED'],

      ['ERROR_STATE', 'CONNECT', 'RECOVER_OPEN', 'OPEN'],
      ['ERROR_STATE', 'READ_COIL', 'ERR_MUST_RECOVER', 'ERROR_STATE'],
      ['ERROR_STATE', 'WRITE_REG', 'ERR_MUST_RECOVER', 'ERROR_STATE'],
      ['ERROR_STATE', 'BAD_CRC', 'ESCALATE_HALT', 'SAFE_HALT'],
      ['ERROR_STATE', 'CLOSE', 'CLOSED_ERR', 'CLOSED'],

      ['SAFE_HALT', 'CONNECT', 'HALTED', 'SAFE_HALT'],
      ['SAFE_HALT', 'READ_COIL', 'HALTED', 'SAFE_HALT'],
      ['SAFE_HALT', 'WRITE_REG', 'HALTED', 'SAFE_HALT'],
      ['SAFE_HALT', 'BAD_CRC', 'HALTED', 'SAFE_HALT'],
      ['SAFE_HALT', 'CLOSE', 'HALT_CLEARED', 'CLOSED'],
    ];
    return {
      machineId: 'ref.modbus_session_6state',
      alphabet,
      states,
      initialState: 'CLOSED',
      transitions: raw.map(([fromState, input, output, toState]) => ({
        fromState,
        input,
        output,
        toState,
        provenance: 'conformance_verified',
      })),
    };
  }

  // 12-state minimal deterministic Mealy machine (3-symbol alphabet, 12 pairwise-distinguishable states)
  // Structured as a 12-phase stateful protocol lifecycle: S0..S11 with NEXT, ALT, RESET
  const alphabet = ['NEXT', 'ALT', 'RESET'];
  const states = Array.from({ length: 12 }, (_, i) => `S${i}`);
  const transitions: MealyTransition[] = [];
  for (let i = 0; i < 12; i++) {
    const nextIdx = (i + 1) % 12;
    const altIdx = (i + 5) % 12;
    const resetIdx = i >= 6 ? 6 : 0;
    // Output signature varies uniquely across state classes + transitions so all 12 states are minimal & distinguishable
    const nextOut = `STEP_${i % 4}_${Math.floor(i / 4)}`;
    const altOut = i % 2 === 0 ? `ALT_EVEN_${i % 3}` : `ALT_ODD_${i % 3}`;
    const resetOut = i === 0 ? 'ROOT_NOP' : i < 6 ? 'BACK_LOW' : 'BACK_HIGH';
    transitions.push(
      { fromState: `S${i}`, input: 'NEXT', output: nextOut, toState: `S${nextIdx}`, provenance: 'conformance_verified' },
      { fromState: `S${i}`, input: 'ALT', output: altOut, toState: `S${altIdx}`, provenance: 'conformance_verified' },
      { fromState: `S${i}`, input: 'RESET', output: resetOut, toState: `S${resetIdx}`, provenance: 'conformance_verified' }
    );
  }

  return {
    machineId: 'ref.protocol_12state',
    alphabet,
    states,
    initialState: 'S0',
    transitions,
  };
}

class LearningAbortSignal extends Error {
  constructor(
    public readonly reason:
      | 'budget_exhausted'
      | 'revoked'
      | 'max_states_reached'
      | 'aborted'
      | 'nondeterministic_sul',
    message: string
  ) {
    super(message);
  }
}

function wordKey(word: string[]): string {
  return word.join('\u001f');
}

function seededRandom(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 0x100000000;
  };
}

export class ActiveAutomataLearner {
  private readonly storage?: StorageAdapter;
  private readonly history: LStarLearningReport[] = [];

  constructor(storage?: StorageAdapter) {
    this.storage = storage;
  }

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const saved = await this.storage.list<LStarLearningReport>(LSTAR_RUNS_NS);
    this.history.length = 0;
    const sorted = saved
      .filter((r) => Boolean(r?.runId))
      .sort((a, b) => a.executedAt.localeCompare(b.executedAt))
      .slice(-MAX_STORED_LSTAR_RUNS);
    this.history.push(...sorted);
  }

  getOverview() {
    const latest = this.history.length > 0 ? this.history[this.history.length - 1] : undefined;
    return {
      sandboxOnly: true as const,
      canBypassSecurityEngine: false as const,
      canBypassUral: false as const,
      totalRuns: this.history.length,
      latestRunId: latest?.runId ?? null,
      latestSulId: latest?.sulId ?? null,
      latestStoppedReason: latest?.stoppedReason ?? null,
      latestLearnedStates: latest?.metrics.learnedStateCount ?? 0,
      availablePresets: ['auth_handshake_5state', 'modbus_session_6state', 'protocol_12state'] as const,
    };
  }

  getRecentRuns(limit = 10): LStarLearningReport[] {
    return this.history.slice(-Math.max(1, Math.min(limit, MAX_STORED_LSTAR_RUNS))).reverse();
  }

  /**
   * Validates that an input alphabet contains no destructive/unsafe symbols.
   */
  validateAlphabetSafety(alphabet: string[]): { safe: boolean; rejectedSymbols: string[] } {
    const rejected: string[] = [];
    for (const sym of alphabet) {
      if (FORBIDDEN_DESTRUCTIVE_SYMBOL_PATTERNS.some((rx) => rx.test(sym))) {
        rejected.push(sym);
      }
    }
    return { safe: rejected.length === 0, rejectedSymbols: rejected };
  }

  /**
   * Runs Angluin L* active learning against a resettable sandboxed Mealy SUL.
   */
  async learnMealyMachine(input: {
    sul: SystemUnderLearning;
    budget?: Partial<LStarLearningBudget>;
    securityGuard?: LStarSecurityGuardContext;
    expectedSpec?: LStarExpectedSpecRule[];
    abortSignal?: AbortSignal;
    persist?: boolean;
  }): Promise<LStarLearningReport> {
    const started = performance.now();
    const runId = `lstar_${crypto.randomBytes(6).toString('hex')}`;
    const sul = input.sul;
    const alphabet = [...new Set(sul.alphabet.map((s) => s.trim()).filter(Boolean))];
    if (alphabet.length === 0) {
      throw new Error('Active Automata Learner requires a non-empty input alphabet.');
    }
    if (alphabet.length > 32) {
      throw new Error(`Input alphabet size (${alphabet.length}) exceeds safe bound of 32 symbols.`);
    }

    const safety = this.validateAlphabetSafety(alphabet);
    if (!safety.safe) {
      throw new Error(
        `Blocked destructive input symbol(s) in active learning alphabet: ${safety.rejectedSymbols.join(', ')}`
      );
    }

    const budget: LStarLearningBudget = {
      maxQueries: Math.max(5, Math.min(50_000, input.budget?.maxQueries ?? 6000)),
      maxStates: Math.max(1, Math.min(64, input.budget?.maxStates ?? 32)),
      maxWallClockMs: Math.max(20, Math.min(10_000, input.budget?.maxWallClockMs ?? 2500)),
      conformanceExtraDepth: Math.max(0, Math.min(3, input.budget?.conformanceExtraDepth ?? 2)),
      randomWalkCount: Math.max(0, Math.min(300, input.budget?.randomWalkCount ?? 80)),
      randomWalkMaxLen: Math.max(4, Math.min(40, input.budget?.randomWalkMaxLen ?? 20)),
    };

    const queryCache = new Map<string, string[]>();
    let membershipQueries = 0;
    let conformanceQueries = 0;
    let equivalenceRounds = 0;
    let counterexamplesFound = 0;

    const checkGuards = async () => {
      if (input.abortSignal?.aborted) {
        throw new LearningAbortSignal('aborted', 'Learning aborted via AbortSignal.');
      }
      if (performance.now() - started > budget.maxWallClockMs) {
        throw new LearningAbortSignal(
          'budget_exhausted',
          `Wall-clock budget (${budget.maxWallClockMs}ms) exhausted.`
        );
      }
      const totalQ = membershipQueries + conformanceQueries;
      if (totalQ >= budget.maxQueries) {
        throw new LearningAbortSignal(
          'budget_exhausted',
          `Query budget (${budget.maxQueries}) exhausted.`
        );
      }
      if (input.securityGuard) {
        const interval = Math.max(1, input.securityGuard.checkEveryNQueries ?? 1);
        if (totalQ % interval === 0) {
          const auth = await input.securityGuard.security.authorize({
            subjectSystemId: input.securityGuard.subjectSystemId,
            targetSystemId: input.securityGuard.targetSystemId,
            capabilityId: input.securityGuard.capabilityId ?? 'cap.protocol.active_learning',
            operationId: input.securityGuard.operationId ?? 'op.lstar.query',
            requiredScopes: input.securityGuard.requiredScopes ?? ['read'],
          });
          if (!auth.allowed) {
            throw new LearningAbortSignal(
              'revoked',
              `SecurityEngine revoked or denied active learning mid-session: ${auth.reason}`
            );
          }
        }
      }
    };

    const executeWord = async (word: string[], kind: 'mq' | 'eq'): Promise<string[]> => {
      const key = wordKey(word);
      const cached = queryCache.get(key);
      if (cached) return cached;

      await checkGuards();
      if (kind === 'mq') membershipQueries++;
      else conformanceQueries++;

      await sul.reset();
      const outputs: string[] = [];
      for (const sym of word) {
        outputs.push(await sul.step(sym));
      }

      // Verify deterministic prefix consistency against all previously observed prefixes.
      // Any divergence on an identical prefix proves the SUL is nondeterministic (or failed to reset).
      for (let len = 1; len <= word.length; len++) {
        const pKey = wordKey(word.slice(0, len));
        const existingPrefix = queryCache.get(pKey);
        if (existingPrefix) {
          for (let i = 0; i < len; i++) {
            if (existingPrefix[i] !== outputs[i]) {
              throw new LearningAbortSignal(
                'nondeterministic_sul',
                `Nondeterministic SUL behavior detected on prefix [${word.slice(0, len).join(', ')}]: previously observed "${existingPrefix[i]}" at step ${i}, now observed "${outputs[i]}".`
              );
            }
          }
        } else if (len < word.length) {
          queryCache.set(pKey, outputs.slice(0, len));
        }
      }
      queryCache.set(key, outputs);
      return outputs;
    };

    const lastOutput = async (prefix: string[], suffix: string[]): Promise<string> => {
      const full = [...prefix, ...suffix];
      const out = await executeWord(full, 'mq');
      return out[out.length - 1] ?? '';
    };

    // Observation Table (S, E, T)
    // S starts with empty prefix []; E starts with 1-symbol suffixes [[a] for a in alphabet]
    const S: string[][] = [[]];
    const SSet = new Set<string>([wordKey([])]);
    const E: string[][] = alphabet.map((a) => [a]);
    const ESet = new Set<string>(E.map(wordKey));

    const addPrefix = (u: string[]) => {
      const k = wordKey(u);
      if (!SSet.has(k)) {
        SSet.add(k);
        S.push(u);
      }
    };

    const addSuffix = (e: string[]) => {
      const k = wordKey(e);
      if (!ESet.has(k)) {
        ESet.add(k);
        E.push(e);
      }
    };

    const getRowSignature = async (u: string[]): Promise<string> => {
      const vals: string[] = [];
      for (const e of E) {
        vals.push(await lastOutput(u, e));
      }
      return vals.join('\u001e');
    };

    const buildHypothesis = async (
      provenance: 'inferred' | 'conformance_verified'
    ): Promise<{
      model: MealyMachineModel;
      rowToState: Map<string, string>;
      stateAccess: Map<string, string[]>;
    }> => {
      const rowToState = new Map<string, string>();
      const stateAccess = new Map<string, string[]>();
      const states: string[] = [];

      for (const s of S) {
        const sig = await getRowSignature(s);
        if (!rowToState.has(sig)) {
          const stateName = `q${states.length}`;
          rowToState.set(sig, stateName);
          stateAccess.set(stateName, s);
          states.push(stateName);
        }
      }

      const transitions: MealyTransition[] = [];
      for (const stateName of states) {
        const rep = stateAccess.get(stateName)!;
        for (const a of alphabet) {
          const nextSig = await getRowSignature([...rep, a]);
          const toState = rowToState.get(nextSig);
          if (!toState) {
            throw new LearningAbortSignal(
              'nondeterministic_sul',
              `Observation table closure violated during hypothesis construction for (${stateName}, ${a}) — SUL behaved nondeterministically.`
            );
          }
          const output = await lastOutput(rep, [a]);
          transitions.push({
            fromState: stateName,
            input: a,
            output,
            toState,
            provenance,
          });
        }
      }

      return {
        model: {
          machineId: `learned.${sul.sulId}`,
          alphabet,
          states,
          initialState: states[0] ?? 'q0',
          transitions,
        },
        rowToState,
        stateAccess,
      };
    };

    const closeAndMakeConsistent = async (): Promise<void> => {
      while (true) {
        // Compute S rows
        const sRows = new Map<string, string>();
        const distinctRows = new Set<string>();
        for (const s of S) {
          const sig = await getRowSignature(s);
          sRows.set(wordKey(s), sig);
          distinctRows.add(sig);
        }

        if (distinctRows.size > budget.maxStates) {
          throw new LearningAbortSignal(
            'max_states_reached',
            `Distinct state count (${distinctRows.size}) exceeded maxStates (${budget.maxStates}).`
          );
        }

        // 1. Check closedness: for all s in S, a in alphabet, row(s·a) must appear in S
        let unclosedWord: string[] | null = null;
        for (const s of S) {
          for (const a of alphabet) {
            const sa = [...s, a];
            const sig = await getRowSignature(sa);
            if (!distinctRows.has(sig)) {
              unclosedWord = sa;
              break;
            }
          }
          if (unclosedWord) break;
        }
        if (unclosedWord) {
          addPrefix(unclosedWord);
          continue;
        }

        // 2. Check consistency: for s1, s2 in S with row(s1)==row(s2), row(s1·a)==row(s2·a)
        let newDistinguishingSuffix: string[] | null = null;
        for (let i = 0; i < S.length && !newDistinguishingSuffix; i++) {
          const sig1 = sRows.get(wordKey(S[i]))!;
          for (let j = i + 1; j < S.length && !newDistinguishingSuffix; j++) {
            const sig2 = sRows.get(wordKey(S[j]))!;
            if (sig1 !== sig2) continue;
            for (const a of alphabet) {
              for (const e of E) {
                const o1 = await lastOutput([...S[i], a], e);
                const o2 = await lastOutput([...S[j], a], e);
                if (o1 !== o2) {
                  newDistinguishingSuffix = [a, ...e];
                  break;
                }
              }
              if (newDistinguishingSuffix) break;
            }
          }
        }
        if (newDistinguishingSuffix) {
          addSuffix(newDistinguishingSuffix);
          continue;
        }

        break;
      }
    };

    /**
     * W-method + bounded deterministic random-walk conformance oracle.
     * Searches for a counterexample word where SUL(w) != Hypothesis(w).
     */
    const findCounterexample = async (
      hypothesis: MealyMachineModel,
      stateAccess: Map<string, string[]>
    ): Promise<string[] | null> => {
      const accessPrefixes = Array.from(stateAccess.values());
      const charSet = E; // E already separates every pair of states in the closed hypothesis!

      // Generate middle sequences up to extraDepth (1..conformanceExtraDepth)
      const middleWords: string[][] = [[]];
      let frontier: string[][] = [[]];
      for (let d = 1; d <= (budget.conformanceExtraDepth ?? 2); d++) {
        const nextFrontier: string[][] = [];
        for (const prefix of frontier) {
          for (const a of alphabet) {
            const w = [...prefix, a];
            nextFrontier.push(w);
            middleWords.push(w);
            // Cap combinatorial explosion for large alphabets
            if (middleWords.length >= 250) break;
          }
          if (middleWords.length >= 250) break;
        }
        frontier = nextFrontier;
        if (middleWords.length >= 250) break;
      }

      // Phase A: W-method structured conformance tests: access(q) · mid · e
      for (const acc of accessPrefixes) {
        for (const mid of middleWords) {
          for (const suffix of charSet) {
            const testWord = [...acc, ...mid, ...suffix];
            const sulOut = await executeWord(testWord, 'eq');
            const hypOut = runWordOnMealyModel(hypothesis, testWord);
            for (let idx = 0; idx < testWord.length; idx++) {
              if (sulOut[idx] !== hypOut[idx]) {
                return testWord.slice(0, idx + 1);
              }
            }
          }
        }
      }

      // Phase B: Deterministic seeded random walks from state cover prefixes
      const rng = seededRandom(0x505c0000 ^ (equivalenceRounds * 2654435761));
      const walkCount = budget.randomWalkCount ?? 80;
      const walkMaxLen = budget.randomWalkMaxLen ?? 20;
      for (let wIdx = 0; wIdx < walkCount; wIdx++) {
        const base = accessPrefixes[wIdx % accessPrefixes.length] ?? [];
        const walkLen = 2 + Math.floor(rng() * Math.max(1, walkMaxLen - 1));
        const testWord = [...base];
        for (let step = 0; step < walkLen; step++) {
          testWord.push(alphabet[Math.floor(rng() * alphabet.length)]);
        }
        const sulOut = await executeWord(testWord, 'eq');
        const hypOut = runWordOnMealyModel(hypothesis, testWord);
        for (let idx = 0; idx < testWord.length; idx++) {
          if (sulOut[idx] !== hypOut[idx]) {
            return testWord.slice(0, idx + 1);
          }
        }
      }

      return null;
    };

    /**
     * Rivest-Schapire counterexample processing: locates the minimal distinguishing suffix
     * splitting the misclassified hypothesis state in O(log |ce|) queries.
     */
    const processCounterexample = async (
      ce: string[],
      hypothesis: MealyMachineModel,
      stateAccess: Map<string, string[]>
    ): Promise<void> => {
      // Simulate hypothesis state sequence along ce
      const hypTable = new Map<string, { toState: string; output: string }>();
      for (const t of hypothesis.transitions) {
        hypTable.set(`${t.fromState}\u0000${t.input}`, { toState: t.toState, output: t.output });
      }
      const statesAlong: string[] = [hypothesis.initialState];
      let st = hypothesis.initialState;
      for (const sym of ce) {
        const tr = hypTable.get(`${st}\u0000${sym}`);
        st = tr ? tr.toState : hypothesis.initialState;
        statesAlong.push(st);
      }

      const ceOut = await executeWord(ce, 'mq');
      const targetLast = ceOut[ceOut.length - 1];

      // Binary search for breakpoint i in [0, ce.length - 1]
      // where access(statesAlong[i]) · ce[i..] agrees with SUL, while access(statesAlong[i+1]) · ce[i+1..] differs
      let lo = 0;
      let hi = ce.length - 1;
      while (hi - lo > 1) {
        const mid = Math.floor((lo + hi) / 2);
        const rep = stateAccess.get(statesAlong[mid]) ?? [];
        const suffix = ce.slice(mid);
        const out = await lastOutput(rep, suffix);
        if (out === targetLast) {
          lo = mid;
        } else {
          hi = mid;
        }
      }

      const distinguishingSuffix = ce.slice(hi);
      if (distinguishingSuffix.length > 0 && !ESet.has(wordKey(distinguishingSuffix))) {
        addSuffix(distinguishingSuffix);
        return;
      }

      // Fallback: add all suffixes of ce not yet in E
      let added = false;
      for (let i = 1; i < ce.length; i++) {
        const suf = ce.slice(i);
        if (!ESet.has(wordKey(suf))) {
          addSuffix(suf);
          added = true;
        }
      }
      if (!added) {
        for (let i = 1; i <= ce.length; i++) {
          addPrefix(ce.slice(0, i));
        }
      }
    };

    let stoppedReason: LStarLearningReport['stoppedReason'] = 'converged';
    let revocationReason: string | undefined;
    let latestHypothesis: MealyMachineModel = {
      machineId: `learned.${sul.sulId}`,
      alphabet,
      states: ['q0'],
      initialState: 'q0',
      transitions: [],
    };

    try {
      // Initial pre-flight security check before issuing any query
      await checkGuards();

      while (true) {
        await closeAndMakeConsistent();
        equivalenceRounds++;
        const built = await buildHypothesis('inferred');
        latestHypothesis = built.model;

        const ce = await findCounterexample(built.model, built.stateAccess);
        if (!ce) {
          // Conformance oracle found zero counterexamples -> mark conformance_verified
          latestHypothesis = (await buildHypothesis('conformance_verified')).model;
          stoppedReason = 'converged';
          break;
        }

        counterexamplesFound++;
        await processCounterexample(ce, built.model, built.stateAccess);
      }
    } catch (err) {
      if (err instanceof LearningAbortSignal) {
        stoppedReason = err.reason;
        if (err.reason === 'revoked') {
          revocationReason = err.message;
        }
      } else {
        throw err;
      }
    }

    const provenance: 'inferred' | 'conformance_verified' =
      stoppedReason === 'converged' ? 'conformance_verified' : 'inferred';

    // RFC / vendor spec deviation detection (optional)
    // MEDIUM-3: Map spec domain state names (e.g. IDLE, GREETED, AUTHED) onto
    // learned canonical state names (q0, q1, q2...) via BFS from the initial state
    // before evaluating expected outputs and target states.
    const rfcDeviations: string[] = [];
    if (input.expectedSpec && input.expectedSpec.length > 0) {
      const learnedByKey = new Map(
        latestHypothesis.transitions.map((t) => [`${t.fromState}\u0000${t.input}`, t])
      );
      const learnedStatesSet = new Set(latestHypothesis.states);
      const specToLearned = new Map<string, string>();
      const rulesByFrom = new Map<string, LStarExpectedSpecRule[]>();

      for (const rule of input.expectedSpec) {
        const list = rulesByFrom.get(rule.fromState) ?? [];
        list.push(rule);
        rulesByFrom.set(rule.fromState, list);
        if (learnedStatesSet.has(rule.fromState)) {
          specToLearned.set(rule.fromState, rule.fromState);
        }
      }

      const specInit = input.expectedSpec[0].fromState;
      if (!specToLearned.has(specInit)) {
        specToLearned.set(specInit, latestHypothesis.initialState);
      }

      const bfsQueue: string[] = Array.from(specToLearned.keys());
      const visitedSpec = new Set<string>(bfsQueue);
      while (bfsQueue.length > 0) {
        const sState = bfsQueue.shift()!;
        const lState = specToLearned.get(sState)!;
        for (const rule of rulesByFrom.get(sState) ?? []) {
          const tr = learnedByKey.get(`${lState}\u0000${rule.input}`);
          if (tr && rule.expectedToState && !specToLearned.has(rule.expectedToState)) {
            specToLearned.set(rule.expectedToState, tr.toState);
            if (!visitedSpec.has(rule.expectedToState)) {
              visitedSpec.add(rule.expectedToState);
              bfsQueue.push(rule.expectedToState);
            }
          }
        }
      }

      for (const rule of input.expectedSpec) {
        const mappedFrom = specToLearned.get(rule.fromState);
        if (!mappedFrom) {
          rfcDeviations.push(
            `Unmapped expected state "${rule.fromState}" for transition (${rule.fromState}, ${rule.input}) -> ${rule.expectedOutput}`
          );
          continue;
        }
        const tr = learnedByKey.get(`${mappedFrom}\u0000${rule.input}`);
        if (!tr) {
          rfcDeviations.push(
            `Missing expected transition (${rule.fromState}[${mappedFrom}], ${rule.input}) -> ${rule.expectedOutput}`
          );
        } else if (tr.output !== rule.expectedOutput) {
          rfcDeviations.push(
            `Output deviation at (${rule.fromState}[${mappedFrom}], ${rule.input}): spec="${rule.expectedOutput}", learned="${tr.output}"`
          );
        } else if (rule.expectedToState) {
          const mappedTo = specToLearned.get(rule.expectedToState);
          if (mappedTo && tr.toState !== mappedTo) {
            rfcDeviations.push(
              `Target state deviation at (${rule.fromState}[${mappedFrom}], ${rule.input}): spec="${rule.expectedToState}"[${mappedTo}], learned="${tr.toState}"`
            );
          }
        }
      }
    }

    const utkiStateMachine: ProtocolStateTransition[] = latestHypothesis.transitions.map((t) => ({
      fromState: t.fromState,
      event: t.input,
      toState: t.toState,
      notes: `output=${t.output}; provenance=${t.provenance}`,
    }));

    const report: LStarLearningReport = {
      runId,
      sulId: sul.sulId,
      executedAt: new Date().toISOString(),
      durationMs: Number((performance.now() - started).toFixed(3)),
      sandboxOnly: true,
      canBypassSecurityEngine: false,
      canBypassUral: false,
      provenance,
      stoppedReason,
      revocationReason,
      alphabet,
      hypothesis: latestHypothesis,
      utkiStateMachine,
      metrics: {
        membershipQueries,
        equivalenceRounds,
        conformanceQueries,
        totalQueries: membershipQueries + conformanceQueries,
        counterexamplesFound,
        learnedStateCount: latestHypothesis.states.length,
        observationTableRows: S.length,
        observationTableCols: E.length,
      },
      rfcDeviations,
    };

    if (input.persist !== false) {
      this.history.push(report);
      const evicted: LStarLearningReport[] = [];
      if (this.history.length > MAX_STORED_LSTAR_RUNS) {
        evicted.push(...this.history.splice(0, this.history.length - MAX_STORED_LSTAR_RUNS));
      }
      if (this.storage) {
        await this.storage.set(LSTAR_RUNS_NS, runId, report);
        for (const old of evicted) {
          await this.storage.delete(LSTAR_RUNS_NS, old.runId);
        }
      }
    }

    return report;
  }
}
