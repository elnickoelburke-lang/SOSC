import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';

const CSP_RUNS_NS = 'sosc_csp_schedule_runs';
const MAX_STORED_CSP_RUNS = 30;
const MAX_CSP_TASKS = 64;
const MAX_CSP_SOFT_CLAUSES = 128;
const MAX_CSP_BUSY_WINDOWS = 256;

// ============================================================================
// CONSTRAINT SATISFACTION (CSP / WEIGHTED MAXSAT) MULTI-DEVICE SCHEDULE OPTIMIZER
// (capdisc.csp_smt_resource_scheduling)
// ============================================================================
// Pure TypeScript finite-domain CSP solver with AC-3 arc-consistency bound
// propagation, dependency-cycle & minimal UNSAT core extraction, Weighted MaxSAT
// soft-clause branch-and-bound optimization, and strict wall-clock deadline
// enforcement with safe greedy priority fallback.
//
// Strict Governance Invariant:
//   - Strictly advisory schedule planner (`advisoryOnly: true`).
//   - NEVER grants permissions or acquires/bypasses real URAL leases; every
//     scheduled task MUST acquire real SecurityEngine authorization and URAL
//     ResourceArbitrator leases at execution time.
// ============================================================================

export interface ScheduleTaskSpec {
  taskId: string;
  label?: string;
  durationMs: number;
  earliestStartMs?: number;
  deadlineMs?: number;
  dependsOn?: string[];
  requiredResources: string[];
  eligibleNodes?: string[];
  /** Optional node-specific energy/latency cost added to soft objective */
  nodeCost?: Record<string, number>;
  priority?: number;
  /** False marks an unauthorized task (hard security constraint -> UNSAT) */
  authorized?: boolean;
}

export interface SoftConstraintClause {
  clauseId: string;
  weight: number;
  kind: 'prefer_before' | 'prefer_node' | 'prefer_finish_by' | 'anti_affinity';
  taskId: string;
  otherTaskId?: string;
  preferredNode?: string;
  softDeadlineMs?: number;
  description?: string;
}

export interface ResourceBusyWindow {
  resourceKey: string;
  startMs: number;
  endMs: number;
  reason?: string;
}

export interface ScheduledTaskAssignment {
  taskId: string;
  label: string;
  assignedNode: string;
  startMs: number;
  endMs: number;
  durationMs: number;
  requiredResources: string[];
  nodeCost: number;
}

export interface CspSolveOptions {
  maxWallClockMs?: number;
  /** Weight multiplier for makespan in objective (default 1) */
  makespanWeight?: number;
  /** Include active exclusive URAL leases as initial busy windows (default false unless requested) */
  includeLiveUralLeases?: boolean;
  /** Pre-existing resource busy windows */
  busyWindows?: ResourceBusyWindow[];
  /** Force timeout fallback simulation / strict budget */
  maxSearchNodes?: number;
  persist?: boolean;
}

export interface CspScheduleResult {
  runId: string;
  executedAt: string;
  advisoryOnly: true;
  canBypassSecurityEngine: false;
  canBypassUral: false;
  requiresRuntimeUralLeases: true;
  satisfiable: boolean;
  optimalProven: boolean;
  timedOut: boolean;
  fallbackUsed: boolean;
  schedule: ScheduledTaskAssignment[];
  unsatCore?: string[];
  unsatKind?: 'circular_dependency' | 'deadline_infeasible' | 'resource_oversubscribed' | 'security_unauthorized' | 'no_valid_assignment';
  makespanMs?: number;
  totalNodeCost?: number;
  violatedSoftClauses: Array<{ clauseId: string; weight: number; reason: string }>;
  softPenaltyTotal: number;
  objectiveScore?: number;
  baselineGreedyMakespanMs?: number;
  makespanImprovementPct?: number;
  ac3Propagations: number;
  searchNodesVisited: number;
  solverDurationMs: number;
}

interface NormalizedTask {
  taskId: string;
  label: string;
  durationMs: number;
  earliestStartMs: number;
  latestStartMs: number;
  deadlineMs: number;
  dependsOn: string[];
  dependents: string[];
  requiredResources: string[];
  eligibleNodes: string[];
  nodeCost: Record<string, number>;
  priority: number;
  authorized: boolean;
}

function intervalsOverlap(aStart: number, aEnd: number, bStart: number, bEnd: number): boolean {
  return aStart < bEnd && bStart < aEnd;
}

function mergeIntervals(
  intervals: Array<{ start: number; end: number }>
): Array<{ start: number; end: number }> {
  if (intervals.length <= 1) return intervals;
  const sorted = [...intervals].sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: Array<{ start: number; end: number }> = [{ ...sorted[0] }];
  for (let i = 1; i < sorted.length; i++) {
    const prev = merged[merged.length - 1];
    const curr = sorted[i];
    if (curr.start <= prev.end) {
      prev.end = Math.max(prev.end, curr.end);
    } else {
      merged.push({ ...curr });
    }
  }
  return merged;
}

/**
 * Detects a directed dependency cycle and returns the exact cycle chain as a minimal UNSAT core.
 */
function findDependencyCycle(tasks: Map<string, NormalizedTask>): string[] | null {
  const color = new Map<string, 0 | 1 | 2>(); // 0=unvisited, 1=visiting, 2=done
  const stack: string[] = [];

  const dfs = (id: string): string[] | null => {
    color.set(id, 1);
    stack.push(id);
    const task = tasks.get(id);
    if (task) {
      for (const dep of task.dependsOn) {
        if (!tasks.has(dep)) continue;
        const c = color.get(dep) ?? 0;
        if (c === 1) {
          const idx = stack.indexOf(dep);
          return [...stack.slice(idx), dep];
        }
        if (c === 0) {
          const found = dfs(dep);
          if (found) return found;
        }
      }
    }
    stack.pop();
    color.set(id, 2);
    return null;
  };

  for (const id of tasks.keys()) {
    if ((color.get(id) ?? 0) === 0) {
      const cycle = dfs(id);
      if (cycle) return cycle;
    }
  }
  return null;
}

/**
 * Evaluates Weighted MaxSAT soft clauses on a complete (or partial) assignment map.
 */
function evaluateSoftClauses(
  assignments: Map<string, ScheduledTaskAssignment>,
  clauses: SoftConstraintClause[],
  partialOnly = false
): { totalPenalty: number; violated: Array<{ clauseId: string; weight: number; reason: string }> } {
  let totalPenalty = 0;
  const violated: Array<{ clauseId: string; weight: number; reason: string }> = [];

  for (const cl of clauses) {
    const a = assignments.get(cl.taskId);
    if (!a) continue;

    switch (cl.kind) {
      case 'prefer_node': {
        if (cl.preferredNode && a.assignedNode !== cl.preferredNode) {
          totalPenalty += cl.weight;
          violated.push({
            clauseId: cl.clauseId,
            weight: cl.weight,
            reason: `Task "${cl.taskId}" assigned to "${a.assignedNode}" instead of preferred "${cl.preferredNode}".`,
          });
        }
        break;
      }
      case 'prefer_finish_by': {
        if (typeof cl.softDeadlineMs === 'number' && a.endMs > cl.softDeadlineMs) {
          totalPenalty += cl.weight;
          violated.push({
            clauseId: cl.clauseId,
            weight: cl.weight,
            reason: `Task "${cl.taskId}" finishes at ${a.endMs}ms > soft deadline ${cl.softDeadlineMs}ms.`,
          });
        }
        break;
      }
      case 'prefer_before': {
        if (!cl.otherTaskId) break;
        const b = assignments.get(cl.otherTaskId);
        if (!b) {
          if (partialOnly) break;
          break;
        }
        if (a.endMs > b.startMs) {
          totalPenalty += cl.weight;
          violated.push({
            clauseId: cl.clauseId,
            weight: cl.weight,
            reason: `Task "${cl.taskId}" finishes (${a.endMs}ms) after "${cl.otherTaskId}" starts (${b.startMs}ms).`,
          });
        }
        break;
      }
      case 'anti_affinity': {
        if (!cl.otherTaskId) break;
        const b = assignments.get(cl.otherTaskId);
        if (!b) break;
        if (a.assignedNode === b.assignedNode) {
          totalPenalty += cl.weight;
          violated.push({
            clauseId: cl.clauseId,
            weight: cl.weight,
            reason: `Anti-affinity violated: "${cl.taskId}" and "${cl.otherTaskId}" co-located on "${a.assignedNode}".`,
          });
        }
        break;
      }
    }
  }

  return { totalPenalty, violated };
}

/**
 * Computes the earliest conflict-free start time >= minStart for a task given
 * currently placed assignments and fixed busy windows.
 */
function findEarliestFeasibleStart(
  task: NormalizedTask,
  minStart: number,
  placed: Map<string, ScheduledTaskAssignment>,
  busyWindows: ResourceBusyWindow[]
): number {
  let candidate = Math.max(task.earliestStartMs, minStart);
  const resSet = new Set(task.requiredResources);

  // Collect blocking intervals on all shared exclusive resources
  const blockers: Array<{ start: number; end: number }> = [];
  for (const bw of busyWindows) {
    if (resSet.has(bw.resourceKey)) {
      blockers.push({ start: bw.startMs, end: bw.endMs });
    }
  }
  for (const other of placed.values()) {
    if (other.requiredResources.some((r) => resSet.has(r))) {
      blockers.push({ start: other.startMs, end: other.endMs });
    }
  }
  blockers.sort((a, b) => a.start - b.start || a.end - b.end);

  let changed = true;
  while (changed) {
    changed = false;
    for (const blk of blockers) {
      if (intervalsOverlap(candidate, candidate + task.durationMs, blk.start, blk.end)) {
        candidate = blk.end;
        changed = true;
      }
    }
  }
  return candidate;
}

/**
 * Deterministic greedy topological FIFO baseline schedule for fallback and makespan benchmarking.
 */
function computeGreedySchedule(
  taskList: NormalizedTask[],
  busyWindows: ResourceBusyWindow[],
  orderBy: 'fifo' | 'priority'
): { feasible: boolean; schedule: ScheduledTaskAssignment[]; makespanMs: number } {
  const byId = new Map(taskList.map((t) => [t.taskId, t]));
  const remaining = new Set(taskList.map((t) => t.taskId));
  const placed = new Map<string, ScheduledTaskAssignment>();
  let feasible = true;

  while (remaining.size > 0) {
    const ready: NormalizedTask[] = [];
    for (const id of remaining) {
      const t = byId.get(id)!;
      if (t.dependsOn.every((d) => placed.has(d))) {
        ready.push(t);
      }
    }
    if (ready.length === 0) {
      feasible = false;
      break;
    }

    if (orderBy === 'priority') {
      ready.sort(
        (a, b) =>
          b.priority - a.priority ||
          a.latestStartMs - b.latestStartMs ||
          b.durationMs - a.durationMs
      );
    }
    // For 'fifo', preserve natural input order among ready tasks

    const pick = ready[0];
    let depEnd = pick.earliestStartMs;
    for (const dep of pick.dependsOn) {
      depEnd = Math.max(depEnd, placed.get(dep)!.endMs);
    }
    const startMs = findEarliestFeasibleStart(pick, depEnd, placed, busyWindows);
    const endMs = startMs + pick.durationMs;
    if (endMs > pick.deadlineMs) {
      feasible = false;
    }

    // Choose lowest-cost eligible node
    let bestNode = pick.eligibleNodes[0];
    let bestCost = pick.nodeCost[bestNode] ?? 0;
    for (const n of pick.eligibleNodes) {
      const c = pick.nodeCost[n] ?? 0;
      if (c < bestCost) {
        bestCost = c;
        bestNode = n;
      }
    }

    placed.set(pick.taskId, {
      taskId: pick.taskId,
      label: pick.label,
      assignedNode: bestNode,
      startMs,
      endMs,
      durationMs: pick.durationMs,
      requiredResources: [...pick.requiredResources],
      nodeCost: bestCost,
    });
    remaining.delete(pick.taskId);
  }

  const schedule = Array.from(placed.values()).sort((a, b) => a.startMs - b.startMs || a.taskId.localeCompare(b.taskId));
  const makespanMs = schedule.reduce((m, s) => Math.max(m, s.endMs), 0);
  return { feasible, schedule, makespanMs };
}

export class CspResourceScheduleOptimizer {
  private readonly storage?: StorageAdapter;
  private readonly arbitrator?: ResourceArbitrator;
  private readonly history: CspScheduleResult[] = [];

  constructor(deps: { storage?: StorageAdapter; arbitrator?: ResourceArbitrator } = {}) {
    this.storage = deps.storage;
    this.arbitrator = deps.arbitrator;
  }

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const saved = await this.storage.list<CspScheduleResult>(CSP_RUNS_NS);
    this.history.length = 0;
    const sorted = saved
      .filter((r) => Boolean(r?.runId))
      .sort((a, b) => a.executedAt.localeCompare(b.executedAt))
      .slice(-MAX_STORED_CSP_RUNS);
    this.history.push(...sorted);
  }

  getOverview() {
    const latest = this.history.length > 0 ? this.history[this.history.length - 1] : undefined;
    return {
      advisoryOnly: true as const,
      canBypassSecurityEngine: false as const,
      canBypassUral: false as const,
      requiresRuntimeUralLeases: true as const,
      totalRuns: this.history.length,
      latestRunId: latest?.runId ?? null,
      latestSatisfiable: latest?.satisfiable ?? null,
      latestMakespanMs: latest?.makespanMs ?? null,
      latestSolverDurationMs: latest?.solverDurationMs ?? null,
    };
  }

  getRecentRuns(limit = 10): CspScheduleResult[] {
    return this.history.slice(-Math.max(1, Math.min(limit, MAX_STORED_CSP_RUNS))).reverse();
  }

  async solveSchedule(
    input: {
      tasks: ScheduleTaskSpec[];
      softClauses?: SoftConstraintClause[];
    },
    options: CspSolveOptions = {}
  ): Promise<CspScheduleResult> {
    const started = performance.now();
    const runId = `csp_${crypto.randomBytes(6).toString('hex')}`;
    const maxWallClockMs = Math.max(2, Math.min(500, options.maxWallClockMs ?? 50));
    const maxSearchNodes = Math.max(1, Math.min(200_000, options.maxSearchNodes ?? 40_000));
    const makespanWeight = options.makespanWeight ?? 1;
    if (typeof makespanWeight !== 'number' || !Number.isFinite(makespanWeight) || makespanWeight < 0) {
      throw new Error('Invalid makespanWeight: must be a finite non-negative number.');
    }
    const softClauses = input.softClauses ?? [];
    if (!Array.isArray(softClauses)) {
      throw new Error('softClauses must be an array when provided.');
    }
    if (softClauses.length > MAX_CSP_SOFT_CLAUSES) {
      throw new Error(
        `Soft clause count (${softClauses.length}) exceeds maximum limit of ${MAX_CSP_SOFT_CLAUSES}.`
      );
    }
    for (const cl of softClauses) {
      if (typeof cl.weight !== 'number' || !Number.isFinite(cl.weight) || cl.weight < 0) {
        throw new Error(
          `Invalid soft clause weight for "${cl.clauseId ?? 'unknown'}": weight must be a finite non-negative number.`
        );
      }
      if (
        cl.softDeadlineMs !== undefined &&
        (typeof cl.softDeadlineMs !== 'number' || !Number.isFinite(cl.softDeadlineMs) || cl.softDeadlineMs < 0)
      ) {
        throw new Error(
          `Invalid softDeadlineMs for soft clause "${cl.clauseId ?? 'unknown'}": must be a finite non-negative number.`
        );
      }
    }

    if (options.busyWindows && options.busyWindows.length > MAX_CSP_BUSY_WINDOWS) {
      throw new Error(
        `Busy window count (${options.busyWindows.length}) exceeds maximum limit of ${MAX_CSP_BUSY_WINDOWS}.`
      );
    }
    for (const bw of options.busyWindows ?? []) {
      if (
        typeof bw.resourceKey !== 'string' ||
        !bw.resourceKey.trim() ||
        typeof bw.startMs !== 'number' ||
        !Number.isFinite(bw.startMs) ||
        bw.startMs < 0 ||
        typeof bw.endMs !== 'number' ||
        !Number.isFinite(bw.endMs) ||
        bw.endMs < bw.startMs
      ) {
        throw new Error(
          `Invalid busyWindow for resource "${String(bw?.resourceKey ?? '')}": startMs/endMs must be finite non-negative numbers with endMs >= startMs.`
        );
      }
    }

    const saveAndReturn = async (res: CspScheduleResult): Promise<CspScheduleResult> => {
      if (options.persist !== false) {
        this.history.push(res);
        const evicted: CspScheduleResult[] = [];
        if (this.history.length > MAX_STORED_CSP_RUNS) {
          evicted.push(...this.history.splice(0, this.history.length - MAX_STORED_CSP_RUNS));
        }
        if (this.storage) {
          await this.storage.set(CSP_RUNS_NS, res.runId, res);
          for (const old of evicted) {
            await this.storage.delete(CSP_RUNS_NS, old.runId);
          }
        }
      }
      return res;
    };

    if (!Array.isArray(input.tasks) || input.tasks.length === 0) {
      return saveAndReturn({
        runId,
        executedAt: new Date().toISOString(),
        advisoryOnly: true,
        canBypassSecurityEngine: false,
        canBypassUral: false,
        requiresRuntimeUralLeases: true,
        satisfiable: true,
        optimalProven: true,
        timedOut: false,
        fallbackUsed: false,
        schedule: [],
        makespanMs: 0,
        totalNodeCost: 0,
        violatedSoftClauses: [],
        softPenaltyTotal: 0,
        objectiveScore: 0,
        baselineGreedyMakespanMs: 0,
        makespanImprovementPct: 0,
        ac3Propagations: 0,
        searchNodesVisited: 0,
        solverDurationMs: Number((performance.now() - started).toFixed(3)),
      });
    }

    if (input.tasks.length > MAX_CSP_TASKS) {
      throw new Error(
        `Task count (${input.tasks.length}) exceeds maximum limit of ${MAX_CSP_TASKS} tasks.`
      );
    }

    // Strict input validation for every task before normalization
    const seenTaskIds = new Set<string>();
    for (const raw of input.tasks) {
      if (!raw || typeof raw.taskId !== 'string' || !raw.taskId.trim()) {
        throw new Error('Every CSP task must provide a non-empty taskId.');
      }
      if (seenTaskIds.has(raw.taskId)) {
        throw new Error(`Duplicate taskId "${raw.taskId}" in CSP task list.`);
      }
      seenTaskIds.add(raw.taskId);

      if (typeof raw.durationMs !== 'number' || !Number.isFinite(raw.durationMs) || raw.durationMs <= 0) {
        throw new Error(
          `Invalid durationMs for task "${raw.taskId}": must be a finite positive number.`
        );
      }
      if (
        raw.earliestStartMs !== undefined &&
        (typeof raw.earliestStartMs !== 'number' || !Number.isFinite(raw.earliestStartMs) || raw.earliestStartMs < 0)
      ) {
        throw new Error(
          `Invalid earliestStartMs for task "${raw.taskId}": must be a finite non-negative number.`
        );
      }
      if (
        raw.deadlineMs !== undefined &&
        (typeof raw.deadlineMs !== 'number' || !Number.isFinite(raw.deadlineMs) || raw.deadlineMs < 0)
      ) {
        throw new Error(
          `Invalid deadlineMs for task "${raw.taskId}": must be a finite non-negative number.`
        );
      }
      if (raw.nodeCost && typeof raw.nodeCost === 'object') {
        for (const [nodeName, cost] of Object.entries(raw.nodeCost)) {
          if (typeof cost !== 'number' || !Number.isFinite(cost) || cost < 0) {
            throw new Error(
              `Invalid nodeCost for task "${raw.taskId}" on node "${nodeName}": must be a finite non-negative number.`
            );
          }
        }
      }
    }

    // Collect busy windows (including live exclusive URAL leases if requested)
    const busyWindows: ResourceBusyWindow[] = [...(options.busyWindows ?? [])];
    if (options.includeLiveUralLeases && this.arbitrator) {
      const nowMs = Date.now();
      for (const lease of this.arbitrator.listLeases(false)) {
        if (lease.mode === 'exclusive') {
          const remainingMs = Math.max(0, new Date(lease.expiresAt).getTime() - nowMs);
          if (remainingMs > 0) {
            busyWindows.push({
              resourceKey: lease.resourceKey,
              startMs: 0,
              endMs: remainingMs,
              reason: `Active URAL lease ${lease.leaseId} (${lease.holderSystemId})`,
            });
          }
        }
      }
    }

    // Normalize tasks
    const totalDurationSum = input.tasks.reduce((acc, t) => acc + Math.max(1, Math.round(t.durationMs)), 0);
    const maxBusyEnd = busyWindows.reduce((m, b) => Math.max(m, b.endMs), 0);
    const defaultHorizon =
      input.tasks.reduce((m, t) => Math.max(m, t.earliestStartMs ?? 0), 0) +
      totalDurationSum +
      maxBusyEnd +
      1000;

    const taskMap = new Map<string, NormalizedTask>();
    const unauthorizedTasks: string[] = [];

    for (const raw of input.tasks) {
      const durationMs = Math.max(1, Math.round(raw.durationMs));
      const earliestStartMs = Math.max(0, Math.round(raw.earliestStartMs ?? 0));
      const deadlineMs =
        typeof raw.deadlineMs === 'number' && Number.isFinite(raw.deadlineMs)
          ? Math.round(raw.deadlineMs)
          : defaultHorizon;
      const eligibleNodes =
        raw.eligibleNodes && raw.eligibleNodes.length > 0 ? [...new Set(raw.eligibleNodes)] : ['local'];
      const authorized = raw.authorized !== false;
      if (!authorized) unauthorizedTasks.push(raw.taskId);

      taskMap.set(raw.taskId, {
        taskId: raw.taskId,
        label: raw.label ?? raw.taskId,
        durationMs,
        earliestStartMs,
        latestStartMs: deadlineMs - durationMs,
        deadlineMs,
        dependsOn: [...new Set(raw.dependsOn ?? [])],
        dependents: [],
        requiredResources: [...new Set(raw.requiredResources ?? [])],
        eligibleNodes,
        nodeCost: { ...(raw.nodeCost ?? {}) },
        priority: raw.priority ?? 50,
        authorized,
      });
    }

    // Hard check 1: Security authorization constraint
    if (unauthorizedTasks.length > 0) {
      return saveAndReturn({
        runId,
        executedAt: new Date().toISOString(),
        advisoryOnly: true,
        canBypassSecurityEngine: false,
        canBypassUral: false,
        requiresRuntimeUralLeases: true,
        satisfiable: false,
        optimalProven: true,
        timedOut: false,
        fallbackUsed: false,
        schedule: [],
        unsatKind: 'security_unauthorized',
        unsatCore: unauthorizedTasks.map(
          (id) => `Task "${id}" lacks SecurityEngine authorization (hard security constraint).`
        ),
        violatedSoftClauses: [],
        softPenaltyTotal: 0,
        ac3Propagations: 0,
        searchNodesVisited: 0,
        solverDurationMs: Number((performance.now() - started).toFixed(3)),
      });
    }

    // Wire dependents & verify unknown dependencies
    for (const t of taskMap.values()) {
      for (const dep of t.dependsOn) {
        const parent = taskMap.get(dep);
        if (!parent) {
          return saveAndReturn({
            runId,
            executedAt: new Date().toISOString(),
            advisoryOnly: true,
            canBypassSecurityEngine: false,
            canBypassUral: false,
            requiresRuntimeUralLeases: true,
            satisfiable: false,
            optimalProven: true,
            timedOut: false,
            fallbackUsed: false,
            schedule: [],
            unsatKind: 'no_valid_assignment',
            unsatCore: [`Task "${t.taskId}" depends on missing task "${dep}".`],
            violatedSoftClauses: [],
            softPenaltyTotal: 0,
            ac3Propagations: 0,
            searchNodesVisited: 0,
            solverDurationMs: Number((performance.now() - started).toFixed(3)),
          });
        }
        parent.dependents.push(t.taskId);
      }
    }

    // Hard check 2: Circular dependency UNSAT core detection
    const cycle = findDependencyCycle(taskMap);
    if (cycle) {
      return saveAndReturn({
        runId,
        executedAt: new Date().toISOString(),
        advisoryOnly: true,
        canBypassSecurityEngine: false,
        canBypassUral: false,
        requiresRuntimeUralLeases: true,
        satisfiable: false,
        optimalProven: true,
        timedOut: false,
        fallbackUsed: false,
        schedule: [],
        unsatKind: 'circular_dependency',
        unsatCore: [`Circular dependency detected: ${cycle.join(' -> ')}`],
        violatedSoftClauses: [],
        softPenaltyTotal: 0,
        ac3Propagations: 0,
        searchNodesVisited: 0,
        solverDurationMs: Number((performance.now() - started).toFixed(3)),
      });
    }

    // Hard check 2b: Isolated task deadline infeasibility (works even when there are no precedence arcs)
    for (const t of taskMap.values()) {
      if (t.earliestStartMs > t.latestStartMs) {
        return saveAndReturn({
          runId,
          executedAt: new Date().toISOString(),
          advisoryOnly: true,
          canBypassSecurityEngine: false,
          canBypassUral: false,
          requiresRuntimeUralLeases: true,
          satisfiable: false,
          optimalProven: true,
          timedOut: false,
          fallbackUsed: false,
          schedule: [],
          unsatKind: 'deadline_infeasible',
          unsatCore: [
            `Task "${t.taskId}" is individually deadline-infeasible: earliestStartMs (${t.earliestStartMs}ms) + durationMs (${t.durationMs}ms) exceeds deadlineMs (${t.deadlineMs}ms).`,
          ],
          violatedSoftClauses: [],
          softPenaltyTotal: 0,
          ac3Propagations: 0,
          searchNodesVisited: 0,
          solverDurationMs: Number((performance.now() - started).toFixed(3)),
        });
      }
    }

    // Hard check 3: AC-3 Arc Consistency bound propagation across precedence arcs
    let ac3Propagations = 0;
    const arcQueue: Array<[string, string]> = [];
    for (const t of taskMap.values()) {
      for (const dep of t.dependsOn) {
        arcQueue.push([dep, t.taskId]);
      }
    }

    while (arcQueue.length > 0) {
      const [uId, vId] = arcQueue.shift()!;
      const u = taskMap.get(uId)!;
      const v = taskMap.get(vId)!;

      // Forward bound: v.earliestStart >= u.earliestStart + u.duration
      if (u.earliestStartMs + u.durationMs > v.earliestStartMs) {
        v.earliestStartMs = u.earliestStartMs + u.durationMs;
        ac3Propagations++;
        for (const wId of v.dependents) arcQueue.push([vId, wId]);
      }

      // Backward bound: u.latestStart <= v.latestStart - u.duration
      if (v.latestStartMs - u.durationMs < u.latestStartMs) {
        u.latestStartMs = v.latestStartMs - u.durationMs;
        ac3Propagations++;
        for (const pId of u.dependsOn) arcQueue.push([pId, uId]);
      }

      if (u.earliestStartMs > u.latestStartMs || v.earliestStartMs > v.latestStartMs) {
        const culprit = u.earliestStartMs > u.latestStartMs ? u : v;
        return saveAndReturn({
          runId,
          executedAt: new Date().toISOString(),
          advisoryOnly: true,
          canBypassSecurityEngine: false,
          canBypassUral: false,
          requiresRuntimeUralLeases: true,
          satisfiable: false,
          optimalProven: true,
          timedOut: false,
          fallbackUsed: false,
          schedule: [],
          unsatKind: 'deadline_infeasible',
          unsatCore: [
            `AC-3 domain wipeout on task "${culprit.taskId}": earliest feasible start (${culprit.earliestStartMs}ms) exceeds latest allowed start (${culprit.latestStartMs}ms) for deadline ${culprit.deadlineMs}ms.`,
            `Precedence arc "${uId}" -> "${vId}" tightens feasible window below required duration.`,
          ],
          violatedSoftClauses: [],
          softPenaltyTotal: 0,
          ac3Propagations,
          searchNodesVisited: 0,
          solverDurationMs: Number((performance.now() - started).toFixed(3)),
        });
      }
    }

    // Hard check 4: Single-resource cumulative capacity UNSAT check (Energetic Reasoning)
    // Merge overlapping busy windows per resource before summing blocked capacity so
    // overlapping windows are never double-counted.
    const tasksByResource = new Map<string, NormalizedTask[]>();
    for (const t of taskMap.values()) {
      for (const r of t.requiredResources) {
        const list = tasksByResource.get(r) ?? [];
        list.push(t);
        tasksByResource.set(r, list);
      }
    }
    for (const [resKey, resTasks] of tasksByResource.entries()) {
      if (resTasks.length < 2) continue;
      const minEarliest = resTasks.reduce((m, t) => Math.min(m, t.earliestStartMs), Number.POSITIVE_INFINITY);
      const maxDeadline = resTasks.reduce((m, t) => Math.max(m, t.deadlineMs), 0);
      const requiredWork = resTasks.reduce((s, t) => s + t.durationMs, 0);
      const clippedBusy = busyWindows
        .filter((bw) => bw.resourceKey === resKey)
        .map((bw) => ({
          start: Math.max(bw.startMs, minEarliest),
          end: Math.min(bw.endMs, maxDeadline),
        }))
        .filter((iv) => iv.end > iv.start);
      const mergedBusy = mergeIntervals(clippedBusy);
      const busyOverlap = mergedBusy.reduce((s, iv) => s + (iv.end - iv.start), 0);
      if (requiredWork + busyOverlap > maxDeadline - minEarliest) {
        return saveAndReturn({
          runId,
          executedAt: new Date().toISOString(),
          advisoryOnly: true,
          canBypassSecurityEngine: false,
          canBypassUral: false,
          requiresRuntimeUralLeases: true,
          satisfiable: false,
          optimalProven: true,
          timedOut: false,
          fallbackUsed: false,
          schedule: [],
          unsatKind: 'resource_oversubscribed',
          unsatCore: [
            `Exclusive resource "${resKey}" is over-subscribed: tasks [${resTasks
              .map((t) => t.taskId)
              .join(', ')}] require ${requiredWork}ms (+ ${busyOverlap}ms busy) within window [${minEarliest}ms, ${maxDeadline}ms] (${maxDeadline - minEarliest}ms available).`,
          ],
          violatedSoftClauses: [],
          softPenaltyTotal: 0,
          ac3Propagations,
          searchNodesVisited: 0,
          solverDurationMs: Number((performance.now() - started).toFixed(3)),
        });
      }
    }

    const taskList = Array.from(taskMap.values());
    const fifoBaseline = computeGreedySchedule(taskList, busyWindows, 'fifo');

    // Branch-and-Bound + Weighted MaxSAT Backtracking Search with MRV ordering
    let bestObjective = Number.POSITIVE_INFINITY;
    let bestAssignments: ScheduledTaskAssignment[] | null = null;
    let bestViolated: Array<{ clauseId: string; weight: number; reason: string }> = [];
    let bestSoftPenalty = 0;
    let bestMakespan = 0;
    let bestNodeCost = 0;
    let searchNodesVisited = 0;
    let timedOut = false;

    // Seed incumbent from priority greedy if feasible, so branch-and-bound prunes aggressively immediately
    const priorityGreedy = computeGreedySchedule(taskList, busyWindows, 'priority');
    if (priorityGreedy.feasible) {
      const greedyMap = new Map(priorityGreedy.schedule.map((s) => [s.taskId, s]));
      const softEval = evaluateSoftClauses(greedyMap, softClauses);
      const nodeCost = priorityGreedy.schedule.reduce((acc, s) => acc + s.nodeCost, 0);
      const obj = priorityGreedy.makespanMs * makespanWeight + nodeCost + softEval.totalPenalty;
      bestObjective = obj;
      bestAssignments = priorityGreedy.schedule;
      bestViolated = softEval.violated;
      bestSoftPenalty = softEval.totalPenalty;
      bestMakespan = priorityGreedy.makespanMs;
      bestNodeCost = nodeCost;
    }

    const placed = new Map<string, ScheduledTaskAssignment>();
    const unplaced = new Set(taskList.map((t) => t.taskId));

    const backtrack = (currentMakespan: number, currentNodeCost: number): void => {
      if (timedOut) return;
      searchNodesVisited++;
      if (
        searchNodesVisited > maxSearchNodes ||
        (searchNodesVisited % 64 === 0 && performance.now() - started >= maxWallClockMs)
      ) {
        timedOut = true;
        return;
      }

      // Check base objective lower bound before exploring deeper
      const partialSoft = evaluateSoftClauses(placed, softClauses, true).totalPenalty;
      if (currentMakespan * makespanWeight + currentNodeCost + partialSoft >= bestObjective) {
        return;
      }

      if (unplaced.size === 0) {
        const finalSoft = evaluateSoftClauses(placed, softClauses, false);
        const totalObj = currentMakespan * makespanWeight + currentNodeCost + finalSoft.totalPenalty;
        if (totalObj < bestObjective) {
          bestObjective = totalObj;
          bestAssignments = Array.from(placed.values()).sort(
            (a, b) => a.startMs - b.startMs || a.taskId.localeCompare(b.taskId)
          );
          bestViolated = finalSoft.violated;
          bestSoftPenalty = finalSoft.totalPenalty;
          bestMakespan = currentMakespan;
          bestNodeCost = currentNodeCost;
        }
        return;
      }

      // Collect all dependency-ready tasks
      const ready: NormalizedTask[] = [];
      for (const id of unplaced) {
        const t = taskMap.get(id)!;
        if (t.dependsOn.every((d) => placed.has(d))) {
          ready.push(t);
        }
      }
      if (ready.length === 0) return;

      // Branch over ready tasks ordered by MRV (tightest slack first) then resource contention & priority.
      // Ordering ready tasks lets branch-and-bound explore alternative exclusive-resource packings!
      const scoredReady = ready
        .map((t) => {
          let depEnd = t.earliestStartMs;
          for (const d of t.dependsOn) depEnd = Math.max(depEnd, placed.get(d)!.endMs);
          const earliest = findEarliestFeasibleStart(t, depEnd, placed, busyWindows);
          const slack = t.latestStartMs - earliest;
          return { task: t, earliest, slack };
        })
        .sort((a, b) => a.slack - b.slack || b.task.priority - a.task.priority);

      // Fail-fast: if ANY ready task already missed its latestStart, prune entire subtree!
      if (scoredReady.some((sr) => sr.slack < 0)) {
        return;
      }

      // To avoid redundant symmetric permutations of completely independent non-contending tasks,
      // pick the pivot task with smallest slack and branch ONLY on tasks that share a resource
      // or soft ordering clause with it (plus the pivot itself)!
      const pivot = scoredReady[0];
      const pivotResources = new Set(pivot.task.requiredResources);
      const softPartners = new Set<string>();
      for (const cl of softClauses) {
        if (cl.taskId === pivot.task.taskId && cl.otherTaskId) softPartners.add(cl.otherTaskId);
        if (cl.otherTaskId === pivot.task.taskId) softPartners.add(cl.taskId);
      }

      const branchCandidates = scoredReady.filter(
        (sr) =>
          sr.task.taskId === pivot.task.taskId ||
          sr.task.requiredResources.some((r) => pivotResources.has(r)) ||
          softPartners.has(sr.task.taskId)
      );

      for (const cand of branchCandidates) {
        const t = cand.task;
        const startMs = cand.earliest;
        const endMs = startMs + t.durationMs;
        if (endMs > t.deadlineMs) continue;

        // Order eligible nodes by ascending nodeCost
        const nodesSorted = [...t.eligibleNodes].sort(
          (na, nb) => (t.nodeCost[na] ?? 0) - (t.nodeCost[nb] ?? 0)
        );

        for (const node of nodesSorted) {
          const nCost = t.nodeCost[node] ?? 0;
          const nextMakespan = Math.max(currentMakespan, endMs);
          const nextNodeCost = currentNodeCost + nCost;
          if (nextMakespan * makespanWeight + nextNodeCost >= bestObjective) continue;

          unplaced.delete(t.taskId);
          placed.set(t.taskId, {
            taskId: t.taskId,
            label: t.label,
            assignedNode: node,
            startMs,
            endMs,
            durationMs: t.durationMs,
            requiredResources: [...t.requiredResources],
            nodeCost: nCost,
          });

          backtrack(nextMakespan, nextNodeCost);

          placed.delete(t.taskId);
          unplaced.add(t.taskId);
          if (timedOut) return;
        }
      }
    };

    backtrack(0, 0);

    // HIGH-5 Soundness Guarantee: ONLY accept the greedy fallback on timeout when it
    // genuinely satisfies EVERY hard constraint (`priorityGreedy.feasible === true`).
    // Never return `satisfiable: true` for a deadline-violating fallback schedule!
    let fallbackUsed = false;
    if (
      !bestAssignments &&
      timedOut &&
      priorityGreedy.feasible &&
      priorityGreedy.schedule.length === taskList.length
    ) {
      fallbackUsed = true;
      const gMap = new Map(priorityGreedy.schedule.map((s) => [s.taskId, s]));
      const softEval = evaluateSoftClauses(gMap, softClauses, false);
      bestAssignments = priorityGreedy.schedule;
      bestMakespan = priorityGreedy.makespanMs;
      bestNodeCost = priorityGreedy.schedule.reduce((acc, s) => acc + s.nodeCost, 0);
      bestSoftPenalty = softEval.totalPenalty;
      bestViolated = softEval.violated;
      bestObjective = bestMakespan * makespanWeight + bestNodeCost + bestSoftPenalty;
    }

    if (!bestAssignments) {
      return saveAndReturn({
        runId,
        executedAt: new Date().toISOString(),
        advisoryOnly: true,
        canBypassSecurityEngine: false,
        canBypassUral: false,
        requiresRuntimeUralLeases: true,
        satisfiable: false,
        optimalProven: !timedOut,
        timedOut,
        fallbackUsed: false,
        schedule: [],
        unsatKind: 'no_valid_assignment',
        unsatCore: [
          timedOut
            ? 'Solver budget exhausted before finding any feasible assignment satisfying all hard constraints.'
            : 'No conflict-free assignment satisfies all simultaneous resource exclusivity, dependency, and deadline constraints.',
        ],
        violatedSoftClauses: [],
        softPenaltyTotal: 0,
        ac3Propagations,
        searchNodesVisited,
        solverDurationMs: Number((performance.now() - started).toFixed(3)),
      });
    }

    const improvementPct =
      fifoBaseline.makespanMs > 0
        ? Number((((fifoBaseline.makespanMs - bestMakespan) / fifoBaseline.makespanMs) * 100).toFixed(2))
        : 0;

    return saveAndReturn({
      runId,
      executedAt: new Date().toISOString(),
      advisoryOnly: true,
      canBypassSecurityEngine: false,
      canBypassUral: false,
      requiresRuntimeUralLeases: true,
      satisfiable: true,
      optimalProven: !timedOut,
      timedOut,
      fallbackUsed,
      schedule: bestAssignments,
      makespanMs: bestMakespan,
      totalNodeCost: bestNodeCost,
      violatedSoftClauses: bestViolated,
      softPenaltyTotal: bestSoftPenalty,
      objectiveScore: bestObjective,
      baselineGreedyMakespanMs: fifoBaseline.makespanMs,
      makespanImprovementPct: improvementPct,
      ac3Propagations,
      searchNodesVisited,
      solverDurationMs: Number((performance.now() - started).toFixed(3)),
    });
  }
}
