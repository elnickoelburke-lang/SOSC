import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';

const EVENT_BUS_NS = 'sosc_event_bus';
const EVENT_BUS_RECENT_KEY = 'recent_events';
const MAX_PERSISTED_EVENTS = 50;
const MAX_PERSISTED_CRITICAL_EVENTS = 25;

export type CentralOperationalEventSource =
  | 'connector'
  | 'discovery'
  | 'security'
  | 'arbitrator'
  | 'orchestration'
  | 'eac'
  | 'federation'
  | 'umade'
  | 'uecte'
  | 'ubde'
  | 'supervisor'
  | 'operations'
  | 'bci'
  | 'autonomous_task';

export type CentralOperationalEventType =
  | 'device_discovered'
  | 'device_disconnected'
  | 'device_unavailable'
  | 'connector_state_changed'
  | 'security_revocation'
  | 'permission_revoked'
  | 'resource_contended'
  | 'resource_contention'
  | 'proposal_created'
  | 'proposal_resolved'
  | 'autonomous_action_executed'
  | 'execution_completed'
  | 'execution_failed'
  | 'binary_deployed'
  | 'binary_revoked'
  | 'binary_translated'
  | 'telemetry_updated'
  | 'supervisor_cycle_completed'
  | 'bci_message_received'
  | 'bci_response_ready'
  | 'task_created'
  | 'task_stage_changed'
  | 'task_completed'
  | 'task_failed'
  | 'task_interrupted'
  | 'escalation_required'
  | 'escalation_resolved'
  | 'proactive_notification'
  | 'autonomy_envelope_updated'
  | 'autonomy_envelope_revoked';

export type CentralOperationalSeverity = 'info' | 'warning' | 'critical';

/**
 * Security-critical revocation event types that MUST NEVER be silently evicted
 * by bursts of ordinary operational events (Phase 1 Baseline Freeze §3.4).
 */
export const SECURITY_CRITICAL_EVENT_TYPES: ReadonlySet<CentralOperationalEventType> = new Set([
  'security_revocation',
  'permission_revoked',
  'binary_revoked',
  'autonomy_envelope_revoked',
]);

export function isSecurityCriticalEvent(
  event: Pick<CentralOperationalEvent, 'type'>
): boolean {
  return SECURITY_CRITICAL_EVENT_TYPES.has(event.type);
}

export interface CentralOperationalEvent {
  eventId: string;
  timestamp: string;
  source: CentralOperationalEventSource;
  type: CentralOperationalEventType;
  severity: CentralOperationalSeverity;
  subjectId?: string;
  summary: string;
  payload: Record<string, unknown>;
}

export type CentralEventListener = (event: CentralOperationalEvent) => void;

/**
 * Unified internal operational event bus for SoSC's Active Central Intelligence.
 * Connects connectors, discovery, security, URAL arbitration, EAC, UMADE/UECTE,
 * the Central Intelligence Supervisor, and the live HTTP SSE stream.
 */
export class CentralIntelligenceEventBus {
  private readonly listeners = new Set<CentralEventListener>();
  private readonly recent: CentralOperationalEvent[] = [];
  private readonly maxHistory: number;
  private readonly maxCriticalHistory: number;
  private readonly storage?: StorageAdapter;
  private persistChain: Promise<void> = Promise.resolve();
  private droppedNormalEvents = 0;
  private droppedCriticalEvents = 0;

  constructor(maxHistory = 400, storage?: StorageAdapter) {
    this.maxHistory = Math.max(50, maxHistory);
    this.maxCriticalHistory = Math.max(25, Math.floor(this.maxHistory / 2));
    this.storage = storage;
  }

  private trimBoundedHistory(): void {
    // Enforce hard cap on critical events so memory remains strictly bounded even under critical floods
    let criticalCount = 0;
    for (const evt of this.recent) {
      if (isSecurityCriticalEvent(evt)) criticalCount++;
    }
    while (criticalCount > this.maxCriticalHistory) {
      let oldestCriticalIdx = -1;
      for (let i = this.recent.length - 1; i >= 0; i--) {
        if (isSecurityCriticalEvent(this.recent[i]!)) {
          oldestCriticalIdx = i;
          break;
        }
      }
      if (oldestCriticalIdx < 0) break;
      this.recent.splice(oldestCriticalIdx, 1);
      criticalCount--;
      this.droppedCriticalEvents++;
    }

    // Enforce total maxHistory by evicting oldest NON-critical events first
    while (this.recent.length > this.maxHistory) {
      let oldestNormalIdx = -1;
      for (let i = this.recent.length - 1; i >= 0; i--) {
        if (!isSecurityCriticalEvent(this.recent[i]!)) {
          oldestNormalIdx = i;
          break;
        }
      }
      if (oldestNormalIdx >= 0) {
        this.recent.splice(oldestNormalIdx, 1);
        this.droppedNormalEvents++;
      } else {
        this.recent.pop();
        this.droppedCriticalEvents++;
      }
    }
  }

  private buildPersistedSnapshot(): CentralOperationalEvent[] {
    if (this.recent.length <= MAX_PERSISTED_EVENTS) {
      return [...this.recent];
    }
    const keptIndices = new Set<number>();
    let criticalKept = 0;
    for (let i = 0; i < this.recent.length && criticalKept < MAX_PERSISTED_CRITICAL_EVENTS; i++) {
      if (isSecurityCriticalEvent(this.recent[i]!)) {
        keptIndices.add(i);
        criticalKept++;
      }
    }
    for (let i = 0; i < this.recent.length && keptIndices.size < MAX_PERSISTED_EVENTS; i++) {
      keptIndices.add(i);
    }
    return this.recent.filter((_evt, idx) => keptIndices.has(idx));
  }

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const saved = await this.storage.get<CentralOperationalEvent[]>(
      EVENT_BUS_NS,
      EVENT_BUS_RECENT_KEY
    );
    if (Array.isArray(saved) && saved.length > 0) {
      this.recent.length = 0;
      this.recent.push(...saved);
      this.trimBoundedHistory();
    }
  }

  async flush(): Promise<void> {
    if (this.storage) {
      const snapshot = this.buildPersistedSnapshot();
      this.persistChain = this.persistChain
        .then(() => this.storage!.set(EVENT_BUS_NS, EVENT_BUS_RECENT_KEY, snapshot))
        .catch(() => undefined);
    }
    await this.persistChain;
  }

  publish(input: {
    source: CentralOperationalEventSource;
    type: CentralOperationalEventType;
    severity?: CentralOperationalSeverity;
    subjectId?: string;
    summary: string;
    payload?: Record<string, unknown>;
  }): CentralOperationalEvent {
    const event: CentralOperationalEvent = {
      eventId: `evt_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
      source: input.source,
      type: input.type,
      severity: input.severity ?? 'info',
      subjectId: input.subjectId,
      summary: input.summary,
      payload: input.payload ?? {},
    };

    this.recent.unshift(event);
    this.trimBoundedHistory();

    if (this.storage) {
      const snapshot = this.buildPersistedSnapshot();
      this.persistChain = this.persistChain
        .then(() => this.storage!.set(EVENT_BUS_NS, EVENT_BUS_RECENT_KEY, snapshot))
        .catch(() => undefined);
    }

    for (const listener of Array.from(this.listeners)) {
      try {
        listener(event);
      } catch {
        // Isolate subscriber failures so one listener never blocks others
      }
    }

    return event;
  }

  subscribe(listener: CentralEventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  listRecent(
    limit = 50,
    filter?: { source?: CentralOperationalEventSource; type?: CentralOperationalEventType }
  ): CentralOperationalEvent[] {
    let items = this.recent;
    if (filter?.source) items = items.filter((e) => e.source === filter.source);
    if (filter?.type) items = items.filter((e) => e.type === filter.type);
    return items.slice(0, Math.max(1, limit));
  }

  getStats() {
    let criticalBuffered = 0;
    for (const e of this.recent) {
      if (isSecurityCriticalEvent(e)) criticalBuffered++;
    }
    return {
      totalBuffered: this.recent.length,
      criticalBuffered,
      droppedNormalEvents: this.droppedNormalEvents,
      droppedCriticalEvents: this.droppedCriticalEvents,
      subscriberCount: this.listeners.size,
      lastEventAt: this.recent[0]?.timestamp ?? null,
    };
  }
}
