import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';

const EVENT_BUS_NS = 'sosc_event_bus';
const EVENT_BUS_RECENT_KEY = 'recent_events';
const MAX_PERSISTED_EVENTS = 50;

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
  private readonly storage?: StorageAdapter;
  private persistChain: Promise<void> = Promise.resolve();

  constructor(maxHistory = 400, storage?: StorageAdapter) {
    this.maxHistory = Math.max(50, maxHistory);
    this.storage = storage;
  }

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const saved = await this.storage.get<CentralOperationalEvent[]>(
      EVENT_BUS_NS,
      EVENT_BUS_RECENT_KEY
    );
    if (Array.isArray(saved) && saved.length > 0) {
      this.recent.length = 0;
      this.recent.push(...saved.slice(0, this.maxHistory));
    }
  }

  async flush(): Promise<void> {
    if (this.storage) {
      const snapshot = this.recent.slice(0, MAX_PERSISTED_EVENTS);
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
    if (this.recent.length > this.maxHistory) {
      this.recent.length = this.maxHistory;
    }

    if (this.storage) {
      const snapshot = this.recent.slice(0, MAX_PERSISTED_EVENTS);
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
    return {
      totalBuffered: this.recent.length,
      subscriberCount: this.listeners.size,
      lastEventAt: this.recent[0]?.timestamp ?? null,
    };
  }
}
