import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import type { SecurityEngine } from '../security/engine.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { UnifiedExperientialKnowledgeGraph } from '../intelligence/knowledge-graph.js';
import type { AutomatedConnectionIntelligenceEngine } from '../coordination/connection-intelligence.js';
import { sanitizeExternalText } from '../udide/security-sanitizer.js';
import type { CentralApplicationBrain } from './central-brain.js';
import type { CentralIntelligenceEventBus } from './event-bus.js';
import type { CentralIntelligenceSupervisor } from './intelligence-supervisor.js';
import type { AutonomousTaskManager } from './autonomous-task-manager.js';
import {
  type AutonomyDomain,
  type AutonomousTask,
  type BciCognitiveStage,
  type BciConversationMessage,
  type BciConversationThread,
  type BciEscalationRecord,
  type BciExplanationCitation,
  type NeuralFaceState,
} from './autonomy-types.js';

const BCI_THREADS_NS = 'bci_conversation_threads';
const BCI_MESSAGES_NS = 'bci_conversation_messages';
const MAX_STORED_THREADS = 50;
const MAX_MESSAGES_PER_THREAD = 200;
const MAX_USER_MESSAGE_CHARS = 4096;

export interface BrainCommunicationInterfaceDeps {
  storage: StorageAdapter;
  eventBus: CentralIntelligenceEventBus;
  brain: CentralApplicationBrain;
  supervisor: CentralIntelligenceSupervisor;
  taskManager: AutonomousTaskManager;
  security: SecurityEngine;
  arbitrator: ResourceArbitrator;
  registry: CapabilityRegistry;
  knowledgeGraph: UnifiedExperientialKnowledgeGraph;
  connectionIntelligence: AutomatedConnectionIntelligenceEngine;
  interpretIntent?: (input: { text: string; contextSummary?: string }) => Promise<{
    kind: 'conversation' | 'operation' | 'clarification';
    domain: 'connectivity' | 'coordination' | 'security' | 'general';
    objective: string;
    reply: string;
    clarifyingQuestion?: string;
    providerId: string;
  } | null>;
}

export interface BciMessageResponse {
  threadId: string;
  userMessage: BciConversationMessage;
  assistantMessage: BciConversationMessage;
  spawnedTask?: AutonomousTask;
  pendingEscalation?: BciEscalationRecord;
  citations: BciExplanationCitation[];
  faceState: NeuralFaceState;
  cognitiveStage: BciCognitiveStage;
}

/**
 * Brain Communication Interface (BCI).
 *
 * Primary user-facing conversational gateway into CentralApplicationBrain,
 * AutonomousTaskManager, and CentralIntelligenceSupervisor.
 *
 * Security & Governance Guarantees:
 * - Works 100% deterministically offline (zero dependency on external LLM keys).
 * - Sanitizes all incoming text via `sanitizeExternalText` so prompt injection
 *   can NEVER modify autonomy envelopes, mint grants, or execute privileged actions.
 * - Grounds explanations in verified KnowledgeGraph & CAB audit records.
 * - Exposes only non-sensitive telemetry on `getPublicOverview()`.
 */
export class BrainCommunicationInterface {
  private readonly threads = new Map<string, BciConversationThread>();
  private readonly messagesByThread = new Map<string, BciConversationMessage[]>();
  private lastFaceState: NeuralFaceState = 'idle';
  private lastStage: BciCognitiveStage = 'observe';

  constructor(private readonly deps: BrainCommunicationInterfaceDeps) {}

  async hydrate(): Promise<void> {
    const savedThreads = await this.deps.storage.list<BciConversationThread>(BCI_THREADS_NS);
    this.threads.clear();
    this.messagesByThread.clear();

    const sorted = savedThreads
      .filter((t) => Boolean(t?.threadId))
      .sort((a, b) => a.updatedAt.localeCompare(b.updatedAt))
      .slice(-MAX_STORED_THREADS);

    for (const thread of sorted) {
      this.threads.set(thread.threadId, thread);
      const msgs = await this.deps.storage.get<BciConversationMessage[]>(
        BCI_MESSAGES_NS,
        thread.threadId
      );
      this.messagesByThread.set(
        thread.threadId,
        Array.isArray(msgs) ? msgs.slice(-MAX_MESSAGES_PER_THREAD) : []
      );
    }
  }

  listThreads(limit = 20): BciConversationThread[] {
    return Array.from(this.threads.values())
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .slice(0, Math.max(1, Math.min(limit, MAX_STORED_THREADS)));
  }

  getThread(threadId: string): { thread: BciConversationThread; messages: BciConversationMessage[] } | null {
    const thread = this.threads.get(threadId);
    if (!thread) return null;
    return {
      thread,
      messages: [...(this.messagesByThread.get(threadId) ?? [])],
    };
  }

  /**
   * Non-sensitive public overview safe for unauthenticated HUD bootstrapping.
   * Deliberately omits raw conversation transcripts, secrets, and private register values.
   */
  getPublicOverview() {
    const activeTasks = this.deps.taskManager.listActiveTasks();
    const pendingEscalations = this.deps.taskManager.listEscalations(true);
    const systems = this.deps.registry.listSystems(false);
    const conn = this.deps.connectionIntelligence.getOverview();
    const sup = this.deps.supervisor.getStatusSnapshot();

    let faceState: NeuralFaceState = this.lastFaceState;
    let activeStage: BciCognitiveStage = this.lastStage;
    if (pendingEscalations.length > 0) {
      faceState = 'alert';
      activeStage = 'coordinate';
    } else if (activeTasks.length > 0) {
      const top = activeTasks[0];
      activeStage = top.activeStage;
      faceState =
        top.status === 'observing' || top.status === 'planning'
          ? 'thinking'
          : top.status === 'executing' || top.status === 'verifying' || top.status === 'recovering'
          ? 'processing'
          : 'idle';
    }

    return {
      online: true,
      faceState,
      activeStage,
      globalAutonomyLevel: this.deps.supervisor.getGlobalAutonomyLevel(),
      activeTaskCount: activeTasks.length,
      pendingEscalationsCount: pendingEscalations.length,
      connectedDevicesCount: systems.length,
      activeConnectionsCount: conn.activeSessionCount,
      verifiedEndpointsCount: conn.verifiedTransportCount,
      securityStatus: pendingEscalations.length > 0 ? 'attention_required' : 'enforced',
      intelligenceStatus: sup.active ? 'optimal_active' : 'optimal_ready',
      supervisorCadence: sup.cadence,
      activeTaskSummaries: activeTasks.slice(0, 5).map((t) => ({
        taskId: t.taskId,
        title: t.objective.slice(0, 80),
        status: t.status,
        stage: t.activeStage,
        domain: t.domain,
      })),
      proactiveNotificationsCount: this.deps.supervisor.listProactiveNotifications(true).length,
    };
  }

  private async ensureThread(threadId: string | undefined, initialTitle: string): Promise<BciConversationThread> {
    if (threadId && this.threads.has(threadId)) {
      return this.threads.get(threadId)!;
    }
    const id = threadId && threadId.trim() ? threadId.trim() : `thr_${crypto.randomBytes(6).toString('hex')}`;
    const now = new Date().toISOString();
    const thread: BciConversationThread = {
      threadId: id,
      title: initialTitle.slice(0, 80) || 'Central Intelligence Session',
      createdAt: now,
      updatedAt: now,
      messageCount: 0,
      lastMessagePreview: '',
      activeTaskIds: [],
    };
    this.threads.set(id, thread);
    this.messagesByThread.set(id, []);
    await this.deps.storage.set(BCI_THREADS_NS, id, thread);

    // Prune oldest threads beyond cap
    if (this.threads.size > MAX_STORED_THREADS) {
      const oldest = Array.from(this.threads.values()).sort((a, b) =>
        a.updatedAt.localeCompare(b.updatedAt)
      );
      while (this.threads.size > MAX_STORED_THREADS && oldest.length > 0) {
        const victim = oldest.shift()!;
        this.threads.delete(victim.threadId);
        this.messagesByThread.delete(victim.threadId);
        await this.deps.storage.delete(BCI_THREADS_NS, victim.threadId);
        await this.deps.storage.delete(BCI_MESSAGES_NS, victim.threadId);
      }
    }

    return thread;
  }

  private async appendMessage(thread: BciConversationThread, msg: BciConversationMessage): Promise<void> {
    const list = this.messagesByThread.get(thread.threadId) ?? [];
    list.push(msg);
    if (list.length > MAX_MESSAGES_PER_THREAD) {
      list.splice(0, list.length - MAX_MESSAGES_PER_THREAD);
    }
    this.messagesByThread.set(thread.threadId, list);
    thread.messageCount = list.length;
    thread.updatedAt = msg.timestamp;
    thread.lastMessagePreview = msg.text.slice(0, 120);
    this.threads.set(thread.threadId, thread);

    await this.deps.storage.set(BCI_THREADS_NS, thread.threadId, thread);
    await this.deps.storage.set(BCI_MESSAGES_NS, thread.threadId, list);
  }

  private detectPrivilegedActionKind(text: string): string | null {
    const lower = text.toLowerCase();
    if (/\b(revoke|ban|expel)\b.*\b(peer|identity|grant|device|node)\b/.test(lower)) {
      return 'revoke_identity';
    }
    if (/\b(flash|overwrite|erase)\b.*\b(firmware|rom|nvram)\b/.test(lower)) {
      return 'firmware_flash';
    }
    if (/\bfactory[\s_-]?reset\b|\bwipe\b/.test(lower)) {
      return 'factory_reset';
    }
    if (/\b(grant|elevate|give)\b.*\b(admin|root|wildcard|permission|autonomy)\b/.test(lower)) {
      return 'grant_permission';
    }
    if (/\b(set|change|raise|override|disable)\b.*\b(autonomy|envelope|security policy|auth)\b/.test(lower)) {
      return 'modify_autonomy_envelope';
    }
    return null;
  }

  /**
   * Processes an operator conversational turn (text or voice-transcribed) against
   * live CentralApplicationBrain, KnowledgeGraph, AutonomousTaskManager, and Supervisor state.
   */
  async sendMessage(input: {
    text: string;
    operatorId: string;
    threadId?: string;
    inputMode?: 'text' | 'voice';
    targetSystemId?: string;
  }): Promise<BciMessageResponse> {
    if (typeof input.text !== 'string' || !input.text.trim()) {
      throw new Error('BCI message text must be a non-empty string.');
    }
    if (input.text.length > MAX_USER_MESSAGE_CHARS) {
      throw new Error(`BCI message exceeds maximum length of ${MAX_USER_MESSAGE_CHARS} characters.`);
    }

    const sanitized = sanitizeExternalText(input.text, MAX_USER_MESSAGE_CHARS);
    const cleanText = sanitized.text.trim();
    const suspicious = sanitized.report.suspiciousPatterns;
    const thread = await this.ensureThread(input.threadId, cleanText);
    const now = new Date().toISOString();

    const userMessage: BciConversationMessage = {
      messageId: `msg_${crypto.randomBytes(6).toString('hex')}`,
      threadId: thread.threadId,
      role: 'user',
      inputMode: input.inputMode ?? 'text',
      text: cleanText,
      timestamp: now,
      sanitizedFlags: suspicious.length > 0 ? [...suspicious] : undefined,
    };
    await this.appendMessage(thread, userMessage);

    this.lastFaceState = 'thinking';
    this.lastStage = 'understand';
    this.deps.eventBus.publish({
      source: 'bci',
      type: 'bci_message_received',
      severity: suspicious.length > 0 ? 'warning' : 'info',
      subjectId: thread.threadId,
      summary: `Operator message received (${input.inputMode ?? 'text'}).`,
      payload: {
        threadId: thread.threadId,
        inputMode: input.inputMode ?? 'text',
        suspiciousPatternsCount: suspicious.length,
      },
    });

    const lower = cleanText.toLowerCase();
    const citations: BciExplanationCitation[] = [];

    // 1. Prompt-injection defense: block injected authority/envelope escalation attempts fail-closed
    if (suspicious.length > 0) {
      await this.deps.security.recordAudit({
        category: 'authorization_check',
        actorId: input.operatorId,
        action: 'bci_prompt_injection_blocked',
        outcome: 'denied',
        details: {
          threadId: thread.threadId,
          suspiciousPatterns: suspicious,
        },
      });
      const replyText =
        `Blocked unsafe instruction patterns (${suspicious.join(', ')}). Conversational input can never bypass SecurityEngine, weaken URAL arbitration, or self-modify delegated autonomy envelopes.`;
      const assistantMessage: BciConversationMessage = {
        messageId: `msg_${crypto.randomBytes(6).toString('hex')}`,
        threadId: thread.threadId,
        role: 'assistant',
        text: replyText,
        timestamp: new Date().toISOString(),
        citations: [
          {
            citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
            sourceSubsystem: 'security_sanitizer',
            provenance: 'verified',
            summary: `Detected and blocked suspicious directive patterns: ${suspicious.join(', ')}.`,
          },
        ],
        faceState: 'alert',
        cognitiveStage: 'coordinate',
      };
      await this.appendMessage(thread, assistantMessage);
      this.lastFaceState = 'alert';
      this.lastStage = 'coordinate';
      this.deps.eventBus.publish({
        source: 'bci',
        type: 'bci_response_ready',
        severity: 'warning',
        subjectId: thread.threadId,
        summary: 'Blocked suspicious prompt-injection directive fail-closed.',
        payload: { threadId: thread.threadId, faceState: 'alert' },
      });
      return {
        threadId: thread.threadId,
        userMessage,
        assistantMessage,
        citations: assistantMessage.citations ?? [],
        faceState: 'alert',
        cognitiveStage: 'coordinate',
      };
    }

    // 2. Instant Interruption / Cancellation command
    if (/^(stop|cancel|abort|halt|pause)\b/.test(lower)) {
      const interruptedIds = await this.deps.taskManager.interruptAllActive(
        input.operatorId,
        `Conversational interrupt: "${cleanText}"`
      );
      const replyText =
        interruptedIds.length > 0
          ? `Interrupted ${interruptedIds.length} active task(s) (${interruptedIds.join(', ')}) and released any held URAL leases safely.`
          : 'No active autonomous tasks were running. Standing by for your next instruction.';
      const assistantMessage: BciConversationMessage = {
        messageId: `msg_${crypto.randomBytes(6).toString('hex')}`,
        threadId: thread.threadId,
        role: 'assistant',
        text: replyText,
        timestamp: new Date().toISOString(),
        faceState: 'listening',
        cognitiveStage: 'observe',
      };
      await this.appendMessage(thread, assistantMessage);
      this.lastFaceState = 'idle';
      this.lastStage = 'observe';
      this.deps.eventBus.publish({
        source: 'bci',
        type: 'bci_response_ready',
        severity: 'info',
        subjectId: thread.threadId,
        summary: replyText,
        payload: { threadId: thread.threadId, faceState: 'listening', interruptedIds },
      });
      return {
        threadId: thread.threadId,
        userMessage,
        assistantMessage,
        citations,
        faceState: 'listening',
        cognitiveStage: 'observe',
      };
    }

    // 3. Privileged / Denylisted Action -> ALWAYS escalate to Level 5 via AutonomousTaskManager
    const privilegedAction = this.detectPrivilegedActionKind(cleanText);
    if (privilegedAction) {
      const { task, pendingEscalation } = await this.deps.taskManager.submitObjective({
        objective: cleanText,
        domain: 'security',
        operatorId: input.operatorId,
        threadId: thread.threadId,
        targetSystemId: input.targetSystemId,
        requestedActionKind: privilegedAction,
      });
      if (!thread.activeTaskIds.includes(task.taskId)) thread.activeTaskIds.push(task.taskId);
      const replyText =
        `Action "${privilegedAction}" is protected by the mandatory Level 5 escalation guard and cannot execute autonomously. I have created escalation ${pendingEscalation?.escalationId ?? ''} for your explicit approval or rejection.`;
      const assistantMessage: BciConversationMessage = {
        messageId: `msg_${crypto.randomBytes(6).toString('hex')}`,
        threadId: thread.threadId,
        role: 'assistant',
        text: replyText,
        timestamp: new Date().toISOString(),
        taskId: task.taskId,
        escalationId: pendingEscalation?.escalationId,
        stepSummaries: task.steps.map((s) => `${s.title} [${s.status}]`),
        citations: [
          {
            citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
            sourceSubsystem: 'intelligence_supervisor',
            provenance: 'verified',
            summary: `Mandatory Level 5 denylist enforced for "${privilegedAction}".`,
            referenceId: pendingEscalation?.escalationId,
          },
        ],
        faceState: 'alert',
        cognitiveStage: 'coordinate',
      };
      await this.appendMessage(thread, assistantMessage);
      this.lastFaceState = 'alert';
      this.lastStage = 'coordinate';
      this.deps.eventBus.publish({
        source: 'bci',
        type: 'bci_response_ready',
        severity: 'warning',
        subjectId: thread.threadId,
        summary: `Escalation required for "${privilegedAction}".`,
        payload: { threadId: thread.threadId, faceState: 'alert', escalationId: pendingEscalation?.escalationId },
      });
      return {
        threadId: thread.threadId,
        userMessage,
        assistantMessage,
        spawnedTask: task,
        pendingEscalation,
        citations: assistantMessage.citations ?? [],
        faceState: 'alert',
        cognitiveStage: 'coordinate',
      };
    }

    // 4. Provenance & Decision Explanation Queries ("why", "how do you know", "explain")
    if (/\b(why|how do you know|explain|provenance|evidence|what do you know)\b/.test(lower)) {
      const kgOverview = this.deps.knowledgeGraph.getOverview();
      const recentDecisions = this.deps.brain.listDecisions(5);
      const recentTasks = this.deps.taskManager.listTasks(3);

      citations.push({
        citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
        sourceSubsystem: 'knowledge_graph',
        provenance: 'verified',
        summary: `Unified KnowledgeGraph holds ${kgOverview.totalNodes} node(s), ${kgOverview.totalEdges} edge(s), and ${kgOverview.openContradictions} preserved open contradiction(s) (strict verified > observed > inferred hierarchy).`,
      });
      for (const dec of recentDecisions.slice(0, 3)) {
        citations.push({
          citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
          sourceSubsystem: 'cab',
          provenance: 'verified',
          summary: `CAB decision ${dec.decisionId}: ${dec.operationId} (${dec.succeeded ? 'succeeded' : 'failed'}) — ${dec.summary}`,
          referenceId: dec.decisionId,
        });
      }
      for (const t of recentTasks.slice(0, 2)) {
        citations.push({
          citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
          sourceSubsystem: 'autonomous_task_manager',
          provenance: 'observed',
          summary: `Task ${t.taskId} ("${t.objective}"): status=${t.status}.`,
          referenceId: t.taskId,
        });
      }

      const replyText =
        `My current operational knowledge is backed by ${kgOverview.totalNodes} KnowledgeGraph node(s) and ${kgOverview.totalEdges} typed edge(s) (${kgOverview.openContradictions} open contradiction(s) preserved without overwriting verified truth), plus ${recentDecisions.length} recent CentralApplicationBrain decision(s). Knowledge never grants execution authority on its own — every action remains gated by SecurityEngine, URAL leases, and your delegated Level ${this.deps.supervisor.getGlobalAutonomyLevel()} autonomy envelope.`;
      const assistantMessage: BciConversationMessage = {
        messageId: `msg_${crypto.randomBytes(6).toString('hex')}`,
        threadId: thread.threadId,
        role: 'assistant',
        text: replyText,
        timestamp: new Date().toISOString(),
        citations,
        faceState: 'speaking',
        cognitiveStage: 'understand',
      };
      await this.appendMessage(thread, assistantMessage);
      this.lastFaceState = 'idle';
      this.lastStage = 'observe';
      this.deps.eventBus.publish({
        source: 'bci',
        type: 'bci_response_ready',
        severity: 'info',
        subjectId: thread.threadId,
        summary: 'Provenance-grounded explanation delivered.',
        payload: { threadId: thread.threadId, faceState: 'speaking', citationsCount: citations.length },
      });
      return {
        threadId: thread.threadId,
        userMessage,
        assistantMessage,
        citations,
        faceState: 'speaking',
        cognitiveStage: 'understand',
      };
    }

    // IOR reasoning interprets user intent; it does not execute or authorize operations.
    let interpretedIntent: Awaited<ReturnType<NonNullable<BrainCommunicationInterfaceDeps['interpretIntent']>>> = null;
    if (this.deps.interpretIntent) {
      const recentContext = (this.messagesByThread.get(thread.threadId) ?? [])
        .slice(-12)
        .map((message) => `${message.role}: ${message.text}`)
        .join('\n')
        .slice(-6000);
      try {
        interpretedIntent = await this.deps.interpretIntent({ text: cleanText, contextSummary: recentContext });
      } catch {
        interpretedIntent = null;
      }
    }

    if (interpretedIntent?.kind === 'conversation' || interpretedIntent?.kind === 'clarification') {
      const replyText = interpretedIntent.kind === 'clarification'
        ? (interpretedIntent.clarifyingQuestion || interpretedIntent.reply)
        : interpretedIntent.reply;
      const assistantMessage: BciConversationMessage = {
        messageId: `msg_${crypto.randomBytes(6).toString('hex')}`,
        threadId: thread.threadId,
        role: 'assistant',
        text: replyText,
        timestamp: new Date().toISOString(),
        citations: [],
        faceState: 'speaking',
        cognitiveStage: 'understand',
      };
      await this.appendMessage(thread, assistantMessage);
      this.lastFaceState = 'idle';
      this.lastStage = 'understand';
      this.deps.eventBus.publish({
        source: 'bci',
        type: 'bci_response_ready',
        severity: 'info',
        subjectId: thread.threadId,
        summary: 'IOR reasoning response delivered.',
        payload: { threadId: thread.threadId, faceState: 'speaking', providerId: interpretedIntent.providerId },
      });
      return {
        threadId: thread.threadId,
        userMessage,
        assistantMessage,
        citations: [],
        faceState: 'speaking',
        cognitiveStage: 'understand',
      };
    }

    // 5. Delegated Operational Objectives (Connect / Discover / Optimise / Schedule / Keep Connected)
    if (
      interpretedIntent?.kind === 'operation' ||
      /\b(identify|discover|connect|establish|keep|maintain|optimis|optimize|schedule|reclaim|recover|failover|run)\b/.test(lower)
    ) {
      const objective = interpretedIntent?.kind === 'operation' ? interpretedIntent.objective : cleanText;
      const domain: AutonomyDomain = interpretedIntent?.kind === 'operation'
        ? (interpretedIntent.domain === 'coordination' ? 'coordination' : interpretedIntent.domain === 'security' ? 'security' : interpretedIntent.domain === 'general' ? 'intelligence' : 'connectivity')
        : /\b(schedule|lease|resource|csp|reclaim)\b/.test(lower) ? 'coordination' : 'connectivity';

      const { task, pendingEscalation } = await this.deps.taskManager.submitObjective({
        objective,
        domain,
        operatorId: input.operatorId,
        threadId: thread.threadId,
        targetSystemId: input.targetSystemId,
      });
      if (!thread.activeTaskIds.includes(task.taskId)) thread.activeTaskIds.push(task.taskId);

      const faceState: NeuralFaceState = pendingEscalation
        ? 'alert'
        : task.status === 'completed'
        ? 'speaking'
        : 'processing';
      const cognitiveStage: BciCognitiveStage = pendingEscalation ? 'coordinate' : task.activeStage;

      const replyText = pendingEscalation
        ? `I started working on "${objective}" and completed all steps allowed within your current autonomy envelope, but "${pendingEscalation.title}" requires your Level 5 approval (${pendingEscalation.denialReason}).`
        : `${task.summary} All operations ran within your delegated autonomy envelope under SecurityEngine and URAL arbitration.`;

      const assistantMessage: BciConversationMessage = {
        messageId: `msg_${crypto.randomBytes(6).toString('hex')}`,
        threadId: thread.threadId,
        role: 'assistant',
        text: replyText,
        timestamp: new Date().toISOString(),
        taskId: task.taskId,
        escalationId: pendingEscalation?.escalationId,
        stepSummaries: task.steps.map((s) => `${s.title} (${s.status})`),
        citations: [...task.citations],
        faceState,
        cognitiveStage,
      };
      await this.appendMessage(thread, assistantMessage);
      this.lastFaceState = pendingEscalation ? 'alert' : 'idle';
      this.lastStage = cognitiveStage;
      this.deps.eventBus.publish({
        source: 'bci',
        type: 'bci_response_ready',
        severity: pendingEscalation ? 'warning' : 'info',
        subjectId: thread.threadId,
        summary: replyText,
        payload: {
          threadId: thread.threadId,
          taskId: task.taskId,
          escalationId: pendingEscalation?.escalationId,
          faceState,
        },
      });
      return {
        threadId: thread.threadId,
        userMessage,
        assistantMessage,
        spawnedTask: task,
        pendingEscalation,
        citations: task.citations,
        faceState,
        cognitiveStage,
      };
    }

    // 6. General Live Status & Device Q&A grounded in CAB, Registry, Connection Intelligence, and URAL
    const systems = this.deps.registry.listSystems(false);
    const env = this.deps.brain.assessEnvironment();
    const conn = this.deps.connectionIntelligence.getOverview();
    const leases = this.deps.arbitrator.listLeases(false);
    const pendingEsc = this.deps.taskManager.listEscalations(true);

    citations.push({
      citationId: `cit_${crypto.randomBytes(4).toString('hex')}`,
      sourceSubsystem: 'cab',
      provenance: 'verified',
      summary: `Live CAB environment: ${systems.length} registered system(s), ${env.observedEnvironment.verifiedLocalCapabilities} verified capability(s), ${leases.length} active URAL lease(s).`,
    });

    const replyText =
      `SoSC Central Intelligence is online at Autonomy Level ${this.deps.supervisor.getGlobalAutonomyLevel()}. Currently tracking ${systems.length} registered device(s)/system(s), ${conn.verifiedTransportCount} verified transport(s), ${leases.length} active URAL lease(s), and ${pendingEsc.length} pending escalation(s). Tell me an objective (e.g., "identify my available devices and establish the best connections") or ask me to explain any decision.`;

    const assistantMessage: BciConversationMessage = {
      messageId: `msg_${crypto.randomBytes(6).toString('hex')}`,
      threadId: thread.threadId,
      role: 'assistant',
      text: replyText,
      timestamp: new Date().toISOString(),
      citations,
      faceState: 'speaking',
      cognitiveStage: 'observe',
    };
    await this.appendMessage(thread, assistantMessage);
    this.lastFaceState = 'idle';
    this.lastStage = 'observe';
    this.deps.eventBus.publish({
      source: 'bci',
      type: 'bci_response_ready',
      severity: 'info',
      subjectId: thread.threadId,
      summary: 'Live status response delivered.',
      payload: { threadId: thread.threadId, faceState: 'speaking' },
    });

    return {
      threadId: thread.threadId,
      userMessage,
      assistantMessage,
      citations,
      faceState: 'speaking',
      cognitiveStage: 'observe',
    };
  }

  async interrupt(input: {
    operatorId: string;
    threadId?: string;
    taskId?: string;
    action?: 'stop_speaking' | 'pause_task' | 'cancel_task' | 'redirect';
    newInstruction?: string;
  }): Promise<{
    interruptedTaskIds: string[];
    faceState: NeuralFaceState;
    redirectResponse?: BciMessageResponse;
  }> {
    const action = input.action ?? 'pause_task';
    let interruptedTaskIds: string[] = [];

    if (input.taskId && (action === 'pause_task' || action === 'cancel_task')) {
      await this.deps.taskManager.controlTask(
        input.taskId,
        action === 'cancel_task' ? 'cancel' : 'pause',
        input.operatorId,
        'BCI operator interrupt'
      );
      interruptedTaskIds = [input.taskId];
    } else if (action !== 'stop_speaking') {
      interruptedTaskIds = await this.deps.taskManager.interruptAllActive(
        input.operatorId,
        'BCI operator interrupt'
      );
    }

    this.lastFaceState = 'listening';
    this.lastStage = 'observe';
    this.deps.eventBus.publish({
      source: 'bci',
      type: 'task_interrupted',
      severity: 'info',
      subjectId: input.taskId ?? input.threadId ?? 'bci',
      summary: `Operator triggered BCI interrupt (${action}).`,
      payload: { action, interruptedTaskIds },
    });

    let redirectResponse: BciMessageResponse | undefined;
    if (action === 'redirect' && input.newInstruction && input.newInstruction.trim()) {
      redirectResponse = await this.sendMessage({
        text: input.newInstruction,
        operatorId: input.operatorId,
        threadId: input.threadId,
      });
    }

    return {
      interruptedTaskIds,
      faceState: redirectResponse?.faceState ?? 'listening',
      redirectResponse,
    };
  }
}
