import {
  ArrowUp,
  CheckCircle2,
  Mic,
  MicOff,
  Pause,
  Play,
  ShieldAlert,
  Square,
  Volume2,
  VolumeX,
  X,
} from 'lucide-react';
import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { OperatorAuthStatus, soscApi, subscribeOperationalEvents } from '../api';
import { NeuralFaceCanvas, NeuralFaceState } from '../components/NeuralFaceCanvas';
import { useVoicePresence } from '../hooks/useVoicePresence';

export type PrimaryDestination = 'ior' | 'atlas' | 'settings';

interface IorViewProps {
  authStatus: OperatorAuthStatus | null;
  systems: any[];
  onOpenAuth: () => void;
  onNavigate: (dest: PrimaryDestination) => void;
  onRefreshPlatform: () => Promise<void>;
}

const AUTONOMY_NAMES: Record<number, string> = {
  0: 'Observe',
  1: 'Investigate',
  2: 'Plan',
  3: 'Execute',
  4: 'Delegate',
};

const SUGGESTED_PROMPTS = [
  'Check connected devices and readiness',
  'Summarize active permissions and security status',
  'Coordinate a local health check',
];

export function IorView({
  authStatus,
  systems,
  onOpenAuth,
  onNavigate,
  onRefreshPlatform,
}: IorViewProps) {
  const waveformRef = useRef<HTMLCanvasElement | null>(null);
  const transcriptEndRef = useRef<HTMLDivElement | null>(null);
  const voice = useVoicePresence();

  const [bciOverview, setBciOverview] = useState<any>(null);
  const [faceState, setFaceState] = useState<NeuralFaceState>('idle');
  const [headline, setHeadline] = useState('How can I help you today?');
  const [subtitle, setSubtitle] = useState(
    'Speak or type a goal. The SoSC Central Brain coordinates devices, paths, and permissions automatically.'
  );

  const [inputText, setInputText] = useState('');
  const [targetSystemId, setTargetSystemId] = useState<string>('');
  const [sending, setSending] = useState(false);
  const [threadId, setThreadId] = useState<string | undefined>(undefined);
  const [messages, setMessages] = useState<any[]>([]);
  const [pendingEscalations, setPendingEscalations] = useState<any[]>([]);
  const [activeTasks, setActiveTasks] = useState<any[]>([]);
  const [autonomyLevel, setAutonomyLevel] = useState<number>(4);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const loadIorState = useCallback(async () => {
    try {
      const ov = await soscApi.getBciOverview();
      setBciOverview(ov);
      if (typeof ov?.globalAutonomyLevel === 'number') {
        setAutonomyLevel(ov.globalAutonomyLevel);
      }
      if (Array.isArray(ov?.activeTaskSummaries)) {
        setActiveTasks(ov.activeTaskSummaries);
      }
      if (ov?.faceState && !voice.speaking && !voice.listening) {
        setFaceState(ov.faceState);
      }
    } catch {
      // Ignore transient poll errors
    }

    if (authStatus?.authenticated) {
      const [escRes, taskRes] = await Promise.allSettled([
        soscApi.listBciEscalations(true),
        soscApi.listBciTasks(10),
      ]);
      if (escRes.status === 'fulfilled') {
        setPendingEscalations(escRes.value.escalations ?? []);
      }
      if (taskRes.status === 'fulfilled') {
        setActiveTasks(taskRes.value.tasks ?? []);
      }
    }
  }, [authStatus?.authenticated, voice.listening, voice.speaking]);

  useEffect(() => {
    void loadIorState();
  }, [loadIorState]);

  useEffect(() => {
    const unsubscribe = subscribeOperationalEvents(({ eventType, payload }) => {
      if (eventType !== 'operational_event' || !payload) return;
      const type = String(payload.type ?? '');
      if (type === 'bci_message_received') {
        setFaceState('thinking');
      } else if (type === 'task_stage_changed') {
        setFaceState('processing');
        void loadIorState();
      } else if (type === 'escalation_required' || type === 'security_revocation') {
        setFaceState('alert');
        void loadIorState();
      } else if (type === 'task_completed' || type === 'escalation_resolved') {
        if (!voice.speaking) setFaceState('idle');
        void loadIorState();
      } else if (type === 'task_interrupted') {
        setFaceState('listening');
        void loadIorState();
      } else if (type === 'autonomy_envelope_updated' || type === 'autonomy_envelope_revoked') {
        void loadIorState();
      }
    });
    return unsubscribe;
  }, [loadIorState, voice.speaking]);

  useEffect(() => {
    if (voice.listening) {
      setFaceState('listening');
    } else if (voice.speaking) {
      setFaceState('speaking');
    } else if (pendingEscalations.length > 0) {
      setFaceState('alert');
    } else if (!sending && faceState === 'speaking') {
      setFaceState('idle');
    }
  }, [voice.listening, voice.speaking, pendingEscalations.length, sending, faceState]);

  useEffect(() => {
    transcriptEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length]);

  const sendCommand = useCallback(
    async (rawText: string, inputMode: 'text' | 'voice' = 'text') => {
      const text = rawText.trim();
      if (!text || sending) return;
      if (!authStatus?.authenticated) {
        onOpenAuth();
        return;
      }

      setErrorBanner(null);
      setSending(true);
      setFaceState('thinking');
      setHeadline('Coordinating your request');
      setSubtitle('Evaluating available devices, policies, and execution pathways.');

      try {
        const res = await soscApi.sendBciMessage({
          text,
          threadId,
          inputMode,
          targetSystemId: targetSystemId || undefined,
        });
        setThreadId(res.threadId);
        setMessages((prev) => [...prev, res.userMessage, res.assistantMessage]);

        if (res.pendingEscalation) {
          setPendingEscalations((prev) => [
            res.pendingEscalation,
            ...prev.filter((e) => e.escalationId !== res.pendingEscalation.escalationId),
          ]);
          setFaceState('alert');
          setHeadline('Approval required to continue');
          setSubtitle(res.pendingEscalation.denialReason || 'Confirm below before proceeding.');
        } else {
          setHeadline(res.spawnedTask ? 'Coordinating task' : 'Ready for your next request');
          setSubtitle(
            res.spawnedTask
              ? String(res.assistantMessage.text ?? '').slice(0, 128)
              : 'Your systems and connectivity policies remain under Central Brain supervision.'
          );
          setFaceState(res.faceState || 'speaking');
        }

        voice.speak(res.assistantMessage.text, () => {
          setFaceState((curr) => (curr === 'speaking' ? 'idle' : curr));
        });

        await loadIorState();
        await onRefreshPlatform();
      } catch (err) {
        setErrorBanner((err as Error).message);
        setFaceState('alert');
      } finally {
        setSending(false);
      }
    },
    [authStatus?.authenticated, loadIorState, onOpenAuth, onRefreshPlatform, sending, targetSystemId, threadId, voice]
  );

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!inputText.trim()) return;
    const text = inputText;
    setInputText('');
    void sendCommand(text, 'text');
  };

  const handleStop = async () => {
    voice.stopSpeaking();
    voice.stopListening();
    setFaceState('listening');
    setHeadline('Paused safely');
    setSubtitle('Active speech and autonomous steps were paused.');
    if (authStatus?.authenticated) {
      try {
        await soscApi.interruptBci({ threadId, action: 'pause_task' });
        await loadIorState();
      } catch {
        // Ignore transient interrupt failure
      }
    }
  };

  const handleResolveEscalation = async (escalationId: string, decision: 'approve_once' | 'reject') => {
    if (!authStatus?.authenticated) {
      onOpenAuth();
      return;
    }
    setErrorBanner(null);
    try {
      const res = await soscApi.resolveBciEscalation(escalationId, decision);
      setPendingEscalations((prev) => prev.filter((e) => e.escalationId !== escalationId));
      const summary =
        decision === 'approve_once'
          ? `Approved once. ${res.task?.summary ?? 'Action completed cleanly.'}`
          : 'Request rejected. No action was taken.';
      setMessages((prev) => [
        ...prev,
        {
          messageId: `local_${Date.now()}`,
          role: 'assistant',
          text: summary,
          timestamp: new Date().toISOString(),
        },
      ]);
      setFaceState('idle');
      setHeadline(decision === 'approve_once' ? 'Approved action completed' : 'Request rejected');
      setSubtitle(summary);
      voice.speak(summary);
      await loadIorState();
      await onRefreshPlatform();
    } catch (err) {
      setErrorBanner((err as Error).message);
    }
  };

  const handleTaskAction = async (taskId: string, action: 'pause' | 'resume' | 'cancel') => {
    if (!authStatus?.authenticated) {
      onOpenAuth();
      return;
    }
    setErrorBanner(null);
    try {
      await soscApi.controlBciTask(taskId, action);
      await loadIorState();
    } catch (err) {
      setErrorBanner((err as Error).message);
    }
  };

  const connectedSystems = systems.filter((s) => s.connected);
  const topEscalation = pendingEscalations[0];
  const hasRunningTask = activeTasks.some((t) => t.status === 'executing' || t.status === 'planning');

  return (
    <div className="relative flex-1 flex flex-col min-h-[calc(100vh-4rem)] overflow-hidden">
      {/* Ambient Central AI Presence Canvas */}
      <div className="pointer-events-none absolute inset-0 opacity-90">
        <NeuralFaceCanvas
          faceState={faceState}
          speechEnergy={voice.speechEnergy}
          waveformCanvasRef={waveformRef}
        />
        <div
          className="absolute inset-0 bg-gradient-to-b from-[#070b14]/55 via-transparent to-[#070b14]/95"
          aria-hidden="true"
        />
      </div>

      {/* Main Centered IOR Layout */}
      <div className="relative z-10 flex-1 w-full max-w-[1360px] mx-auto px-5 sm:px-8 py-6 sm:py-8 grid grid-cols-1 lg:grid-cols-12 gap-8 items-end">
        {/* Primary Presence & Conversation Column */}
        <section className="lg:col-span-8 flex flex-col justify-between min-h-[calc(100vh-8.5rem)]">
          {/* Quiet contextual summary line (zero pill badges) */}
          <div className="flex flex-wrap items-center justify-between gap-4 text-xs text-slate-400">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-200 font-medium">Intelligence Operating Room</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">
                {bciOverview?.connectedDevicesCount ?? connectedSystems.length}{' '}
                {(bciOverview?.connectedDevicesCount ?? connectedSystems.length) === 1 ? 'device ready' : 'devices ready'}
              </span>
              <span aria-hidden="true">·</span>
              <span>
                Autonomy Level {autonomyLevel} ({AUTONOMY_NAMES[autonomyLevel] ?? 'Delegate'})
              </span>
            </div>
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={() => onNavigate('atlas')}
                className="text-slate-300 hover:text-sky-300 transition-colors cursor-pointer whitespace-nowrap"
              >
                Connectivity policies
              </button>
              <button
                type="button"
                onClick={() => onNavigate('settings')}
                className="text-slate-300 hover:text-sky-300 transition-colors cursor-pointer whitespace-nowrap"
              >
                Operational settings
              </button>
            </div>
          </div>

          {/* Unobstructed focal viewport above conversation dock */}
          <div className="flex-1 min-h-[220px] sm:min-h-[280px] flex flex-col justify-end pb-5">
            {messages.length > 0 ? (
              <div className="w-full max-w-2xl mx-auto sosc-panel backdrop-blur-md p-4 sm:p-5 max-h-[300px] overflow-y-auto space-y-4">
                {messages.map((m) => (
                  <div
                    key={m.messageId}
                    className={m.role === 'user' ? 'pl-8 text-right' : 'pr-6 text-left'}
                  >
                    <div className="text-[11px] font-medium text-slate-400 mb-1">
                      {m.role === 'user' ? 'You' : 'SoSC'}
                    </div>
                    <div
                      className={`inline-block rounded-xl px-4 py-2.5 text-sm leading-relaxed ${
                        m.role === 'user'
                          ? 'bg-sky-500/15 text-slate-100 border border-sky-400/25'
                          : 'bg-slate-900/80 text-slate-100 border border-slate-700/60'
                      }`}
                    >
                      <p className="whitespace-pre-wrap">{m.text}</p>
                      {Array.isArray(m.stepSummaries) && m.stepSummaries.length > 0 ? (
                        <ul className="mt-2.5 pt-2 border-t border-slate-700/60 space-y-1 text-xs text-slate-300 text-left">
                          {m.stepSummaries.map((step: string, idx: number) => (
                            <li key={idx} className="flex items-start gap-2">
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                              <span>{step}</span>
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  </div>
                ))}
                <div ref={transcriptEndRef} />
              </div>
            ) : null}
          </div>

          {/* Bottom Command & Presence Anchor */}
          <div className="w-full max-w-2xl mx-auto space-y-4">
            {errorBanner ? (
              <div className="px-4 py-3 rounded-xl bg-rose-950/80 border border-rose-500/40 text-xs text-rose-100 flex items-center justify-between gap-3">
                <span>{errorBanner}</span>
                <button
                  type="button"
                  onClick={() => setErrorBanner(null)}
                  className="text-rose-200 hover:text-white p-1 cursor-pointer"
                  aria-label="Dismiss error"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            ) : null}

            {topEscalation ? (
              <div className="sosc-panel-solid border-amber-500/45 p-4 space-y-3">
                <div className="flex items-center gap-2 text-amber-300 text-sm font-semibold">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <span>Approval Required — {topEscalation.title}</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">{topEscalation.denialReason}</p>
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    onClick={() => void handleResolveEscalation(topEscalation.escalationId, 'approve_once')}
                    className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
                  >
                    Approve Once
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleResolveEscalation(topEscalation.escalationId, 'reject')}
                    className="px-4 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
                  >
                    Reject
                  </button>
                </div>
              </div>
            ) : null}

            <div className="text-center space-y-1.5">
              <h1 className="text-2xl sm:text-3xl font-semibold text-slate-50">{headline}</h1>
              <p className="text-sm text-slate-300 max-w-xl mx-auto">{subtitle}</p>
            </div>

            {/* Natural-language & voice input bar with minimal connectivity selector */}
            <form
              onSubmit={handleSubmit}
              className="sosc-panel-solid border-slate-700/70 focus-within:border-sky-400/80 transition-colors p-2.5 space-y-2"
            >
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    if (voice.listening) voice.stopListening();
                    else voice.startListening((spoken) => void sendCommand(spoken, 'voice'));
                  }}
                  className={`w-10 h-10 rounded-lg flex items-center justify-center transition-colors shrink-0 cursor-pointer ${
                    voice.listening
                      ? 'bg-sky-400 text-slate-950'
                      : 'bg-slate-900 text-slate-300 hover:text-slate-100 hover:bg-slate-800 border border-slate-700/70'
                  }`}
                  title={voice.sttSupported ? 'Speak to SoSC' : 'Voice input unavailable in this browser'}
                  aria-label={voice.listening ? 'Stop voice input' : 'Start voice input'}
                >
                  {voice.listening ? <MicOff className="w-4 h-4" /> : <Mic className="w-4 h-4" />}
                </button>

                <input
                  type="text"
                  value={voice.listening && voice.interimTranscript ? voice.interimTranscript : inputText}
                  onChange={(e) => setInputText(e.target.value)}
                  onFocus={() => {
                    if (faceState === 'idle') setFaceState('listening');
                  }}
                  onBlur={() => {
                    if (faceState === 'listening' && !voice.listening) setFaceState('idle');
                  }}
                  placeholder="Ask SoSC to coordinate a task, check status, or connect devices..."
                  className="flex-1 bg-transparent text-sm sm:text-[15px] text-slate-100 placeholder-slate-400 focus:outline-none px-2 min-w-0"
                />

                {voice.speaking || sending || hasRunningTask ? (
                  <button
                    type="button"
                    onClick={() => void handleStop()}
                    className="px-3 py-2 rounded-lg bg-rose-500/20 border border-rose-400/40 text-rose-200 hover:bg-rose-500/30 text-xs font-medium flex items-center gap-1.5 shrink-0 cursor-pointer whitespace-nowrap"
                  >
                    <Square className="w-3 h-3" />
                    Stop
                  </button>
                ) : null}

                <button
                  type="submit"
                  disabled={sending || !inputText.trim()}
                  className="w-10 h-10 rounded-lg bg-sky-400 hover:bg-sky-300 disabled:opacity-40 text-slate-950 flex items-center justify-center transition-colors shrink-0 cursor-pointer"
                  aria-label="Send command"
                >
                  <ArrowUp className="w-4 h-4" />
                </button>
              </div>

              {/* Minimal Connectivity Selector & Voice Response Toggle */}
              <div className="flex flex-wrap items-center justify-between gap-3 px-1.5 pt-1 border-t border-slate-800/80 text-xs text-slate-400">
                <label className="flex items-center gap-2 min-w-0">
                  <span className="shrink-0">Scope</span>
                  <select
                    value={targetSystemId}
                    onChange={(e) => setTargetSystemId(e.target.value)}
                    aria-label="Target device or automatic connectivity"
                    className="bg-transparent text-slate-200 font-medium focus:outline-none cursor-pointer truncate max-w-[240px]"
                  >
                    <option value="" className="bg-[#0e1525] text-slate-100">
                      Auto · Central Brain decides
                    </option>
                    {connectedSystems.map((sys) => (
                      <option
                        key={sys.systemId}
                        value={sys.systemId}
                        className="bg-[#0e1525] text-slate-100"
                      >
                        {sys.contract?.name || sys.systemId}
                      </option>
                    ))}
                  </select>
                </label>

                <button
                  type="button"
                  onClick={voice.toggleVoiceEnabled}
                  className="flex items-center gap-1.5 text-slate-300 hover:text-slate-100 transition-colors cursor-pointer whitespace-nowrap"
                >
                  {voice.voiceEnabled ? (
                    <>
                      <Volume2 className="w-3.5 h-3.5 text-sky-400" />
                      <span>Voice replies on</span>
                    </>
                  ) : (
                    <>
                      <VolumeX className="w-3.5 h-3.5 text-slate-500" />
                      <span>Voice replies muted</span>
                    </>
                  )}
                </button>
              </div>
            </form>

            {/* Quick Natural-Language Starters (only when conversation is empty) */}
            {messages.length === 0 ? (
              <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                {SUGGESTED_PROMPTS.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    onClick={() => void sendCommand(prompt, 'text')}
                    className="px-3.5 py-2 rounded-lg bg-[#0e1525]/85 border border-slate-800 hover:border-slate-600 text-xs text-slate-300 hover:text-slate-100 transition-colors cursor-pointer whitespace-nowrap"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            ) : null}
          </div>
        </section>

        {/* Quiet Task & Coordination Progress Column */}
        <aside className="lg:col-span-4 space-y-5">
          <div className="sosc-panel backdrop-blur-md p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
              <h2 className="text-sm font-semibold text-slate-100">Tasks &amp; Progress</h2>
              <span className="text-xs text-slate-400 tabular-nums">
                {activeTasks.length} {activeTasks.length === 1 ? 'task' : 'tasks'}
              </span>
            </div>

            {activeTasks.length === 0 ? (
              <div className="py-4 space-y-1.5">
                <p className="text-sm text-slate-300">Standing by</p>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Autonomous goals, progress updates, and approval checkpoints appear here when you issue a command.
                </p>
              </div>
            ) : (
              <div className="divide-y divide-slate-800/80">
                {activeTasks.slice(0, 5).map((task) => {
                  const id = String(task.taskId ?? '');
                  const status = String(task.status ?? 'pending');
                  const statusLabel =
                    status === 'completed'
                      ? 'Complete'
                      : status === 'awaiting_approval'
                        ? 'Needs Approval'
                        : status === 'paused'
                          ? 'Paused'
                          : status === 'cancelled' || status === 'failed'
                            ? 'Stopped'
                            : 'In Progress';
                  const statusTone =
                    status === 'completed'
                      ? 'text-emerald-400'
                      : status === 'awaiting_approval'
                        ? 'text-amber-300'
                        : status === 'failed' || status === 'cancelled'
                          ? 'text-rose-300'
                          : 'text-sky-300';

                  return (
                    <div key={id} className="py-3 first:pt-0 last:pb-0 space-y-2">
                      <div className="flex items-start justify-between gap-3">
                        <p className="text-sm text-slate-100 leading-snug">
                          {task.objective || task.title || 'Coordinated task'}
                        </p>
                        <span className={`text-xs font-medium shrink-0 whitespace-nowrap ${statusTone}`}>
                          {statusLabel}
                        </span>
                      </div>
                      {task.summary ? (
                        <p className="text-xs text-slate-400 leading-relaxed">{task.summary}</p>
                      ) : null}
                      {(status === 'executing' || status === 'planning' || status === 'paused') && id ? (
                        <div className="flex items-center gap-3 pt-0.5 text-xs">
                          {status === 'paused' ? (
                            <button
                              type="button"
                              onClick={() => void handleTaskAction(id, 'resume')}
                              className="inline-flex items-center gap-1 text-sky-300 hover:text-sky-200 cursor-pointer"
                            >
                              <Play className="w-3 h-3" />
                              Resume
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => void handleTaskAction(id, 'pause')}
                              className="inline-flex items-center gap-1 text-slate-300 hover:text-slate-100 cursor-pointer"
                            >
                              <Pause className="w-3 h-3" />
                              Pause
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => void handleTaskAction(id, 'cancel')}
                            className="text-slate-400 hover:text-rose-300 cursor-pointer"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Subtle synchronized voice/presence spectrum canvas */}
          <div className="sosc-panel backdrop-blur-md p-4 flex items-center justify-between gap-4">
            <div className="space-y-0.5 min-w-0">
              <div className="text-xs font-medium text-slate-200">Voice &amp; Presence</div>
              <div className="text-xs text-slate-400">
                {voice.listening
                  ? 'Listening'
                  : voice.speaking
                    ? 'Speaking'
                    : sending
                      ? 'Reasoning'
                      : 'Ready'}
              </div>
            </div>
            <canvas
              ref={waveformRef}
              width={180}
              height={44}
              className="w-[150px] h-[38px] shrink-0"
              aria-label="Live voice waveform"
            />
          </div>
        </aside>
      </div>
    </div>
  );
}
