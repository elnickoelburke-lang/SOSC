import {
  Activity,
  ArrowRight,
  BarChart3,
  Bell,
  CheckCircle2,
  Cpu,
  Mic,
  MicOff,
  Monitor,
  MoreHorizontal,
  Power,
  Radio,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Square,
  Volume2,
  VolumeX,
  Workflow,
  X,
  Zap,
} from 'lucide-react';
import { FormEvent, ReactNode, useCallback, useEffect, useRef, useState } from 'react';
import { OperatorAuthStatus, soscApi, subscribeOperationalEvents } from '../api';
import { useVoicePresence } from '../hooks/useVoicePresence';
import { NeuralFaceCanvas, NeuralFaceState } from './NeuralFaceCanvas';

export type SecondaryBranchId =
  | 'connectivity'
  | 'operations'
  | 'security'
  | 'intelligence'
  | 'coordination'
  | 'federation'
  | 'monitoring'
  | 'configuration';

type CognitiveStage = 'observe' | 'understand' | 'plan' | 'coordinate' | 'execute';

const COGNITIVE_STAGES: Array<{ id: CognitiveStage; label: string; angleDeg: number }> = [
  { id: 'observe', label: 'Observe', angleDeg: -50 },
  { id: 'understand', label: 'Understand', angleDeg: -25 },
  { id: 'plan', label: 'Plan', angleDeg: 0 },
  { id: 'coordinate', label: 'Coordinate', angleDeg: 25 },
  { id: 'execute', label: 'Execute', angleDeg: 50 },
];

const AUTONOMY_META: Array<{ level: 0 | 1 | 2 | 3 | 4; name: string; desc: string }> = [
  { level: 0, name: 'Observe', desc: 'Read-only monitoring & provenance Q&A. Active probes & writes escalate.' },
  { level: 1, name: 'Investigate', desc: 'Autonomous passive discovery & diagnostics. State changes escalate.' },
  { level: 2, name: 'Plan', desc: 'Autonomous planning & CSP scheduling. Execution awaits Level 5 approval.' },
  { level: 3, name: 'Execute', desc: 'Independently executes pre-authorised routine operations inside envelope.' },
  { level: 4, name: 'Delegate', desc: 'Independently manages bounded multi-step goals (Observe -> Execute -> Verify -> Recover).' },
];

const BRANCH_LABELS: Array<{ id: SecondaryBranchId; label: string }> = [
  { id: 'connectivity', label: 'Connectivity' },
  { id: 'operations', label: 'Operations' },
  { id: 'security', label: 'Security' },
  { id: 'intelligence', label: 'Intelligence' },
  { id: 'coordination', label: 'Coordination' },
  { id: 'federation', label: 'Federation' },
  { id: 'monitoring', label: 'Monitoring' },
  { id: 'configuration', label: 'Configuration' },
];

interface CentralIntelligenceShellProps {
  authStatus: OperatorAuthStatus | null;
  onOpenAuth: () => void;
  onLogout: () => void;
  onSwitchMode: (mode: 'everyday' | 'advanced') => void;
  onRefreshPlatform: () => void;
  connectedDevicesCount: number;
  activeConnectionsCount: number;
  renderDomainBranch: (domain: SecondaryBranchId) => ReactNode;
}

export function CentralIntelligenceShell({
  authStatus,
  onOpenAuth,
  onLogout,
  onSwitchMode,
  onRefreshPlatform,
  connectedDevicesCount,
  activeConnectionsCount,
  renderDomainBranch,
}: CentralIntelligenceShellProps) {
  const waveformRef = useRef<HTMLCanvasElement | null>(null);
  const voice = useVoicePresence();

  const [bciOverview, setBciOverview] = useState<any>(null);
  const [faceState, setFaceState] = useState<NeuralFaceState>('idle');
  const [activeStage, setActiveStage] = useState<CognitiveStage>('observe');
  const [heroHeadline, setHeroHeadline] = useState('How can I help you today ?');
  const [heroSubtitle, setHeroSubtitle] = useState('Your devices. Your goals. My intelligence.');

  const [inputText, setInputText] = useState('');
  const [sending, setSending] = useState(false);
  const [threadId, setThreadId] = useState<string | undefined>(undefined);
  const [messages, setMessages] = useState<any[]>([]);
  const [transcriptOpen, setTranscriptOpen] = useState(false);
  const [pendingEscalations, setPendingEscalations] = useState<any[]>([]);
  const [activeTasks, setActiveTasks] = useState<any[]>([]);
  const [autonomyLevel, setAutonomyLevel] = useState<0 | 1 | 2 | 3 | 4>(4);
  const [envelopes, setEnvelopes] = useState<any[]>([]);
  const [openBranch, setOpenBranch] = useState<SecondaryBranchId | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const loadBciState = useCallback(async () => {
    try {
      const ov = await soscApi.getBciOverview();
      setBciOverview(ov);
      if (typeof ov?.globalAutonomyLevel === 'number') {
        setAutonomyLevel(ov.globalAutonomyLevel as 0 | 1 | 2 | 3 | 4);
      }
      if (Array.isArray(ov?.activeTaskSummaries)) {
        setActiveTasks(ov.activeTaskSummaries);
      }
      if (ov?.faceState && !voice.speaking && !voice.listening) {
        setFaceState(ov.faceState);
      }
      if (ov?.activeStage) setActiveStage(ov.activeStage);
    } catch {
      // Ignore transient load failures
    }

    if (authStatus?.authenticated) {
      try {
        const [escRes, taskRes, envRes] = await Promise.allSettled([
          soscApi.listBciEscalations(true),
          soscApi.listBciTasks(12),
          soscApi.getAutonomyEnvelopes(),
        ]);
        if (escRes.status === 'fulfilled') {
          setPendingEscalations(escRes.value.escalations ?? []);
        }
        if (taskRes.status === 'fulfilled') {
          setActiveTasks(taskRes.value.tasks ?? []);
        }
        if (envRes.status === 'fulfilled') {
          setEnvelopes(envRes.value.envelopes ?? []);
          if (typeof envRes.value.globalAutonomyLevel === 'number') {
            setAutonomyLevel(envRes.value.globalAutonomyLevel as 0 | 1 | 2 | 3 | 4);
          }
        }
      } catch {
        // Ignore auth-gated fetch errors
      }
    }
  }, [authStatus?.authenticated, voice.listening, voice.speaking]);

  useEffect(() => {
    void loadBciState();
  }, [loadBciState]);

  // Event-driven neural state machine wired directly to live SoSC SSE stream
  useEffect(() => {
    const unsubscribe = subscribeOperationalEvents(({ eventType, payload }) => {
      if (eventType !== 'operational_event' || !payload) return;
      const type = String(payload.type ?? '');

      if (type === 'bci_message_received') {
        setFaceState('thinking');
        setActiveStage('understand');
      } else if (type === 'task_stage_changed') {
        const stg = (payload.payload?.stage ?? 'coordinate') as CognitiveStage;
        setActiveStage(stg);
        setFaceState(stg === 'observe' || stg === 'understand' || stg === 'plan' ? 'thinking' : 'processing');
        void loadBciState();
      } else if (type === 'escalation_required' || type === 'security_revocation' || type === 'device_disconnected') {
        setFaceState('alert');
        setActiveStage('coordinate');
        void loadBciState();
      } else if (type === 'task_completed' || type === 'escalation_resolved') {
        setActiveStage('observe');
        if (!voice.speaking) setFaceState('idle');
        void loadBciState();
      } else if (type === 'task_interrupted') {
        setFaceState('listening');
        setActiveStage('observe');
        void loadBciState();
      } else if (type === 'autonomy_envelope_updated' || type === 'autonomy_envelope_revoked') {
        void loadBciState();
      }
    });
    return unsubscribe;
  }, [loadBciState, voice.speaking]);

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

  const sendMessageToBrain = useCallback(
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
      setActiveStage('understand');
      setHeroHeadline('Reasoning across SoSC...');
      setHeroSubtitle('Consulting operational intelligence, capabilities, and delegated authority.');

      try {
        const res = await soscApi.sendBciMessage({ text, threadId, inputMode });
        setThreadId(res.threadId);
        setMessages((prev) => [...prev, res.userMessage, res.assistantMessage]);
        setTranscriptOpen(true);

        if (res.pendingEscalation) {
          setPendingEscalations((prev) => [
            res.pendingEscalation,
            ...prev.filter((e) => e.escalationId !== res.pendingEscalation.escalationId),
          ]);
          setFaceState('alert');
          setActiveStage('coordinate');
          setHeroHeadline('Your approval is required.');
          setHeroSubtitle(res.pendingEscalation.denialReason);
        } else {
          setHeroHeadline(res.spawnedTask ? 'Objective coordinated.' : 'How can I help you today ?');
          setHeroSubtitle(
            res.spawnedTask
              ? res.assistantMessage.text.slice(0, 118)
              : 'Your devices. Your goals. My intelligence.'
          );
          setFaceState(res.faceState || 'speaking');
          setActiveStage(res.cognitiveStage || 'observe');
        }

        voice.speak(res.assistantMessage.text, () => {
          setFaceState((curr) => (curr === 'speaking' ? 'idle' : curr));
        });

        await loadBciState();
        onRefreshPlatform();
      } catch (err) {
        setErrorBanner((err as Error).message);
        setFaceState('alert');
      } finally {
        setSending(false);
      }
    },
    [authStatus?.authenticated, loadBciState, onOpenAuth, onRefreshPlatform, sending, threadId, voice]
  );

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (!inputText.trim()) return;
    const text = inputText;
    setInputText('');
    void sendMessageToBrain(text, 'text');
  };

  const handleInterrupt = async () => {
    voice.stopSpeaking();
    voice.stopListening();
    setFaceState('listening');
    setHeroHeadline('Standing by — go ahead.');
    setHeroSubtitle('Narration and active autonomous steps paused safely.');
    if (authStatus?.authenticated) {
      try {
        await soscApi.interruptBci({ threadId, action: 'pause_task' });
        await loadBciState();
      } catch {
        // Ignore interrupt failure
      }
    }
  };

  const handleResolveEscalation = async (
    escalationId: string,
    decision: 'approve_once' | 'reject'
  ) => {
    if (!authStatus?.authenticated) {
      onOpenAuth();
      return;
    }
    try {
      const res = await soscApi.resolveBciEscalation(escalationId, decision);
      setPendingEscalations((prev) => prev.filter((e) => e.escalationId !== escalationId));
      const summary =
        decision === 'approve_once'
          ? `Approved once. ${res.task?.summary ?? 'Step executed cleanly under resource arbitration.'}`
          : 'Escalation rejected fail-closed. No privileged action was taken.';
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
      setHeroHeadline(decision === 'approve_once' ? 'Approved action completed.' : 'Escalation rejected.');
      setHeroSubtitle(summary);
      voice.speak(summary);
      await loadBciState();
      onRefreshPlatform();
    } catch (err) {
      setErrorBanner((err as Error).message);
    }
  };

  const handleSetAutonomyLevel = async (level: 0 | 1 | 2 | 3 | 4) => {
    if (!authStatus?.authenticated) {
      onOpenAuth();
      return;
    }
    try {
      await soscApi.setGlobalAutonomyLevel(level);
      setAutonomyLevel(level);
      await loadBciState();
    } catch (err) {
      setErrorBanner((err as Error).message);
    }
  };

  const effectiveDevices = bciOverview?.connectedDevicesCount ?? connectedDevicesCount;
  const effectiveConns = bciOverview?.activeConnectionsCount ?? activeConnectionsCount;
  const currentLevelMeta = AUTONOMY_META[autonomyLevel] ?? AUTONOMY_META[4];
  const topEscalation = pendingEscalations[0];

  const securityLabel =
    pendingEscalations.length > 0 ? `${pendingEscalations.length} Pending` : 'Secure';
  const intelligenceLabel =
    faceState === 'alert'
      ? 'Attention'
      : sending || faceState === 'processing'
        ? 'Coordinating'
        : 'Optimal';

  const displayedTasks: Array<{
    id: string;
    label: string;
    statusText: string;
    kind: 'progress' | 'complete' | 'alert';
  }> =
    activeTasks.length > 0
      ? activeTasks.slice(0, 3).map((t, idx) => ({
          id: String(t.taskId ?? idx),
          label: String(t.objective ?? t.title ?? 'Coordinating task'),
          statusText:
            t.status === 'completed'
              ? 'Complete'
              : t.status === 'awaiting_approval'
                ? 'Approval'
                : 'In Progress',
          kind:
            t.status === 'completed'
              ? 'complete'
              : t.status === 'awaiting_approval'
                ? 'alert'
                : 'progress',
        }))
      : [
          {
            id: 'sup-connectivity',
            label: 'Monitoring connectivity...',
            statusText: 'In Progress',
            kind: 'progress',
          },
          {
            id: 'sup-resources',
            label: 'Optimising resources...',
            statusText: bciOverview?.intelligenceStatus === 'optimal_active' ? 'In Progress' : 'Active',
            kind: 'progress',
          },
          {
            id: 'sup-nominal',
            label: pendingEscalations.length > 0 ? 'Escalation awaiting review' : 'All systems nominal',
            statusText: pendingEscalations.length > 0 ? 'Pending' : 'Complete',
            kind: pendingEscalations.length > 0 ? 'alert' : 'complete',
          },
        ];

  return (
    <div
      className="relative min-h-screen w-full text-sky-50 overflow-x-hidden select-none"
      style={{
        background: 'radial-gradient(circle at 50% 42%, #061b3e 0%, #020a1a 46%, #01040c 100%)',
      }}
    >
      <NeuralFaceCanvas
        faceState={faceState}
        speechEnergy={voice.speechEnergy}
        waveformCanvasRef={waveformRef}
      />

      {/* Foreground Cinematic HUD */}
      <div className="relative z-10 min-h-screen flex flex-col justify-between px-4 sm:px-7 lg:px-9 py-4 sm:py-6 pointer-events-none">
        {/* TOP HEADER */}
        <header className="flex items-center justify-between gap-4 pointer-events-auto">
          {/* Brand Lockup */}
          <button
            type="button"
            onClick={() => setOpenBranch(null)}
            className="flex items-center gap-3.5 text-left group cursor-pointer focus-visible:outline-cyan-400"
          >
            <svg
              viewBox="0 0 64 52"
              className="w-12 h-10 shrink-0 drop-shadow-[0_0_14px_rgba(56,189,248,0.65)]"
              aria-hidden="true"
            >
              <defs>
                <linearGradient id="soscOrbitA" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#67e8f9" />
                  <stop offset="55%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#2563eb" />
                </linearGradient>
                <linearGradient id="soscOrbitB" x1="100%" y1="0%" x2="0%" y2="100%">
                  <stop offset="0%" stopColor="#e0f2fe" />
                  <stop offset="60%" stopColor="#38bdf8" />
                  <stop offset="100%" stopColor="#1d4ed8" />
                </linearGradient>
              </defs>
              <ellipse
                cx="32"
                cy="26"
                rx="25"
                ry="11.5"
                fill="none"
                stroke="url(#soscOrbitA)"
                strokeWidth="3.2"
                transform="rotate(-28 32 26)"
              />
              <ellipse
                cx="32"
                cy="26"
                rx="17"
                ry="16.5"
                fill="none"
                stroke="url(#soscOrbitB)"
                strokeWidth="2.4"
                opacity="0.9"
              />
              <ellipse
                cx="32"
                cy="26"
                rx="22"
                ry="8.5"
                fill="none"
                stroke="#7dd3fc"
                strokeWidth="1.2"
                opacity="0.7"
                transform="rotate(-28 32 26)"
              />
            </svg>
            <div>
              <div className="text-[26px] sm:text-[30px] leading-none font-bold tracking-[0.14em] bg-gradient-to-b from-[#bae6fd] via-[#5cc8ff] to-[#38bdf8] bg-clip-text text-transparent drop-shadow-[0_0_16px_rgba(56,189,248,0.4)]">
                SoSC
              </div>
              <p className="text-[12px] sm:text-[13.5px] text-sky-100/85 tracking-[0.01em] mt-1 font-normal">
                Systems-of-Systems Coordination
              </p>
            </div>
          </button>

          {/* Right Status & Clean Utility Icons */}
          <div className="flex items-center gap-4 sm:gap-5">
            <button
              type="button"
              onClick={() => setOpenBranch('configuration')}
              title={`Autonomy Level ${autonomyLevel}: ${currentLevelMeta.name}`}
              className="flex items-center gap-2.5 text-sm font-medium text-sky-100/95 hover:text-cyan-200 transition cursor-pointer whitespace-nowrap shrink-0"
            >
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 shadow-[0_0_12px_#34d399]" />
              <span className="hidden sm:inline">Intelligence Online</span>
            </button>

            <span className="h-5 w-px bg-sky-200/20 hidden sm:block" aria-hidden="true" />

            <div className="flex items-center gap-3.5 sm:gap-4 text-sky-100/85">
              <button
                type="button"
                onClick={() => setOpenBranch('security')}
                className="relative p-1.5 rounded-lg hover:text-cyan-300 hover:bg-sky-400/10 transition cursor-pointer"
                title="Security & Escalations"
                aria-label="Security and Escalations"
              >
                <Bell className="w-5 h-5 stroke-[1.75]" />
                {pendingEscalations.length > 0 ? (
                  <span className="absolute -top-0.5 -right-0.5 w-4 h-4 rounded-full bg-amber-400 text-[10px] font-bold text-slate-950 flex items-center justify-center tabular-nums">
                    {pendingEscalations.length}
                  </span>
                ) : null}
              </button>

              <button
                type="button"
                onClick={() => setOpenBranch('configuration')}
                className="p-1.5 rounded-lg hover:text-cyan-300 hover:bg-sky-400/10 transition cursor-pointer"
                title={`Settings & Autonomy (Level ${autonomyLevel} ${currentLevelMeta.name})`}
                aria-label="Settings and Autonomy Envelopes"
              >
                <Settings className="w-5 h-5 stroke-[1.75]" />
              </button>

              <button
                type="button"
                onClick={authStatus?.authenticated ? onLogout : onOpenAuth}
                className={`p-1.5 rounded-lg transition cursor-pointer ${
                  authStatus?.authenticated
                    ? 'text-cyan-300 hover:text-cyan-200 hover:bg-cyan-400/15 drop-shadow-[0_0_8px_rgba(34,211,238,0.6)]'
                    : 'text-sky-100/85 hover:text-cyan-300 hover:bg-sky-400/10'
                }`}
                title={authStatus?.authenticated ? 'Operator Active — Click to Sign Out' : 'Unlock Operator Session'}
                aria-label={authStatus?.authenticated ? 'Sign Out Operator Session' : 'Unlock Operator Session'}
              >
                <Power className="w-5 h-5 stroke-[1.75]" />
              </button>
            </div>
          </div>
        </header>

        {/* MIDDLE FLOATING HUD LAYER */}
        <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 gap-5 items-center my-4 lg:my-2">
          {/* LEFT: System Overview Glass Panel */}
          <aside className="lg:col-span-3 pointer-events-auto order-2 lg:order-1 flex justify-start">
            <section
              className="w-full lg:max-w-[288px] rounded-[20px] px-5 py-5 bg-[#04132d]/58 border border-sky-400/35 backdrop-blur-xl shadow-[0_0_32px_rgba(14,165,233,0.14),inset_0_1px_0_rgba(125,211,252,0.18)]"
              aria-label="System Overview"
            >
              <div className="flex items-center gap-2.5 pb-3.5 border-b border-sky-400/18">
                <Activity className="w-5 h-5 text-cyan-400 drop-shadow-[0_0_8px_rgba(34,211,238,0.65)] shrink-0" />
                <h2 className="text-[16px] font-medium text-sky-50 tracking-tight">System Overview</h2>
              </div>

              <div className="divide-y divide-sky-400/14">
                <button
                  type="button"
                  onClick={() => setOpenBranch('connectivity')}
                  className="w-full flex items-center gap-4 py-3.5 text-left hover:bg-sky-400/8 rounded-lg px-1.5 -mx-1.5 transition cursor-pointer"
                >
                  <Monitor className="w-7 h-7 text-cyan-400 drop-shadow-[0_0_10px_rgba(34,211,238,0.55)] shrink-0 stroke-[1.7]" />
                  <div className="min-w-0">
                    <div className="text-[13px] text-sky-100/80">Connected Devices</div>
                    <div className="text-[15.5px] font-semibold text-cyan-300 tabular-nums mt-0.5">
                      {effectiveDevices} Online
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setOpenBranch('connectivity')}
                  className="w-full flex items-center gap-4 py-3.5 text-left hover:bg-sky-400/8 rounded-lg px-1.5 -mx-1.5 transition cursor-pointer"
                >
                  <Radio className="w-7 h-7 text-cyan-400 drop-shadow-[0_0_10px_rgba(34,211,238,0.55)] shrink-0 stroke-[1.7]" />
                  <div className="min-w-0">
                    <div className="text-[13px] text-sky-100/80">Active Connections</div>
                    <div className="text-[15.5px] font-semibold text-cyan-300 tabular-nums mt-0.5">
                      {effectiveConns} Stable
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setOpenBranch('security')}
                  className="w-full flex items-center gap-4 py-3.5 text-left hover:bg-sky-400/8 rounded-lg px-1.5 -mx-1.5 transition cursor-pointer"
                >
                  <ShieldCheck className="w-7 h-7 text-cyan-400 drop-shadow-[0_0_10px_rgba(34,211,238,0.55)] shrink-0 stroke-[1.7]" />
                  <div className="min-w-0">
                    <div className="text-[13px] text-sky-100/80">Security Status</div>
                    <div
                      className={`text-[15.5px] font-semibold mt-0.5 ${
                        pendingEscalations.length > 0 ? 'text-amber-300' : 'text-cyan-300'
                      }`}
                    >
                      {securityLabel}
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setOpenBranch('intelligence')}
                  className="w-full flex items-center gap-4 pt-3.5 pb-1 text-left hover:bg-sky-400/8 rounded-lg px-1.5 -mx-1.5 transition cursor-pointer"
                >
                  <Cpu className="w-7 h-7 text-cyan-400 drop-shadow-[0_0_10px_rgba(34,211,238,0.55)] shrink-0 stroke-[1.7]" />
                  <div className="min-w-0">
                    <div className="text-[13px] text-sky-100/80">Intelligence Status</div>
                    <div className="text-[15.5px] font-semibold text-cyan-300 mt-0.5">
                      {intelligenceLabel}
                    </div>
                  </div>
                </button>
              </div>
            </section>
          </aside>

          {/* CENTER: Unobstructed Space for Holographic Neural Portrait */}
          <div className="lg:col-span-6 min-h-[260px] sm:min-h-[340px] lg:min-h-[430px] pointer-events-none order-1 lg:order-2" />

          {/* RIGHT: Active Tasks + Quick Actions Glass Panels */}
          <aside className="lg:col-span-3 flex flex-col gap-4 pointer-events-auto order-3 items-end">
            {/* Active Tasks Panel */}
            <section
              className="w-full lg:max-w-[306px] rounded-[20px] px-5 py-4 bg-[#04132d]/58 border border-sky-400/35 backdrop-blur-xl shadow-[0_0_32px_rgba(14,165,233,0.14),inset_0_1px_0_rgba(125,211,252,0.18)]"
              aria-label="Active Tasks"
            >
              <div className="flex items-center justify-between gap-2 pb-3 border-b border-sky-400/18">
                <div className="flex items-center gap-2.5">
                  <svg viewBox="0 0 24 24" className="w-5 h-5 text-cyan-400 shrink-0" aria-hidden="true">
                    <circle
                      cx="12"
                      cy="12"
                      r="8"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="2.2"
                      strokeDasharray="16 6 10 6"
                    />
                  </svg>
                  <h2 className="text-[16px] font-medium text-sky-50 tracking-tight">Active Tasks</h2>
                </div>
                {activeTasks.some((t) => t.status === 'executing' || t.status === 'planning') ? (
                  <button
                    type="button"
                    onClick={handleInterrupt}
                    className="text-[11px] px-2.5 py-0.5 rounded-full bg-rose-500/20 border border-rose-400/50 text-rose-200 hover:bg-rose-500/35 transition cursor-pointer whitespace-nowrap"
                  >
                    Interrupt
                  </button>
                ) : null}
              </div>

              <div className="divide-y divide-sky-400/12 mt-1">
                {displayedTasks.map((item) => (
                  <div key={item.id} className="flex items-center justify-between gap-3 py-2.5 text-[13px]">
                    <span className="flex items-center gap-2.5 min-w-0">
                      {item.kind === 'complete' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 drop-shadow-[0_0_8px_rgba(52,211,153,0.65)] shrink-0" />
                      ) : item.kind === 'alert' ? (
                        <span className="w-2.5 h-2.5 rounded-full bg-amber-400 shadow-[0_0_10px_#fbbf24] shrink-0 ml-0.5" />
                      ) : (
                        <span className="w-2.5 h-2.5 rounded-full bg-sky-400 shadow-[0_0_10px_#38bdf8] shrink-0 ml-0.5" />
                      )}
                      <span className="truncate text-sky-100/95">{item.label}</span>
                    </span>
                    <span className="text-sky-200/80 shrink-0 text-[12.5px] whitespace-nowrap">
                      {item.statusText}
                    </span>
                  </div>
                ))}
              </div>

              <div className="mt-3 flex justify-center">
                <button
                  type="button"
                  onClick={() => setOpenBranch('operations')}
                  className="px-6 py-1.5 rounded-full bg-[#092349]/70 border border-sky-400/35 hover:border-cyan-300/75 hover:bg-[#0e3468]/80 text-[12.5px] text-sky-100 font-medium flex items-center gap-2 transition cursor-pointer whitespace-nowrap"
                >
                  <span>View Details</span>
                  <ArrowRight className="w-3.5 h-3.5 text-cyan-300" />
                </button>
              </div>
            </section>

            {/* Quick Actions Panel */}
            <section
              className="w-full lg:max-w-[306px] rounded-[20px] px-5 py-4 bg-[#04132d]/58 border border-sky-400/35 backdrop-blur-xl shadow-[0_0_32px_rgba(14,165,233,0.14),inset_0_1px_0_rgba(125,211,252,0.18)]"
              aria-label="Quick Actions"
            >
              <div className="flex items-center gap-2 pb-3">
                <Zap className="w-4 h-4 text-cyan-400 fill-cyan-400/80 drop-shadow-[0_0_8px_rgba(34,211,238,0.65)] shrink-0" />
                <h2 className="text-[16px] font-medium text-sky-50 tracking-tight">Quick Actions</h2>
              </div>

              <div className="grid grid-cols-3 gap-2.5">
                {[
                  { label: 'Connect Devices', branch: 'connectivity' as SecondaryBranchId, icon: Radio },
                  { label: 'Run Workflow', branch: 'operations' as SecondaryBranchId, icon: Workflow },
                  { label: 'Check Status', branch: 'monitoring' as SecondaryBranchId, icon: BarChart3 },
                  { label: 'Security Centre', branch: 'security' as SecondaryBranchId, icon: Shield },
                  { label: 'Settings', branch: 'configuration' as SecondaryBranchId, icon: Settings },
                  { label: 'More Tools', branch: 'intelligence' as SecondaryBranchId, icon: MoreHorizontal },
                ].map((tile) => {
                  const Icon = tile.icon;
                  return (
                    <button
                      key={tile.label}
                      type="button"
                      onClick={() => setOpenBranch(tile.branch)}
                      className="rounded-xl px-2 py-3 bg-[#061e44]/72 border border-sky-400/32 hover:border-cyan-300/80 hover:bg-[#0a2d61]/80 hover:shadow-[0_0_16px_rgba(56,189,248,0.28)] flex flex-col items-center justify-center gap-2 text-center transition cursor-pointer min-h-[78px]"
                    >
                      <Icon className="w-5 h-5 text-cyan-300 drop-shadow-[0_0_8px_rgba(34,211,238,0.55)] shrink-0" />
                      <span className="text-[11.5px] font-medium text-sky-100/95 leading-snug">
                        {tile.label}
                      </span>
                    </button>
                  );
                })}
              </div>
            </section>
          </aside>
        </div>

        {/* BOTTOM ROW: Concentric Cognitive Orb (Left) · Conversational Dock (Center) · Spectrum Waveform (Right) */}
        <footer className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end pointer-events-none pt-1">
          {/* Bottom-Left: Concentric Radar Orb + Curved 5-Stage Cognitive Loop */}
          <div className="lg:col-span-3 hidden sm:flex items-center pointer-events-auto">
            <div className="relative flex items-center">
              <svg
                viewBox="0 0 250 132"
                className="w-[244px] h-[128px] overflow-visible"
                aria-label="SoSC Cognitive Loop Stages"
              >
                <defs>
                  <radialGradient id="soscRadarCore" cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="#e0f7ff" />
                    <stop offset="35%" stopColor="#38bdf8" />
                    <stop offset="70%" stopColor="#0284c7" stopOpacity="0.45" />
                    <stop offset="100%" stopColor="#0284c7" stopOpacity="0" />
                  </radialGradient>
                </defs>

                {/* Concentric radar rings */}
                <circle cx="56" cy="66" r="50" fill="none" stroke="rgba(56,189,248,0.22)" strokeWidth="1" />
                <circle cx="56" cy="66" r="38" fill="none" stroke="rgba(56,189,248,0.34)" strokeWidth="1.2" strokeDasharray="24 10" />
                <circle cx="56" cy="66" r="26" fill="none" stroke="rgba(34,211,238,0.45)" strokeWidth="1.2" />
                <circle cx="56" cy="66" r="24" fill="url(#soscRadarCore)" />
                <circle cx="56" cy="66" r="7.5" fill="#7dd3fc" />

                {/* Sweeping arc connecting the 5 stage nodes */}
                <path
                  d="M 96 15 A 66 66 0 0 1 96 117"
                  fill="none"
                  stroke="rgba(56,189,248,0.42)"
                  strokeWidth="1.2"
                />

                {COGNITIVE_STAGES.map((stage) => {
                  const rad = (stage.angleDeg * Math.PI) / 180;
                  const nx = 56 + Math.cos(rad) * 66;
                  const ny = 66 + Math.sin(rad) * 66;
                  const isActive = activeStage === stage.id;
                  return (
                    <g key={stage.id}>
                      {isActive ? (
                        <circle cx={nx} cy={ny} r="6.5" fill="rgba(56, 189, 248, 0.32)" />
                      ) : null}
                      <circle
                        cx={nx}
                        cy={ny}
                        r={isActive ? 3.4 : 2.3}
                        fill={isActive ? '#67e8f9' : '#38bdf8'}
                        opacity={isActive ? 1 : 0.7}
                      />
                      <text
                        x="136"
                        y={ny + 4}
                        fill={isActive ? '#e0f7ff' : '#bae6fd'}
                        opacity={isActive ? 1 : 0.78}
                        fontSize="12.5"
                        fontWeight={isActive ? 600 : 400}
                        style={{ fontFamily: 'var(--font-sans)' }}
                      >
                        {stage.label}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          </div>

          {/* Bottom-Center: Hero Greeting + Glowing Conversational Capsule */}
          <div className="lg:col-span-6 flex flex-col items-center gap-3 pointer-events-auto w-full max-w-[660px] mx-auto">
            {errorBanner ? (
              <div className="w-full rounded-xl px-3.5 py-2 bg-rose-950/88 border border-rose-400/55 text-xs text-rose-100 flex items-center justify-between gap-2 backdrop-blur-md">
                <span>{errorBanner}</span>
                <button
                  type="button"
                  onClick={() => setErrorBanner(null)}
                  className="text-rose-200 hover:text-white cursor-pointer"
                  aria-label="Dismiss error"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            ) : null}

            {/* Inline Level 5 Escalation Approval Card */}
            {topEscalation ? (
              <div className="w-full rounded-2xl p-3.5 bg-[#061329]/90 border border-amber-400/65 shadow-[0_0_28px_rgba(251,146,60,0.22)] backdrop-blur-xl text-xs">
                <div className="flex items-center gap-2 text-amber-300 font-semibold mb-1">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <span>Approval Required — {topEscalation.title}</span>
                </div>
                <p className="text-sky-100/90 leading-relaxed">{topEscalation.denialReason}</p>
                <div className="mt-2.5 flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void handleResolveEscalation(topEscalation.escalationId, 'approve_once')}
                    className="px-3.5 py-1.5 rounded-lg bg-emerald-500/25 border border-emerald-400/60 text-emerald-200 hover:bg-emerald-500/35 font-medium cursor-pointer"
                  >
                    Approve Once
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleResolveEscalation(topEscalation.escalationId, 'reject')}
                    className="px-3.5 py-1.5 rounded-lg bg-rose-500/20 border border-rose-400/50 text-rose-200 hover:bg-rose-500/30 font-medium cursor-pointer"
                  >
                    Reject
                  </button>
                </div>
              </div>
            ) : null}

            {/* Collapsible Conversation Transcript */}
            {transcriptOpen && messages.length > 0 ? (
              <div className="w-full rounded-2xl p-3.5 max-h-48 overflow-y-auto bg-[#031026]/86 border border-sky-400/35 backdrop-blur-xl space-y-2.5 text-xs">
                {messages.map((m) => (
                  <div
                    key={m.messageId}
                    className={
                      m.role === 'user'
                        ? 'ml-8 p-2.5 rounded-xl bg-sky-500/16 border border-sky-400/30 text-sky-50'
                        : 'mr-4 p-2.5 rounded-xl bg-[#071c3d]/82 border border-cyan-400/28 text-sky-100'
                    }
                  >
                    <div className="font-semibold text-[11px] mb-1 text-cyan-300">
                      {m.role === 'user' ? 'You' : 'SoSC Intelligence'}
                    </div>
                    <div className="leading-relaxed">{m.text}</div>
                    {Array.isArray(m.stepSummaries) && m.stepSummaries.length > 0 ? (
                      <div className="mt-1.5 pl-2.5 border-l border-cyan-400/35 space-y-0.5 text-sky-200/85">
                        {m.stepSummaries.map((s: string, i: number) => (
                          <div key={i}>✓ {s}</div>
                        ))}
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            ) : null}

            {/* Centered Greeting */}
            <div className="text-center px-2">
              <h1 className="text-[24px] sm:text-[31px] leading-tight font-medium text-[#52e5ff] tracking-[-0.01em] drop-shadow-[0_0_20px_rgba(34,211,238,0.45)]">
                {heroHeadline}
              </h1>
              <p className="text-[13.5px] sm:text-[15.5px] text-sky-100/85 mt-1 font-normal">
                {heroSubtitle}
              </p>
            </div>

            {/* Signature Glowing Cyan Input Capsule */}
            <div className="relative w-full">
              <form
                onSubmit={handleSubmit}
                className="relative z-10 w-full rounded-full px-2 py-2 bg-[#020c1f]/88 border-[1.5px] border-[#38bdf8]/90 shadow-[0_0_28px_rgba(56,189,248,0.44),0_8px_24px_rgba(2,132,199,0.24),inset_0_0_16px_rgba(56,189,248,0.12)] flex items-center gap-2.5"
              >
                <button
                  type="button"
                  onClick={() => {
                    if (voice.listening) voice.stopListening();
                    else voice.startListening((spoken) => void sendMessageToBrain(spoken, 'voice'));
                  }}
                  className={`w-11 h-11 rounded-full border flex items-center justify-center transition shrink-0 cursor-pointer ${
                    voice.listening
                      ? 'bg-cyan-400/35 border-cyan-200 text-white shadow-[0_0_18px_rgba(34,211,238,0.75)]'
                      : 'bg-[#082b5c]/80 border-sky-400/55 text-cyan-200 hover:bg-[#0d3e80]/85 hover:border-cyan-300 shadow-[0_0_14px_rgba(56,189,248,0.3)]'
                  }`}
                  title={voice.sttSupported ? 'Speak to SoSC' : 'Voice input not supported in this browser'}
                  aria-label={voice.listening ? 'Stop listening' : 'Speak request'}
                >
                  {voice.listening ? <MicOff className="w-5 h-5" /> : <Mic className="w-5 h-5" />}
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
                  placeholder="Speak or type your request..."
                  className="flex-1 bg-transparent text-[15px] text-sky-50 placeholder-sky-200/55 focus:outline-none px-1.5 min-w-0"
                />

                {messages.length > 0 ? (
                  <button
                    type="button"
                    onClick={() => setTranscriptOpen((v) => !v)}
                    className="px-2.5 py-1 rounded-full text-xs text-sky-200/80 hover:text-cyan-200 hover:bg-sky-400/12 shrink-0 cursor-pointer whitespace-nowrap"
                  >
                    Log ({messages.length})
                  </button>
                ) : null}

                <button
                  type="button"
                  onClick={voice.toggleVoiceEnabled}
                  className="w-9 h-9 rounded-full flex items-center justify-center text-sky-200/70 hover:text-cyan-200 hover:bg-sky-400/12 transition shrink-0 cursor-pointer"
                  title={voice.voiceEnabled ? 'Mute spoken voice' : 'Enable spoken voice'}
                  aria-label={voice.voiceEnabled ? 'Mute spoken voice' : 'Enable spoken voice'}
                >
                  {voice.voiceEnabled ? <Volume2 className="w-4 h-4" /> : <VolumeX className="w-4 h-4" />}
                </button>

                {voice.speaking || sending ? (
                  <button
                    type="button"
                    onClick={handleInterrupt}
                    className="px-2.5 py-1.5 rounded-full bg-rose-500/25 border border-rose-400/60 text-xs text-rose-100 flex items-center gap-1 shrink-0 cursor-pointer whitespace-nowrap"
                  >
                    <Square className="w-3 h-3" />
                    Stop
                  </button>
                ) : null}

                <button
                  type="submit"
                  disabled={sending}
                  className="w-11 h-11 rounded-full bg-[#072652]/85 border-[1.5px] border-[#38bdf8]/85 flex items-center justify-center text-cyan-100 hover:bg-[#0c3c7a]/90 hover:border-cyan-200 disabled:opacity-50 transition shrink-0 cursor-pointer shadow-[0_0_14px_rgba(56,189,248,0.35)]"
                  title="Send request"
                  aria-label="Send request"
                >
                  <ArrowRight className="w-5 h-5" />
                </button>
              </form>
              {/* Luminous bottom edge flare matching the reference */}
              <div
                className="pointer-events-none mx-auto -mt-1 h-[3px] w-2/3 rounded-full bg-gradient-to-r from-transparent via-cyan-300/90 to-transparent blur-[2px]"
                aria-hidden="true"
              />
            </div>
          </div>

          {/* Bottom-Right: Live Synchronized Cyan-to-Violet Spectrum Waveform */}
          <div className="lg:col-span-3 hidden sm:flex justify-end items-center pointer-events-none pb-1">
            <canvas
              ref={waveformRef}
              width={290}
              height={84}
              className="w-full max-w-[290px] h-[84px]"
              aria-label="Live Intelligence Audio Spectrum"
            />
          </div>
        </footer>
      </div>

      {/* EXPANDABLE 8-DOMAIN BRANCH DRAWER */}
      {openBranch ? (
        <div
          className="fixed inset-0 z-30 bg-slate-950/75 backdrop-blur-sm flex justify-end"
          onClick={(e) => {
            if (e.target === e.currentTarget) setOpenBranch(null);
          }}
        >
          <div className="w-full max-w-5xl h-full bg-[#F5F7FB] text-slate-900 flex flex-col shadow-2xl border-l border-cyan-400/40 overflow-hidden">
            <div className="bg-[#041026] text-sky-50 px-5 py-3.5 flex items-center justify-between border-b border-sky-400/25">
              <div>
                <div className="text-xs text-cyan-300 font-medium">SoSC Operational Domain</div>
                <div className="text-base font-bold capitalize">{openBranch}</div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onSwitchMode('everyday')}
                  className="px-3 py-1 rounded-lg bg-sky-500/15 border border-sky-400/35 text-xs text-sky-100 hover:bg-sky-500/25 cursor-pointer whitespace-nowrap"
                >
                  Classic Everyday
                </button>
                <button
                  type="button"
                  onClick={() => onSwitchMode('advanced')}
                  className="px-3 py-1 rounded-lg bg-sky-500/15 border border-sky-400/35 text-xs text-sky-100 hover:bg-sky-500/25 cursor-pointer whitespace-nowrap"
                >
                  Classic Advanced
                </button>
                <button
                  type="button"
                  onClick={() => setOpenBranch(null)}
                  className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-400/35 flex items-center justify-center text-sky-100 hover:bg-sky-500/30 cursor-pointer"
                  aria-label="Close panel"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* 8-Domain Tab Strip */}
            <div className="bg-[#071836] px-4 py-2 flex gap-1.5 overflow-x-auto border-b border-sky-400/20 shrink-0">
              {BRANCH_LABELS.map((b) => (
                <button
                  key={b.id}
                  type="button"
                  onClick={() => setOpenBranch(b.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs whitespace-nowrap transition cursor-pointer ${
                    openBranch === b.id
                      ? 'bg-cyan-500/28 border border-cyan-300 text-white font-semibold'
                      : 'bg-slate-900/55 border border-sky-400/20 text-sky-200 hover:border-sky-400/50'
                  }`}
                >
                  {b.label}
                </button>
              ))}
            </div>

            {/* Branch Content */}
            <div className="flex-1 overflow-y-auto p-5 space-y-5">
              {openBranch === 'configuration' ? (
                <div className="rounded-xl bg-white border border-slate-200 p-4 space-y-3 shadow-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-bold text-slate-900">
                        Graduated Autonomy Level (0–4 + Mandatory Level 5 Escalation)
                      </h3>
                      <p className="text-xs text-slate-600 mt-0.5">{currentLevelMeta.desc}</p>
                    </div>
                    <span className="text-xs font-semibold text-cyan-800">
                      Active: Level {autonomyLevel} · {currentLevelMeta.name}
                    </span>
                  </div>
                  <div className="grid grid-cols-5 gap-2">
                    {AUTONOMY_META.map((m) => (
                      <button
                        key={m.level}
                        type="button"
                        onClick={() => void handleSetAutonomyLevel(m.level)}
                        className={`p-2 rounded-lg border text-center text-xs transition cursor-pointer ${
                          autonomyLevel === m.level
                            ? 'bg-slate-900 border-slate-900 text-white font-semibold'
                            : 'bg-slate-50 border-slate-200 text-slate-700 hover:border-slate-400'
                        }`}
                      >
                        <div>L{m.level}</div>
                        <div className="text-[11px] opacity-80">{m.name}</div>
                      </button>
                    ))}
                  </div>
                  {envelopes.length > 0 ? (
                    <div className="pt-2 border-t border-slate-100 space-y-1.5">
                      <div className="text-xs font-semibold text-slate-700">Active Delegated Envelopes</div>
                      {envelopes.map((env) => (
                        <div
                          key={env.envelopeId}
                          className="flex flex-wrap items-center justify-between gap-2 p-2 rounded-lg bg-slate-50 border border-slate-200 text-xs"
                        >
                          <div>
                            <span className="font-semibold text-slate-900">{env.label}</span>{' '}
                            <span className="text-slate-500 font-mono">({env.envelopeId})</span>
                          </div>
                          <span className="text-xs font-medium text-emerald-700">
                            {env.revokedAt ? 'Revoked' : `Max Level ${env.maxAutonomyLevel}`}
                          </span>
                        </div>
                      ))}
                    </div>
                  ) : null}
                </div>
              ) : null}

              {renderDomainBranch(openBranch)}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
