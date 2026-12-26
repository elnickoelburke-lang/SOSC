import {
  Activity,
  ArrowRight,
  Bell,
  Cpu,
  Grid,
  Lock,
  Mic,
  MicOff,
  MoreHorizontal,
  Radio,
  Settings,
  Shield,
  ShieldAlert,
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
  const [stateDetail, setStateDetail] = useState('Idle · Central Application Brain Online');
  const [heroHeadline, setHeroHeadline] = useState('How can I help you today?');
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

  // Event-driven 3D neural face state machine wired directly to live SoSC SSE stream
  useEffect(() => {
    const unsubscribe = subscribeOperationalEvents(({ eventType, payload }) => {
      if (eventType !== 'operational_event' || !payload) return;
      const type = String(payload.type ?? '');
      const summary = String(payload.summary ?? '');

      if (type === 'bci_message_received') {
        setFaceState('thinking');
        setActiveStage('understand');
        setStateDetail(summary || 'Thinking · Understanding request');
      } else if (type === 'task_stage_changed') {
        const stg = (payload.payload?.stage ?? 'coordinate') as CognitiveStage;
        setActiveStage(stg);
        setFaceState(stg === 'observe' || stg === 'understand' || stg === 'plan' ? 'thinking' : 'processing');
        setStateDetail(summary || `Stage: ${stg}`);
        void loadBciState();
      } else if (type === 'escalation_required' || type === 'security_revocation' || type === 'device_disconnected') {
        setFaceState('alert');
        setActiveStage('coordinate');
        setStateDetail(summary || 'Alert · Operator attention required');
        void loadBciState();
      } else if (type === 'task_completed' || type === 'escalation_resolved') {
        setActiveStage('observe');
        if (!voice.speaking) setFaceState('idle');
        setStateDetail(summary || 'Idle · Coordination nominal');
        void loadBciState();
      } else if (type === 'task_interrupted') {
        setFaceState('listening');
        setActiveStage('observe');
        setStateDetail(summary || 'Interrupted · Standing by');
        void loadBciState();
      } else if (type === 'autonomy_envelope_updated' || type === 'autonomy_envelope_revoked') {
        void loadBciState();
      }
    });
    return unsubscribe;
  }, [loadBciState, voice.speaking]);

  // Sync voice listening/speaking states onto 3D neural face
  useEffect(() => {
    if (voice.listening) {
      setFaceState('listening');
      setStateDetail('Listening · Microphone active');
    } else if (voice.speaking) {
      setFaceState('speaking');
      setStateDetail('Speaking · Voice & lip-sync active');
    } else if (pendingEscalations.length > 0) {
      setFaceState('alert');
    } else if (!sending && faceState === 'speaking') {
      setFaceState('idle');
      setStateDetail('Idle · Central Application Brain Online');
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
      setHeroSubtitle('Consulting CentralApplicationBrain, Knowledge Graph, and delegated envelopes.');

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
          setHeroHeadline(res.spawnedTask ? 'Objective coordinated.' : 'Response ready.');
          setHeroSubtitle(res.assistantMessage.text.slice(0, 120));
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
          ? `Approved once. ${res.task?.summary ?? 'Step executed cleanly under URAL.'}`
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

  return (
    <div
      className="relative min-h-screen w-full text-sky-50 overflow-x-hidden select-none"
      style={{
        background: 'radial-gradient(circle at 50% 42%, #071b3b 0%, #030b1c 42%, #01040c 100%)',
      }}
    >
      <NeuralFaceCanvas
        faceState={faceState}
        speechEnergy={voice.speechEnergy}
        waveformCanvasRef={waveformRef}
      />

      {/* Foreground HUD */}
      <div className="relative z-10 min-h-screen flex flex-col justify-between p-3 sm:p-5 lg:p-6 pointer-events-none">
        {/* TOP BAR */}
        <header className="flex flex-wrap items-center justify-between gap-3 pointer-events-auto">
          <div className="flex items-center gap-3">
            <div
              className="w-10 h-10 rounded-full flex items-center justify-center border border-sky-400/45"
              style={{
                background: 'radial-gradient(circle, rgba(34,211,238,0.22), rgba(2,10,28,0.85))',
                boxShadow: '0 0 18px rgba(34,211,238,0.28)',
              }}
            >
              <svg viewBox="0 0 40 40" className="w-8 h-8">
                <ellipse cx="20" cy="20" rx="15" ry="7" fill="none" stroke="#38bdf8" strokeWidth="1.6" transform="rotate(-28 20 20)" />
                <ellipse cx="20" cy="20" rx="13" ry="6" fill="none" stroke="#22d3ee" strokeWidth="1.2" opacity="0.7" transform="rotate(24 20 20)" />
                <circle cx="20" cy="20" r="3.2" fill="#67e8f9" />
              </svg>
            </div>
            <div>
              <div className="text-xl font-bold tracking-wider text-sky-100">SoSC</div>
              <p className="text-xs text-sky-300/75 leading-tight">Systems-of-Systems Coordination</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setOpenBranch('configuration')}
              className="px-3 py-1.5 rounded-full bg-slate-950/75 border border-sky-400/30 backdrop-blur-md flex items-center gap-2 text-xs hover:border-cyan-400/70 transition cursor-pointer"
            >
              <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-[0_0_10px_#34d399]" />
              <span className="text-emerald-300 font-medium">Intelligence Online</span>
              <span className="text-sky-400/40">|</span>
              <span className="text-cyan-300 font-semibold">
                L{autonomyLevel} {currentLevelMeta.name}
              </span>
            </button>

            <button
              type="button"
              onClick={voice.toggleVoiceEnabled}
              className="w-9 h-9 rounded-full bg-slate-950/75 border border-sky-400/30 flex items-center justify-center text-cyan-300 hover:border-cyan-400 transition cursor-pointer"
              title={voice.voiceEnabled ? 'Mute spoken voice' : 'Enable spoken voice'}
            >
              {voice.voiceEnabled ? <Volume2 className="w-4 h-4" /> : <VolumeX className="w-4 h-4" />}
            </button>

            <button
              type="button"
              onClick={() => setOpenBranch('security')}
              className="w-9 h-9 rounded-full bg-slate-950/75 border border-sky-400/30 flex items-center justify-center text-sky-200 hover:border-cyan-400 transition relative cursor-pointer"
              title="Security & Escalations"
            >
              <Bell className="w-4 h-4" />
              {pendingEscalations.length > 0 ? (
                <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-amber-500 text-[10px] font-bold text-slate-950 flex items-center justify-center">
                  {pendingEscalations.length}
                </span>
              ) : null}
            </button>

            <button
              type="button"
              onClick={() => setOpenBranch('configuration')}
              className="w-9 h-9 rounded-full bg-slate-950/75 border border-sky-400/30 flex items-center justify-center text-sky-200 hover:border-cyan-400 transition cursor-pointer"
              title="Settings & Autonomy Envelopes"
            >
              <Settings className="w-4 h-4" />
            </button>

            <button
              type="button"
              onClick={() => setOpenBranch('connectivity')}
              className="px-3 h-9 rounded-full bg-slate-950/75 border border-sky-400/30 flex items-center gap-1.5 text-xs text-cyan-200 hover:border-cyan-400 transition cursor-pointer"
            >
              <Grid className="w-4 h-4" />
              <span className="hidden sm:inline font-medium">8 Domains</span>
            </button>

            <button
              type="button"
              onClick={authStatus?.authenticated ? onLogout : onOpenAuth}
              className="px-3 h-9 rounded-full bg-slate-950/75 border border-sky-400/30 flex items-center gap-1.5 text-xs text-sky-200 hover:border-cyan-400 transition cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5 text-cyan-300" />
              <span>{authStatus?.authenticated ? 'Operator Active' : 'Unlock'}</span>
            </button>
          </div>
        </header>

        {/* MIDDLE FLOATING HUD LAYER */}
        <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 gap-4 items-center my-4">
          {/* LEFT: System Overview */}
          <aside className="lg:col-span-3 pointer-events-auto order-2 lg:order-1">
            <div className="rounded-2xl p-4 bg-slate-950/70 border border-sky-400/25 backdrop-blur-xl shadow-[0_0_28px_rgba(14,165,233,0.12)]">
              <div className="flex items-center justify-between mb-3 pb-2 border-b border-sky-400/15">
                <div className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-cyan-400" />
                  <h2 className="text-sm font-semibold text-sky-100">System Overview</h2>
                </div>
                <span className="text-xs text-cyan-400/75 font-mono">LIVE</span>
              </div>

              <div className="space-y-2.5">
                <button
                  type="button"
                  onClick={() => setOpenBranch('connectivity')}
                  className="w-full flex items-center gap-3 text-left p-1.5 -mx-1.5 rounded-xl hover:bg-sky-400/10 transition cursor-pointer"
                >
                  <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-400/25 flex items-center justify-center text-cyan-300 shrink-0">
                    <Radio className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="text-xs text-sky-200/75">Connected Devices</div>
                    <div className="text-sm font-semibold text-cyan-300">{effectiveDevices} Online</div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setOpenBranch('connectivity')}
                  className="w-full flex items-center gap-3 text-left p-1.5 -mx-1.5 rounded-xl hover:bg-sky-400/10 transition cursor-pointer"
                >
                  <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-400/25 flex items-center justify-center text-cyan-300 shrink-0">
                    <Activity className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="text-xs text-sky-200/75">Active Connections</div>
                    <div className="text-sm font-semibold text-cyan-300">{effectiveConns} Active</div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setOpenBranch('security')}
                  className="w-full flex items-center gap-3 text-left p-1.5 -mx-1.5 rounded-xl hover:bg-sky-400/10 transition cursor-pointer"
                >
                  <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-400/25 flex items-center justify-center text-cyan-300 shrink-0">
                    <Shield className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="text-xs text-sky-200/75">Security &amp; URAL</div>
                    <div className="text-sm font-semibold text-emerald-300">
                      {pendingEscalations.length > 0 ? `${pendingEscalations.length} Pending L5` : 'Enforced'}
                    </div>
                  </div>
                </button>

                <button
                  type="button"
                  onClick={() => setOpenBranch('intelligence')}
                  className="w-full flex items-center gap-3 text-left p-1.5 -mx-1.5 rounded-xl hover:bg-sky-400/10 transition cursor-pointer"
                >
                  <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-400/25 flex items-center justify-center text-cyan-300 shrink-0">
                    <Cpu className="w-4 h-4" />
                  </div>
                  <div>
                    <div className="text-xs text-sky-200/75">Intelligence Status</div>
                    <div className="text-sm font-semibold text-cyan-300">Optimal · CAB Active</div>
                  </div>
                </button>
              </div>
            </div>
          </aside>

          {/* CENTER: Open Canvas Space for 3D Neural Face */}
          <div className="lg:col-span-6 min-h-[280px] sm:min-h-[360px] lg:min-h-[420px] flex flex-col items-center justify-end pointer-events-none order-1 lg:order-2">
            <div className="pointer-events-auto mb-2 px-3.5 py-1 rounded-full bg-slate-950/75 border border-sky-400/30 backdrop-blur-md text-xs flex items-center gap-2">
              <span
                className={`w-2 h-2 rounded-full ${
                  faceState === 'alert'
                    ? 'bg-amber-400 shadow-[0_0_10px_#fb923c]'
                    : faceState === 'thinking' || faceState === 'processing'
                    ? 'bg-sky-400 animate-pulse'
                    : 'bg-cyan-400 shadow-[0_0_10px_#22d3ee]'
                }`}
              />
              <span className="font-medium text-cyan-200">{stateDetail}</span>
            </div>
          </div>

          {/* RIGHT: Active Tasks + Quick Actions */}
          <aside className="lg:col-span-3 flex flex-col gap-3 pointer-events-auto order-3">
            <div className="rounded-2xl p-4 bg-slate-950/70 border border-sky-400/25 backdrop-blur-xl shadow-[0_0_28px_rgba(14,165,233,0.12)]">
              <div className="flex items-center justify-between mb-3 pb-2 border-b border-sky-400/15">
                <h2 className="text-sm font-semibold text-sky-100">Active Tasks</h2>
                {activeTasks.some((t) => t.status === 'executing' || t.status === 'planning') ? (
                  <button
                    type="button"
                    onClick={handleInterrupt}
                    className="text-xs px-2 py-0.5 rounded-full bg-rose-500/20 border border-rose-400/50 text-rose-200 hover:bg-rose-500/35 cursor-pointer"
                  >
                    Interrupt
                  </button>
                ) : null}
              </div>

              <div className="space-y-2 text-xs">
                {activeTasks.length === 0 ? (
                  <div className="flex items-center justify-between text-sky-200/80">
                    <span className="flex items-center gap-2">
                      <span className="w-2 h-2 rounded-full bg-emerald-400" />
                      All systems nominal
                    </span>
                    <span className="text-emerald-300">Ready</span>
                  </div>
                ) : (
                  activeTasks.slice(0, 4).map((t, idx) => (
                    <div key={t.taskId ?? idx} className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-2 min-w-0 truncate">
                        <span
                          className={`w-2 h-2 rounded-full shrink-0 ${
                            t.status === 'completed'
                              ? 'bg-emerald-400'
                              : t.status === 'awaiting_approval'
                              ? 'bg-amber-400'
                              : 'bg-cyan-400'
                          }`}
                        />
                        <span className="truncate text-sky-100">{t.objective ?? t.title}</span>
                      </span>
                      <span className="text-sky-300/80 shrink-0 capitalize">{String(t.status).replace(/_/g, ' ')}</span>
                    </div>
                  ))
                )}
              </div>

              <button
                type="button"
                onClick={() => setOpenBranch('operations')}
                className="mt-3 w-full py-1.5 rounded-full border border-cyan-400/30 bg-cyan-500/10 hover:bg-cyan-500/20 text-xs text-cyan-200 font-medium transition cursor-pointer"
              >
                View Details →
              </button>
            </div>

            <div className="rounded-2xl p-4 bg-slate-950/70 border border-sky-400/25 backdrop-blur-xl shadow-[0_0_28px_rgba(14,165,233,0.12)]">
              <div className="flex items-center gap-2 mb-3 pb-2 border-b border-sky-400/15">
                <Zap className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-semibold text-sky-100">Quick Actions</h2>
              </div>
              <div className="grid grid-cols-3 gap-2">
                {[
                  { label: 'Connect Devices', branch: 'connectivity' as SecondaryBranchId, icon: Radio },
                  { label: 'Run Workflow', branch: 'operations' as SecondaryBranchId, icon: Workflow },
                  { label: 'Check Status', branch: 'monitoring' as SecondaryBranchId, icon: Activity },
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
                      className="rounded-xl p-2.5 bg-sky-950/60 border border-sky-400/25 hover:border-cyan-400/65 hover:bg-sky-900/60 flex flex-col items-center gap-1.5 text-center transition cursor-pointer"
                    >
                      <Icon className="w-4 h-4 text-cyan-300" />
                      <span className="text-xs text-sky-100 leading-tight">{tile.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          </aside>
        </div>

        {/* BOTTOM: Cognitive Ring (Left) · Conversational Dock (Center) · Waveform (Right) */}
        <footer className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-end pointer-events-none">
          {/* 5-Stage Cognitive Loop Ring */}
          <div className="lg:col-span-3 hidden sm:flex items-center gap-4 pointer-events-auto">
            <div className="relative w-20 h-20 shrink-0 flex items-center justify-center">
              <div className="absolute inset-0 rounded-full border border-cyan-400/30 animate-pulse" />
              <div className="absolute inset-2.5 rounded-full border border-dashed border-sky-400/40" />
              <div className="w-6 h-6 rounded-full bg-cyan-400/80 shadow-[0_0_20px_#22d3ee]" />
            </div>
            <div className="space-y-1 text-xs">
              {(['observe', 'understand', 'plan', 'coordinate', 'execute'] as CognitiveStage[]).map((stage) => {
                const isActive = activeStage === stage;
                return (
                  <div key={stage} className="flex items-center gap-2">
                    <span
                      className={`w-2 h-2 rounded-full transition ${
                        isActive
                          ? 'bg-cyan-300 shadow-[0_0_10px_#22d3ee] scale-125'
                          : 'bg-sky-400/25 border border-sky-400/40'
                      }`}
                    />
                    <span className={`capitalize ${isActive ? 'text-cyan-200 font-semibold' : 'text-sky-200/70'}`}>
                      {stage}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Conversational Voice + Text Dock */}
          <div className="lg:col-span-6 flex flex-col items-center gap-2.5 pointer-events-auto w-full max-w-2xl mx-auto">
            {errorBanner ? (
              <div className="w-full rounded-xl px-3 py-2 bg-rose-950/85 border border-rose-400/50 text-xs text-rose-200 flex items-center justify-between">
                <span>{errorBanner}</span>
                <button type="button" onClick={() => setErrorBanner(null)} className="text-rose-200 cursor-pointer">
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            ) : null}

            {/* Inline Level 5 Escalation Card */}
            {topEscalation ? (
              <div className="w-full rounded-2xl p-3.5 bg-slate-950/85 border border-amber-400/65 shadow-[0_0_28px_rgba(251,146,60,0.25)] text-xs">
                <div className="flex items-center gap-2 text-amber-300 font-semibold mb-1">
                  <ShieldAlert className="w-4 h-4" />
                  <span>LEVEL 5 ESCALATION REQUIRED — {topEscalation.title}</span>
                </div>
                <p className="text-sky-100 leading-relaxed">{topEscalation.denialReason}</p>
                <div className="mt-2.5 flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void handleResolveEscalation(topEscalation.escalationId, 'approve_once')}
                    className="px-3 py-1.5 rounded-lg bg-emerald-500/25 border border-emerald-400/60 text-emerald-200 hover:bg-emerald-500/35 font-medium cursor-pointer"
                  >
                    Approve Once
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleResolveEscalation(topEscalation.escalationId, 'reject')}
                    className="px-3 py-1.5 rounded-lg bg-rose-500/20 border border-rose-400/50 text-rose-200 hover:bg-rose-500/30 font-medium cursor-pointer"
                  >
                    Reject (Fail-Closed)
                  </button>
                </div>
              </div>
            ) : null}

            {/* Expandable Transcript Drawer */}
            {transcriptOpen && messages.length > 0 ? (
              <div className="w-full rounded-2xl p-3.5 max-h-52 overflow-y-auto bg-slate-950/80 border border-sky-400/30 backdrop-blur-xl space-y-2.5 text-xs">
                {messages.map((m) => (
                  <div
                    key={m.messageId}
                    className={
                      m.role === 'user'
                        ? 'ml-8 p-2.5 rounded-xl bg-sky-500/15 border border-sky-400/30 text-sky-50'
                        : 'mr-4 p-2.5 rounded-xl bg-slate-900/80 border border-cyan-400/25 text-sky-100'
                    }
                  >
                    <div className="font-semibold text-[11px] mb-1 text-cyan-300">
                      {m.role === 'user' ? 'You' : 'SoSC Central Intelligence'}
                    </div>
                    <div className="leading-relaxed">{m.text}</div>
                    {Array.isArray(m.stepSummaries) && m.stepSummaries.length > 0 ? (
                      <div className="mt-1.5 pl-2 border-l border-cyan-400/35 space-y-0.5 text-sky-200/85">
                        {m.stepSummaries.map((s: string, i: number) => (
                          <div key={i}>✓ {s}</div>
                        ))}
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            ) : null}

            <div className="text-center">
              <h1 className="text-xl sm:text-2xl font-semibold text-cyan-200 tracking-tight">
                {heroHeadline}
              </h1>
              <p className="text-xs sm:text-sm text-sky-200/75 mt-0.5">{heroSubtitle}</p>
            </div>

            <form
              onSubmit={handleSubmit}
              className="w-full rounded-full p-1.5 pl-2.5 bg-slate-950/90 border border-sky-400/55 shadow-[0_0_32px_rgba(14,165,233,0.28)] flex items-center gap-2"
            >
              <button
                type="button"
                onClick={() => {
                  if (voice.listening) voice.stopListening();
                  else voice.startListening((spoken) => void sendMessageToBrain(spoken, 'voice'));
                }}
                className={`w-10 h-10 rounded-full border flex items-center justify-center transition shrink-0 cursor-pointer ${
                  voice.listening
                    ? 'bg-cyan-400/35 border-cyan-300 text-white'
                    : 'bg-cyan-500/20 border-cyan-400/45 text-cyan-200 hover:bg-cyan-400/30'
                }`}
                title={voice.sttSupported ? 'Speak to SoSC' : 'Voice input not supported in this browser'}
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
                placeholder="Speak or type your request..."
                className="flex-1 bg-transparent text-sm text-sky-50 placeholder-sky-300/55 focus:outline-none px-1 min-w-0"
              />

              {messages.length > 0 ? (
                <button
                  type="button"
                  onClick={() => setTranscriptOpen((v) => !v)}
                  className="px-2.5 py-1.5 rounded-full text-xs text-sky-300 hover:text-cyan-200 hover:bg-sky-400/10 shrink-0 cursor-pointer"
                >
                  Log ({messages.length})
                </button>
              ) : null}

              {voice.speaking || sending ? (
                <button
                  type="button"
                  onClick={handleInterrupt}
                  className="px-2.5 py-1.5 rounded-full bg-rose-500/25 border border-rose-400/60 text-xs text-rose-200 flex items-center gap-1 shrink-0 cursor-pointer"
                >
                  <Square className="w-3 h-3" />
                  Stop
                </button>
              ) : null}

              <button
                type="submit"
                disabled={sending}
                className="w-10 h-10 rounded-full bg-cyan-500/25 border border-cyan-400/60 flex items-center justify-center text-cyan-100 hover:bg-cyan-400/40 disabled:opacity-50 transition shrink-0 cursor-pointer"
                title="Send to Central Application Brain"
              >
                <ArrowRight className="w-4 h-4" />
              </button>
            </form>
          </div>

          {/* Live Synchronized Waveform */}
          <div className="lg:col-span-3 hidden sm:flex justify-end pointer-events-none">
            <canvas ref={waveformRef} width={260} height={64} className="w-full max-w-[260px] h-16" />
          </div>
        </footer>
      </div>

      {/* EXPANDABLE 8-DOMAIN BRANCH DRAWER */}
      {openBranch ? (
        <div
          className="fixed inset-0 z-30 bg-slate-950/70 backdrop-blur-sm flex justify-end"
          onClick={(e) => {
            if (e.target === e.currentTarget) setOpenBranch(null);
          }}
        >
          <div className="w-full max-w-5xl h-full bg-[#F5F7FB] text-slate-900 flex flex-col shadow-2xl border-l border-cyan-400/40 overflow-hidden">
            <div className="bg-[#050f24] text-sky-50 px-5 py-3.5 flex items-center justify-between border-b border-sky-400/25">
              <div>
                <div className="text-[11px] uppercase tracking-widest text-cyan-400 font-semibold">
                  SoSC Secondary Domain Branch
                </div>
                <div className="text-base font-bold capitalize">{openBranch}</div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onSwitchMode('everyday')}
                  className="px-2.5 py-1 rounded-full bg-sky-500/15 border border-sky-400/35 text-xs text-sky-200 hover:bg-sky-500/25 cursor-pointer"
                >
                  Classic Everyday
                </button>
                <button
                  type="button"
                  onClick={() => onSwitchMode('advanced')}
                  className="px-2.5 py-1 rounded-full bg-sky-500/15 border border-sky-400/35 text-xs text-sky-200 hover:bg-sky-500/25 cursor-pointer"
                >
                  Classic Advanced
                </button>
                <button
                  type="button"
                  onClick={() => setOpenBranch(null)}
                  className="w-8 h-8 rounded-full bg-sky-500/15 border border-sky-400/35 flex items-center justify-center text-sky-100 hover:bg-sky-500/30 cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* 8-Domain Tab Strip */}
            <div className="bg-[#081733] px-4 py-2 flex gap-1.5 overflow-x-auto border-b border-sky-400/20 shrink-0">
              {BRANCH_LABELS.map((b) => (
                <button
                  key={b.id}
                  type="button"
                  onClick={() => setOpenBranch(b.id)}
                  className={`px-3 py-1.5 rounded-full text-xs whitespace-nowrap transition cursor-pointer ${
                    openBranch === b.id
                      ? 'bg-cyan-500/30 border border-cyan-300 text-white font-semibold'
                      : 'bg-slate-900/60 border border-sky-400/20 text-sky-200 hover:border-sky-400/50'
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
                    <span className="px-2.5 py-1 rounded-full bg-cyan-50 border border-cyan-200 text-xs font-semibold text-cyan-800">
                      Active: L{autonomyLevel} {currentLevelMeta.name}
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
                          <span className="px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-700 font-medium">
                            {env.revokedAt ? 'Revoked' : `Max L${env.maxAutonomyLevel}`}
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
