import {
  Activity,
  AlertCircle,
  CheckCircle2,
  ChevronRight,
  Clock,
  Laptop,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Sliders,
  Smartphone,
  Tablet,
  Wifi,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { NavSectionId, soscApi } from '../api';
import {
  classifyEverydayDeviceKind,
  deriveEverydayBrainState,
  EverydayDeviceKind,
  getEverydayDeviceStatus,
  getFriendlyDeviceName,
  getGreetingByHour,
  humanizeAuditEvent,
} from '../utils/everydayLanguage';

interface EverydayHomeViewProps {
  overview: any;
  systems: any[];
  securityData: any;
  orchestrationData: any;
  supervisorData: any;
  eacData: any;
  loadError: string | null;
  onNavigate: (target: NavSectionId) => void;
  onSelectDevice: (systemId: string) => void;
  onSwitchToAdvanced: () => void;
  onRefresh: () => Promise<void>;
}

function DeviceKindIcon({ kind }: { kind: EverydayDeviceKind }) {
  switch (kind) {
    case 'phone':
      return <Smartphone className="h-5 w-5 text-cobalt-700" />;
    case 'computer':
      return <Laptop className="h-5 w-5 text-cobalt-700" />;
    case 'tablet':
      return <Tablet className="h-5 w-5 text-cobalt-700" />;
    default:
      return <Wifi className="h-5 w-5 text-cobalt-700" />;
  }
}

export function EverydayHomeView({
  overview,
  systems,
  securityData,
  orchestrationData,
  supervisorData,
  eacData,
  loadError,
  onNavigate,
  onSelectDevice,
  onSwitchToAdvanced,
  onRefresh,
}: EverydayHomeViewProps) {
  const [findingLocal, setFindingLocal] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  const pendingSecurityRequests: any[] = (securityData?.requests ?? []).filter((r: any) => r.status === 'pending');
  const pendingProposals: any[] = (supervisorData?.proposals ?? []).filter(
    (p: any) => p.status === 'pending_operator_approval'
  );
  const pendingPlans: any[] = (orchestrationData?.plans ?? []).filter((p: any) => p.status === 'awaiting_approval');
  const totalAttentionCount = pendingSecurityRequests.length + pendingProposals.length + pendingPlans.length;

  const activeOpsCount =
    ((orchestrationData?.plans ?? []).filter((p: any) => p.status === 'executing').length) +
    ((eacData?.commands ?? []).filter((c: any) => c.status === 'executing').length);

  const brainStatus = deriveEverydayBrainState({
    loadError,
    operationalStatus: overview?.framework?.operationalStatus,
    pendingCount: totalAttentionCount,
    activeOpsCount,
  });

  const pendingTargetIds = useMemo(
    () => new Set<string>(pendingSecurityRequests.map((r: any) => String(r.targetSystemId || ''))),
    [pendingSecurityRequests]
  );

  const systemNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of systems) {
      map.set(s.systemId, getFriendlyDeviceName(s));
    }
    return map;
  }, [systems]);

  const recentEvents = useMemo(() => {
    const audits: any[] = securityData?.audits ?? [];
    return audits.slice(0, 4).map((a) => humanizeAuditEvent(a, systemNameMap));
  }, [securityData, systemNameMap]);

  const greeting = getGreetingByHour();

  async function handleQuickFindThisDevice() {
    setFindingLocal(true);
    setFeedback(null);
    try {
      await soscApi.discoverLocalHost();
      await onRefresh();
      setFeedback({
        tone: 'ok',
        text: 'We checked this device. Open Devices to finish connecting it.',
      });
    } catch (err) {
      setFeedback({
        tone: 'err',
        text: (err as Error).message || 'Could not check this device right now. Please try again.',
      });
    } finally {
      setFindingLocal(false);
    }
  }

  return (
    <div className="max-w-3xl mx-auto space-y-6 pb-20 lg:pb-8">
      {/* 1. Friendly Welcome Section */}
      <section className="pt-1 space-y-1">
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900">{greeting}</h1>
        <p className="text-sm sm:text-base text-slate-600">Everything is ready when you are.</p>
      </section>

      {feedback ? (
        <div
          className={`px-4 py-3 rounded-xl border text-sm flex flex-wrap items-center justify-between gap-3 ${
            feedback.tone === 'ok'
              ? 'bg-cobalt-50 border-cobalt-200 text-cobalt-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          <span>{feedback.text}</span>
          {feedback.tone === 'ok' ? (
            <button
              type="button"
              onClick={() => onNavigate('discovery')}
              className="font-semibold text-cobalt-700 hover:underline"
            >
              View found devices
            </button>
          ) : null}
        </div>
      ) : null}

      {/* 2. Central Brain Simple Status Card (No internal telemetry or diagnostics) */}
      <section
        className={`rounded-2xl border p-5 sm:p-6 shadow-xs transition-colors ${
          brainStatus.state === 'unavailable'
            ? 'bg-red-50/70 border-red-200'
            : brainStatus.state === 'needs_attention'
            ? 'bg-amber-50/70 border-amber-200'
            : 'bg-white border-[#DCE4F2]'
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3.5 min-w-0">
            <div
              className={`h-11 w-11 rounded-2xl flex items-center justify-center shrink-0 ${
                brainStatus.state === 'unavailable'
                  ? 'bg-red-100 text-red-700'
                  : brainStatus.state === 'needs_attention'
                  ? 'bg-amber-100 text-amber-700'
                  : 'bg-emerald-50 text-emerald-600'
              }`}
            >
              {brainStatus.state === 'unavailable' ? (
                <AlertCircle className="h-6 w-6" />
              ) : brainStatus.state === 'needs_attention' ? (
                <Clock className="h-6 w-6" />
              ) : (
                <CheckCircle2 className="h-6 w-6" />
              )}
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="text-base sm:text-lg font-bold text-slate-900">{brainStatus.headline}</h2>
                <span
                  className={`inline-flex items-center gap-1.5 text-xs font-semibold ${
                    brainStatus.state === 'unavailable'
                      ? 'text-red-700'
                      : brainStatus.state === 'needs_attention'
                      ? 'text-amber-800'
                      : 'text-emerald-700'
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      brainStatus.state === 'unavailable'
                        ? 'bg-red-500'
                        : brainStatus.state === 'needs_attention'
                        ? 'bg-amber-500'
                        : 'bg-emerald-500'
                    }`}
                  />
                  {brainStatus.badgeText}
                </span>
              </div>
              <p className="text-sm text-slate-600 mt-1">{brainStatus.summary}</p>
            </div>
          </div>

          {brainStatus.state === 'needs_attention' ? (
            <button
              type="button"
              onClick={() =>
                onNavigate(pendingSecurityRequests.length > 0 ? 'security' : 'operations')
              }
              className="px-4 py-2 text-sm font-semibold text-white sosc-cobalt-btn rounded-xl shadow-xs whitespace-nowrap"
            >
              Review now
            </button>
          ) : brainStatus.state === 'unavailable' ? (
            <button
              type="button"
              onClick={() => void onRefresh()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-semibold text-red-800 bg-white border border-red-300 hover:bg-red-50 rounded-xl whitespace-nowrap"
            >
              <RefreshCw className="h-4 w-4" />
              <span>Try reconnecting</span>
            </button>
          ) : null}
        </div>
      </section>

      {/* 3. Your Devices Section */}
      <section className="rounded-2xl bg-white border border-[#DCE4F2] shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-[#E6EDF8] flex items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-900">Your devices</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              {systems.length > 0
                ? 'SoSC automatically keeps your connected devices working together.'
                : 'Connect your phone, computer, or nearby devices to get started.'}
            </p>
          </div>
          {systems.length > 0 ? (
            <button
              type="button"
              onClick={() => onNavigate('devices')}
              className="text-xs font-semibold text-cobalt-700 hover:text-cobalt-800 hover:underline whitespace-nowrap"
            >
              Manage all
            </button>
          ) : null}
        </div>

        {systems.length === 0 ? (
          <div className="p-6 text-center space-y-3">
            <div className="mx-auto h-12 w-12 rounded-2xl bg-cobalt-50 text-cobalt-700 flex items-center justify-center">
              <Smartphone className="h-6 w-6" />
            </div>
            <div className="max-w-sm mx-auto">
              <div className="text-sm font-semibold text-slate-900">No devices connected yet</div>
              <p className="text-xs text-slate-500 mt-1">
                Start by checking this device or searching for nearby devices you want to connect.
              </p>
            </div>
            <div className="flex flex-wrap items-center justify-center gap-2.5 pt-1">
              <button
                type="button"
                disabled={findingLocal}
                onClick={() => void handleQuickFindThisDevice()}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-white sosc-cobalt-btn rounded-xl shadow-xs disabled:opacity-50"
              >
                <Search className="h-4 w-4" />
                <span>{findingLocal ? 'Checking...' : 'Check this device'}</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('discovery')}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-cobalt-700 bg-cobalt-50 hover:bg-cobalt-100 border border-cobalt-200 rounded-xl"
              >
                <Plus className="h-4 w-4" />
                <span>Connect another device</span>
              </button>
            </div>
          </div>
        ) : (
          <>
            <div className="divide-y divide-[#EDF2FA]">
              {systems.slice(0, 5).map((sys: any) => {
                const kind = classifyEverydayDeviceKind(sys);
                const friendlyName = getFriendlyDeviceName(sys);
                const status = getEverydayDeviceStatus(sys, pendingTargetIds);
                const isConnected = status === 'Connected';
                const needsPerm = status === 'Needs permission';

                return (
                  <button
                    key={sys.systemId}
                    type="button"
                    onClick={() => onSelectDevice(sys.systemId)}
                    className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[#F7FAFF] transition-colors"
                  >
                    <div className="flex items-center gap-3.5 min-w-0">
                      <div className="h-10 w-10 rounded-xl bg-[#EDF3FC] flex items-center justify-center shrink-0">
                        <DeviceKindIcon kind={kind} />
                      </div>
                      <div className="min-w-0">
                        <div className="text-sm font-semibold text-slate-900 truncate">{friendlyName}</div>
                        <div className="text-xs text-slate-500 mt-0.5">{status}</div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2.5 shrink-0">
                      <span
                        className={`inline-flex items-center gap-1.5 text-xs font-semibold ${
                          isConnected
                            ? 'text-emerald-700'
                            : needsPerm
                            ? 'text-amber-700'
                            : 'text-slate-500'
                        }`}
                      >
                        <span
                          className={`h-2 w-2 rounded-full ${
                            isConnected
                              ? 'bg-emerald-500'
                              : needsPerm
                              ? 'bg-amber-500'
                              : 'bg-slate-400'
                          }`}
                        />
                        <span>{isConnected ? 'Online' : status}</span>
                      </span>
                      <ChevronRight className="h-4 w-4 text-slate-400" />
                    </div>
                  </button>
                );
              })}
            </div>

            <div className="p-4 bg-[#FAFBFD] border-t border-[#E6EDF8]">
              <button
                type="button"
                onClick={() => onNavigate('discovery')}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white sosc-cobalt-btn rounded-xl shadow-xs transition-all"
              >
                <Plus className="h-4 w-4" />
                <span>Connect another device</span>
              </button>
            </div>
          </>
        )}
      </section>

      {/* 4. Quick Actions: What would you like to do? */}
      <section className="space-y-3">
        <h2 className="text-base font-bold text-slate-900 px-0.5">What would you like to do?</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
          <button
            type="button"
            onClick={() => onNavigate('share')}
            className="p-4 rounded-2xl bg-white border border-[#DCE4F2] hover:border-cobalt-300 hover:shadow-sm transition-all text-left flex items-start gap-3.5 group"
          >
            <div className="h-10 w-10 rounded-xl bg-cobalt-50 text-cobalt-700 flex items-center justify-center shrink-0 group-hover:bg-cobalt-600 group-hover:text-white transition-colors">
              <Send className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-bold text-slate-900">Share information</div>
              <div className="text-xs text-slate-600 mt-0.5">Send information between devices.</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('discovery')}
            className="p-4 rounded-2xl bg-white border border-[#DCE4F2] hover:border-cobalt-300 hover:shadow-sm transition-all text-left flex items-start gap-3.5 group"
          >
            <div className="h-10 w-10 rounded-xl bg-cobalt-50 text-cobalt-700 flex items-center justify-center shrink-0 group-hover:bg-cobalt-600 group-hover:text-white transition-colors">
              <Search className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-bold text-slate-900">Find devices</div>
              <div className="text-xs text-slate-600 mt-0.5">Discover available devices.</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('operations')}
            className="p-4 rounded-2xl bg-white border border-[#DCE4F2] hover:border-violet-300 hover:shadow-sm transition-all text-left flex items-start gap-3.5 group"
          >
            <div className="h-10 w-10 rounded-xl bg-violet-50 text-violet-700 flex items-center justify-center shrink-0 group-hover:bg-violet-600 group-hover:text-white transition-colors">
              <Activity className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-bold text-slate-900">My activities</div>
              <div className="text-xs text-slate-600 mt-0.5">View and manage operations.</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('security')}
            className="p-4 rounded-2xl bg-white border border-[#DCE4F2] hover:border-emerald-300 hover:shadow-sm transition-all text-left flex items-start gap-3.5 group"
          >
            <div className="h-10 w-10 rounded-xl bg-emerald-50 text-emerald-700 flex items-center justify-center shrink-0 group-hover:bg-emerald-600 group-hover:text-white transition-colors">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <div className="text-sm font-bold text-slate-900">Security and access</div>
              <div className="text-xs text-slate-600 mt-0.5">Manage who has access.</div>
            </div>
          </button>
        </div>
      </section>

      {/* 5. Recent Activity (Plain-language descriptions) */}
      <section className="rounded-2xl bg-white border border-[#DCE4F2] shadow-xs overflow-hidden">
        <div className="px-5 py-4 border-b border-[#E6EDF8] flex items-center justify-between gap-3">
          <h2 className="text-base font-bold text-slate-900">Recent activity</h2>
          <button
            type="button"
            onClick={() => onNavigate('audit')}
            className="text-xs font-semibold text-cobalt-700 hover:text-cobalt-800 hover:underline"
          >
            See all
          </button>
        </div>

        {recentEvents.length === 0 ? (
          <div className="p-5 text-sm text-slate-500">
            No recent activity yet. Device connections, shared information, and security checks will appear here.
          </div>
        ) : (
          <ul className="divide-y divide-[#EDF2FA]">
            {recentEvents.map((ev) => (
              <li key={ev.id} className="px-5 py-3.5 flex items-start justify-between gap-3">
                <div className="flex items-start gap-3 min-w-0">
                  {ev.status === 'failed' ? (
                    <AlertCircle className="h-4 w-4 text-red-600 mt-0.5 shrink-0" />
                  ) : ev.status === 'pending' ? (
                    <Clock className="h-4 w-4 text-amber-600 mt-0.5 shrink-0" />
                  ) : (
                    <CheckCircle2 className="h-4 w-4 text-emerald-600 mt-0.5 shrink-0" />
                  )}
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900">{ev.title}</div>
                    <div className="text-xs text-slate-600 mt-0.5">{ev.description}</div>
                  </div>
                </div>
                <span className="text-xs text-slate-400 whitespace-nowrap shrink-0">{ev.timeLabel}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Optional access to Advanced Mode — never forced */}
      <section className="rounded-2xl bg-[#EEF3FC] border border-[#D4E2F8] px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-xs text-slate-700">
          <Sliders className="h-4 w-4 text-cobalt-700 shrink-0" />
          <span>Need engineering diagnostics, protocol tools, or hardware inspection?</span>
        </div>
        <button
          type="button"
          onClick={onSwitchToAdvanced}
          className="text-xs font-semibold text-cobalt-700 hover:text-cobalt-900 hover:underline whitespace-nowrap"
        >
          Switch to Advanced Mode
        </button>
      </section>
    </div>
  );
}
