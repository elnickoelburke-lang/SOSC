import {
  AlertTriangle,
  Bell,
  CheckCircle2,
  Code2,
  Lock,
  LogOut,
  Menu,
  MonitorSmartphone,
  Network,
  RefreshCw,
  Search,
  Settings,
  ShieldAlert,
  Sliders,
  Sparkles,
  Zap,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { NavSectionId, OperatorAuthStatus } from '../api';
import { SoscLogoMark } from './PanelPrimitives';

export type ExperienceMode = 'everyday' | 'advanced';

export interface TopBarTelemetry {
  operationalStatus: 'operational' | 'local_fallback' | 'error';
  connectedDevices: number;
  discoveredDevices: number;
  networksCount: number;
  activeOps: number;
  pendingCount: number;
  alertCount: number;
}

interface TopBarProps {
  experienceMode: ExperienceMode;
  onToggleExperienceMode: () => void;
  onOpenMobile: () => void;
  onNavigate: (id: NavSectionId) => void;
  onRefresh: () => void;
  refreshing: boolean;
  authStatus: OperatorAuthStatus | null;
  onOpenAuth: () => void;
  onLogout: () => void;
  inspectorOpen: boolean;
  onToggleInspector: () => void;
  telemetry: TopBarTelemetry;
}

function formatClock(now: Date): { dateStr: string; timeStr: string; tzStr: string } {
  const dateStr = now.toLocaleDateString(undefined, {
    weekday: 'short',
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });
  const timeStr = now.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
  const tzPart =
    Intl.DateTimeFormat(undefined, { timeZoneName: 'short' })
      .formatToParts(now)
      .find((p) => p.type === 'timeZoneName')?.value ?? '';
  return { dateStr, timeStr, tzStr: tzPart };
}

export function TopBar({
  experienceMode,
  onToggleExperienceMode,
  onOpenMobile,
  onNavigate,
  onRefresh,
  refreshing,
  authStatus,
  onOpenAuth,
  onLogout,
  inspectorOpen,
  onToggleInspector,
  telemetry,
}: TopBarProps) {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 30_000);
    return () => window.clearInterval(id);
  }, []);

  const { dateStr, timeStr, tzStr } = formatClock(now);

  const isHealthy = telemetry.operationalStatus === 'operational';
  const isFallback = telemetry.operationalStatus === 'local_fallback';
  const isEveryday = experienceMode === 'everyday';

  return (
    <header className="sticky top-0 z-30 h-16 bg-white border-b border-[#DCE4F2] px-3 sm:px-5 flex items-center justify-between gap-3 shadow-[0_1px_4px_rgba(15,23,42,0.04)]">
      {/* Left: Brand Lockup + Mode Indicator */}
      <div className="flex items-center gap-3 sm:gap-4 min-w-0">
        <button
          type="button"
          onClick={onOpenMobile}
          aria-label="Open navigation"
          className="lg:hidden p-2 -ml-1 text-slate-600 hover:text-cobalt-700 hover:bg-cobalt-50 rounded-lg"
        >
          <Menu className="h-5 w-5" />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('overview')}
          className="flex items-center gap-2.5 text-left group shrink-0"
        >
          <SoscLogoMark className="h-9 w-9 shrink-0" />
          <div className="leading-tight">
            <div className="text-xl font-extrabold tracking-tight text-cobalt-700 group-hover:text-cobalt-600 transition-colors">
              SoSC
            </div>
            <div className="text-[11px] font-medium text-slate-500 -mt-0.5 whitespace-nowrap">
              {isEveryday ? 'Everyday Mode' : 'Systems-of-Systems Coordination'}
            </div>
          </div>
        </button>

        {!isEveryday ? (
          <>
            <div className="hidden md:block h-8 w-px bg-[#DCE4F2] shrink-0" aria-hidden="true" />
            <button
              type="button"
              onClick={() => onNavigate(isHealthy ? 'overview' : 'settings')}
              className={`hidden md:flex items-center gap-2 px-3 py-1.5 rounded-lg border text-left transition-colors shrink-0 ${
                isHealthy
                  ? 'bg-[#EAF8EF] border-[#BBE5C8] text-emerald-900 hover:bg-[#DFF3E6]'
                  : isFallback
                  ? 'bg-amber-50 border-amber-200 text-amber-900 hover:bg-amber-100/70'
                  : 'bg-red-50 border-red-200 text-red-900 hover:bg-red-100/70'
              }`}
            >
              {isHealthy ? (
                <CheckCircle2 className="h-5 w-5 text-emerald-600 shrink-0" />
              ) : (
                <AlertTriangle className={`h-5 w-5 shrink-0 ${isFallback ? 'text-amber-600' : 'text-red-600'}`} />
              )}
              <div className="leading-tight">
                <div className="text-xs font-bold whitespace-nowrap">
                  {isHealthy ? 'Operational' : isFallback ? 'Local Fallback' : 'Offline'}
                </div>
                <div className="text-[10.5px] opacity-85 whitespace-nowrap">
                  {isHealthy ? 'All Systems Online' : isFallback ? 'Standalone Mode' : 'Check Backend'}
                </div>
              </div>
            </button>
          </>
        ) : null}
      </div>

      {/* Center: Live Clickable Instrument Counters (Advanced Mode only) */}
      {!isEveryday ? (
        <div className="hidden xl:flex items-center gap-5 px-4 border-x border-[#E6EDF8]">
          <button
            type="button"
            onClick={() => onNavigate('devices')}
            className="flex items-center gap-2 text-left group"
            title="View connected devices"
          >
            <MonitorSmartphone className="h-4 w-4 text-cobalt-600 shrink-0" />
            <div className="leading-tight">
              <div className="text-[10.5px] text-slate-500 group-hover:text-cobalt-700 whitespace-nowrap">Connected</div>
              <div className="text-sm font-bold font-mono tabular-nums text-slate-900">{telemetry.connectedDevices}</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('discovery')}
            className="flex items-center gap-2 text-left group"
            title="View discovered systems"
          >
            <Search className="h-4 w-4 text-cobalt-600 shrink-0" />
            <div className="leading-tight">
              <div className="text-[10.5px] text-slate-500 group-hover:text-cobalt-700 whitespace-nowrap">Discovered</div>
              <div className="text-sm font-bold font-mono tabular-nums text-slate-900">{telemetry.discoveredDevices}</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('topology')}
            className="flex items-center gap-2 text-left group"
            title="Inspect network topology & transports"
          >
            <Network className="h-4 w-4 text-cobalt-600 shrink-0" />
            <div className="leading-tight">
              <div className="text-[10.5px] text-slate-500 group-hover:text-cobalt-700 whitespace-nowrap">Networks</div>
              <div className="text-sm font-bold font-mono tabular-nums text-slate-900">{telemetry.networksCount}</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('operations')}
            className="flex items-center gap-2 text-left group"
            title="Open Operations Center"
          >
            <Zap className="h-4 w-4 text-cobalt-600 shrink-0" />
            <div className="leading-tight">
              <div className="text-[10.5px] text-slate-500 group-hover:text-cobalt-700 whitespace-nowrap">Active Ops</div>
              <div className="text-sm font-bold font-mono tabular-nums text-slate-900">{telemetry.activeOps}</div>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('security')}
            className="flex items-center gap-2 text-left group"
            title="Review pending permission approvals"
          >
            <ShieldAlert className="h-4 w-4 text-cobalt-600 shrink-0" />
            <div className="leading-tight">
              <div className="text-[10.5px] text-slate-500 group-hover:text-cobalt-700 whitespace-nowrap">Pending</div>
              <div className="text-sm font-bold font-mono tabular-nums text-slate-900">{telemetry.pendingCount}</div>
            </div>
          </button>
        </div>
      ) : null}

      {/* Right: Mode Toggle + Notifications + Settings + Account */}
      <div className="flex items-center gap-2 sm:gap-2.5 shrink-0">
        {!isEveryday ? (
          <div className="hidden sm:block text-right leading-tight pr-2 border-r border-[#E6EDF8]">
            <div className="text-[11px] font-medium text-slate-500 whitespace-nowrap">{dateStr}</div>
            <div className="flex items-baseline justify-end gap-1">
              <span className="text-base font-bold font-mono tabular-nums text-slate-900">{timeStr}</span>
              {tzStr ? <span className="text-[10px] font-medium text-slate-500">{tzStr}</span> : null}
            </div>
          </div>
        ) : null}

        {/* Seamless Everyday / Advanced Mode Switcher */}
        <button
          type="button"
          onClick={onToggleExperienceMode}
          title={isEveryday ? 'Switch to Advanced Mode for technical diagnostics' : 'Switch back to Everyday Mode'}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap shrink-0 ${
            isEveryday
              ? 'bg-[#F4F8FF] text-cobalt-700 border-[#C5D8F8] hover:bg-cobalt-50'
              : 'bg-violet-50 text-violet-800 border-violet-200 hover:bg-violet-100'
          }`}
        >
          {isEveryday ? <Sliders className="h-3.5 w-3.5" /> : <Sparkles className="h-3.5 w-3.5" />}
          <span className="hidden sm:inline">{isEveryday ? 'Advanced' : 'Everyday Mode'}</span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate(telemetry.pendingCount > 0 ? 'security' : 'operations')}
          aria-label="Notifications"
          title={
            telemetry.pendingCount > 0
              ? `${telemetry.pendingCount} item(s) waiting for your attention`
              : 'View recent activity'
          }
          className="relative p-2 rounded-lg text-cobalt-700 hover:bg-cobalt-50 transition-colors"
        >
          <Bell className="h-4 w-4" />
          {(isEveryday ? telemetry.pendingCount : telemetry.alertCount) > 0 ? (
            <span className="absolute top-1 right-1 min-w-[16px] h-4 px-1 rounded-full bg-red-600 text-white text-[10px] font-mono font-bold flex items-center justify-center leading-none">
              {(isEveryday ? telemetry.pendingCount : telemetry.alertCount) > 9
                ? '9+'
                : isEveryday
                ? telemetry.pendingCount
                : telemetry.alertCount}
            </span>
          ) : null}
        </button>

        {!isEveryday ? (
          <button
            type="button"
            onClick={onToggleInspector}
            aria-pressed={inspectorOpen}
            title="Inspect raw live JSON state"
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap shrink-0 ${
              inspectorOpen
                ? 'bg-violet-50 text-violet-700 border-violet-300'
                : 'bg-white text-slate-700 border-[#DCE4F2] hover:border-violet-300 hover:text-violet-700'
            }`}
          >
            <Code2 className="h-3.5 w-3.5" />
            <span className="hidden md:inline">Inspect</span>
          </button>
        ) : null}

        <button
          type="button"
          onClick={onRefresh}
          disabled={refreshing}
          aria-label="Refresh status"
          title="Refresh"
          className="p-2 rounded-lg text-cobalt-700 hover:bg-cobalt-50 transition-colors disabled:opacity-50"
        >
          <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
        </button>

        <button
          type="button"
          onClick={() => onNavigate('settings')}
          aria-label="Settings"
          title="Open Settings"
          className="hidden sm:inline-flex p-2 rounded-lg text-cobalt-700 hover:bg-cobalt-50 transition-colors"
        >
          <Settings className="h-4 w-4" />
        </button>

        {authStatus?.authenticated ? (
          <button
            type="button"
            onClick={onLogout}
            title={`Signed in as ${authStatus.operatorId ?? 'operator'} — Sign out`}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-slate-700 bg-white border border-[#DCE4F2] rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
          >
            <LogOut className="h-3.5 w-3.5 text-cobalt-700" />
            <span className="hidden lg:inline">Sign Out</span>
          </button>
        ) : (
          <button
            type="button"
            onClick={onOpenAuth}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white sosc-cobalt-btn rounded-lg transition-colors whitespace-nowrap shrink-0 shadow-xs"
          >
            <Lock className="h-3.5 w-3.5" />
            <span>{authStatus?.mode === 'unclaimed' ? 'Set Up Access' : 'Sign In'}</span>
          </button>
        )}
      </div>
    </header>
  );
}
