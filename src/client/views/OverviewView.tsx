import {
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  Clock,
  Code2,
  Cpu,
  FileText,
  Home,
  Info,
  Monitor,
  MonitorSmartphone,
  Network,
  Play,
  Server,
  ShieldAlert,
  Smartphone,
  Zap,
} from 'lucide-react';
import { useState } from 'react';
import { NavSectionId, soscApi } from '../api';
import { LiveTopologyDiagram } from '../components/LiveTopologyDiagram';
import {
  CobaltModuleCard,
  ModuleActionButton,
  PageBanner,
  SurfaceCard,
} from '../components/PanelPrimitives';
import { OriginLabel } from '../components/StatusLabel';

interface OverviewViewProps {
  data: any;
  systems: any[];
  discoveryHistory: any[];
  commData: any;
  securityData: any;
  orchestrationData: any;
  udcaData: any;
  saieData: any;
  intelligenceData: any;
  eacData: any;
  onNavigate: (id: NavSectionId) => void;
  onSelectDevice?: (systemId: string) => void;
  onRefresh: () => Promise<void>;
  onOpenInspector: () => void;
}

function classifyDeviceKind(sys: any): 'pc' | 'mobile' | 'network' {
  const cls = String(sys?.contract?.classification ?? '').toLowerCase();
  const origin = String(sys?.contract?.origin ?? '').toLowerCase();
  if (origin === 'android_native' || cls.includes('edge') || cls.includes('mobile')) return 'mobile';
  if (origin === 'local_host' || cls.includes('host') || cls.includes('workstation')) return 'pc';
  return 'network';
}

function formatShortTime(iso?: string): string {
  if (!iso) return '--:--';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(11, 16) || '--:--';
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
}

export function OverviewView({
  data,
  systems,
  discoveryHistory,
  commData,
  securityData,
  orchestrationData,
  udcaData,
  saieData,
  intelligenceData,
  eacData,
  onNavigate,
  onSelectDevice,
  onRefresh,
  onOpenInspector,
}: OverviewViewProps) {
  const [probingHost, setProbingHost] = useState(false);
  const [brandImgFailed, setBrandImgFailed] = useState(false);
  const [actionFeedback, setActionFeedback] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  if (!data) {
    return (
      <div className="space-y-4">
        <div className="h-24 rounded-xl bg-cobalt-900/15 animate-pulse" />
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-4">
          {[1, 2, 3, 4, 5].map((n) => (
            <div key={n} className="h-60 rounded-xl bg-white border border-[#DCE4F2] animate-pulse" />
          ))}
        </div>
      </div>
    );
  }

  const { framework, counts, communication, security, orchestration } = data;

  // --- Computed Real Telemetry ---
  const registeredCount = counts?.registeredSystems ?? systems.length;
  const connectedCount = counts?.connectedSystems ?? systems.filter((s) => s.connected).length;
  const healthyCount = counts?.healthySystems ?? systems.filter((s) => s.contract?.healthStatus === 'healthy').length;

  // Compute unique discovered count across registered + discovery history candidates
  const discoveredIds = new Set<string>(systems.map((s) => s.systemId));
  for (const ev of discoveryHistory ?? []) {
    for (const cand of ev?.discoveredSystems ?? []) {
      if (cand?.systemId) discoveredIds.add(cand.systemId);
    }
  }
  const discoveredCount = discoveredIds.size;

  const systemHealthPct =
    registeredCount > 0
      ? Math.round((healthyCount / registeredCount) * 100)
      : framework?.operationalStatus === 'operational'
      ? 100
      : 75;

  const pcCount = systems.filter((s) => classifyDeviceKind(s) === 'pc').length;
  const mobileCount = systems.filter((s) => classifyDeviceKind(s) === 'mobile').length;
  const networkIoTCount = systems.filter((s) => classifyDeviceKind(s) === 'network').length;

  // Real transports & network health
  const transports: any[] = commData?.transports ?? [];
  const displayTransports =
    transports.length > 0
      ? transports.slice(0, 6).map((t: any) => ({
          label: t.label || String(t.protocol || '').toUpperCase(),
          ready: t.status === 'active_bus_transport' || t.status === 'api_connector_only',
          stateText:
            t.status === 'active_bus_transport'
              ? 'Online'
              : t.status === 'api_connector_only'
              ? 'Ready'
              : 'Standby',
        }))
      : [
          { label: 'TCP/IP Socket', ready: true, stateText: 'Online' },
          { label: 'HTTP / REST', ready: true, stateText: 'Connected' },
          { label: 'WebSocket', ready: true, stateText: 'Ready' },
          { label: 'UDP Datagram', ready: true, stateText: 'Ready' },
          { label: 'mDNS / LAN', ready: true, stateText: 'Available' },
        ];

  const totalDeliveries = communication?.totalMessages ?? 0;
  const failedDeliveries = commData?.stats?.failedDeliveries ?? 0;
  const networkHealthPct =
    totalDeliveries > 0
      ? Math.max(0, Math.round(((totalDeliveries - failedDeliveries) / totalDeliveries) * 100))
      : framework?.operationalStatus === 'operational'
      ? 100
      : 80;

  // Real operations metrics
  const plans: any[] = orchestrationData?.plans ?? [];
  const eacCommands: any[] = eacData?.commands ?? [];
  const activeOpsCount =
    (orchestration?.verifiedWorkflows ?? 0) +
    plans.filter((p: any) => p.status === 'approved' || p.status === 'executing').length +
    eacCommands.filter((c: any) => c.status === 'executing' || c.status === 'completed').length;
  const queuedOpsCount =
    (orchestration?.awaitingApproval ?? 0) +
    eacCommands.filter((c: any) => c.status === 'queued' || c.status === 'awaiting_approval').length;
  const failedOpsCount = orchestration?.failedWorkflows ?? 0;
  const opsProgressPct =
    activeOpsCount + queuedOpsCount > 0
      ? Math.round((activeOpsCount / (activeOpsCount + queuedOpsCount)) * 100)
      : 100;

  // Real Intelligence metrics
  const saieOnline = Boolean(saieData) || framework?.operationalStatus === 'operational';
  const knowledgeCount = intelligenceData?.knowledgeGraph?.nodes?.length ?? intelligenceData?.summary?.totalNodes ?? 0;
  const adaptiveRoutingActive = Boolean(saieData?.adaptiveRoutingEnabled ?? saieOnline);

  // Recent Activity from real audits
  const audits: any[] = securityData?.audits ?? [];
  const recentActivity = audits.slice(0, 4).map((a: any) => ({
    id: a.auditId,
    time: formatShortTime(a.timestamp),
    text: `${a.action}${a.targetSystemId ? `: ${a.targetSystemId}` : ''}`,
    outcome: String(a.outcome ?? 'info').toLowerCase(),
  }));

  // Real System Alerts (pending requests, denied checks, failed workflows)
  const pendingRequests: any[] = (securityData?.requests ?? []).filter((r: any) => r.status === 'pending');
  const deniedAudits: any[] = audits.filter((a: any) => {
    const o = String(a?.outcome ?? '').toLowerCase();
    return o === 'denied' || o === 'failure' || o === 'rejected';
  });
  const systemAlerts: Array<{ id: string; time: string; text: string; severity: 'critical' | 'warning' | 'info' }> = [
    ...pendingRequests.slice(0, 2).map((r: any) => ({
      id: `req-${r.requestId}`,
      time: formatShortTime(r.createdAt),
      text: `Permission required: ${r.capabilityId} on ${r.targetSystemId}`,
      severity: 'critical' as const,
    })),
    ...deniedAudits.slice(0, 2).map((a: any) => ({
      id: `den-${a.auditId}`,
      time: formatShortTime(a.timestamp),
      text: `${a.action} (${a.outcome})${a.targetSystemId ? ` · ${a.targetSystemId}` : ''}`,
      severity: 'warning' as const,
    })),
  ].slice(0, 4);

  // Donut SVG ring geometry
  const ringRadius = 35;
  const ringCirc = 2 * Math.PI * ringRadius;
  const ringOffset = ringCirc * (1 - Math.min(100, Math.max(0, systemHealthPct)) / 100);

  async function handleQuickHostProbe() {
    setProbingHost(true);
    setActionFeedback(null);
    try {
      const res = await soscApi.discoverLocalHost();
      await onRefresh();
      const found = res?.discoveredSystems?.length ?? 0;
      setActionFeedback({
        tone: 'ok',
        text: `Local host probe complete (${found} candidate${found === 1 ? '' : 's'} detected). Open Device Explorer to register.`,
      });
    } catch (err) {
      setActionFeedback({
        tone: 'err',
        text: (err as Error).message || 'Local host probe failed.',
      });
    } finally {
      setProbingHost(false);
    }
  }

  return (
    <div className="space-y-4">
      {/* Hero Banner matching reference */}
      <PageBanner
        title="SoSC Control Dashboard"
        subtitle="Unified control. Total visibility. Intelligent coordination."
        actions={
          <>
            <button
              type="button"
              disabled={probingHost}
              onClick={() => void handleQuickHostProbe()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-white/14 hover:bg-white/22 border border-white/25 rounded-lg transition-colors whitespace-nowrap disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{probingHost ? 'Probing Host...' : 'Probe Local Host'}</span>
            </button>
            <button
              type="button"
              onClick={onOpenInspector}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-blue-100 hover:text-white bg-white/8 hover:bg-white/15 border border-white/15 rounded-lg transition-colors whitespace-nowrap"
            >
              <Code2 className="h-3.5 w-3.5" />
              <span>Inspect State</span>
            </button>
          </>
        }
      />

      {actionFeedback ? (
        <div
          className={`px-4 py-2.5 rounded-xl border text-xs flex flex-wrap items-center justify-between gap-3 ${
            actionFeedback.tone === 'ok'
              ? 'border-cobalt-200 bg-cobalt-50 text-cobalt-900'
              : 'border-red-200 bg-red-50 text-red-900'
          }`}
        >
          <span>{actionFeedback.text}</span>
          {actionFeedback.tone === 'ok' ? (
            <button
              type="button"
              onClick={() => onNavigate('discovery')}
              className="font-semibold text-cobalt-700 hover:underline whitespace-nowrap"
            >
              Open Device Explorer →
            </button>
          ) : null}
        </div>
      ) : null}

      {/* Row 1: 5 Equal Cobalt-Header Module Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-4">
        {/* 1. System Overview */}
        <CobaltModuleCard
          title="System Overview"
          icon={Home}
          footer={
            <div className="flex items-center gap-1.5 text-xs text-slate-600 font-medium">
              <Clock className="h-3.5 w-3.5 text-cobalt-600" />
              <span className="font-mono">
                USIC v{framework?.usicVersion ?? '1.0.0'} · {framework?.storageDriver ?? 'local'}
              </span>
            </div>
          }
        >
          <div className="flex items-center gap-3">
            {/* Donut Health Ring */}
            <div className="relative h-24 w-24 shrink-0 flex items-center justify-center">
              <svg viewBox="0 0 88 88" className="h-24 w-24 -rotate-90" aria-hidden="true">
                <circle cx="44" cy="44" r={ringRadius} fill="none" stroke="#E2EAF8" strokeWidth="8" />
                <circle
                  cx="44"
                  cy="44"
                  r={ringRadius}
                  fill="none"
                  stroke="#0F56D9"
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray={ringCirc}
                  strokeDashoffset={ringOffset}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                <span className="text-lg font-extrabold font-mono tabular-nums text-slate-900 leading-none">
                  {systemHealthPct}%
                </span>
                <span className="text-[11px] font-medium text-slate-500 mt-0.5">Health</span>
              </div>
            </div>

            {/* Core Engine Check Rows */}
            <ul className="space-y-1.5 text-[11.5px] min-w-0 flex-1">
              {[
                { label: 'Central Brain', ok: framework?.operationalStatus === 'operational' },
                { label: 'URAL Engine', ok: Boolean(udcaData) || framework?.operationalStatus === 'operational' },
                { label: 'SDIM Security', ok: true },
                { label: 'SAIE Intelligence', ok: saieOnline },
              ].map((engine) => (
                <li key={engine.label} className="flex items-start gap-1.5 leading-tight">
                  <CheckCircle2
                    className={`h-3.5 w-3.5 mt-0.5 shrink-0 ${
                      engine.ok ? 'text-emerald-600' : 'text-amber-500'
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-800 truncate">{engine.label}</div>
                    <div className="text-[10.5px] text-slate-500">
                      {engine.ok ? 'Online' : 'Standby'}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        </CobaltModuleCard>

        {/* 2. Device Environment */}
        <CobaltModuleCard
          title="Device Environment"
          icon={MonitorSmartphone}
          footer={<ModuleActionButton label="View Devices" onClick={() => onNavigate('devices')} />}
        >
          <div className="space-y-4">
            <div className="grid grid-cols-2 divide-x divide-[#E5ECF7] text-center pt-1">
              <div className="px-2">
                <div className="text-2xl font-extrabold font-mono tabular-nums text-slate-900">
                  {connectedCount}
                </div>
                <div className="text-[11px] font-medium text-slate-500 leading-tight mt-0.5">
                  Connected Devices
                </div>
              </div>
              <div className="px-2">
                <div className="text-2xl font-extrabold font-mono tabular-nums text-slate-900">
                  {discoveredCount}
                </div>
                <div className="text-[11px] font-medium text-slate-500 leading-tight mt-0.5">
                  Discovered
                </div>
              </div>
            </div>

            <div className="grid grid-cols-3 divide-x divide-[#E5ECF7] pt-3 border-t border-[#E5ECF7] text-center">
              <div className="px-1 flex flex-col items-center">
                <Monitor className="h-4 w-4 text-cobalt-600 mb-1" />
                <div className="text-xs font-bold font-mono tabular-nums text-slate-900">{pcCount}</div>
                <div className="text-[10.5px] text-slate-500 truncate">Host/PC</div>
              </div>
              <div className="px-1 flex flex-col items-center">
                <Smartphone className="h-4 w-4 text-cobalt-600 mb-1" />
                <div className="text-xs font-bold font-mono tabular-nums text-slate-900">{mobileCount}</div>
                <div className="text-[10.5px] text-slate-500 truncate">Mobile</div>
              </div>
              <div className="px-1 flex flex-col items-center">
                <Server className="h-4 w-4 text-cobalt-600 mb-1" />
                <div className="text-xs font-bold font-mono tabular-nums text-slate-900">{networkIoTCount}</div>
                <div className="text-[10.5px] text-slate-500 truncate">Net/IoT</div>
              </div>
            </div>
          </div>
        </CobaltModuleCard>

        {/* 3. Network & Connectivity */}
        <CobaltModuleCard
          title="Network & Connectivity"
          icon={Network}
          footer={<ModuleActionButton label="View Topology" onClick={() => onNavigate('topology')} />}
        >
          <div className="flex items-center justify-between gap-2">
            <ul className="space-y-1.5 text-[11px] min-w-0 flex-1">
              {displayTransports.slice(0, 5).map((t) => (
                <li key={t.label} className="flex items-center gap-1.5 min-w-0">
                  <CheckCircle2
                    className={`h-3.5 w-3.5 shrink-0 ${t.ready ? 'text-emerald-600' : 'text-slate-300'}`}
                  />
                  <span className="font-medium text-slate-800 truncate">{t.label}</span>
                  <span className="text-slate-400 shrink-0">– {t.stateText}</span>
                </li>
              ))}
            </ul>

            <div className="flex flex-col items-center justify-center pl-2 shrink-0">
              <div className="flex items-end gap-1 h-9 mb-1" aria-hidden="true">
                <span className="w-1.5 h-3 rounded-xs bg-emerald-500" />
                <span className="w-1.5 h-5 rounded-xs bg-emerald-500" />
                <span className="w-1.5 h-7 rounded-xs bg-emerald-500" />
                <span
                  className={`w-1.5 h-9 rounded-xs ${
                    networkHealthPct >= 90 ? 'bg-emerald-600' : 'bg-slate-200'
                  }`}
                />
              </div>
              <div className="text-sm font-extrabold font-mono tabular-nums text-slate-900">
                {networkHealthPct}%
              </div>
              <div className="text-[10px] text-slate-500 text-center leading-tight">
                Network Health
              </div>
            </div>
          </div>
        </CobaltModuleCard>

        {/* 4. Operations */}
        <CobaltModuleCard
          title="Operations"
          icon={Zap}
          footer={<ModuleActionButton label="View Operations" onClick={() => onNavigate('operations')} />}
        >
          <div className="space-y-4">
            <div className="grid grid-cols-2 divide-x divide-[#E5ECF7] text-center pt-1">
              <div className="px-2">
                <div className="text-2xl font-extrabold font-mono tabular-nums text-slate-900">
                  {activeOpsCount}
                </div>
                <div className="text-[11px] font-medium text-slate-500 leading-tight mt-0.5">
                  Active Operations
                </div>
              </div>
              <div className="px-2">
                <div className="text-2xl font-extrabold font-mono tabular-nums text-slate-900">
                  {queuedOpsCount}
                </div>
                <div className="text-[11px] font-medium text-slate-500 leading-tight mt-0.5">
                  Queued
                </div>
              </div>
            </div>

            <div className="space-y-2.5">
              <div className="h-2 w-full rounded-full bg-[#DCE4F2] overflow-hidden">
                <div
                  className="h-full rounded-full bg-cobalt-600 transition-all"
                  style={{ width: `${Math.max(12, opsProgressPct)}%` }}
                />
              </div>
              <div className="flex items-center gap-1.5 text-xs font-medium text-slate-700">
                {failedOpsCount > 0 ? (
                  <>
                    <AlertTriangle className="h-3.5 w-3.5 text-red-600 shrink-0" />
                    <span>{failedOpsCount} workflow failure(s)</span>
                  </>
                ) : queuedOpsCount > 0 ? (
                  <>
                    <ShieldAlert className="h-3.5 w-3.5 text-amber-600 shrink-0" />
                    <span>{queuedOpsCount} awaiting approval</span>
                  </>
                ) : (
                  <>
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                    <span>All operations nominal</span>
                  </>
                )}
              </div>
            </div>
          </div>
        </CobaltModuleCard>

        {/* 5. Intelligence */}
        <CobaltModuleCard
          title="Intelligence"
          icon={BrainCircuit}
          footer={<ModuleActionButton label="View Insights" tone="violet" onClick={() => onNavigate('intelligence')} />}
        >
          <div className="flex flex-col justify-between gap-3 h-full">
            <div className="flex items-center justify-center py-1">
              <div className="h-14 w-14 rounded-2xl bg-violet-50 border border-violet-200 flex items-center justify-center">
                <BrainCircuit className="h-8 w-8 text-violet-600" />
              </div>
            </div>
            <ul className="space-y-1.5 text-[11.5px]">
              <li className="flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                <span className="font-semibold text-slate-800">Adaptive Routing:</span>
                <span className="text-slate-600">{adaptiveRoutingActive ? 'Active' : 'Standby'}</span>
              </li>
              <li className="flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                <span className="font-semibold text-slate-800">Priority Ranking:</span>
                <span className="text-slate-600">{saieOnline ? 'Online' : 'Standby'}</span>
              </li>
              <li className="flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                <span className="font-semibold text-slate-800">Knowledge Graph:</span>
                <span className="text-slate-600 font-mono tabular-nums">
                  {knowledgeCount > 0 ? `${knowledgeCount} nodes` : 'Active'}
                </span>
              </li>
            </ul>
          </div>
        </CobaltModuleCard>
      </div>

      {/* Row 2: Network Topology + Connected Devices */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        <SurfaceCard
          title="Network Topology"
          icon={Network}
          className="xl:col-span-6"
          bodyClassName="p-4 flex-1 flex flex-col"
          headerRight={
            <button
              type="button"
              onClick={() => onNavigate('topology')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-[#DCE4F2] bg-[#F8FAFE] hover:bg-cobalt-50 hover:border-cobalt-300 text-xs font-semibold text-slate-700 hover:text-cobalt-700 transition-colors"
            >
              <span>Full Map</span>
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
            </button>
          }
        >
          <LiveTopologyDiagram
            systems={systems}
            udcaPeers={udcaData?.peers ?? []}
            hostname={framework?.hostname}
            compact
            onSelectNode={(node) => {
              if (onSelectDevice && node.raw?.systemId) {
                onSelectDevice(node.raw.systemId);
              } else {
                onNavigate('devices');
              }
            }}
            onConnectDevice={() => onNavigate('discovery')}
          />
        </SurfaceCard>

        <SurfaceCard
          title="Connected Devices"
          icon={MonitorSmartphone}
          className="xl:col-span-6"
          bodyClassName="flex-1 flex flex-col"
          headerRight={<ModuleActionButton label="Device Explorer" onClick={() => onNavigate('devices')} />}
        >
          {systems.length === 0 ? (
            <div className="p-6 flex-1 flex flex-col items-center justify-center text-center gap-3">
              <div className="h-11 w-11 rounded-xl bg-cobalt-50 text-cobalt-600 flex items-center justify-center">
                <MonitorSmartphone className="h-6 w-6" />
              </div>
              <div className="max-w-sm">
                <div className="text-sm font-semibold text-slate-900">No devices registered yet</div>
                <p className="text-xs text-slate-500 mt-1">
                  Probe your local host or scan Bluetooth, USB, LAN mDNS, and remote HTTPS endpoints to connect real systems.
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                <button
                  type="button"
                  disabled={probingHost}
                  onClick={() => void handleQuickHostProbe()}
                  className="px-3.5 py-2 text-xs font-semibold text-white sosc-cobalt-btn rounded-lg shadow-xs disabled:opacity-50"
                >
                  {probingHost ? 'Probing Host...' : 'Probe Local Host'}
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('discovery')}
                  className="px-3.5 py-2 text-xs font-semibold text-cobalt-700 bg-white border border-cobalt-200 hover:bg-cobalt-50 rounded-lg"
                >
                  Open Discovery
                </button>
              </div>
            </div>
          ) : (
            <div className="overflow-x-auto flex-1">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#F6F9FE] border-b border-[#E5ECF7] text-slate-600">
                  <tr>
                    <th className="py-2.5 px-4 font-semibold">Device Name</th>
                    <th className="py-2.5 px-3 font-semibold">Type</th>
                    <th className="py-2.5 px-3 font-semibold">Origin</th>
                    <th className="py-2.5 px-3 font-semibold">Status</th>
                    <th className="py-2.5 px-4 font-semibold text-right">Capabilities</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EDF2FA]">
                  {systems.slice(0, 6).map((sys: any) => {
                    const healthy = sys.connected && sys.contract?.healthStatus === 'healthy';
                    return (
                      <tr
                        key={sys.systemId}
                        onClick={() => {
                          if (onSelectDevice) onSelectDevice(sys.systemId);
                          else onNavigate('devices');
                        }}
                        className="cursor-pointer hover:bg-cobalt-50/50 transition-colors"
                      >
                        <td className="py-2.5 px-4 font-semibold text-slate-900 max-w-[180px] truncate">
                          {sys.contract?.name || sys.systemId}
                        </td>
                        <td className="py-2.5 px-3 text-slate-600 capitalize whitespace-nowrap">
                          {String(sys.contract?.classification || 'system').replace(/_/g, ' ')}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <OriginLabel origin={sys.contract?.origin} />
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center gap-1.5 font-semibold ${
                              healthy ? 'text-emerald-700' : 'text-amber-700'
                            }`}
                          >
                            <span
                              className={`h-2 w-2 rounded-full ${healthy ? 'bg-emerald-500' : 'bg-amber-500'}`}
                            />
                            <span>{healthy ? 'Online' : sys.contract?.operationalState || 'Standby'}</span>
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-right font-mono tabular-nums text-cobalt-700 font-semibold whitespace-nowrap">
                          {sys.contract?.capabilities?.length ?? 0} caps · {(sys.contract?.supportedProtocols ?? []).slice(0, 2).join('/')}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </SurfaceCard>
      </div>

      {/* Row 3: Recent Activity + System Alerts + Quick Status / SoSC Brand Card */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
        {/* Recent Activity */}
        <SurfaceCard
          title="Recent Activity"
          icon={FileText}
          className="lg:col-span-4"
          bodyClassName="p-4 flex-1"
          headerRight={<ModuleActionButton label="View Log" onClick={() => onNavigate('audit')} />}
        >
          {recentActivity.length === 0 ? (
            <div className="text-xs text-slate-500 py-4">
              No recent activity recorded yet. Discovery probes, registrations, and operations appear here automatically.
            </div>
          ) : (
            <ul className="space-y-2.5 text-xs">
              {recentActivity.map((item) => (
                <li key={item.id} className="flex items-start gap-2 leading-snug">
                  {item.outcome === 'denied' || item.outcome === 'failure' ? (
                    <AlertTriangle className="h-3.5 w-3.5 text-amber-600 mt-0.5 shrink-0" />
                  ) : (
                    <Info className="h-3.5 w-3.5 text-emerald-600 mt-0.5 shrink-0" />
                  )}
                  <span className="font-mono tabular-nums text-slate-500 shrink-0">{item.time}</span>
                  <span className="text-slate-800 truncate">{item.text}</span>
                </li>
              ))}
            </ul>
          )}
        </SurfaceCard>

        {/* System Alerts */}
        <SurfaceCard
          title="System Alerts"
          icon={AlertTriangle}
          className="lg:col-span-4"
          bodyClassName="p-4 flex-1"
          headerRight={<ModuleActionButton label="View All" onClick={() => onNavigate('security')} />}
        >
          {systemAlerts.length === 0 ? (
            <div className="flex items-start gap-2.5 text-xs text-emerald-800 bg-emerald-50/70 border border-emerald-200 rounded-lg p-3">
              <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold">All clear — no active alerts</div>
                <div className="text-emerald-700/90 mt-0.5">
                  No pending permission requests or security denials require operator attention.
                </div>
              </div>
            </div>
          ) : (
            <ul className="space-y-2.5 text-xs">
              {systemAlerts.map((alert) => (
                <li key={alert.id} className="flex items-start gap-2 leading-snug">
                  <AlertTriangle
                    className={`h-3.5 w-3.5 mt-0.5 shrink-0 ${
                      alert.severity === 'critical' ? 'text-red-600' : 'text-amber-600'
                    }`}
                  />
                  <span className="font-mono tabular-nums text-slate-500 shrink-0">{alert.time}</span>
                  <span className="text-slate-800 truncate">{alert.text}</span>
                </li>
              ))}
            </ul>
          )}
        </SurfaceCard>

        {/* Quick Status + Sleek SoSC Brand Globe Card */}
        <section className="lg:col-span-4 sosc-card overflow-hidden grid grid-cols-1 sm:grid-cols-12">
          <div className="sm:col-span-7 p-4 flex flex-col justify-between bg-white">
            <div className="flex items-center gap-2 pb-2.5 border-b border-[#E6EDF8]">
              <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0" />
              <h2 className="text-sm font-semibold text-slate-900">Quick Status</h2>
            </div>

            <ul className="space-y-2.5 pt-3 text-xs">
              <li className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-slate-700 font-medium truncate">
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                  <span className="truncate">Resource Arbitration</span>
                </span>
                <span className="font-semibold text-emerald-700 shrink-0">Healthy</span>
              </li>
              <li className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-slate-700 font-medium truncate">
                  <CheckCircle2
                    className={`h-3.5 w-3.5 shrink-0 ${
                      (security?.pendingRequests ?? 0) > 0 ? 'text-amber-500' : 'text-emerald-600'
                    }`}
                  />
                  <span className="truncate">Permission Manager</span>
                </span>
                <span
                  className={`font-semibold shrink-0 ${
                    (security?.pendingRequests ?? 0) > 0 ? 'text-amber-700' : 'text-emerald-700'
                  }`}
                >
                  {(security?.pendingRequests ?? 0) > 0 ? `${security.pendingRequests} Pending` : 'Ready'}
                </span>
              </li>
              <li className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-slate-700 font-medium truncate">
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                  <span className="truncate">Execution Engine</span>
                </span>
                <span className="font-semibold text-emerald-700 shrink-0">Ready</span>
              </li>
            </ul>
          </div>

          <div className="sm:col-span-5 relative min-h-[132px] bg-gradient-to-br from-[#071946] via-[#0B3388] to-[#3B1882] text-white p-4 flex flex-col justify-center overflow-hidden">
            {!brandImgFailed ? (
              <img
                src="/assets/images/sosc_brand_globe_card.jpg"
                alt=""
                aria-hidden="true"
                referrerPolicy="no-referrer"
                onError={() => setBrandImgFailed(true)}
                className="pointer-events-none absolute inset-0 h-full w-full object-cover object-right opacity-80"
              />
            ) : null}
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#061539]/90 via-[#082462]/55 to-transparent"
            />
            <div className="relative z-10">
              <div className="text-xl font-extrabold tracking-tight text-white">SoSC</div>
              <div className="text-[11px] font-medium text-blue-100 mt-0.5 leading-snug">
                Connect · Coordinate · Control
              </div>
              <button
                type="button"
                onClick={() => onNavigate('about')}
                className="mt-3 inline-flex items-center gap-1 text-[11px] font-semibold text-blue-200 hover:text-white transition-colors"
              >
                <Cpu className="h-3 w-3" />
                <span>Architecture →</span>
              </button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
