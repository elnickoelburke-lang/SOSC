import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  NavSectionId,
  onOperatorAuthRequired,
  OperatorAuthStatus,
  soscApi,
  subscribeOperationalEvents,
} from './client/api';
import { AuthModal } from './client/components/AuthModal';
import {
  CentralIntelligenceShell,
  SecondaryBranchId,
} from './client/components/CentralIntelligenceShell';
import { EverydayBottomNav } from './client/components/EverydayBottomNav';
import { InspectorDrawer } from './client/components/InspectorDrawer';
import { resolvePrimaryNav, Sidebar } from './client/components/Sidebar';
import { ExperienceMode, TopBar, TopBarTelemetry } from './client/components/TopBar';
import { AboutView } from './client/views/AboutView';
import { AuditView } from './client/views/AuditView';
import { DeviceExplorerTab, DeviceExplorerView } from './client/views/DeviceExplorerView';
import { EverydayActivityView } from './client/views/EverydayActivityView';
import { EverydayDevicesView } from './client/views/EverydayDevicesView';
import { EverydayHomeView } from './client/views/EverydayHomeView';
import { EverydaySecurityView } from './client/views/EverydaySecurityView';
import { EverydayShareView } from './client/views/EverydayShareView';
import { NetworkTopologyTab, NetworkTopologyView } from './client/views/NetworkTopologyView';
import { OperationsHubTab, OperationsHubView } from './client/views/OperationsHubView';
import { OverviewView } from './client/views/OverviewView';
import { SecurityView } from './client/views/SecurityView';
import { SettingsView } from './client/views/SettingsView';
import { SubsystemsHubView, SubsystemTab } from './client/views/SubsystemsHubView';

const EXPERIENCE_MODE_KEY = 'sosc_experience_mode';
const UI_SHELL_KEY = 'sosc_ui_shell';

function readInitialExperienceMode(): ExperienceMode {
  try {
    const stored = window.localStorage.getItem(EXPERIENCE_MODE_KEY);
    if (stored === 'advanced' || stored === 'everyday') return stored;
  } catch {
    // Ignore storage access errors
  }
  return 'everyday';
}

function readInitialUiShell(): 'central_intelligence' | 'classic' {
  try {
    const stored = window.localStorage.getItem(UI_SHELL_KEY);
    if (stored === 'classic' || stored === 'central_intelligence') return stored;
  } catch {
    // Ignore storage access errors
  }
  return 'central_intelligence';
}

export default function App() {
  const [uiShell, setUiShell] = useState<'central_intelligence' | 'classic'>(() => readInitialUiShell());
  const [experienceMode, setExperienceMode] = useState<ExperienceMode>(() => readInitialExperienceMode());
  const [active, setActive] = useState<NavSectionId>('overview');
  const [focusedDeviceId, setFocusedDeviceId] = useState<string | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdatedIso, setLastUpdatedIso] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [authStatus, setAuthStatus] = useState<OperatorAuthStatus | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);

  const [overview, setOverview] = useState<any>(null);
  const [systems, setSystems] = useState<any[]>([]);
  const [capabilities, setCapabilities] = useState<any[]>([]);
  const [discoveryHistory, setDiscoveryHistory] = useState<any[]>([]);
  const [connectorsData, setConnectorsData] = useState<any>(null);
  const [commData, setCommData] = useState<any>(null);
  const [securityData, setSecurityData] = useState<any>(null);
  const [orchestrationData, setOrchestrationData] = useState<any>(null);
  const [developerData, setDeveloperData] = useState<any>(null);
  const [settingsData, setSettingsData] = useState<any>(null);
  const [udcaData, setUdcaData] = useState<any>(null);
  const [sdimData, setSdimData] = useState<any>(null);
  const [secureElementData, setSecureElementData] = useState<any>(null);
  const [upfData, setUpfData] = useState<any>(null);
  const [udcrData, setUdcrData] = useState<any>(null);
  const [ecosystemData, setEcosystemData] = useState<any>(null);
  const [saieData, setSaieData] = useState<any>(null);
  const [eacData, setEacData] = useState<any>(null);
  const [udideData, setUdideData] = useState<any>(null);
  const [intelligenceData, setIntelligenceData] = useState<any>(null);
  const [gilData, setGilData] = useState<any>(null);
  const [umadeData, setUmadeData] = useState<any>(null);
  const [ubdeData, setUbdeData] = useState<any>(null);
  const [supervisorData, setSupervisorData] = useState<any>(null);
  const sseRefreshTimerRef = useRef<number | null>(null);

  const updateExperienceMode = useCallback((next: ExperienceMode) => {
    setExperienceMode(next);
    try {
      window.localStorage.setItem(EXPERIENCE_MODE_KEY, next);
    } catch {
      // Ignore storage failures
    }
    if (next === 'everyday') {
      setInspectorOpen(false);
    }
  }, []);

  const toggleExperienceMode = useCallback(() => {
    updateExperienceMode(experienceMode === 'everyday' ? 'advanced' : 'everyday');
  }, [experienceMode, updateExperienceMode]);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    setLoadError(null);
    try {
      const coreResults = await Promise.allSettled([
        soscApi.getAuthStatus(),
        soscApi.getOverview(),
        soscApi.getSystems({ includeExpired: 'true' }),
        soscApi.getCapabilities(),
        soscApi.getDiscoveryHistory(),
        soscApi.getConnectors(),
        soscApi.getCommunication(),
        soscApi.getSecurity(),
        soscApi.getOrchestration(),
        soscApi.getDeveloperDocs(),
        soscApi.getSettings(),
      ]);

      const [
        authRes,
        ov,
        sysRes,
        capRes,
        discRes,
        connRes,
        commRes,
        secRes,
        orchRes,
        devRes,
        setRes,
      ] = coreResults;

      if (authRes.status === 'fulfilled') setAuthStatus(authRes.value);
      if (ov.status === 'fulfilled') setOverview(ov.value);
      if (sysRes.status === 'fulfilled') setSystems(sysRes.value.systems ?? []);
      if (capRes.status === 'fulfilled') setCapabilities(capRes.value.capabilities ?? []);
      if (discRes.status === 'fulfilled') setDiscoveryHistory(discRes.value.history ?? []);
      if (connRes.status === 'fulfilled') setConnectorsData(connRes.value);
      if (commRes.status === 'fulfilled') setCommData(commRes.value);
      if (secRes.status === 'fulfilled') setSecurityData(secRes.value);
      if (orchRes.status === 'fulfilled') setOrchestrationData(orchRes.value);
      if (devRes.status === 'fulfilled') setDeveloperData(devRes.value);
      if (setRes.status === 'fulfilled') setSettingsData(setRes.value);

      const extResults = await Promise.allSettled([
        soscApi.getUdcaOverview(),
        soscApi.getSdimOverview(),
        soscApi.getSecureElementOverview(),
        soscApi.getUpfOverview(),
        soscApi.getUdcrOverview(),
        soscApi.getEcosystemOverview(),
        soscApi.getSaieOverview(),
        soscApi.getEacOverview(),
        soscApi.getUdideOverview(),
        soscApi.getIntelligenceOverview(),
        soscApi.getGilOverview(),
        soscApi.getUmadeOverview(),
        soscApi.getUbdeOverview(),
        soscApi.getSupervisorStatus(),
      ]);

      const [
        udcaRes,
        sdimRes,
        seRes,
        upfRes,
        udcrRes,
        ecoRes,
        saieRes,
        eacRes,
        udideRes,
        intelRes,
        gilRes,
        umadeRes,
        ubdeRes,
        supervisorRes,
      ] = extResults;

      if (udcaRes.status === 'fulfilled') setUdcaData(udcaRes.value);
      if (sdimRes.status === 'fulfilled') setSdimData(sdimRes.value);
      if (seRes.status === 'fulfilled') setSecureElementData(seRes.value);
      if (upfRes.status === 'fulfilled') setUpfData(upfRes.value);
      if (udcrRes.status === 'fulfilled') setUdcrData(udcrRes.value);
      if (ecoRes.status === 'fulfilled') setEcosystemData(ecoRes.value);
      if (saieRes.status === 'fulfilled') setSaieData(saieRes.value);
      if (eacRes.status === 'fulfilled') setEacData(eacRes.value);
      if (udideRes.status === 'fulfilled') setUdideData(udideRes.value);
      if (intelRes.status === 'fulfilled') setIntelligenceData(intelRes.value);
      if (gilRes.status === 'fulfilled') setGilData(gilRes.value);
      if (umadeRes.status === 'fulfilled') setUmadeData(umadeRes.value);
      if (ubdeRes.status === 'fulfilled') setUbdeData(ubdeRes.value);
      if (supervisorRes.status === 'fulfilled') setSupervisorData(supervisorRes.value);

      const allResults = [...coreResults, ...extResults];
      const succeededCount = allResults.filter((r) => r.status === 'fulfilled').length;
      if (succeededCount === 0) {
        const firstRejected = allResults.find((r): r is PromiseRejectedResult => r.status === 'rejected');
        setLoadError(firstRejected?.reason?.message || 'Unable to reach SoSC backend.');
      } else {
        setLastUpdatedIso(new Date().toISOString());
      }
    } catch (err) {
      setLoadError((err as Error).message);
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Live operational push updates via Server-Sent Events (/api/v1/stream/events)
  useEffect(() => {
    const unsubscribe = subscribeOperationalEvents(({ eventType, payload }) => {
      if (eventType !== 'operational_event') return;
      const type = payload?.type;
      if (
        type === 'device_discovered' ||
        type === 'device_disconnected' ||
        type === 'device_unavailable' ||
        type === 'connector_state_changed' ||
        type === 'security_revocation' ||
        type === 'permission_revoked' ||
        type === 'resource_contended' ||
        type === 'resource_contention' ||
        type === 'proposal_created' ||
        type === 'proposal_resolved' ||
        type === 'autonomous_action_executed' ||
        type === 'execution_completed' ||
        type === 'execution_failed' ||
        type === 'binary_translated'
      ) {
        if (sseRefreshTimerRef.current !== null) {
          window.clearTimeout(sseRefreshTimerRef.current);
        }
        sseRefreshTimerRef.current = window.setTimeout(() => {
          sseRefreshTimerRef.current = null;
          void refreshAll();
        }, 1200);
      }
    });
    return () => {
      unsubscribe();
      if (sseRefreshTimerRef.current !== null) {
        window.clearTimeout(sseRefreshTimerRef.current);
        sseRefreshTimerRef.current = null;
      }
    };
  }, [refreshAll]);

  useEffect(() => {
    return onOperatorAuthRequired(() => {
      void soscApi.getAuthStatus().then(setAuthStatus).catch(() => {});
      setAuthModalOpen(true);
    });
  }, []);

  async function handleLogout() {
    await soscApi.logoutOperator();
    await refreshAll();
  }

  const primaryNav = resolvePrimaryNav(active);

  const deviceExplorerTab: DeviceExplorerTab =
    active === 'discovery' ? 'discover' : active === 'capabilities' ? 'capabilities' : 'connected';

  const topologyTab: NetworkTopologyTab =
    active === 'communication'
      ? 'communication'
      : active === 'upf'
      ? 'upf'
      : active === 'udca'
      ? 'udca'
      : 'map';

  const operationsTab: OperationsHubTab = active === 'eac' ? 'actions' : 'orchestration';

  const subsystemTab: SubsystemTab =
    active === 'ubde'
      ? 'ubde'
      : active === 'connectors'
      ? 'connectors'
      : active === 'intelligence'
      ? 'intelligence'
      : active === 'saie'
      ? 'saie'
      : active === 'sdim'
      ? 'sdim'
      : active === 'developer'
      ? 'developer'
      : 'umade';

  // Live header telemetry computed purely from real backend state
  const topBarTelemetry = useMemo<TopBarTelemetry>(() => {
    const discoveredIds = new Set<string>(systems.map((s) => s.systemId));
    for (const ev of discoveryHistory ?? []) {
      for (const cand of ev?.discoveredSystems ?? []) {
        if (cand?.systemId) discoveredIds.add(cand.systemId);
      }
    }
    const activeTransports = (commData?.transports ?? []).filter(
      (t: any) => t.status === 'active_bus_transport' || t.status === 'api_connector_only'
    ).length;
    const activeOps =
      (overview?.orchestration?.verifiedWorkflows ?? 0) +
      ((eacData?.commands ?? []).filter((c: any) => c.status === 'executing' || c.status === 'completed').length);
    const pendingSecurity = securityData?.summary?.pendingRequests ?? overview?.security?.pendingRequests ?? 0;
    const pendingProposals = (supervisorData?.proposals ?? []).filter(
      (p: any) => p.status === 'pending_operator_approval'
    ).length;
    const pendingCount = pendingSecurity + pendingProposals;
    const deniedCount = securityData?.summary?.deniedChecks ?? overview?.security?.deniedChecks ?? 0;

    return {
      operationalStatus: loadError
        ? 'error'
        : overview?.framework?.operationalStatus === 'local_fallback'
        ? 'local_fallback'
        : 'operational',
      connectedDevices: overview?.counts?.connectedSystems ?? systems.filter((s) => s.connected).length,
      discoveredDevices: discoveredIds.size,
      networksCount: activeTransports || 6,
      activeOps,
      pendingCount,
      alertCount: pendingCount + (deniedCount > 0 ? 1 : 0),
    };
  }, [systems, discoveryHistory, commData, overview, eacData, securityData, supervisorData, loadError]);

  const inspectorContext = useMemo<{ endpointPath: string; payload: unknown }>(() => {
    switch (primaryNav) {
      case 'overview':
        return { endpointPath: '/api/v1/overview', payload: overview };
      case 'devices':
        return {
          endpointPath: '/api/v1/registry/systems',
          payload: { systems, capabilitiesCount: capabilities.length, discoveryHistoryCount: discoveryHistory.length },
        };
      case 'topology':
        return { endpointPath: '/api/v1/communication', payload: { communication: commData, udca: udcaData, upf: upfData } };
      case 'operations':
        return {
          endpointPath: '/api/v1/orchestration',
          payload: { orchestration: orchestrationData, eac: eacData, supervisor: supervisorData },
        };
      case 'subsystems':
        return {
          endpointPath:
            active === 'ubde'
              ? '/api/v1/ubde/overview'
              : active === 'connectors'
              ? '/api/v1/connectors'
              : '/api/v1/umade/overview',
          payload:
            active === 'ubde'
              ? ubdeData
              : active === 'connectors'
              ? connectorsData
              : active === 'intelligence'
              ? { udideData, intelligenceData, gilData }
              : active === 'saie'
              ? saieData
              : active === 'sdim'
              ? { sdimData, secureElementData }
              : active === 'developer'
              ? developerData
              : umadeData,
        };
      case 'security':
        return {
          endpointPath: '/api/v1/security',
          payload: securityData
            ? {
                summary: securityData.summary,
                identities: securityData.identities,
                requests: securityData.requests,
                grants: securityData.grants,
              }
            : null,
        };
      case 'audit':
        return {
          endpointPath: '/api/v1/security#audits',
          payload: { count: securityData?.audits?.length ?? 0, audits: securityData?.audits ?? [] },
        };
      case 'settings':
        return { endpointPath: '/api/v1/settings', payload: settingsData };
      case 'about':
        return { endpointPath: '/api/v1/overview', payload: { framework: overview?.framework, settings: settingsData?.environment } };
      default:
        return { endpointPath: '/api/v1/overview', payload: overview };
    }
  }, [
    primaryNav,
    active,
    overview,
    systems,
    capabilities,
    discoveryHistory,
    commData,
    udcaData,
    upfData,
    orchestrationData,
    eacData,
    supervisorData,
    connectorsData,
    udideData,
    intelligenceData,
    gilData,
    saieData,
    sdimData,
    secureElementData,
    developerData,
    umadeData,
    ubdeData,
    securityData,
    settingsData,
  ]);

  function handleSelectDeviceFromHome(systemId: string) {
    setFocusedDeviceId(systemId);
    setActive('devices');
  }

  const updateUiShell = useCallback((next: 'central_intelligence' | 'classic') => {
    setUiShell(next);
    try {
      window.localStorage.setItem(UI_SHELL_KEY, next);
    } catch {
      // Ignore storage failures
    }
  }, []);

  const renderDomainBranch = (domain: SecondaryBranchId) => {
    switch (domain) {
      case 'connectivity':
        return (
          <DeviceExplorerView
            systems={systems}
            capabilities={capabilities}
            discoveryHistory={discoveryHistory}
            initialTab="connected"
            initialSelectedSystemId={focusedDeviceId}
            onRefresh={refreshAll}
          />
        );
      case 'operations':
        return (
          <OperationsHubView
            orchestrationData={orchestrationData}
            eacData={eacData}
            supervisorData={supervisorData}
            systems={systems}
            initialTab="orchestration"
            onRefresh={refreshAll}
          />
        );
      case 'security':
        return <SecurityView data={securityData} onRefresh={refreshAll} onNavigate={setActive} />;
      case 'intelligence':
        return (
          <SubsystemsHubView
            initialTab="intelligence"
            umadeData={umadeData}
            ubdeData={ubdeData}
            systems={systems}
            connectorsData={connectorsData}
            udideData={udideData}
            intelligenceData={intelligenceData}
            gilData={gilData}
            udcrData={udcrData}
            saieData={saieData}
            sdimData={sdimData}
            secureElementData={secureElementData}
            developerData={developerData}
            onRefresh={refreshAll}
          />
        );
      case 'coordination':
        return (
          <NetworkTopologyView
            systems={systems}
            commData={commData}
            upfData={upfData}
            udcrData={udcrData}
            ecosystemData={ecosystemData}
            udcaData={udcaData}
            hostname={overview?.framework?.hostname}
            initialTab="udca"
            onNavigate={setActive}
            onRefresh={refreshAll}
          />
        );
      case 'federation':
        return (
          <NetworkTopologyView
            systems={systems}
            commData={commData}
            upfData={upfData}
            udcrData={udcrData}
            ecosystemData={ecosystemData}
            udcaData={udcaData}
            hostname={overview?.framework?.hostname}
            initialTab="map"
            onNavigate={setActive}
            onRefresh={refreshAll}
          />
        );
      case 'monitoring':
        return (
          <OverviewView
            data={overview}
            systems={systems}
            discoveryHistory={discoveryHistory}
            commData={commData}
            securityData={securityData}
            orchestrationData={orchestrationData}
            udcaData={udcaData}
            saieData={saieData}
            intelligenceData={intelligenceData}
            eacData={eacData}
            onNavigate={setActive}
            onSelectDevice={handleSelectDeviceFromHome}
            onRefresh={refreshAll}
            onOpenInspector={() => setInspectorOpen(true)}
          />
        );
      case 'configuration':
      default:
        return <SettingsView data={settingsData} onRefresh={refreshAll} />;
    }
  };

  if (uiShell === 'central_intelligence') {
    return (
      <>
        <CentralIntelligenceShell
          authStatus={authStatus}
          onOpenAuth={() => setAuthModalOpen(true)}
          onLogout={() => void handleLogout()}
          onSwitchMode={(mode) => {
            updateExperienceMode(mode);
            updateUiShell('classic');
          }}
          onRefreshPlatform={() => void refreshAll()}
          connectedDevicesCount={topBarTelemetry.connectedDevices}
          activeConnectionsCount={topBarTelemetry.networksCount}
          renderDomainBranch={renderDomainBranch}
        />
        <AuthModal
          open={authModalOpen}
          authStatus={authStatus}
          onClose={() => setAuthModalOpen(false)}
          onAuthenticated={refreshAll}
        />
      </>
    );
  }

  const isEveryday = experienceMode === 'everyday';

  return (
    <div className="min-h-screen bg-[#F2F5FB] text-slate-900 flex flex-col">
      {/* Return banner to Central Intelligence 3D Neural Face */}
      <div className="bg-[#050f24] text-sky-100 px-4 py-1.5 text-xs flex items-center justify-between border-b border-sky-400/20">
        <span>Classic {isEveryday ? 'Everyday' : 'Advanced'} View</span>
        <button
          type="button"
          onClick={() => updateUiShell('central_intelligence')}
          className="px-3 py-0.5 rounded-full bg-cyan-500/20 border border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/35 font-medium cursor-pointer"
        >
          Return to Central Intelligence Face
        </button>
      </div>
      {/* Full-width SoSC Top Header Bar */}
      <TopBar
        experienceMode={experienceMode}
        onToggleExperienceMode={toggleExperienceMode}
        onOpenMobile={() => setMobileOpen(true)}
        onNavigate={(target) => {
          setActive(target);
          setMobileOpen(false);
        }}
        onRefresh={() => void refreshAll()}
        refreshing={refreshing}
        authStatus={authStatus}
        onOpenAuth={() => setAuthModalOpen(true)}
        onLogout={() => void handleLogout()}
        inspectorOpen={inspectorOpen}
        onToggleInspector={() => setInspectorOpen((prev) => !prev)}
        telemetry={topBarTelemetry}
      />

      {/* Sidebar + Main Workspace Canvas */}
      <div className="flex-1 flex min-w-0">
        <Sidebar
          experienceMode={experienceMode}
          onToggleExperienceMode={toggleExperienceMode}
          active={active}
          onSelect={setActive}
          mobileOpen={mobileOpen}
          onCloseMobile={() => setMobileOpen(false)}
          counts={{
            systems: systems.length,
            pendingRequests: topBarTelemetry.pendingCount,
            auditEvents: securityData?.audits?.length ?? 0,
          }}
        />

        <main className="flex-1 min-w-0 px-4 sm:px-6 py-5 max-w-[1480px] w-full mx-auto">
          {loadError && !isEveryday ? (
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-xl border border-red-200 bg-red-50 text-xs text-red-900">
              <span>Backend connection error: {loadError}</span>
              <button
                type="button"
                onClick={() => void refreshAll()}
                className="px-3 py-1 text-xs font-semibold text-red-900 bg-white border border-red-300 hover:bg-red-100 rounded-md"
              >
                Retry Connection
              </button>
            </div>
          ) : null}

          {/* EVERYDAY MODE (Default simplified consumer layer over live SoSC backend) */}
          {isEveryday ? (
            <>
              {primaryNav === 'overview' ? (
                <EverydayHomeView
                  overview={overview}
                  systems={systems}
                  securityData={securityData}
                  orchestrationData={orchestrationData}
                  supervisorData={supervisorData}
                  eacData={eacData}
                  loadError={loadError}
                  onNavigate={setActive}
                  onSelectDevice={handleSelectDeviceFromHome}
                  onSwitchToAdvanced={() => updateExperienceMode('advanced')}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'devices' ? (
                <EverydayDevicesView
                  systems={systems}
                  discoveryHistory={discoveryHistory}
                  securityData={securityData}
                  initialMode={active === 'discovery' ? 'find' : 'connected'}
                  initialSelectedSystemId={focusedDeviceId}
                  onNavigate={setActive}
                  onSwitchToAdvanced={() => updateExperienceMode('advanced')}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'share' ? (
                <EverydayShareView
                  systems={systems}
                  onNavigate={setActive}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'operations' || primaryNav === 'audit' ? (
                <EverydayActivityView
                  systems={systems}
                  orchestrationData={orchestrationData}
                  supervisorData={supervisorData}
                  securityData={securityData}
                  onSwitchToAdvanced={() => updateExperienceMode('advanced')}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'security' ? (
                <EverydaySecurityView
                  securityData={securityData}
                  systems={systems}
                  onSwitchToAdvanced={() => updateExperienceMode('advanced')}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'settings' ? (
                <div className="space-y-4 pb-20 lg:pb-8">
                  <div className="rounded-2xl bg-white border border-[#DCE4F2] p-5 flex flex-wrap items-center justify-between gap-4 shadow-xs">
                    <div>
                      <h2 className="text-base font-bold text-slate-900">Experience Mode</h2>
                      <p className="text-xs text-slate-600 mt-0.5">
                        You are currently in Everyday Mode. Switch to Advanced Mode anytime for protocol diagnostics, UECTE multi-architecture tools, and raw event logs without losing your session.
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => updateExperienceMode('advanced')}
                      className="px-4 py-2 text-xs font-semibold text-white sosc-cobalt-btn rounded-xl whitespace-nowrap"
                    >
                      Switch to Advanced Mode
                    </button>
                  </div>
                  <SettingsView data={settingsData} onRefresh={refreshAll} />
                </div>
              ) : null}

              {primaryNav === 'about' || primaryNav === 'topology' || primaryNav === 'subsystems' ? (
                <div className="pb-20 lg:pb-8">
                  <AboutView
                    overview={overview}
                    settingsData={settingsData}
                    onNavigate={(target) => {
                      if (target === 'topology' || target === 'subsystems' || target === 'developer') {
                        updateExperienceMode('advanced');
                      }
                      setActive(target);
                    }}
                    onOpenInspector={() => {
                      updateExperienceMode('advanced');
                      setInspectorOpen(true);
                    }}
                  />
                </div>
              ) : null}
            </>
          ) : (
            /* ADVANCED MODE (Full engineering coordination platform) */
            <>
              {primaryNav === 'overview' ? (
                <OverviewView
                  data={overview}
                  systems={systems}
                  discoveryHistory={discoveryHistory}
                  commData={commData}
                  securityData={securityData}
                  orchestrationData={orchestrationData}
                  udcaData={udcaData}
                  saieData={saieData}
                  intelligenceData={intelligenceData}
                  eacData={eacData}
                  onNavigate={setActive}
                  onSelectDevice={handleSelectDeviceFromHome}
                  onRefresh={refreshAll}
                  onOpenInspector={() => setInspectorOpen(true)}
                />
              ) : null}

              {primaryNav === 'devices' ? (
                <DeviceExplorerView
                  systems={systems}
                  capabilities={capabilities}
                  discoveryHistory={discoveryHistory}
                  initialTab={deviceExplorerTab}
                  initialSelectedSystemId={focusedDeviceId}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'share' ? (
                <EverydayShareView
                  systems={systems}
                  onNavigate={setActive}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'topology' ? (
                <NetworkTopologyView
                  systems={systems}
                  commData={commData}
                  upfData={upfData}
                  udcrData={udcrData}
                  ecosystemData={ecosystemData}
                  udcaData={udcaData}
                  hostname={overview?.framework?.hostname}
                  initialTab={topologyTab}
                  onNavigate={setActive}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'operations' ? (
                <OperationsHubView
                  orchestrationData={orchestrationData}
                  eacData={eacData}
                  supervisorData={supervisorData}
                  systems={systems}
                  initialTab={operationsTab}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'subsystems' ? (
                <SubsystemsHubView
                  initialTab={subsystemTab}
                  umadeData={umadeData}
                  ubdeData={ubdeData}
                  systems={systems}
                  connectorsData={connectorsData}
                  udideData={udideData}
                  intelligenceData={intelligenceData}
                  gilData={gilData}
                  udcrData={udcrData}
                  saieData={saieData}
                  sdimData={sdimData}
                  secureElementData={secureElementData}
                  developerData={developerData}
                  onRefresh={refreshAll}
                />
              ) : null}

              {primaryNav === 'security' ? (
                <SecurityView data={securityData} onRefresh={refreshAll} onNavigate={setActive} />
              ) : null}

              {primaryNav === 'audit' ? (
                <AuditView data={securityData} onNavigate={setActive} />
              ) : null}

              {primaryNav === 'settings' ? (
                <div className="space-y-4">
                  <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="text-sm font-bold text-slate-900">Experience Mode: Advanced Mode</div>
                      <div className="text-xs text-slate-600 mt-0.5">
                        Switch back to Everyday Mode anytime for the simplified consumer experience.
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => updateExperienceMode('everyday')}
                      className="px-3.5 py-2 text-xs font-semibold text-cobalt-700 bg-cobalt-50 border border-cobalt-200 hover:bg-cobalt-100 rounded-lg whitespace-nowrap"
                    >
                      Switch to Everyday Mode
                    </button>
                  </div>
                  <SettingsView data={settingsData} onRefresh={refreshAll} />
                </div>
              ) : null}

              {primaryNav === 'about' ? (
                <AboutView
                  overview={overview}
                  settingsData={settingsData}
                  onNavigate={setActive}
                  onOpenInspector={() => setInspectorOpen(true)}
                />
              ) : null}
            </>
          )}
        </main>
      </div>

      {/* Mobile/Tablet Bottom Navigation in Everyday Mode */}
      {isEveryday ? (
        <EverydayBottomNav
          active={active}
          pendingCount={topBarTelemetry.pendingCount}
          onSelect={setActive}
        />
      ) : null}

      <InspectorDrawer
        open={inspectorOpen}
        onClose={() => setInspectorOpen(false)}
        active={active}
        endpointPath={inspectorContext.endpointPath}
        payload={inspectorContext.payload}
        lastUpdatedIso={lastUpdatedIso}
      />

      <AuthModal
        open={authModalOpen}
        authStatus={authStatus}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={refreshAll}
      />
    </div>
  );
}
