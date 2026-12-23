import { useCallback, useEffect, useState } from 'react';
import { NavSectionId, onOperatorAuthRequired, OperatorAuthStatus, soscApi } from './client/api';
import { AuthModal } from './client/components/AuthModal';
import { Sidebar } from './client/components/Sidebar';
import { TopBar } from './client/components/TopBar';
import { CapabilitiesView } from './client/views/CapabilitiesView';
import { CommunicationView } from './client/views/CommunicationView';
import { ConnectorsView } from './client/views/ConnectorsView';
import { DeveloperView } from './client/views/DeveloperView';
import { DiscoveryView } from './client/views/DiscoveryView';
import { EacView } from './client/views/EacView';
import { IntelligenceWorkspaceView } from './client/views/IntelligenceWorkspaceView';
import { OrchestrationView } from './client/views/OrchestrationView';
import { OverviewView } from './client/views/OverviewView';
import { RegistryView } from './client/views/RegistryView';
import { SaieView } from './client/views/SaieView';
import { SdimView } from './client/views/SdimView';
import { SecurityView } from './client/views/SecurityView';
import { SettingsView } from './client/views/SettingsView';
import { UdcaView } from './client/views/UdcaView';
import { UpfView } from './client/views/UpfView';

export default function App() {
  const [active, setActive] = useState<NavSectionId>('overview');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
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

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    setLoadError(null);
    try {
      // Load core views first in a modest batch so mobile browsers & proxies don't drop sockets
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
      if (sysRes.status === 'fulfilled') setSystems(sysRes.value.systems);
      if (capRes.status === 'fulfilled') setCapabilities(capRes.value.capabilities);
      if (discRes.status === 'fulfilled') setDiscoveryHistory(discRes.value.history);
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

      const allResults = [...coreResults, ...extResults];
      const succeededCount = allResults.filter((r) => r.status === 'fulfilled').length;
      if (succeededCount === 0) {
        const firstRejected = allResults.find((r): r is PromiseRejectedResult => r.status === 'rejected');
        setLoadError(firstRejected?.reason?.message || 'Unable to reach SoSC backend.');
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

  return (
    <div className="min-h-screen bg-white text-slate-900 flex">
      <Sidebar
        active={active}
        onSelect={setActive}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
        operationalMode={overview?.framework?.operationalStatus}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          active={active}
          onOpenMobile={() => setMobileOpen(true)}
          onRefresh={() => void refreshAll()}
          refreshing={refreshing}
          authStatus={authStatus}
          onOpenAuth={() => setAuthModalOpen(true)}
          onLogout={() => void handleLogout()}
        />

        <main className="flex-1 px-4 sm:px-8 py-6 max-w-[1440px] w-full mx-auto">
          {loadError ? (
            <div className="mb-6 flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-md border border-red-200 bg-red-50 text-sm text-red-900">
              <span>Backend connection error: {loadError}</span>
              <button
                type="button"
                onClick={() => void refreshAll()}
                className="px-3 py-1 text-xs font-medium text-red-900 bg-white border border-red-300 hover:bg-red-100 rounded-md"
              >
                Retry Connection
              </button>
            </div>
          ) : null}

          {active === 'overview' ? (
            <OverviewView
              data={overview}
              onNavigate={setActive}
            />
          ) : null}

          {active === 'intelligence' ? (
            <IntelligenceWorkspaceView
              udideData={udideData}
              intelligenceData={intelligenceData}
              gilData={gilData}
              udcrData={udcrData}
              onRefresh={refreshAll}
            />
          ) : null}

          {active === 'eac' ? (
            <EacView data={eacData} onRefresh={refreshAll} />
          ) : null}

          {active === 'discovery' ? (
            <DiscoveryView history={discoveryHistory} systems={systems} onRefresh={refreshAll} />
          ) : null}

          {active === 'registry' ? (
            <RegistryView systems={systems} onRefresh={refreshAll} />
          ) : null}

          {active === 'capabilities' ? (
            <CapabilitiesView capabilities={capabilities} onRefresh={refreshAll} />
          ) : null}

          {active === 'connectors' ? (
            <ConnectorsView data={connectorsData} onRefresh={refreshAll} />
          ) : null}

          {active === 'communication' ? (
            <CommunicationView data={commData} systems={systems} onRefresh={refreshAll} />
          ) : null}

          {active === 'upf' ? (
            <UpfView
              upfData={upfData}
              udcrData={udcrData}
              ecosystemData={ecosystemData}
              onRefresh={refreshAll}
            />
          ) : null}

          {active === 'security' ? (
            <SecurityView data={securityData} onRefresh={refreshAll} />
          ) : null}

          {active === 'orchestration' ? (
            <OrchestrationView data={orchestrationData} systems={systems} onRefresh={refreshAll} />
          ) : null}

          {active === 'udca' ? (
            <UdcaView data={udcaData} systems={systems} onRefresh={refreshAll} />
          ) : null}

          {active === 'sdim' ? (
            <SdimView data={sdimData} secureElementData={secureElementData} onRefresh={refreshAll} />
          ) : null}

          {active === 'saie' ? (
            <SaieView data={saieData} onRefresh={refreshAll} />
          ) : null}

          {active === 'developer' ? (
            <DeveloperView data={developerData} onRefresh={refreshAll} />
          ) : null}

          {active === 'settings' ? (
            <SettingsView data={settingsData} onRefresh={refreshAll} />
          ) : null}
        </main>
      </div>

      <AuthModal
        open={authModalOpen}
        authStatus={authStatus}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={refreshAll}
      />
    </div>
  );
}
