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
      ] = await Promise.all([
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

      setAuthStatus(authRes);
      setOverview(ov);
      setSystems(sysRes.systems);
      setCapabilities(capRes.capabilities);
      setDiscoveryHistory(discRes.history);
      setConnectorsData(connRes);
      setCommData(commRes);
      setSecurityData(secRes);
      setOrchestrationData(orchRes);
      setDeveloperData(devRes);
      setSettingsData(setRes);
      setUdcaData(udcaRes);
      setSdimData(sdimRes);
      setSecureElementData(seRes);
      setUpfData(upfRes);
      setUdcrData(udcrRes);
      setEcosystemData(ecoRes);
      setSaieData(saieRes);
      setEacData(eacRes);
      setUdideData(udideRes);
      setIntelligenceData(intelRes);
      setGilData(gilRes);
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
            <div className="mb-6 px-4 py-3 rounded-md border border-red-200 bg-red-50 text-sm text-red-900">
              Backend connection error: {loadError}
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
