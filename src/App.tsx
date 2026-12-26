import { useCallback, useEffect, useRef, useState } from 'react';
import {
  onOperatorAuthRequired,
  OperatorAuthStatus,
  soscApi,
  subscribeOperationalEvents,
} from './client/api';
import { AuthModal } from './client/components/AuthModal';
import { AdvancedSettingsView } from './client/views/AdvancedSettingsView';
import { AtlasConfigView } from './client/views/AtlasConfigView';
import { IorView, PrimaryDestination } from './client/views/IorView';

const PRIMARY_DESTINATIONS: Array<{ id: PrimaryDestination; label: string }> = [
  { id: 'ior', label: 'IOR' },
  { id: 'atlas', label: 'ATLAS' },
  { id: 'settings', label: 'Advanced Settings' },
];

export default function App() {
  const [destination, setDestination] = useState<PrimaryDestination>('ior');
  const [authStatus, setAuthStatus] = useState<OperatorAuthStatus | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);

  const [systems, setSystems] = useState<any[]>([]);
  const [commData, setCommData] = useState<any>(null);
  const [upfData, setUpfData] = useState<any>(null);
  const [udcaData, setUdcaData] = useState<any>(null);
  const [udcrData, setUdcrData] = useState<any>(null);
  const [secureElementData, setSecureElementData] = useState<any>(null);
  const [securityData, setSecurityData] = useState<any>(null);
  const [sdimData, setSdimData] = useState<any>(null);
  const [settingsData, setSettingsData] = useState<any>(null);
  const [supervisorData, setSupervisorData] = useState<any>(null);
  const [intelligenceData, setIntelligenceData] = useState<any>(null);
  const [autonomyData, setAutonomyData] = useState<any>(null);
  const [pendingEscalations, setPendingEscalations] = useState<any[]>([]);
  const [atlasOverview, setAtlasOverview] = useState<any>(null);
  const [atlasRelays, setAtlasRelays] = useState<any[]>([]);

  const sseRefreshTimerRef = useRef<number | null>(null);

  const refreshAll = useCallback(async () => {
    const baseResults = await Promise.allSettled([
      soscApi.getAuthStatus(),
      soscApi.getSystems({ includeExpired: 'false' }),
      soscApi.getCommunication(),
      soscApi.getUpfOverview(),
      soscApi.getUdcaOverview(),
      soscApi.getUdcrOverview(),
      soscApi.getSecureElementOverview(),
      soscApi.getSecurity(),
      soscApi.getSdimOverview(),
      soscApi.getSettings(),
      soscApi.getSupervisorStatus(),
      soscApi.getIntelligenceOverview(),
    ]);

    const [
      authRes,
      sysRes,
      commRes,
      upfRes,
      udcaRes,
      udcrRes,
      seRes,
      secRes,
      sdimRes,
      setRes,
      supRes,
      intelRes,
    ] = baseResults;

    const currentAuth = authRes.status === 'fulfilled' ? authRes.value : null;
    if (currentAuth) setAuthStatus(currentAuth);
    if (sysRes.status === 'fulfilled') setSystems(sysRes.value.systems ?? []);
    if (commRes.status === 'fulfilled') setCommData(commRes.value);
    if (upfRes.status === 'fulfilled') setUpfData(upfRes.value);
    if (udcaRes.status === 'fulfilled') setUdcaData(udcaRes.value);
    if (udcrRes.status === 'fulfilled') setUdcrData(udcrRes.value);
    if (seRes.status === 'fulfilled') setSecureElementData(seRes.value);
    if (secRes.status === 'fulfilled') setSecurityData(secRes.value);
    if (sdimRes.status === 'fulfilled') setSdimData(sdimRes.value);
    if (setRes.status === 'fulfilled') setSettingsData(setRes.value);
    if (supRes.status === 'fulfilled') setSupervisorData(supRes.value);
    if (intelRes.status === 'fulfilled') setIntelligenceData(intelRes.value);

    if (currentAuth?.authenticated) {
      const authResults = await Promise.allSettled([
        soscApi.getAutonomyEnvelopes(),
        soscApi.listBciEscalations(true),
        soscApi.getAtlasOverview(),
        soscApi.listAtlasRelays(false),
      ]);
      const [envRes, escRes, atlasOvRes, atlasRelaysRes] = authResults;
      if (envRes.status === 'fulfilled') setAutonomyData(envRes.value);
      if (escRes.status === 'fulfilled') setPendingEscalations(escRes.value.escalations ?? []);
      if (atlasOvRes.status === 'fulfilled') setAtlasOverview(atlasOvRes.value);
      if (atlasRelaysRes.status === 'fulfilled') setAtlasRelays(atlasRelaysRes.value.relays ?? []);
    } else {
      setAutonomyData(null);
      setPendingEscalations([]);
      setAtlasOverview(null);
      setAtlasRelays([]);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    const unsubscribe = subscribeOperationalEvents(({ eventType, payload }) => {
      if (eventType !== 'operational_event') return;
      const type = String(payload?.type ?? '');
      if (
        type === 'device_discovered' ||
        type === 'device_disconnected' ||
        type === 'security_revocation' ||
        type === 'permission_revoked' ||
        type === 'autonomy_envelope_updated' ||
        type === 'autonomy_envelope_revoked' ||
        type === 'escalation_required' ||
        type === 'escalation_resolved' ||
        type === 'task_completed'
      ) {
        if (sseRefreshTimerRef.current !== null) {
          window.clearTimeout(sseRefreshTimerRef.current);
        }
        sseRefreshTimerRef.current = window.setTimeout(() => {
          sseRefreshTimerRef.current = null;
          void refreshAll();
        }, 1000);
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

  const handleLogout = async () => {
    await soscApi.logoutOperator();
    await refreshAll();
  };

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-100 flex flex-col">
      {/* Three-Zone Top Bar Contract: Brand | 3 Primary Destinations ONLY | Single Primary Action */}
      <header className="sticky top-0 z-30 h-16 bg-[#070b14]/90 backdrop-blur-md border-b border-slate-800/80">
        <div className="h-full max-w-[1360px] mx-auto px-5 sm:px-8 flex items-center justify-between gap-8">
          {/* Zone 1: Single-line Brand Wordmark */}
          <button
            type="button"
            onClick={() => setDestination('ior')}
            className="text-lg font-bold tracking-[0.08em] text-slate-50 hover:text-sky-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            SoSC
          </button>

          {/* Zone 2: Exactly 3 Primary Navigation Destinations */}
          <nav aria-label="Primary Navigation" className="flex items-center gap-6 sm:gap-8">
            {PRIMARY_DESTINATIONS.map((item) => {
              const active = destination === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setDestination(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`relative py-5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active ? 'text-sky-300' : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {item.label}
                  {active ? (
                    <span
                      className="absolute inset-x-0 bottom-0 h-[2px] bg-sky-400"
                      aria-hidden="true"
                    />
                  ) : null}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: Single Primary Action */}
          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={authStatus?.authenticated ? () => void handleLogout() : () => setAuthModalOpen(true)}
              className={`px-4 py-2 rounded-lg text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                authStatus?.authenticated
                  ? 'border border-slate-700 text-slate-200 hover:border-slate-500 hover:text-white'
                  : 'bg-sky-400 text-slate-950 hover:bg-sky-300'
              }`}
            >
              {authStatus?.authenticated ? 'Sign Out' : 'Sign In'}
            </button>
          </div>
        </div>
      </header>

      {/* Main Content Viewport — Coordinated by the Single SoSC Central Brain */}
      <main className="flex-1 flex flex-col">
        {destination === 'ior' ? (
          <IorView
            authStatus={authStatus}
            systems={systems}
            onOpenAuth={() => setAuthModalOpen(true)}
            onNavigate={setDestination}
            onRefreshPlatform={refreshAll}
          />
        ) : null}

        {destination === 'atlas' ? (
          <AtlasConfigView
            authStatus={authStatus}
            settingsData={settingsData}
            systems={systems}
            commData={commData}
            upfData={upfData}
            udcaData={udcaData}
            udcrData={udcrData}
            secureElementData={secureElementData}
            atlasOverview={atlasOverview}
            atlasRelays={atlasRelays}
            onOpenAuth={() => setAuthModalOpen(true)}
            onRefresh={refreshAll}
          />
        ) : null}

        {destination === 'settings' ? (
          <AdvancedSettingsView
            authStatus={authStatus}
            settingsData={settingsData}
            securityData={securityData}
            supervisorData={supervisorData}
            udcaData={udcaData}
            sdimData={sdimData}
            intelligenceData={intelligenceData}
            autonomyData={autonomyData}
            pendingEscalations={pendingEscalations}
            onOpenAuth={() => setAuthModalOpen(true)}
            onRefresh={refreshAll}
          />
        ) : null}
      </main>

      <AuthModal
        open={authModalOpen}
        authStatus={authStatus}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={refreshAll}
      />
    </div>
  );
}
