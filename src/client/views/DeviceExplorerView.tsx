import {
  CheckCircle2,
  Compass,
  Layers,
  MonitorSmartphone,
  Play,
  Radio,
  Server,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { soscApi } from '../api';
import { KpiStripCard, PageBanner, SubTabBar } from '../components/PanelPrimitives';
import { CapabilitiesView } from './CapabilitiesView';
import { DiscoveryView } from './DiscoveryView';
import { RegistryView } from './RegistryView';

export type DeviceExplorerTab = 'connected' | 'discover' | 'capabilities';

interface DeviceExplorerViewProps {
  systems: any[];
  capabilities: any[];
  discoveryHistory: any[];
  initialTab?: DeviceExplorerTab;
  initialSelectedSystemId?: string | null;
  onRefresh: () => Promise<void>;
}

export function DeviceExplorerView({
  systems,
  capabilities,
  discoveryHistory,
  initialTab = 'connected',
  initialSelectedSystemId,
  onRefresh,
}: DeviceExplorerViewProps) {
  const [tab, setTab] = useState<DeviceExplorerTab>(initialTab);
  const [probingHost, setProbingHost] = useState(false);
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const connectedCount = systems.filter((s) => s.connected).length;
  const healthyCount = systems.filter((s) => s.contract?.healthStatus === 'healthy').length;
  const verifiedCaps = capabilities.filter((c) => c.verificationStatus === 'VERIFIED').length;

  const discoveredIds = new Set<string>(systems.map((s) => s.systemId));
  for (const ev of discoveryHistory ?? []) {
    for (const cand of ev?.discoveredSystems ?? []) {
      if (cand?.systemId) discoveredIds.add(cand.systemId);
    }
  }

  async function handleQuickProbe() {
    setProbingHost(true);
    setNotice(null);
    try {
      const res = await soscApi.discoverLocalHost();
      await onRefresh();
      const count = res?.discoveredSystems?.length ?? 0;
      setNotice({
        tone: 'ok',
        text: `Local host scan complete (${count} candidate${count === 1 ? '' : 's'} detected).`,
      });
      setTab('discover');
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message || 'Host probe failed.' });
    } finally {
      setProbingHost(false);
    }
  }

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={MonitorSmartphone}
        title="Device Explorer"
        subtitle="Inspect connected endpoints, run live multi-transport hardware & network discovery, and verify declared USIC capabilities."
        actions={
          <>
            <button
              type="button"
              disabled={probingHost}
              onClick={() => void handleQuickProbe()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-white/14 hover:bg-white/22 border border-white/25 rounded-lg transition-colors whitespace-nowrap disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{probingHost ? 'Scanning Host...' : 'Probe Local Host'}</span>
            </button>
            <button
              type="button"
              onClick={() => setTab('discover')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-cobalt-900 bg-white hover:bg-cobalt-50 rounded-lg transition-colors whitespace-nowrap shadow-xs"
            >
              <Compass className="h-3.5 w-3.5 text-cobalt-700" />
              <span>Connect Device</span>
            </button>
          </>
        }
      />

      {notice ? (
        <div
          className={`px-4 py-2.5 rounded-xl border text-xs ${
            notice.tone === 'ok'
              ? 'border-cobalt-200 bg-cobalt-50 text-cobalt-900'
              : 'border-red-200 bg-red-50 text-red-900'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiStripCard
          label="Connected Devices"
          value={connectedCount}
          subtext={`${systems.length} total registered`}
          tone="cobalt"
          icon={MonitorSmartphone}
        />
        <KpiStripCard
          label="Discovered Endpoints"
          value={discoveredIds.size}
          subtext={`${discoveryHistory.length} scan event(s)`}
          tone="slate"
          icon={Radio}
        />
        <KpiStripCard
          label="Healthy Systems"
          value={healthyCount}
          subtext={systems.length > 0 ? `${Math.round((healthyCount / systems.length) * 100)}% healthy` : 'Ready'}
          tone="emerald"
          icon={CheckCircle2}
        />
        <KpiStripCard
          label="Verified Capabilities"
          value={`${verifiedCaps}/${capabilities.length}`}
          subtext="USIC v1.0 verified ops"
          tone="violet"
          icon={Layers}
        />
      </div>

      <SubTabBar<DeviceExplorerTab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'connected', label: 'Connected Devices', count: systems.length, icon: Server },
          { id: 'discover', label: 'Discover & Connect', count: discoveryHistory.length, icon: Compass },
          { id: 'capabilities', label: 'Capabilities', count: capabilities.length, icon: Layers },
        ]}
      />

      {tab === 'connected' ? (
        <RegistryView
          systems={systems}
          initialSelectedId={initialSelectedSystemId}
          onRefresh={onRefresh}
        />
      ) : null}

      {tab === 'discover' ? (
        <DiscoveryView history={discoveryHistory} systems={systems} onRefresh={onRefresh} />
      ) : null}

      {tab === 'capabilities' ? (
        <CapabilitiesView capabilities={capabilities} onRefresh={onRefresh} />
      ) : null}
    </div>
  );
}
