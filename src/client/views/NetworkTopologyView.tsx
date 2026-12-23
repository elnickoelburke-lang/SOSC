import {
  Activity,
  Globe,
  Layers,
  MessageSquareShare,
  Network,
  PlusCircle,
  Router,
  ShieldCheck,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { NavSectionId } from '../api';
import {
  buildTopologyNodes,
  LiveTopologyDiagram,
  TopologyNodeItem,
} from '../components/LiveTopologyDiagram';
import { KpiStripCard, PageBanner, SubTabBar, SurfaceCard } from '../components/PanelPrimitives';
import { StatusText } from '../components/StatusLabel';
import { CommunicationView } from './CommunicationView';
import { UdcaView } from './UdcaView';
import { UpfView } from './UpfView';

export type NetworkTopologyTab = 'map' | 'communication' | 'upf' | 'udca';

interface NetworkTopologyViewProps {
  systems: any[];
  commData: any;
  upfData: any;
  udcrData: any;
  ecosystemData: any;
  udcaData: any;
  hostname?: string;
  initialTab?: NetworkTopologyTab;
  onNavigate: (id: NavSectionId) => void;
  onRefresh: () => Promise<void>;
}

export function NetworkTopologyView({
  systems,
  commData,
  upfData,
  udcrData,
  ecosystemData,
  udcaData,
  hostname,
  initialTab = 'map',
  onNavigate,
  onRefresh,
}: NetworkTopologyViewProps) {
  const [tab, setTab] = useState<NetworkTopologyTab>(initialTab);
  const [selectedNode, setSelectedNode] = useState<TopologyNodeItem | null>(null);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const udcaPeers: any[] = udcaData?.peers ?? [];
  const allNodes = buildTopologyNodes(systems, udcaPeers);
  const activeNode =
    (selectedNode ? allNodes.find((n) => n.id === selectedNode.id) : null) ?? allNodes[0] ?? null;

  const activeTransports = (commData?.transports ?? []).filter(
    (t: any) => t.status === 'active_bus_transport' || t.status === 'api_connector_only'
  ).length;
  const acknowledged = commData?.stats?.acknowledgedDeliveries ?? 0;
  const failed = commData?.stats?.failedDeliveries ?? 0;
  const osiLiveCount = (commData?.osiLayers ?? []).filter(
    (l: any) => l.status === 'active_live' || l.status === 'active_inspection'
  ).length;

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={Network}
        title="Network Topology & Connectivity"
        subtitle="Inspect live hub-and-spoke system connections, 7-layer OSI communication transports, protocol fabric decoders, and UDCA peer federation."
        actions={
          <button
            type="button"
            onClick={() => onNavigate('discovery')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-cobalt-900 bg-white hover:bg-cobalt-50 rounded-lg transition-colors whitespace-nowrap shadow-xs"
          >
            <PlusCircle className="h-3.5 w-3.5 text-cobalt-700" />
            <span>Connect Endpoint</span>
          </button>
        }
      />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiStripCard
          label="Topology Nodes"
          value={allNodes.length}
          subtext={`${systems.length} systems · ${udcaPeers.length} UDCA peers`}
          tone="cobalt"
          icon={Network}
        />
        <KpiStripCard
          label="Active Transports"
          value={activeTransports}
          subtext={`${osiLiveCount}/7 OSI layers probed`}
          tone="emerald"
          icon={Router}
        />
        <KpiStripCard
          label="Bus Deliveries"
          value={acknowledged}
          subtext={`${failed} error(s)`}
          tone="violet"
          icon={Activity}
        />
        <KpiStripCard
          label="Federation Leases"
          value={udcaData?.leases?.length ?? 0}
          subtext="URAL resource arbitration"
          tone="slate"
          icon={ShieldCheck}
        />
      </div>

      <SubTabBar<NetworkTopologyTab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'map', label: 'Topology Map', count: allNodes.length, icon: Network },
          { id: 'communication', label: 'Communication & OSI', icon: MessageSquareShare },
          { id: 'upf', label: 'Protocol Fabric (UPF)', icon: Layers },
          { id: 'udca', label: 'UDCA Federation', count: udcaPeers.length, icon: Globe },
        ]}
      />

      {tab === 'map' ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
          <SurfaceCard
            title="Live System Topology Graph"
            subtitle="Click any connected system or UDCA peer node to inspect its endpoints, protocols, and health state."
            icon={Network}
            className="xl:col-span-8"
            bodyClassName="p-4"
          >
            <LiveTopologyDiagram
              systems={systems}
              udcaPeers={udcaPeers}
              hostname={hostname}
              selectedNodeId={activeNode?.id ?? null}
              onSelectNode={(n) => setSelectedNode(n)}
              onConnectDevice={() => onNavigate('discovery')}
            />
          </SurfaceCard>

          <SurfaceCard
            title="Selected Node Telemetry"
            subtitle="Verified contract & transport diagnostics"
            icon={Router}
            className="xl:col-span-4"
            bodyClassName="p-4 space-y-4 text-xs"
          >
            {!activeNode ? (
              <div className="py-6 text-slate-500 space-y-3">
                <p>No endpoints connected yet. Connect a local host, hardware device, or remote system to inspect its live link.</p>
                <button
                  type="button"
                  onClick={() => onNavigate('discovery')}
                  className="px-3.5 py-2 text-xs font-semibold text-white sosc-cobalt-btn rounded-lg"
                >
                  Open Device Discovery
                </button>
              </div>
            ) : (
              <>
                <div className="pb-3 border-b border-[#E6EDF8] flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-sm font-bold text-slate-900 truncate">{activeNode.name}</div>
                    <div className="font-mono text-slate-500 mt-0.5 break-all">{activeNode.id}</div>
                  </div>
                  <StatusText
                    label={activeNode.status.toUpperCase()}
                    mono
                    tone={
                      activeNode.status === 'active'
                        ? 'positive'
                        : activeNode.status === 'issue'
                        ? 'negative'
                        : activeNode.status === 'standby'
                        ? 'violet'
                        : 'cobalt'
                    }
                  />
                </div>

                <dl className="space-y-2.5">
                  <div className="flex justify-between gap-3">
                    <dt className="text-slate-500">Role / Origin</dt>
                    <dd className="font-medium text-slate-900">{activeNode.subtitle}</dd>
                  </div>
                  <div className="flex justify-between gap-3">
                    <dt className="text-slate-500">Protocols</dt>
                    <dd className="font-mono text-cobalt-700 text-right">
                      {(activeNode.protocols ?? []).join(', ') || 'in_process'}
                    </dd>
                  </div>
                  {activeNode.raw?.contract?.endpoints ? (
                    <div>
                      <dt className="text-slate-500 mb-1">Endpoints</dt>
                      <dd className="space-y-1">
                        {activeNode.raw.contract.endpoints.map((ep: any) => (
                          <div
                            key={ep.endpointId || ep.uri}
                            className="px-2.5 py-1.5 rounded-md bg-[#F6F9FE] border border-[#E5ECF7] font-mono text-[11px] text-slate-800 break-all"
                          >
                            {ep.uri}
                          </div>
                        ))}
                      </dd>
                    </div>
                  ) : null}
                  {activeNode.raw?.contract?.capabilities ? (
                    <div className="flex justify-between gap-3">
                      <dt className="text-slate-500">Declared Capabilities</dt>
                      <dd className="font-mono font-semibold text-slate-900">
                        {activeNode.raw.contract.capabilities.length}
                      </dd>
                    </div>
                  ) : null}
                </dl>

                <div className="pt-2 flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => onNavigate('devices')}
                    className="flex-1 px-3 py-2 text-xs font-semibold text-white sosc-cobalt-btn rounded-lg"
                  >
                    Open in Device Explorer
                  </button>
                  <button
                    type="button"
                    onClick={() => setTab('communication')}
                    className="flex-1 px-3 py-2 text-xs font-semibold text-cobalt-700 bg-white border border-cobalt-200 hover:bg-cobalt-50 rounded-lg"
                  >
                    Send Bus Message
                  </button>
                </div>
              </>
            )}
          </SurfaceCard>
        </div>
      ) : null}

      {tab === 'communication' ? (
        <CommunicationView data={commData} systems={systems} onRefresh={onRefresh} />
      ) : null}

      {tab === 'upf' ? (
        <UpfView
          upfData={upfData}
          udcrData={udcrData}
          ecosystemData={ecosystemData}
          onRefresh={onRefresh}
        />
      ) : null}

      {tab === 'udca' ? (
        <UdcaView data={udcaData} systems={systems} onRefresh={onRefresh} />
      ) : null}
    </div>
  );
}
