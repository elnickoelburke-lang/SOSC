import {
  BrainCircuit,
  Cpu,
  Globe,
  HardDrive,
  Laptop,
  PlusCircle,
  Router,
  Server,
  Smartphone,
} from 'lucide-react';
import React from 'react';

export interface TopologyNodeItem {
  id: string;
  name: string;
  subtitle: string;
  kind: 'host' | 'mobile' | 'storage' | 'network' | 'iot' | 'service';
  status: 'active' | 'available' | 'standby' | 'issue';
  protocols?: string[];
  raw?: any;
}

interface LiveTopologyDiagramProps {
  systems: any[];
  udcaPeers?: any[];
  hostname?: string;
  compact?: boolean;
  selectedNodeId?: string | null;
  onSelectNode?: (node: TopologyNodeItem) => void;
  onConnectDevice?: () => void;
}

function inferKind(sys: any): TopologyNodeItem['kind'] {
  const cls = String(sys?.contract?.classification ?? '').toLowerCase();
  const origin = String(sys?.contract?.origin ?? '').toLowerCase();
  const name = String(sys?.contract?.name ?? '').toLowerCase();
  if (origin === 'android_native' || cls.includes('edge') || name.includes('phone') || name.includes('android') || name.includes('mobile')) {
    return 'mobile';
  }
  if (cls.includes('storage') || name.includes('inbox') || name.includes('nas') || name.includes('storage')) {
    return 'storage';
  }
  if (cls.includes('iot') || cls.includes('sensor') || cls.includes('hardware')) {
    return 'iot';
  }
  if (origin === 'remote_network' || cls.includes('network') || cls.includes('gateway')) {
    return 'network';
  }
  if (origin === 'local_host' || name.includes('host') || name.includes('runtime')) {
    return 'host';
  }
  return 'service';
}

function inferStatus(sys: any): TopologyNodeItem['status'] {
  const health = String(sys?.contract?.healthStatus ?? '').toLowerCase();
  const state = String(sys?.contract?.operationalState ?? '').toLowerCase();
  if (health === 'unhealthy' || health === 'error' || state === 'error') return 'issue';
  if (sys?.connected && (health === 'healthy' || state === 'ready' || state === 'active')) return 'active';
  if (state === 'standby' || state === 'paused') return 'standby';
  return 'available';
}

function NodeKindIcon({ kind, className = 'h-4 w-4' }: { kind: TopologyNodeItem['kind']; className?: string }) {
  switch (kind) {
    case 'mobile':
      return <Smartphone className={className} />;
    case 'storage':
      return <HardDrive className={className} />;
    case 'network':
      return <Router className={className} />;
    case 'iot':
      return <Cpu className={className} />;
    case 'host':
      return <Laptop className={className} />;
    default:
      return <Server className={className} />;
  }
}

const EDGE_COLORS: Record<TopologyNodeItem['status'], { stroke: string; dot: string; dash?: string }> = {
  active: { stroke: '#1560E8', dot: '#16A34A' },
  available: { stroke: '#64748B', dot: '#64748B', dash: '5 4' },
  standby: { stroke: '#7C3AED', dot: '#7C3AED' },
  issue: { stroke: '#DC2626', dot: '#DC2626' },
};

export function buildTopologyNodes(systems: any[], udcaPeers: any[] = []): TopologyNodeItem[] {
  const list: TopologyNodeItem[] = systems.map((sys) => ({
    id: sys.systemId,
    name: sys.contract?.name || sys.systemId,
    subtitle:
      sys.contract?.origin === 'local_host'
        ? 'Local Host'
        : sys.contract?.origin === 'remote_network'
        ? 'Remote HTTPS'
        : sys.contract?.origin === 'external_sdk'
        ? 'External SDK'
        : String(sys.contract?.classification || 'System').replace(/_/g, ' '),
    kind: inferKind(sys),
    status: inferStatus(sys),
    protocols: sys.contract?.supportedProtocols ?? [],
    raw: sys,
  }));

  for (const peer of udcaPeers) {
    const id = peer?.nodeId || peer?.peerId;
    if (!id || list.some((n) => n.id === id)) continue;
    list.push({
      id,
      name: peer.displayName || id,
      subtitle: `UDCA Peer · ${peer.endpointUrl ? 'Federated' : 'LAN'}`,
      kind: 'network',
      status: peer.reachable === false ? 'issue' : 'active',
      protocols: ['udca', 'https'],
      raw: peer,
    });
  }

  return list;
}

export function LiveTopologyDiagram({
  systems,
  udcaPeers = [],
  hostname,
  compact = false,
  selectedNodeId,
  onSelectNode,
  onConnectDevice,
}: LiveTopologyDiagramProps) {
  const allNodes = buildTopologyNodes(systems, udcaPeers);
  const maxNodes = compact ? 6 : 10;
  const visibleNodes = allNodes.slice(0, maxNodes);

  // Split nodes cleanly between left and right sides of the Central Brain hub
  const leftNodes = visibleNodes.filter((_, idx) => idx % 2 === 0);
  const rightNodes = visibleNodes.filter((_, idx) => idx % 2 === 1);

  const isEmpty = visibleNodes.length === 0;

  return (
    <div className="flex flex-col justify-between h-full">
      <div
        className={`relative rounded-xl border border-[#E5ECF7] bg-gradient-to-b from-[#FAFBFD] to-[#F3F7FD] overflow-hidden ${
          compact ? 'px-3 py-4 min-h-[218px]' : 'px-5 py-7 min-h-[340px]'
        } flex items-center justify-center`}
      >
        {/* Subtle precision blueprint grid background */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 opacity-45"
          style={{
            backgroundImage:
              'radial-gradient(circle at 1px 1px, #CBD5E1 1px, transparent 0)',
            backgroundSize: '20px 20px',
          }}
        />

        {isEmpty ? (
          <div className="relative z-10 w-full flex flex-col sm:flex-row items-center justify-center gap-6 px-4 py-3">
            {/* Local Host Core Anchor */}
            <div className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-lg bg-white border border-[#D4E2F8] shadow-xs">
              <div className="h-8 w-8 rounded-md bg-cobalt-50 text-cobalt-700 flex items-center justify-center shrink-0">
                <Globe className="h-4 w-4" />
              </div>
              <div className="text-left leading-tight">
                <div className="text-xs font-bold text-slate-900">{hostname || 'Local Host'}</div>
                <div className="text-[11px] text-slate-500">Runtime Core</div>
              </div>
            </div>

            <div className="hidden sm:block w-10 h-0.5 bg-cobalt-500/70" aria-hidden="true" />

            {/* Central Brain Hub */}
            <div className="sosc-cobalt-header text-white px-5 py-3.5 rounded-xl shadow-[0_6px_18px_rgba(11,82,212,0.28)] flex items-center gap-3 ring-2 ring-white">
              <div className="h-9 w-9 rounded-lg bg-white/15 flex items-center justify-center shrink-0">
                <BrainCircuit className="h-5 w-5 text-white" />
              </div>
              <div className="leading-tight">
                <div className="text-sm font-bold tracking-tight">SoSC</div>
                <div className="text-xs text-blue-100 font-medium">Central Brain</div>
              </div>
            </div>

            <div className="hidden sm:block w-10 border-t-2 border-dashed border-slate-300" aria-hidden="true" />

            {/* Direct CTA to connect first real device */}
            {onConnectDevice ? (
              <button
                type="button"
                onClick={onConnectDevice}
                className="flex items-center gap-2.5 px-3.5 py-2.5 rounded-lg bg-white hover:bg-cobalt-50 border border-dashed border-cobalt-400 text-cobalt-700 transition-colors shadow-xs"
              >
                <PlusCircle className="h-4 w-4 shrink-0" />
                <div className="text-left leading-tight">
                  <div className="text-xs font-bold">Connect System</div>
                  <div className="text-[11px] text-slate-500">Probe host or device</div>
                </div>
              </button>
            ) : null}
          </div>
        ) : (
          <div className="relative z-10 w-full grid grid-cols-1 md:grid-cols-11 items-center gap-3">
            {/* Left Column Nodes */}
            <div className="md:col-span-4 space-y-2.5">
              {leftNodes.map((node) => {
                const edge = EDGE_COLORS[node.status];
                const isSelected = selectedNodeId === node.id;
                return (
                  <button
                    key={node.id}
                    type="button"
                    onClick={() => onSelectNode?.(node)}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-white border text-left transition-all shadow-[0_1px_4px_rgba(15,23,42,0.04)] ${
                      isSelected
                        ? 'border-cobalt-600 ring-2 ring-cobalt-100'
                        : 'border-[#D7E2F2] hover:border-cobalt-400'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div className="h-7 w-7 rounded-md bg-cobalt-50 text-cobalt-700 flex items-center justify-center shrink-0">
                        <NodeKindIcon kind={node.kind} className="h-4 w-4" />
                      </div>
                      <div className="min-w-0 leading-tight">
                        <div className="text-xs font-bold text-slate-900 truncate">{node.name}</div>
                        <div className="text-[10.5px] text-slate-500 truncate">{node.subtitle}</div>
                      </div>
                    </div>
                    <span
                      className="h-2.5 w-2.5 rounded-full shrink-0"
                      style={{ backgroundColor: edge.dot }}
                      title={node.status}
                    />
                  </button>
                );
              })}
            </div>

            {/* Center Connector + SoSC Central Brain Hub */}
            <div className="md:col-span-3 flex flex-col items-center justify-center py-2 relative">
              <svg
                viewBox="0 0 220 120"
                className="hidden md:block absolute inset-0 w-full h-full pointer-events-none"
                preserveAspectRatio="none"
                aria-hidden="true"
              >
                {leftNodes.map((node, i) => {
                  const y = leftNodes.length === 1 ? 60 : 22 + (i * 76) / Math.max(1, leftNodes.length - 1);
                  const edge = EDGE_COLORS[node.status];
                  return (
                    <path
                      key={node.id}
                      d={`M 0 ${y} C 34 ${y}, 34 60, 62 60`}
                      fill="none"
                      stroke={edge.stroke}
                      strokeWidth="2"
                      strokeDasharray={edge.dash}
                      strokeOpacity="0.85"
                    />
                  );
                })}
                {rightNodes.map((node, i) => {
                  const y = rightNodes.length === 1 ? 60 : 22 + (i * 76) / Math.max(1, rightNodes.length - 1);
                  const edge = EDGE_COLORS[node.status];
                  return (
                    <path
                      key={node.id}
                      d={`M 220 ${y} C 186 ${y}, 186 60, 158 60`}
                      fill="none"
                      stroke={edge.stroke}
                      strokeWidth="2"
                      strokeDasharray={edge.dash}
                      strokeOpacity="0.85"
                    />
                  );
                })}
              </svg>

              <div className="relative z-10 sosc-cobalt-header text-white px-4 py-3 rounded-xl shadow-[0_6px_18px_rgba(11,82,212,0.3)] flex items-center gap-2.5 ring-2 ring-white">
                <div className="h-8 w-8 rounded-lg bg-white/15 flex items-center justify-center shrink-0">
                  <BrainCircuit className="h-4 w-4 text-white" />
                </div>
                <div className="leading-tight whitespace-nowrap">
                  <div className="text-xs font-bold tracking-tight">SoSC</div>
                  <div className="text-[11px] text-blue-100 font-medium">Central Brain</div>
                </div>
              </div>
              {allNodes.length > maxNodes ? (
                <span className="relative z-10 mt-1.5 text-[10.5px] font-mono text-slate-500 bg-white/90 px-2 py-0.5 rounded border border-[#DCE4F2]">
                  +{allNodes.length - maxNodes} more
                </span>
              ) : null}
            </div>

            {/* Right Column Nodes */}
            <div className="md:col-span-4 space-y-2.5">
              {rightNodes.length === 0 ? (
                onConnectDevice ? (
                  <button
                    type="button"
                    onClick={onConnectDevice}
                    className="w-full flex items-center justify-center gap-2 px-3 py-3 rounded-lg bg-white/80 hover:bg-cobalt-50 border border-dashed border-cobalt-300 text-cobalt-700 text-xs font-semibold transition-colors"
                  >
                    <PlusCircle className="h-4 w-4" />
                    <span>Add Peer or Device</span>
                  </button>
                ) : null
              ) : (
                rightNodes.map((node) => {
                  const edge = EDGE_COLORS[node.status];
                  const isSelected = selectedNodeId === node.id;
                  return (
                    <button
                      key={node.id}
                      type="button"
                      onClick={() => onSelectNode?.(node)}
                      className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-white border text-left transition-all shadow-[0_1px_4px_rgba(15,23,42,0.04)] ${
                        isSelected
                          ? 'border-cobalt-600 ring-2 ring-cobalt-100'
                          : 'border-[#D7E2F2] hover:border-cobalt-400'
                      }`}
                    >
                      <span
                        className="h-2.5 w-2.5 rounded-full shrink-0"
                        style={{ backgroundColor: edge.dot }}
                        title={node.status}
                      />
                      <div className="flex items-center gap-2.5 min-w-0 flex-1">
                        <div className="h-7 w-7 rounded-md bg-cobalt-50 text-cobalt-700 flex items-center justify-center shrink-0">
                          <NodeKindIcon kind={node.kind} className="h-4 w-4" />
                        </div>
                        <div className="min-w-0 leading-tight">
                          <div className="text-xs font-bold text-slate-900 truncate">{node.name}</div>
                          <div className="text-[10.5px] text-slate-500 truncate">{node.subtitle}</div>
                        </div>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        )}
      </div>

      {/* Legend Bar matching reference */}
      <div className="mt-2.5 flex flex-wrap items-center justify-center gap-x-5 gap-y-1 text-[11px] font-medium text-slate-600">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 bg-cobalt-600 inline-block" />
          <span>Active</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 border-t-2 border-dashed border-slate-400 inline-block" />
          <span>Available</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 bg-violet-600 inline-block" />
          <span>Standby</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-4 bg-red-600 inline-block" />
          <span>Issue</span>
        </span>
      </div>
    </div>
  );
}
