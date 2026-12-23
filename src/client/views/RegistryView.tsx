import { useEffect, useState } from 'react';
import { soscApi } from '../api';
import { OriginLabel, SectionHeader, StatusText } from '../components/StatusLabel';

interface RegistryViewProps {
  systems: any[];
  initialSelectedId?: string | null;
  onRefresh: () => Promise<void>;
}

export function RegistryView({ systems, initialSelectedId, onRefresh }: RegistryViewProps) {
  const [search, setSearch] = useState('');
  const [originFilter, setOriginFilter] = useState<'all' | 'local_host' | 'remote_network' | 'external_sdk'>('all');
  const [selectedId, setSelectedId] = useState<string | null>(initialSelectedId ?? systems[0]?.systemId ?? null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (initialSelectedId) {
      setSelectedId(initialSelectedId);
    }
  }, [initialSelectedId]);

  const filtered = systems.filter((s) => {
    if (originFilter !== 'all' && s.contract.origin !== originFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      s.systemId.toLowerCase().includes(q) ||
      s.contract.name.toLowerCase().includes(q) ||
      s.contract.classification.toLowerCase().includes(q)
    );
  });

  const selected = filtered.find((s) => s.systemId === selectedId) ?? filtered[0] ?? null;

  async function handleUnregister(systemId: string) {
    setBusy(true);
    try {
      await soscApi.unregisterSystem(systemId);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="System Registry"
        description="Authoritative directory of validated USIC v1.0 systems, contract versions, operational states, capability declarations, and connection history."
      />

      <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center justify-between">
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter by system ID, name, or classification..."
          className="sm:w-80 px-3 py-2 text-xs border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
        />
        <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-md self-start overflow-x-auto">
          {([
            ['all', 'All'],
            ['local_host', 'Local Host'],
            ['remote_network', 'Remote HTTPS'],
            ['external_sdk', 'External SDK'],
          ] as const).map(([val, label]) => (
            <button
              key={val}
              type="button"
              onClick={() => setOriginFilter(val)}
              className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                originFilter === val ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 border border-slate-200 rounded-lg bg-white overflow-hidden">
          {filtered.length === 0 ? (
            <div className="p-8 text-sm text-slate-500">
              No registered systems found. Use System Discovery or Developer Environment to register a real system.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">System</th>
                    <th className="py-2.5 px-4 font-medium">Origin</th>
                    <th className="py-2.5 px-4 font-medium">USIC</th>
                    <th className="py-2.5 px-4 font-medium">State</th>
                    <th className="py-2.5 px-4 font-medium text-right">Caps</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filtered.map((sys) => {
                    const isSel = selected?.systemId === sys.systemId;
                    return (
                      <tr
                        key={sys.systemId}
                        onClick={() => setSelectedId(sys.systemId)}
                        className={`cursor-pointer transition-colors ${isSel ? 'bg-blue-50/60' : 'hover:bg-slate-50'}`}
                      >
                        <td className="py-3 px-4">
                          <div className="font-medium text-slate-900">{sys.contract.name}</div>
                          <div className="font-mono text-slate-500 mt-0.5">{sys.systemId}</div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <OriginLabel origin={sys.contract.origin} />
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">
                          v{sys.contract.contractVersion}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <StatusText
                            label={`${sys.contract.operationalState} / ${sys.contract.healthStatus}`}
                            tone={sys.connected && sys.contract.healthStatus === 'healthy' ? 'positive' : 'warning'}
                          />
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700">
                          {sys.contract.capabilities.length}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="xl:col-span-5 border border-slate-200 rounded-lg bg-white p-5 space-y-5">
          {!selected ? (
            <div className="text-sm text-slate-500">Select a registered system to inspect its USIC contract and connection history.</div>
          ) : (
            <>
              <div className="flex items-start justify-between gap-3 pb-4 border-b border-slate-200">
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold text-slate-900">{selected.contract.name}</h2>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-500 font-mono">
                    <span>{selected.systemId}</span>
                    <span>·</span>
                    <span>{selected.contract.classification}</span>
                    <span>·</span>
                    <OriginLabel origin={selected.contract.origin} />
                  </div>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleUnregister(selected.systemId)}
                  className="px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded whitespace-nowrap shrink-0 disabled:opacity-50"
                >
                  Unregister
                </button>
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <div className="text-slate-500">Manufacturer / Runtime</div>
                  <div className="mt-0.5 text-slate-900">{selected.contract.manufacturer.name}</div>
                </div>
                <div>
                  <div className="text-slate-500">Protocols</div>
                  <div className="mt-0.5 font-mono text-slate-900">{selected.contract.supportedProtocols.join(', ')}</div>
                </div>
                <div>
                  <div className="text-slate-500">Endpoints</div>
                  <div className="mt-0.5 font-mono text-slate-900 break-all">
                    {selected.contract.endpoints.map((e: any) => e.uri).join(', ')}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Fingerprint</div>
                  <div className="mt-0.5 font-mono text-slate-900">{selected.duplicateFingerprint}</div>
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-900 mb-2">Declared Capabilities</h3>
                <div className="space-y-2">
                  {selected.contract.capabilities.map((cap: any) => (
                    <div key={cap.capabilityId} className="p-3 rounded border border-slate-200 bg-slate-50/50 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-900">{cap.name}</span>
                        <span className="font-mono text-slate-500">v{cap.version}</span>
                      </div>
                      <div className="font-mono text-slate-500 mt-0.5">{cap.capabilityId}</div>
                      <div className="text-slate-600 mt-1">{cap.description}</div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-900 mb-2">Connection History</h3>
                <div className="space-y-1.5 max-h-48 overflow-y-auto text-xs">
                  {[...selected.connectionHistory].reverse().map((h: any, idx: number) => (
                    <div key={idx} className="flex items-start justify-between gap-3 py-1 border-b border-slate-100 last:border-0">
                      <div>
                        <span className="font-mono font-medium text-slate-800">{h.event}</span>
                        <span className="text-slate-600"> — {h.detail}</span>
                      </div>
                      <span className="font-mono text-slate-400 shrink-0 tabular-nums">
                        {h.timestamp.slice(11, 19)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
