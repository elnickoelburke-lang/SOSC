import { useState } from 'react';
import { soscApi } from '../api';
import { OriginLabel, SectionHeader, VerificationLabel } from '../components/StatusLabel';

interface CapabilitiesViewProps {
  capabilities: any[];
  onRefresh: () => Promise<void>;
}

export function CapabilitiesView({ capabilities, onRefresh }: CapabilitiesViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [selectedId, setSelectedId] = useState<string | null>(capabilities[0]?.recordId ?? null);
  const [verifying, setVerifying] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const filtered = capabilities.filter((c) => {
    if (statusFilter !== 'ALL' && c.verificationStatus !== statusFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      c.capability.capabilityId.toLowerCase().includes(q) ||
      c.capability.name.toLowerCase().includes(q) ||
      c.capability.category.toLowerCase().includes(q) ||
      c.systemName.toLowerCase().includes(q)
    );
  });

  const selected = filtered.find((c) => c.recordId === selectedId) ?? filtered[0] ?? null;

  async function handleVerify(systemId: string, capabilityId: string) {
    setVerifying(`${systemId}::${capabilityId}`);
    setFeedback(null);
    try {
      const updated = await soscApi.verifyCapability(systemId, capabilityId);
      await onRefresh();
      setFeedback(`Verification completed for ${capabilityId}: status is now ${updated.verificationStatus}.`);
    } catch (err) {
      setFeedback(`Verification error: ${(err as Error).message}`);
    } finally {
      setVerifying(null);
    }
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Capability Explorer"
        description="Searchable directory of all registered capabilities. Registration alone never proves functionality — run live verification procedures to promote capabilities to VERIFIED."
      />

      {feedback ? (
        <div className="px-4 py-2.5 rounded-md border border-blue-200 bg-blue-50/50 text-xs text-blue-900">
          {feedback}
        </div>
      ) : null}

      <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center justify-between">
        <input
          type="search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search capability ID, category, or provider..."
          className="sm:w-80 px-3 py-2 text-xs border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
        />
        <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-md self-start overflow-x-auto">
          {['ALL', 'VERIFIED', 'AVAILABLE', 'DECLARED', 'UNAVAILABLE'].map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`px-2.5 py-1 text-xs font-mono font-medium rounded transition-colors whitespace-nowrap ${
                statusFilter === st ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {st}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 border border-slate-200 rounded-lg bg-white overflow-hidden">
          {filtered.length === 0 ? (
            <div className="p-8 text-sm text-slate-500">No capabilities match the active query.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Capability</th>
                    <th className="py-2.5 px-4 font-medium">Provider</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {filtered.map((rec) => {
                    const isSel = selected?.recordId === rec.recordId;
                    const busy = verifying === rec.recordId;
                    return (
                      <tr
                        key={rec.recordId}
                        onClick={() => setSelectedId(rec.recordId)}
                        className={`cursor-pointer ${isSel ? 'bg-blue-50/60' : 'hover:bg-slate-50'}`}
                      >
                        <td className="py-3 px-4">
                          <div className="font-medium text-slate-900">{rec.capability.name}</div>
                          <div className="font-mono text-slate-500 mt-0.5">
                            {rec.capability.capabilityId} · {rec.capability.category}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="text-slate-800">{rec.systemId}</div>
                          <div className="mt-0.5">
                            <OriginLabel origin={rec.systemOrigin} />
                          </div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <VerificationLabel status={rec.verificationStatus} />
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleVerify(rec.systemId, rec.capability.capabilityId);
                            }}
                            className="px-2.5 py-1 text-xs font-medium text-blue-700 border border-blue-200 hover:bg-blue-50 rounded disabled:opacity-50"
                          >
                            {busy ? 'Verifying...' : 'Run Verification'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="xl:col-span-5 border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          {!selected ? (
            <div className="text-sm text-slate-500">Select a capability to inspect its permissions and JSON schemas.</div>
          ) : (
            <>
              <div className="pb-3 border-b border-slate-200">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-slate-900">{selected.capability.name}</h2>
                  <VerificationLabel status={selected.verificationStatus} />
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500">
                  {selected.capability.capabilityId} · v{selected.capability.version} · {selected.systemId}
                </div>
                <p className="mt-2 text-xs text-slate-600">{selected.capability.description}</p>
              </div>

              <div className="text-xs space-y-2">
                <div>
                  <span className="text-slate-500">Required Permissions: </span>
                  <span className="font-mono text-slate-900">
                    {selected.capability.requiredPermissions.join(', ') || 'None'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500">Operations: </span>
                  <span className="font-mono text-slate-900">{selected.capability.operations.join(', ')}</span>
                </div>
                <div>
                  <span className="text-slate-500">Data Plane: </span>
                  <span className="text-slate-900">{selected.capability.dataPlaneSupported ? 'Supported' : 'Control Plane only'}</span>
                </div>
                <div>
                  <span className="text-slate-500">Verification Note: </span>
                  <span className="text-slate-700">{selected.verificationNote}</span>
                </div>
              </div>

              {selected.verificationEvidence ? (
                <div className="border border-slate-200 rounded-md p-3 bg-slate-50/60 space-y-2 text-xs">
                  <div className="font-semibold text-slate-900">5-Stage Live Verification Evidence</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 font-mono text-[11px]">
                    {[
                      ['1. Contract Validated', selected.verificationEvidence.contractValidated],
                      ['2. Endpoint Reachable', selected.verificationEvidence.endpointReachable],
                      ['3. Capability Advertised', selected.verificationEvidence.capabilityAdvertised],
                      ['4. Operation Tested', selected.verificationEvidence.operationTested],
                      ['5. End-to-End Verified', selected.verificationEvidence.endToEndVerified],
                    ].map(([label, ok]) => (
                      <div key={String(label)} className="flex items-center justify-between gap-2 px-2 py-1 bg-white border border-slate-200 rounded">
                        <span className="text-slate-700">{label}</span>
                        <span className={ok ? 'text-emerald-700 font-semibold' : 'text-slate-400'}>
                          {ok ? 'PASS' : 'PENDING'}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}

              <div>
                <div className="text-xs font-semibold text-slate-900 mb-1.5">Input Schema (JSON Schema)</div>
                <pre className="p-3 rounded bg-slate-50 border border-slate-200 text-[11px] font-mono text-slate-800 overflow-x-auto">
                  {JSON.stringify(selected.capability.inputSchema, null, 2)}
                </pre>
              </div>

              <div>
                <div className="text-xs font-semibold text-slate-900 mb-1.5">Output Schema (JSON Schema)</div>
                <pre className="p-3 rounded bg-slate-50 border border-slate-200 text-[11px] font-mono text-slate-800 overflow-x-auto">
                  {JSON.stringify(selected.capability.outputSchema, null, 2)}
                </pre>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
