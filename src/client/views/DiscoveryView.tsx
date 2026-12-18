import { useState } from 'react';
import { soscApi } from '../api';
import { OriginLabel, SectionHeader, StatusText } from '../components/StatusLabel';

interface DiscoveryViewProps {
  history: any[];
  systems: any[];
  onRefresh: () => Promise<void>;
}

export function DiscoveryView({ history, systems, onRefresh }: DiscoveryViewProps) {
  const [restUrl, setRestUrl] = useState('https://api.github.com');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ tone: 'positive' | 'negative'; text: string } | null>(null);
  const [latestEvent, setLatestEvent] = useState<any>(history[0] ?? null);

  const registeredIds = new Set(systems.map((s) => s.systemId));

  async function handleInspectLocalHost() {
    setBusy(true);
    setNotice(null);
    try {
      const event = await soscApi.discoverLocalHost();
      setLatestEvent(event);
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: `Live host inspection completed (${event.discoveredSystems.length} real local/SDK runtime target(s) found).`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleProbeRemoteHttp(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const event = await soscApi.discoverRemoteHttp(restUrl);
      setLatestEvent(event);
      await onRefresh();
      setNotice({
        tone: event.probeSucceeded ? 'positive' : 'negative',
        text: event.notes,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(
    type: 'host_runtime' | 'workspace_inbox' | 'remote_rest' | 'external_sdk',
    endpointUri?: string
  ) {
    setBusy(true);
    setNotice(null);
    try {
      await soscApi.registerConnector(type, endpointUri);
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: `Registered genuine endpoint (${type}) into Connector Manager, Security Engine, and Capability Registry.`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  function registerDiscoveredCandidate(candidate: any) {
    if (candidate.systemId === 'sys.host.linux-runtime') {
      return handleRegister('host_runtime');
    }
    if (candidate.systemId === 'sys.storage.workspace-inbox') {
      return handleRegister('workspace_inbox');
    }
    if (candidate.systemId === 'sys.sdk.text-processor-01') {
      return handleRegister('external_sdk');
    }
    if (candidate.origin === 'remote_network') {
      return handleRegister('remote_rest', candidate.endpointUri);
    }
  }

  return (
    <div className="space-y-8">
      <SectionHeader
        title="System Discovery"
        description="Discover genuine systems reachable from this runtime: live local host OS & confined disk services, or live outbound HTTPS REST services verified by actual network probes. No simulated devices exist."
      />

      {notice ? (
        <div
          className={`px-4 py-3 rounded-md border text-xs ${
            notice.tone === 'positive'
              ? 'border-emerald-200 bg-emerald-50/50 text-emerald-900'
              : 'border-red-200 bg-red-50/50 text-red-900'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      {/* Two Genuine Discovery Methods */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Local Host &amp; Disk Runtime Inspection</h2>
            <OriginLabel origin="local_host" />
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Queries live host OS metadata via <code className="font-mono">node:os</code>, real confined disk directories (<code className="font-mono">.sosc-workspace/exports</code> &amp; <code className="font-mono">inbox</code>), and the External SDK processor module.
          </p>
          <button
            type="button"
            disabled={busy}
            onClick={handleInspectLocalHost}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors disabled:opacity-50"
          >
            Inspect Local Host Runtime
          </button>
        </section>

        <form onSubmit={handleProbeRemoteHttp} className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Live Remote HTTPS Endpoint Probe</h2>
            <OriginLabel origin="remote_network" />
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Sends a live HTTP GET probe to a public URL, verifies reachability and round-trip latency, and blocks private/loopback/metadata IP ranges.
          </p>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="url"
              required
              value={restUrl}
              onChange={(e) => setRestUrl(e.target.value)}
              placeholder="https://api.github.com"
              className="flex-1 px-3 py-2 text-xs font-mono border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
            >
              Probe Live URL
            </button>
          </div>
        </form>
      </div>

      {/* Latest Live Discovery Results */}
      {latestEvent ? (
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900">Latest Discovery Result: {latestEvent.source}</h2>
            <StatusText
              label={latestEvent.probeSucceeded ? 'Probe Succeeded' : 'Unreachable'}
              tone={latestEvent.probeSucceeded ? 'positive' : 'negative'}
            />
          </div>
          {latestEvent.discoveredSystems.length === 0 ? (
            <div className="p-6 text-xs text-slate-600">{latestEvent.notes}</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Discovered System</th>
                    <th className="py-2.5 px-4 font-medium">Origin</th>
                    <th className="py-2.5 px-4 font-medium">Endpoint URI</th>
                    <th className="py-2.5 px-4 font-medium">Measured Details</th>
                    <th className="py-2.5 px-4 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {latestEvent.discoveredSystems.map((cand: any) => {
                    const isReg = registeredIds.has(cand.systemId);
                    return (
                      <tr key={cand.systemId} className="hover:bg-slate-50/70">
                        <td className="py-3 px-4">
                          <div className="font-medium text-slate-900">{cand.name}</div>
                          <div className="font-mono text-slate-500 mt-0.5">{cand.systemId}</div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <OriginLabel origin={cand.origin} />
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-700 break-all">{cand.endpointUri}</td>
                        <td className="py-3 px-4 font-mono text-slate-600 max-w-sm">
                          {cand.liveDetails
                            ? Object.entries(cand.liveDetails)
                                .slice(0, 4)
                                .map(([k, v]) => `${k}=${String(v)}`)
                                .join(' · ')
                            : 'Ready for registration'}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          {isReg ? (
                            <StatusText label="Registered" tone="positive" />
                          ) : (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void registerDiscoveredCandidate(cand)}
                              className="px-3 py-1.5 text-xs font-medium text-blue-700 border border-blue-200 bg-blue-50/50 hover:bg-blue-50 rounded-md disabled:opacity-50"
                            >
                              Register System
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {/* Discovery History */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">Discovery History</h2>
          <span className="text-xs text-slate-500 tabular-nums">{history.length} probe(s)</span>
        </div>
        {history.length === 0 ? (
          <div className="p-6 text-sm text-slate-500">
            No discovery probes executed yet. Run a Local Host inspection or live Remote HTTPS probe above.
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {history.map((evt: any) => (
              <div key={evt.discoveryId} className="px-5 py-3.5 text-xs space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-slate-900">{evt.source}</span>
                    <span className="text-slate-300">·</span>
                    <StatusText
                      label={evt.probeSucceeded ? 'Succeeded' : 'Failed'}
                      tone={evt.probeSucceeded ? 'positive' : 'negative'}
                    />
                  </div>
                  <span className="font-mono text-slate-500 tabular-nums">{evt.timestamp}</span>
                </div>
                <p className="text-slate-600">{evt.notes}</p>
                {evt.discoveredSystems.length > 0 ? (
                  <div className="text-slate-500 font-mono">
                    Systems: {evt.discoveredSystems.map((d: any) => d.systemId).join(', ')}
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
