import { useEffect, useState } from 'react';
import { soscApi } from '../api';
import { SectionHeader, StatusText } from '../components/StatusLabel';

interface UdcaViewProps {
  data: any;
  systems: any[];
  onRefresh: () => Promise<void>;
}

export function UdcaView({ data, systems, onRefresh }: UdcaViewProps) {
  const [peerUrl, setPeerUrl] = useState('');
  const [probeResult, setProbeResult] = useState<any>(null);
  const [peerBusy, setPeerBusy] = useState(false);

  const [initiatorSystemId, setInitiatorSystemId] = useState(systems[0]?.systemId ?? '');
  const [targetSystemId, setTargetSystemId] = useState(systems[1]?.systemId ?? systems[0]?.systemId ?? '');
  const [requiredCapInput, setRequiredCapInput] = useState('');
  const [optionalCapInput, setOptionalCapInput] = useState('');
  const [requireVerifiedOnly, setRequireVerifiedOnly] = useState(false);
  const [negBusy, setNegBusy] = useState(false);

  const [leaseResourceKey, setLeaseResourceKey] = useState('workspace.storage.lock');
  const [leaseOwnerId, setLeaseOwnerId] = useState(systems[0]?.systemId ?? '');
  const [leaseRequesterId, setLeaseRequesterId] = useState(systems[1]?.systemId ?? systems[0]?.systemId ?? '');
  const [leaseMode, setLeaseMode] = useState<'exclusive' | 'shared'>('exclusive');
  const [leasePriority, setLeasePriority] = useState(50);
  const [leaseAllowPreemption, setLeaseAllowPreemption] = useState(false);
  const [leasePurpose, setLeasePurpose] = useState('Coordinated resource reservation');
  const [leaseBusy, setLeaseBusy] = useState(false);

  const [conformanceReport, setConformanceReport] = useState<any>(null);
  const [conformanceBusy, setConformanceBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);

  useEffect(() => {
    if (systems.length === 0) {
      setInitiatorSystemId('');
      setTargetSystemId('');
      setLeaseOwnerId('');
      setLeaseRequesterId('');
      return;
    }
    const ids = new Set(systems.map((s) => s.systemId));
    if (!ids.has(initiatorSystemId)) setInitiatorSystemId(systems[0].systemId);
    if (!ids.has(targetSystemId)) setTargetSystemId(systems[1]?.systemId ?? systems[0].systemId);
    if (!ids.has(leaseOwnerId)) setLeaseOwnerId(systems[0].systemId);
    if (!ids.has(leaseRequesterId)) setLeaseRequesterId(systems[1]?.systemId ?? systems[0].systemId);
  }, [systems, initiatorSystemId, targetSystemId, leaseOwnerId, leaseRequesterId]);

  useEffect(() => {
    const targetSys = systems.find((s) => s.systemId === targetSystemId);
    const firstCap = targetSys?.contract?.capabilities?.[0]?.capabilityId ?? '';
    if (firstCap && !requiredCapInput) {
      setRequiredCapInput(firstCap);
    }
  }, [systems, targetSystemId, requiredCapInput]);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading UDCA federation and negotiation state...</div>;
  }

  const { localNode, peers = [], negotiations = [], leases = [], discoveryAdapters = [], nativeAgentSpecs = [] } = data;
  const payload = localNode?.payload;

  async function handleProbePeer(e: React.FormEvent) {
    e.preventDefault();
    if (!peerUrl.trim()) return;
    setPeerBusy(true);
    setFeedback(null);
    setProbeResult(null);
    try {
      const res = await soscApi.probeUdcaPeer(peerUrl.trim());
      setProbeResult(res);
      if (!res.reachable) {
        setFeedback({ tone: 'error', text: res.error || 'Peer unreachable.' });
      } else if (!res.signatureVerified) {
        setFeedback({ tone: 'error', text: res.error || 'Peer Ed25519 signature verification failed.' });
      } else {
        setFeedback({
          tone: 'info',
          text: `Verified Ed25519 manifest for ${res.manifest.payload.nodeId} (${res.rttMs}ms RTT). Ready to enroll.`,
        });
      }
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setPeerBusy(false);
    }
  }

  async function handleEnrollProbedPeer() {
    if (!probeResult?.manifest) return;
    setPeerBusy(true);
    setFeedback(null);
    try {
      const reg = await soscApi.registerUdcaPeer({
        manifest: probeResult.manifest,
        endpointUrl: probeResult.endpointUrl,
        rttMs: probeResult.rttMs,
        discoveryMethod: 'http_manifest_probe',
      });
      setProbeResult(null);
      setPeerUrl('');
      await onRefresh();
      setFeedback({ tone: 'info', text: `Enrolled verified peer ${reg.nodeId} (v${reg.negotiatedProtocolVersion}).` });
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setPeerBusy(false);
    }
  }

  async function handleRemovePeer(nodeId: string) {
    setPeerBusy(true);
    setFeedback(null);
    try {
      await soscApi.removeUdcaPeer(nodeId);
      await onRefresh();
      setFeedback({ tone: 'info', text: `Removed peer ${nodeId}.` });
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setPeerBusy(false);
    }
  }

  async function handleNegotiate(e: React.FormEvent) {
    e.preventDefault();
    if (!initiatorSystemId || !targetSystemId) return;
    const requiredCapabilities = requiredCapInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const optionalCapabilities = optionalCapInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (requiredCapabilities.length === 0) {
      setFeedback({ tone: 'error', text: 'Specify at least one required capability ID.' });
      return;
    }

    setNegBusy(true);
    setFeedback(null);
    try {
      const res = await soscApi.negotiateUdcaCapabilities({
        initiatorSystemId,
        targetSystemId,
        requiredCapabilities,
        optionalCapabilities,
        requireVerifiedCapabilities: requireVerifiedOnly,
      });
      await onRefresh();
      setFeedback({ tone: res.status === 'incompatible' ? 'error' : 'info', text: res.summary });
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setNegBusy(false);
    }
  }

  async function handleRequestLease(e: React.FormEvent) {
    e.preventDefault();
    const owner = leaseOwnerId || payload?.nodeId;
    const requester = leaseRequesterId || payload?.nodeId;
    if (!owner || !requester || !leaseResourceKey.trim()) return;
    setLeaseBusy(true);
    setFeedback(null);
    try {
      const res = await soscApi.requestUdcaLease({
        resourceKey: leaseResourceKey.trim(),
        ownerSystemId: owner,
        requesterSystemId: requester,
        mode: leaseMode,
        priority: leasePriority,
        ttlSeconds: 300,
        purpose: leasePurpose.trim() || 'Resource reservation',
        allowPreemption: leaseAllowPreemption,
      });
      await onRefresh();
      setFeedback({ tone: res.granted ? 'info' : 'error', text: res.reason });
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setLeaseBusy(false);
    }
  }

  async function handleReleaseLease(leaseId: string) {
    setLeaseBusy(true);
    setFeedback(null);
    try {
      await soscApi.releaseUdcaLease(leaseId);
      await onRefresh();
      setFeedback({ tone: 'info', text: `Released resource lease ${leaseId}.` });
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setLeaseBusy(false);
    }
  }

  async function handleRunConformance() {
    setConformanceBusy(true);
    setFeedback(null);
    try {
      const report = await soscApi.runUdcaConformance();
      setConformanceReport(report);
      await onRefresh();
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setConformanceBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <SectionHeader
        title="UDCA Federation &amp; Capability Negotiation"
        description="Universal Distributed Coordination Architecture (UDCA v1.0): hardware-independent Ed25519 node identity, signed peer federation, capability negotiation with graceful degradation, resource lease arbitration, and live conformance testing."
        actions={
          <button
            type="button"
            disabled={conformanceBusy}
            onClick={() => void handleRunConformance()}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap disabled:opacity-50"
          >
            {conformanceBusy ? 'Running Conformance...' : 'Run Live Conformance Suite'}
          </button>
        }
      />

      {feedback ? (
        <div
          className={`px-4 py-2.5 rounded-md border text-xs ${
            feedback.tone === 'error'
              ? 'border-red-200 bg-red-50/60 text-red-900'
              : 'border-blue-200 bg-blue-50/50 text-blue-900'
          }`}
        >
          {feedback.text}
        </div>
      ) : null}

      {/* Local Universal Node Identity (Live Ed25519) */}
      <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Universal Node Identity (Ed25519 Signed Manifest)</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Hardware-neutral cryptographic identity for this SoSC node. Published live at{' '}
              <span className="font-mono">/api/v1/udca/node-manifest</span>.
            </p>
          </div>
          <StatusText label={`UDCA v${data.udcaVersion}`} mono tone="positive" />
        </div>

        {payload ? (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 text-xs">
            <div>
              <div className="text-slate-500">Universal Node ID</div>
              <div className="mt-1 font-mono text-slate-900 break-all">{payload.nodeId}</div>
            </div>
            <div>
              <div className="text-slate-500">Runtime Class &amp; Architecture</div>
              <div className="mt-1 font-mono text-slate-900">
                {payload.domain} · {payload.osClass}/{payload.cpuArch}
              </div>
            </div>
            <div>
              <div className="text-slate-500">Live Detected Interfaces</div>
              <div className="mt-1 font-mono text-slate-900">
                {payload.advertisedInterfaces?.length ? payload.advertisedInterfaces.join(', ') : 'Not available'}
              </div>
            </div>
            <div>
              <div className="text-slate-500">Manifest SHA-256</div>
              <div className="mt-1 font-mono text-slate-700 truncate">{localNode.payloadSha256}</div>
            </div>
          </div>
        ) : (
          <div className="text-xs text-slate-500">Node manifest not available.</div>
        )}
      </section>

      {/* Live Conformance Suite Results */}
      {conformanceReport ? (
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900">Live Conformance Verification Report ({conformanceReport.runId})</h2>
            <div className="text-xs font-mono tabular-nums text-slate-600">
              {conformanceReport.summary.passed} pass · {conformanceReport.summary.failed} fail ·{' '}
              {conformanceReport.summary.notAvailable} not available
            </div>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {conformanceReport.checks.map((c: any) => (
              <div key={c.checkId} className="px-5 py-3 flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                <div className="space-y-0.5 min-w-0">
                  <div className="font-medium text-slate-900">
                    {c.title} <span className="font-mono text-slate-400">({c.checkId})</span>
                  </div>
                  <div className="text-slate-600">{c.evidence}</div>
                </div>
                <div className="shrink-0 flex items-center gap-3">
                  <span className="font-mono text-slate-500 tabular-nums">{c.durationMs}ms</span>
                  <StatusText
                    label={c.status === 'pass' ? 'PASS' : c.status === 'fail' ? 'FAIL' : 'NOT AVAILABLE'}
                    mono
                    tone={c.status === 'pass' ? 'positive' : c.status === 'fail' ? 'negative' : 'neutral'}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {/* Distributed Peer Federation */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Distributed Peer Federation</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Connect independent SoSC nodes by probing and cryptographically verifying their Ed25519 node manifests.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-600 tabular-nums">{peers.length} verified peer(s)</span>
        </div>

        <div className="p-5 space-y-4 border-b border-slate-200">
          <form onSubmit={handleProbePeer} className="flex flex-col sm:flex-row gap-2.5 text-xs">
            <input
              type="url"
              value={peerUrl}
              onChange={(e) => setPeerUrl(e.target.value)}
              placeholder="https://peer-node.example.com (probes /api/v1/udca/node-manifest)"
              className="flex-1 px-3 py-2 border border-slate-300 rounded-md font-mono"
            />
            <button
              type="submit"
              disabled={peerBusy || !peerUrl.trim()}
              className="px-4 py-2 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap disabled:opacity-50"
            >
              {peerBusy ? 'Probing...' : 'Probe Remote Peer'}
            </button>
          </form>

          {probeResult ? (
            <div className="p-3.5 rounded-md border border-slate-200 bg-slate-50 text-xs space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-slate-900">{probeResult.endpointUrl}</span>
                <StatusText
                  label={probeResult.signatureVerified ? `Ed25519 Verified (${probeResult.rttMs}ms)` : 'Rejected'}
                  tone={probeResult.signatureVerified ? 'positive' : 'negative'}
                  mono
                />
              </div>
              {probeResult.signatureVerified && probeResult.manifest ? (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-slate-600 font-mono">
                    {probeResult.manifest.payload.nodeId} · v{probeResult.negotiatedProtocolVersion} · transports:{' '}
                    {probeResult.compatibleTransports.join(', ') || 'None'}
                  </span>
                  <button
                    type="button"
                    disabled={peerBusy}
                    onClick={() => void handleEnrollProbedPeer()}
                    className="px-3 py-1.5 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded"
                  >
                    Enroll Verified Peer
                  </button>
                </div>
              ) : (
                <div className="text-red-700">{probeResult.error}</div>
              )}
            </div>
          ) : null}
        </div>

        {peers.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">
            No verified remote peer nodes connected. Operating in single-node autonomous mode until a remote SoSC peer is verified.
          </div>
        ) : (
          <div className="divide-y divide-slate-100 text-xs">
            {peers.map((p: any) => (
              <div key={p.nodeId} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="font-mono font-medium text-slate-900">
                    {p.nodeId} ({p.manifest?.payload?.osClass}/{p.manifest?.payload?.cpuArch})
                  </div>
                  <div className="text-slate-500 font-mono">
                    v{p.negotiatedProtocolVersion} · transports={p.compatibleTransports.join(', ') || 'None'} ·{' '}
                    {typeof p.rttMs === 'number' ? `${p.rttMs}ms RTT` : 'direct manifest'}
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  <StatusText label={p.status} mono tone={p.status === 'verified_online' ? 'positive' : 'warning'} />
                  <button
                    type="button"
                    onClick={() => void handleRemovePeer(p.nodeId)}
                    className="px-2.5 py-1 text-xs text-red-700 border border-red-200 hover:bg-red-50 rounded"
                  >
                    Remove
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Capability Negotiation & Resource Lease Arbitration */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Capability Negotiation */}
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Capability Negotiation &amp; Graceful Degradation</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Independently validates contract version, transport, trust, execution verification, and optional interface fallback.
            </p>
          </div>
          {systems.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">
              No registered systems available. Register real systems in Discovery before running capability negotiation.
            </div>
          ) : (
            <form onSubmit={handleNegotiate} className="p-5 space-y-3 border-b border-slate-200 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="space-y-1">
                  <span className="text-slate-600">Initiator System</span>
                  <select
                    value={initiatorSystemId}
                    onChange={(e) => setInitiatorSystemId(e.target.value)}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
                  >
                    {systems.map((s) => (
                      <option key={s.systemId} value={s.systemId}>
                        {s.systemId}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-slate-600">Target System</span>
                  <select
                    value={targetSystemId}
                    onChange={(e) => setTargetSystemId(e.target.value)}
                    className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
                  >
                    {systems.map((s) => (
                      <option key={s.systemId} value={s.systemId}>
                        {s.systemId}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label className="block space-y-1">
                <span className="text-slate-600">Required Capability IDs (comma-separated)</span>
                <input
                  type="text"
                  value={requiredCapInput}
                  onChange={(e) => setRequiredCapInput(e.target.value)}
                  placeholder="e.g. cap.host.telemetry"
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-slate-600">Optional Capability IDs (tests graceful degradation)</span>
                <input
                  type="text"
                  value={optionalCapInput}
                  onChange={(e) => setOptionalCapInput(e.target.value)}
                  placeholder="e.g. cap.optional.gpu_compute, cap.optional.ble"
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
                />
              </label>
              <label className="flex items-center gap-2 text-slate-700">
                <input
                  type="checkbox"
                  checked={requireVerifiedOnly}
                  onChange={(e) => setRequireVerifiedOnly(e.target.checked)}
                  className="h-4 w-4 accent-blue-700"
                />
                <span>Require execution-verified capabilities only (reject unverified advertisements)</span>
              </label>
              <button
                type="submit"
                disabled={negBusy}
                className="px-4 py-2 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                {negBusy ? 'Negotiating...' : 'Run Capability Negotiation'}
              </button>
            </form>
          )}
          <div className="divide-y divide-slate-100 max-h-72 overflow-y-auto text-xs">
            {negotiations.length === 0 ? (
              <div className="p-5 text-slate-500">No negotiation records yet.</div>
            ) : (
              negotiations.map((n: any) => (
                <div key={n.negotiationId} className="px-5 py-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-slate-900">
                      {n.initiatorSystemId} → {n.targetSystemId}
                    </span>
                    <StatusText
                      label={n.status}
                      mono
                      tone={
                        n.status === 'negotiated_verified'
                          ? 'positive'
                          : n.status === 'incompatible'
                            ? 'negative'
                            : 'warning'
                      }
                    />
                  </div>
                  <div className="text-slate-600">{n.summary}</div>
                  {n.degradedOptional?.length > 0 ? (
                    <div className="text-[11px] font-mono text-amber-800">
                      Degraded optional: {n.degradedOptional.map((d: any) => d.capabilityId).join(', ')}
                    </div>
                  ) : null}
                </div>
              ))
            )}
          </div>
        </section>

        {/* Resource Ownership & Arbitration */}
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Resource Ownership &amp; Lease Arbitration</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Exclusive and shared leases with contention detection, TTL expiry, and explicit priority preemption.
            </p>
          </div>
          <form onSubmit={handleRequestLease} className="p-5 space-y-3 border-b border-slate-200 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-slate-600">Resource Key</span>
                <input
                  type="text"
                  value={leaseResourceKey}
                  onChange={(e) => setLeaseResourceKey(e.target.value)}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600">Lease Mode</span>
                <select
                  value={leaseMode}
                  onChange={(e) => setLeaseMode(e.target.value as 'exclusive' | 'shared')}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
                >
                  <option value="exclusive">exclusive</option>
                  <option value="shared">shared</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-slate-600">Priority (0–100)</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={leasePriority}
                  onChange={(e) => setLeasePriority(Number(e.target.value))}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600">Purpose</span>
                <input
                  type="text"
                  value={leasePurpose}
                  onChange={(e) => setLeasePurpose(e.target.value)}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md"
                />
              </label>
            </div>
            <label className="flex items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={leaseAllowPreemption}
                onChange={(e) => setLeaseAllowPreemption(e.target.checked)}
                className="h-4 w-4 accent-blue-700"
              />
              <span>Allow higher-priority preemption of conflicting lower-priority leases</span>
            </label>
            <button
              type="submit"
              disabled={leaseBusy}
              className="px-4 py-2 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              {leaseBusy ? 'Arbitrating...' : 'Request Resource Lease'}
            </button>
          </form>

          <div className="divide-y divide-slate-100 max-h-72 overflow-y-auto text-xs">
            {leases.length === 0 ? (
              <div className="p-5 text-slate-500">No resource leases active or recorded.</div>
            ) : (
              leases.map((l: any) => (
                <div key={l.leaseId} className="px-5 py-3 flex items-start justify-between gap-3">
                  <div className="space-y-0.5 min-w-0">
                    <div className="font-mono font-medium text-slate-900 truncate">
                      {l.resourceKey} ({l.mode} · p={l.priority})
                    </div>
                    <div className="font-mono text-slate-500 truncate">
                      holder={l.holderSystemId} · owner={l.ownerSystemId}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <StatusText
                      label={l.status}
                      mono
                      tone={l.status === 'active' ? 'positive' : l.status === 'preempted' ? 'warning' : 'neutral'}
                    />
                    {l.status === 'active' ? (
                      <button
                        type="button"
                        onClick={() => void handleReleaseLease(l.leaseId)}
                        className="px-2 py-1 text-xs text-slate-700 border border-slate-300 hover:bg-slate-50 rounded"
                      >
                        Release
                      </button>
                    ) : null}
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Discovery Adapters & Native Agent Specifications */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Network-Independent Discovery Adapters</h2>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {discoveryAdapters.map((a: any) => (
              <div key={a.adapterId} className="px-5 py-3 flex items-start justify-between gap-4">
                <div>
                  <div className="font-medium text-slate-900">
                    {a.label} <span className="font-mono text-slate-400">({a.medium})</span>
                  </div>
                  <div className="text-slate-600 mt-0.5">{a.reason}</div>
                </div>
                <StatusText
                  label={a.availability === 'active_live' ? 'Active Live' : 'Not available'}
                  tone={a.availability === 'active_live' ? 'positive' : 'neutral'}
                />
              </div>
            ))}
          </div>
        </section>

        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Hardware-Independent Native Agent Specifications</h2>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {nativeAgentSpecs.map((spec: any) => (
              <div key={spec.agentProfileId} className="px-5 py-3 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-slate-900">
                    {spec.domain} · <span className="font-mono">{spec.agentProfileId}</span>
                  </span>
                  <StatusText
                    label={
                      spec.runtimeStatusInThisHost === 'active_host_runtime'
                        ? 'Active Host Runtime'
                        : 'Spec Only (Not Attached)'
                    }
                    tone={spec.runtimeStatusInThisHost === 'active_host_runtime' ? 'positive' : 'neutral'}
                  />
                </div>
                <div className="font-mono text-[11px] text-slate-500">
                  OS: {spec.targetPlatforms.join(', ')} · Arch: {spec.targetArchitectures.join(', ')}
                </div>
                <div className="text-slate-600">{spec.degradationPolicy}</div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
