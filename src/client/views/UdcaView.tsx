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
  const [leaseQueueIfBusy, setLeaseQueueIfBusy] = useState(true);
  const [leaseAccessPolicy, setLeaseAccessPolicy] = useState<'shared' | 'serialized' | 'exclusive_reject'>('serialized');
  const [leasePurpose, setLeasePurpose] = useState('Coordinated resource reservation');
  const [leaseBusy, setLeaseBusy] = useState(false);

  const [conformanceReport, setConformanceReport] = useState<any>(null);
  const [conformanceBusy, setConformanceBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [androidStatus, setAndroidStatus] = useState<any>(null);
  const [nativeAndroidHw, setNativeAndroidHw] = useState<any>(null);
  const [feedback, setFeedback] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);

  useEffect(() => {
    let active = true;
    soscApi
      .getAndroidStatus()
      .then((res) => {
        if (active) setAndroidStatus(res);
      })
      .catch(() => {
        // Leave null if unavailable
      });

    // If opened inside the compiled SoSC Android APK WebView, read real hardware bridge
    const bridge = (window as unknown as { SoSCNativeAndroid?: { getLiveHardwareReportJson?: () => string } })
      .SoSCNativeAndroid;
    if (bridge?.getLiveHardwareReportJson) {
      try {
        setNativeAndroidHw(JSON.parse(bridge.getLiveHardwareReportJson()));
      } catch {
        setNativeAndroidHw(null);
      }
    }
    return () => {
      active = false;
    };
  }, []);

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

  const {
    localNode,
    localState,
    peers = [],
    negotiations = [],
    leases = [],
    resourcePolicies = [],
    resources = [],
    reservations = [],
    handoffs = [],
    federationOwnership = [],
    leaseWaitQueue = [],
    contendedResources = [],
    coordinationEvents = [],
    failoverPlans = [],
    discoveryAdapters = [],
    nativeAgentSpecs = [],
  } = data;
  const payload = localNode?.payload;
  const statePayload = localState?.payload;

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

  async function handleSaveResourcePolicy() {
    if (!leaseResourceKey.trim()) return;
    setLeaseBusy(true);
    setFeedback(null);
    try {
      const saved = await soscApi.setUdcaResourcePolicy({
        resourceKey: leaseResourceKey.trim(),
        accessPolicy: leaseAccessPolicy,
        allowPreemption: leaseAllowPreemption,
        defaultTtlSeconds: 300,
        waitTimeoutSeconds: 120,
      });
      await onRefresh();
      setFeedback({
        tone: 'info',
        text: `Saved resource policy for "${saved.resourceKey}": ${saved.accessPolicy}.`,
      });
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setLeaseBusy(false);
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
        queueIfBusy: leaseQueueIfBusy,
      });
      await onRefresh();
      setFeedback({
        tone: res.granted || res.outcome === 'queued' ? 'info' : 'error',
        text: res.reason,
      });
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
      const res = await soscApi.releaseUdcaLease(leaseId);
      await onRefresh();
      const promotedCount = res?.promotedLeases?.length ?? 0;
      setFeedback({
        tone: 'info',
        text:
          promotedCount > 0
            ? `Released lease ${leaseId} and automatically promoted ${promotedCount} serialized queued requester(s).`
            : `Released resource lease ${leaseId}.`,
      });
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setLeaseBusy(false);
    }
  }

  async function handleCancelQueueEntry(queueId: string) {
    setLeaseBusy(true);
    setFeedback(null);
    try {
      await soscApi.cancelUdcaQueueEntry(queueId);
      await onRefresh();
      setFeedback({ tone: 'info', text: `Cancelled queued request ${queueId}.` });
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setLeaseBusy(false);
    }
  }

  async function handleRunConformance(scope: 'single_node' | 'federation_wide') {
    setConformanceBusy(true);
    setFeedback(null);
    try {
      const report =
        scope === 'federation_wide'
          ? await soscApi.runUdcaFederationConformance()
          : await soscApi.runUdcaConformance();
      setConformanceReport(report);
      await onRefresh();
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setConformanceBusy(false);
    }
  }

  async function handleSyncPeers(peerNodeId?: string) {
    setSyncBusy(true);
    setFeedback(null);
    try {
      const res = await soscApi.syncUdcaPeers(peerNodeId);
      await onRefresh();
      const outcomes = res.outcomes ?? [];
      if (outcomes.length === 0) {
        setFeedback({
          tone: 'info',
          text: 'No remote HTTP peers enrolled to synchronize. Local signed state refreshed.',
        });
      } else {
        const okCount = outcomes.filter((o: any) => o.synced).length;
        setFeedback({
          tone: okCount === outcomes.length ? 'info' : 'error',
          text: `Synchronized ${okCount}/${outcomes.length} HTTP peer(s).`,
        });
      }
    } catch (err) {
      setFeedback({ tone: 'error', text: (err as Error).message });
    } finally {
      setSyncBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <SectionHeader
        title="UDCA Federation &amp; Distributed Coordination"
        description="Universal Distributed Coordination Architecture (UDCA v1.1, backward-compatible with v1.0): hardware-independent Ed25519 node identity, signed distributed state awareness, autonomous conflict &amp; fault recovery, capability negotiation, and live federation conformance."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={syncBusy}
              onClick={() => void handleSyncPeers()}
              className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap disabled:opacity-50"
            >
              {syncBusy ? 'Syncing Peers...' : 'Sync Federation State'}
            </button>
            <button
              type="button"
              disabled={conformanceBusy}
              onClick={() => void handleRunConformance('single_node')}
              className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap disabled:opacity-50"
            >
              {conformanceBusy ? 'Running...' : 'Node Conformance (v1.0)'}
            </button>
            <button
              type="button"
              disabled={conformanceBusy}
              onClick={() => void handleRunConformance('federation_wide')}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap disabled:opacity-50"
            >
              {conformanceBusy ? 'Running...' : 'Federation Conformance (v1.1)'}
            </button>
          </div>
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

      {/* UDCA v1.1 Live Distributed Resource Awareness & Autonomous Coordination */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              UDCA v1.1 Distributed Resource Awareness &amp; Autonomous Coordination
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Live Ed25519-signed node state published at <span className="font-mono">/api/v1/udca/state</span> and
              exchanged via <span className="font-mono">/api/v1/udca/federation/sync-state</span>. Reacts automatically
              to peer faults, stale leases, cross-node contention, and capability drops.
            </p>
          </div>
          <StatusText
            label={statePayload ? `health=${statePayload.health} · seq #${statePayload.sequenceNumber}` : 'Not available'}
            mono
            tone={
              statePayload?.health === 'healthy'
                ? 'positive'
                : statePayload?.health === 'overloaded'
                  ? 'negative'
                  : 'warning'
            }
          />
        </div>

        {statePayload ? (
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4 p-5 border-b border-slate-200 text-xs">
            <div>
              <div className="text-slate-500">Live Memory Utilization</div>
              <div className="mt-1 font-mono text-slate-900 tabular-nums">
                {statePayload.workload.memoryUtilizationPct}% ({statePayload.workload.freeMemoryMb}MB free)
              </div>
            </div>
            <div>
              <div className="text-slate-500">Host CPU Load (1m)</div>
              <div className="mt-1 font-mono text-slate-900 tabular-nums">
                {statePayload.workload.cpuLoad1m} ({statePayload.workload.cpuCount} cores)
              </div>
            </div>
            <div>
              <div className="text-slate-500">Contended Resources</div>
              <div className="mt-1 font-mono text-slate-900 tabular-nums">
                {contendedResources.length === 0 ? '0 (none)' : contendedResources.join(', ')}
              </div>
            </div>
            <div>
              <div className="text-slate-500">LAN Federation Policy</div>
              <div className="mt-1 font-mono text-slate-900">
                {data.allowPrivateLanFederation ? 'LAN enabled (metadata blocked)' : 'Strict public SSRF guard'}
              </div>
            </div>
            <div>
              <div className="text-slate-500">Failover Plans Evaluated</div>
              <div className="mt-1 font-mono text-slate-900 tabular-nums">{failoverPlans.length}</div>
            </div>
          </div>
        ) : null}

        <div className="grid grid-cols-1 xl:grid-cols-2 divide-y xl:divide-y-0 xl:divide-x divide-slate-200 text-xs">
          <div className="p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-slate-900">Autonomous Coordination Event Feed</h3>
              <span className="font-mono text-slate-500 tabular-nums">{coordinationEvents.length} event(s)</span>
            </div>
            {coordinationEvents.length === 0 ? (
              <div className="text-slate-500 py-3">
                No autonomous cross-node events recorded yet. Events appear automatically when peers sync state,
                conflicts are arbitrated, or stale leases are reclaimed.
              </div>
            ) : (
              <div className="divide-y divide-slate-100 max-h-64 overflow-y-auto">
                {coordinationEvents.slice(0, 15).map((ev: any) => (
                  <div key={ev.eventId} className="py-2.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-slate-900">{ev.kind}</span>
                      <StatusText
                        label={ev.severity}
                        mono
                        tone={
                          ev.severity === 'critical'
                            ? 'negative'
                            : ev.severity === 'action_taken'
                              ? 'positive'
                              : ev.severity === 'warning'
                                ? 'warning'
                                : 'neutral'
                        }
                      />
                    </div>
                    <div className="text-slate-700">{ev.summary}</div>
                    <div className="text-slate-500">Action: {ev.autonomousActionTaken}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-semibold text-slate-900">Dynamic Capability Failover Plans</h3>
              <span className="font-mono text-slate-500 tabular-nums">{failoverPlans.length} plan(s)</span>
            </div>
            {failoverPlans.length === 0 ? (
              <div className="text-slate-500 py-3">
                No capability failover evaluations triggered. When a peer goes unreachable or drops a capability,
                SoSC automatically evaluates healthy verified peers for alternate providers.
              </div>
            ) : (
              <div className="divide-y divide-slate-100 max-h-64 overflow-y-auto">
                {failoverPlans.map((fp: any) => (
                  <div key={`${fp.unavailableNodeId}::${fp.capabilityId}`} className="py-2.5 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-slate-900">{fp.capabilityId}</span>
                      <StatusText
                        label={fp.status}
                        mono
                        tone={
                          fp.status === 'alternate_verified_found'
                            ? 'positive'
                            : fp.status === 'alternate_provisional_only'
                              ? 'warning'
                              : 'neutral'
                        }
                      />
                    </div>
                    <div className="text-slate-600">{fp.reason}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Live Conformance Suite Results */}
      {conformanceReport ? (
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900">
              {conformanceReport.scope === 'federation_wide'
                ? 'Live UDCA v1.1 Federation-Wide Conformance Report'
                : 'Live UDCA v1.0 Node Conformance Report'}{' '}
              ({conformanceReport.runId})
            </h2>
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
            {peers.map((p: any) => {
              const snap = p.lastStateSnapshot?.payload;
              return (
                <div key={p.nodeId} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-0.5">
                    <div className="font-mono font-medium text-slate-900">
                      {p.nodeId} ({p.manifest?.payload?.osClass}/{p.manifest?.payload?.cpuArch})
                    </div>
                    <div className="text-slate-500 font-mono">
                      v{p.negotiatedProtocolVersion} · transports={p.compatibleTransports.join(', ') || 'None'} ·{' '}
                      {typeof p.rttMs === 'number' ? `${p.rttMs}ms RTT` : 'direct manifest'}
                      {snap
                        ? ` · state #${snap.sequenceNumber} (${snap.health}, mem=${snap.workload.memoryUtilizationPct}%, caps=${snap.capabilities.length}, leases=${snap.activeLeases.length})`
                        : ' · no state snapshot synced yet'}
                    </div>
                    {p.lastError ? <div className="text-red-700">{p.lastError}</div> : null}
                  </div>
                  <div className="flex items-center gap-2.5">
                    <StatusText
                      label={p.status}
                      mono
                      tone={
                        p.status === 'verified_online'
                          ? 'positive'
                          : p.status === 'unreachable'
                            ? 'negative'
                            : 'warning'
                      }
                    />
                    {p.endpointUrl ? (
                      <button
                        type="button"
                        disabled={syncBusy}
                        onClick={() => void handleSyncPeers(p.nodeId)}
                        className="px-2.5 py-1 text-xs text-blue-700 border border-blue-200 hover:bg-blue-50 rounded disabled:opacity-50"
                      >
                        Sync
                      </button>
                    ) : null}
                    <button
                      type="button"
                      onClick={() => void handleRemovePeer(p.nodeId)}
                      className="px-2.5 py-1 text-xs text-red-700 border border-red-200 hover:bg-red-50 rounded"
                    >
                      Remove
                    </button>
                  </div>
                </div>
              );
            })}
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

        {/* Resource Ownership & Unified Arbitration */}
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">
              Unified Resource Arbitration (Shared, Serialized &amp; Exclusive)
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Explicit per-resource access policy (shared, serialized wait-queue with automatic promotion, or
              exclusive-reject), priorities, TTL expiry, and fault-recovery reclamation.
            </p>
          </div>
          <form onSubmit={handleRequestLease} className="p-5 space-y-3 border-b border-slate-200 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="text-slate-600">Resource / Interface Key</span>
                <input
                  type="text"
                  value={leaseResourceKey}
                  onChange={(e) => setLeaseResourceKey(e.target.value)}
                  placeholder="usb.host.otg0 or workspace.storage.lock"
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
                />
              </label>
              <label className="space-y-1">
                <span className="text-slate-600">Resource Access Policy</span>
                <select
                  value={leaseAccessPolicy}
                  onChange={(e) =>
                    setLeaseAccessPolicy(e.target.value as 'shared' | 'serialized' | 'exclusive_reject')
                  }
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
                >
                  <option value="serialized">serialized (priority wait queue)</option>
                  <option value="shared">shared (concurrent readers)</option>
                  <option value="exclusive_reject">exclusive_reject (reject if busy)</option>
                </select>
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
            </div>
            <label className="block space-y-1">
              <span className="text-slate-600">Purpose</span>
              <input
                type="text"
                value={leasePurpose}
                onChange={(e) => setLeasePurpose(e.target.value)}
                className="w-full px-2.5 py-2 border border-slate-300 rounded-md"
              />
            </label>
            <div className="space-y-1.5">
              <label className="flex items-center gap-2 text-slate-700">
                <input
                  type="checkbox"
                  checked={leaseQueueIfBusy}
                  onChange={(e) => setLeaseQueueIfBusy(e.target.checked)}
                  className="h-4 w-4 accent-blue-700"
                />
                <span>Queue request in serialized wait queue when occupied</span>
              </label>
              <label className="flex items-center gap-2 text-slate-700">
                <input
                  type="checkbox"
                  checked={leaseAllowPreemption}
                  onChange={(e) => setLeaseAllowPreemption(e.target.checked)}
                  className="h-4 w-4 accent-blue-700"
                />
                <span>Allow higher-priority preemption of conflicting lower-priority leases</span>
              </label>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                disabled={leaseBusy}
                className="px-4 py-2 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                {leaseBusy ? 'Arbitrating...' : 'Request Resource Lease'}
              </button>
              <button
                type="button"
                disabled={leaseBusy || !leaseResourceKey.trim()}
                onClick={() => void handleSaveResourcePolicy()}
                className="px-3.5 py-2 font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
              >
                Save Policy for Key
              </button>
            </div>
          </form>

          {resourcePolicies.length > 0 ? (
            <div className="px-5 py-2.5 border-b border-slate-200 bg-slate-50/70 text-[11px] font-mono text-slate-700 flex flex-wrap gap-3">
              {resourcePolicies.map((pol: any) => (
                <span key={pol.resourceKey}>
                  {pol.resourceKey}=<strong>{pol.accessPolicy}</strong>
                </span>
              ))}
            </div>
          ) : null}

          {leaseWaitQueue.length > 0 ? (
            <div className="border-b border-slate-200 divide-y divide-slate-100 text-xs">
              <div className="px-5 py-2 bg-blue-50/40 font-medium text-slate-800">
                Serialized Access Wait Queue ({leaseWaitQueue.filter((q: any) => q.status === 'waiting').length}{' '}
                waiting)
              </div>
              {leaseWaitQueue.slice(0, 8).map((q: any) => (
                <div key={q.queueId} className="px-5 py-2.5 flex items-center justify-between gap-2">
                  <div className="font-mono text-slate-700 truncate">
                    {q.resourceKey} · {q.requesterSystemId} (p={q.priority})
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <StatusText
                      label={q.status}
                      mono
                      tone={q.status === 'promoted' ? 'positive' : q.status === 'waiting' ? 'warning' : 'neutral'}
                    />
                    {q.status === 'waiting' ? (
                      <button
                        type="button"
                        onClick={() => void handleCancelQueueEntry(q.queueId)}
                        className="px-2 py-0.5 text-[11px] text-slate-700 border border-slate-300 rounded hover:bg-slate-50"
                      >
                        Cancel
                      </button>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          ) : null}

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

      {/* Android Native APK & AAB Packaging + Expanded Hardware Bridge */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Android Native Agent (Signed .apk / .aab &amp; Expanded Hardware Capabilities)
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Native Kotlin/Gradle Android project (<span className="font-mono">android-agent/</span>) with embedded
              UDCA v1.1 Ed25519 LAN server, Stage 5 hardware resource arbitration, WebView bridge, and signed APK + AAB
              GitHub Actions CI pipeline.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {androidStatus?.compiledApkAvailable ? (
              <a
                href="/api/v1/android/sosc-udca-agent.apk"
                className="px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap"
              >
                Download Signed .apk
              </a>
            ) : null}
            {androidStatus?.compiledAabAvailable ? (
              <a
                href="/api/v1/android/sosc-udca-agent.aab"
                className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
              >
                Download Signed .aab
              </a>
            ) : null}
            <a
              href="/api/v1/android/project-bundle.zip"
              className={`px-3.5 py-2 text-xs font-medium rounded-md whitespace-nowrap ${
                androidStatus?.compiledApkAvailable || androidStatus?.compiledAabAvailable
                  ? 'text-slate-800 bg-white border border-slate-300 hover:bg-slate-50'
                  : 'text-white bg-blue-700 hover:bg-blue-800'
              }`}
            >
              Download Android Studio / APK+AAB Project (.zip)
            </a>
          </div>
        </div>

        <div className="p-5 space-y-4 text-xs">
          {androidStatus ? (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pb-4 border-b border-slate-200">
                <div>
                  <div className="text-slate-500">Compiled .apk / .aab on Host</div>
                  <div className="mt-1 space-y-0.5">
                    <div>
                      <StatusText
                        label={
                          androidStatus.compiledApkAvailable
                            ? `APK Ready (${Math.round((androidStatus.compiledApkSizeBytes ?? 0) / 1024)} KB)`
                            : 'APK: Not available on host'
                        }
                        mono
                        tone={androidStatus.compiledApkAvailable ? 'positive' : 'neutral'}
                      />
                    </div>
                    <div>
                      <StatusText
                        label={
                          androidStatus.compiledAabAvailable
                            ? `AAB Ready (${Math.round((androidStatus.compiledAabSizeBytes ?? 0) / 1024)} KB)`
                            : 'AAB: Not available on host'
                        }
                        mono
                        tone={androidStatus.compiledAabAvailable ? 'positive' : 'neutral'}
                      />
                    </div>
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Host Toolchain Check</div>
                  <div className="mt-1 font-mono text-slate-900">
                    java={String(androidStatus.javaAvailable)} · gradle={String(androidStatus.gradleAvailable)} ·
                    SDK={String(androidStatus.androidSdkConfigured)}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Android Project &amp; Signed CI</div>
                  <div className="mt-1 font-mono text-slate-900 tabular-nums">
                    {androidStatus.sourceFileCount} source files · Signed APK+AAB CI:{' '}
                    {androidStatus.signedReleaseWorkflowReady ? 'Ready' : 'Missing'}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Current Client Hardware Bridge</div>
                  <div className="mt-1">
                    <StatusText
                      label={nativeAndroidHw ? 'Active Android APK Bridge' : 'Browser runtime (not attached)'}
                      mono
                      tone={nativeAndroidHw ? 'positive' : 'neutral'}
                    />
                  </div>
                </div>
              </div>

              <div className="text-slate-600">{androidStatus.honestStatusMessage}</div>

              <div>
                <div className="font-medium text-slate-900 mb-2">
                  Declared Native Android Hardware Interfaces (All Graceful-Degradation Safe)
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                  {(androidStatus.declaredHardwareCapabilities ?? []).map((cap: string) => (
                    <div
                      key={cap}
                      className="px-3 py-2 border border-slate-200 rounded bg-slate-50/70 font-mono text-[11px] text-slate-800"
                    >
                      {cap}
                    </div>
                  ))}
                </div>
              </div>

              {nativeAndroidHw ? (
                <div className="p-3.5 border border-emerald-200 bg-emerald-50/50 rounded-md space-y-1">
                  <div className="font-semibold text-emerald-900">
                    Live Attached Android Hardware ({nativeAndroidHw.device?.manufacturer} {nativeAndroidHw.device?.model} ·
                    Android {nativeAndroidHw.device?.androidRelease})
                  </div>
                  <div className="font-mono text-[11px] text-emerald-800">
                    Sensors: {nativeAndroidHw.sensorCount} · USB Devices: {nativeAndroidHw.attachedUsbDevices?.length ?? 0} ·
                    Memory: {nativeAndroidHw.telemetry?.memoryUtilizationPct}% · Battery:{' '}
                    {nativeAndroidHw.telemetry?.batteryPct ?? 'N/A'}%
                  </div>
                </div>
              ) : null}
            </>
          ) : (
            <div className="text-slate-500">Loading Android packaging status...</div>
          )}
        </div>
      </section>

      {/* URAL Extended State: Resource Registry, Reservations, Handoffs & Split-Brain Fences */}
      <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              URAL Resource Registry, Reservations, Handoffs &amp; Split-Brain Fencing
            </h2>
            <p className="text-xs text-slate-500">
              Live persisted URAL registry ({resources.length} resource(s)), time-window reservations ({reservations.length}),
              cooperative handoffs ({handoffs.length}), and split-brain fences ({federationOwnership.length}).
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="border border-slate-200 rounded-md p-3.5 space-y-2">
            <div className="font-semibold text-slate-900">Registered Resources ({resources.length})</div>
            {resources.length === 0 ? (
              <div className="text-slate-500">No resources registered yet.</div>
            ) : (
              <div className="divide-y divide-slate-100 max-h-48 overflow-y-auto">
                {resources.map((r: any) => (
                  <div key={r.resourceKey} className="py-1.5 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="font-mono text-slate-900 truncate">{r.resourceKey}</div>
                      <div className="text-[11px] text-slate-500">
                        {r.displayName} · {r.category} · owner={r.ownerNodeId}
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-slate-600 shrink-0">
                      {r.exclusiveByDefault ? 'exclusive' : 'shared'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="border border-slate-200 rounded-md p-3.5 space-y-2">
            <div className="font-semibold text-slate-900">Split-Brain Fences &amp; Reservations</div>
            {federationOwnership.filter((f: any) => f.fencedLocalLeaseId && !f.fenceCleared).length > 0 ? (
              <div className="space-y-2">
                {federationOwnership
                  .filter((f: any) => f.fencedLocalLeaseId && !f.fenceCleared)
                  .map((f: any) => (
                    <div
                      key={f.resourceKey}
                      className="p-2.5 border border-amber-200 bg-amber-50/50 rounded flex items-center justify-between gap-2"
                    >
                      <div className="font-mono text-[11px] text-amber-950">
                        FENCED: {f.resourceKey} (winner={f.authoritativeNodeId})
                      </div>
                      <button
                        type="button"
                        onClick={async () => {
                          await soscApi.acknowledgeUdcaFence(f.resourceKey);
                          await onRefresh();
                        }}
                        className="px-2.5 py-1 text-[11px] font-medium text-white bg-amber-700 hover:bg-amber-800 rounded shrink-0"
                      >
                        Ack Hardware Fence
                      </button>
                    </div>
                  ))}
              </div>
            ) : (
              <div className="text-slate-500">No active split-brain hardware fences.</div>
            )}
            {reservations.length > 0 ? (
              <div className="pt-2 border-t border-slate-100 space-y-1">
                <div className="font-medium text-slate-700">Scheduled Reservations</div>
                {reservations.slice(0, 5).map((res: any) => (
                  <div key={res.reservationId} className="font-mono text-[11px] text-slate-600">
                    {res.resourceKey} · {res.status} · {res.requesterSystemId}
                  </div>
                ))}
              </div>
            ) : null}
          </div>
        </div>
      </section>
    </div>
  );
}
