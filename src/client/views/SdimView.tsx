import { Ban, CheckCircle2, KeyRound, Plus, RefreshCw, Shield, Ticket } from 'lucide-react';
import { useState } from 'react';
import { soscApi } from '../api';

interface SdimViewProps {
  data: any;
  secureElementData?: any;
  onRefresh: () => Promise<void>;
}

const TIER_LABELS: Record<string, string> = {
  tier3_secure_element: 'Tier 3 — Secure Element / StrongBox',
  tier2_tee: 'Tier 2 — TEE / Hardware TPM',
  tier1_os_protected: 'Tier 1 — OS Encrypted Vault',
  tier0_software: 'Tier 0 — Software Fallback',
};

export function SdimView({ data, secureElementData, onRefresh }: SdimViewProps) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  const [rotateReason, setRotateReason] = useState('Scheduled operational key rotation');
  const [challengeResult, setChallengeResult] = useState<any>(null);
  const [ticketResult, setTicketResult] = useState<any>(null);
  const [ticketLabel, setTicketLabel] = useState('Edge Device Onboarding');
  const [ticketMinTier, setTicketMinTier] = useState('tier0_software');

  const [locatorUri, setLocatorUri] = useState('');
  const [locatorTransport, setLocatorTransport] = useState('http');
  const [locatorClass, setLocatorClass] = useState('lan');

  const [revokeNodeId, setRevokeNodeId] = useState('');
  const [revokeReason, setRevokeReason] = useState('Operator security revocation');

  async function runAction(fn: () => Promise<void>, okMessage: string) {
    setBusy(true);
    setNotice(null);
    try {
      await fn();
      await onRefresh();
      setNotice({ tone: 'ok', text: okMessage });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleSelfChallenge() {
    setBusy(true);
    setNotice(null);
    try {
      const challenge = await soscApi.issueSdimChallenge(data?.logicalNodeId, 60);
      const response = await soscApi.respondSdimChallenge(challenge);
      const verify = await soscApi.verifySdimChallengeResponse(response);
      setChallengeResult({ challenge, response, verify });
      await onRefresh();
      setNotice({
        tone: 'ok',
        text: `Mutual challenge-response verified (nonce=${String(challenge.nonce).slice(0, 12)}..., single-use consumed).`,
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleAddLocator() {
    const uri = locatorUri.trim();
    if (!uri) return;
    const existing = Array.isArray(data?.locators) ? data.locators : [];
    const next = [
      ...existing,
      {
        transport: locatorTransport,
        uri,
        priority: 80,
        interfaceClass: locatorClass,
      },
    ];
    await runAction(async () => {
      await soscApi.updateSdimLocators(next);
      setLocatorUri('');
    }, `Added roaming locator ${uri} and signed updated descriptor.`);
  }

  if (!data) {
    return (
      <div className="py-12 text-center text-sm text-slate-500">
        Loading SoSC Device Identity Module (SDIM) state...
      </div>
    );
  }

  const peers: any[] = data.enrolledPeers ?? [];
  const rotations: any[] = data.rotationHistory ?? [];
  const revocations: any[] = data.revocations ?? [];
  const locators: any[] = data.locators ?? [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900">
          SoSC Device Identity Module (SDIM)
        </h1>
        <p className="mt-1 text-sm text-slate-500">
          Hardware-backed or encrypted-vault cryptographic identity, mutual challenge-response, chained key rotation,
          roaming locators, and fail-closed revocation without physical SIM or carrier privileges.
        </p>
      </div>

      {notice ? (
        <div
          className={`px-4 py-3 rounded-md border text-sm ${
            notice.tone === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      {/* Top KPI strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="border border-slate-200 rounded-lg bg-white p-4">
          <div className="text-xs text-slate-500">Stable Logical Node ID</div>
          <div className="mt-1.5 text-sm font-mono font-semibold text-slate-900 truncate" title={data.logicalNodeId}>
            {data.logicalNodeId}
          </div>
          <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            Key Version v{data.keyVersion} · Lifecycle {data.lifecycleState}
          </div>
        </div>

        <div className="border border-slate-200 rounded-lg bg-white p-4">
          <div className="text-xs text-slate-500">Hardware Assurance Tier</div>
          <div className="mt-1.5 text-sm font-semibold text-slate-900">
            {TIER_LABELS[data.assuranceTier] ?? data.assuranceTier}
          </div>
          <div className="mt-1 text-xs text-slate-500 font-mono">
            Backend: {data.attestation?.storageBackend} ({data.hardwareBacked ? 'HW-backed' : 'Vault/SW'})
          </div>
        </div>

        <div className="border border-slate-200 rounded-lg bg-white p-4">
          <div className="text-xs text-slate-500">Revocation Epoch</div>
          <div className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-900">
            {data.revocationEpoch}
          </div>
          <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {revocations.length} signed revocation record(s)
          </div>
        </div>

        <div className="border border-slate-200 rounded-lg bg-white p-4">
          <div className="text-xs text-slate-500">Security Domains & Liveness</div>
          <div className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-900">
            {(data.securityDomains ?? []).length}
          </div>
          <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {(data.verifiedPeerLiveness ?? []).length} peer challenge(s) verified
          </div>
        </div>
      </div>

      {/* Attestation evidence & Domain isolation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Shield className="h-4 w-4 text-blue-700" />
              Protected Key Provider & Attestation
            </h2>
            <span className="text-xs font-mono text-slate-500">SDIM v{data.sdimVersion}</span>
          </div>
          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
              <dt className="text-slate-500">Provider ID</dt>
              <dd className="mt-0.5 font-mono text-slate-900">{data.attestation?.providerId}</dd>
            </div>
            <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
              <dt className="text-slate-500">Hardware Root Anchor</dt>
              <dd className="mt-0.5 font-mono text-slate-900">
                {data.attestation?.hwRootAlgorithm ?? 'None'}
              </dd>
            </div>
            <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60 sm:col-span-2">
              <dt className="text-slate-500">Verification Evidence</dt>
              <dd className="mt-0.5 text-slate-800">{data.attestation?.evidence}</dd>
            </div>
            <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60 sm:col-span-2">
              <dt className="text-slate-500">Isolated Signing Domains</dt>
              <dd className="mt-1 font-mono text-slate-800">
                {(data.securityDomains ?? []).join(' · ')}
              </dd>
            </div>
          </dl>

          <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSelfChallenge()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              <CheckCircle2 className="h-3.5 w-3.5" />
              Run Live Challenge-Response Verification
            </button>
          </div>

          {challengeResult ? (
            <div className="text-xs font-mono bg-slate-50 border border-slate-200 rounded p-3 space-y-1 text-slate-700">
              <div>challengeId: {challengeResult.challenge?.challengeId}</div>
              <div>domain: {challengeResult.response?.domain} (v{challengeResult.response?.keyVersion})</div>
              <div className="text-emerald-700 font-semibold">
                verified: {String(challengeResult.verify?.verified)} · tier: {challengeResult.verify?.assuranceTier}
              </div>
            </div>
          ) : null}
        </section>

        {/* Chained Key Rotation & Enrollment Ticket */}
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-5">
          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-blue-700" />
              Chained In-Place Key Rotation
            </h2>
            <p className="text-xs text-slate-500">
              Rotates the operational Ed25519 keypair while preserving stable logical node ID{' '}
              <span className="font-mono text-slate-800">{data.logicalNodeId}</span> and generating a dual-signed
              continuity record.
            </p>
            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="text"
                value={rotateReason}
                onChange={(e) => setRotateReason(e.target.value)}
                placeholder="Rotation reason"
                className="flex-1 px-3 py-1.5 text-xs border border-slate-300 rounded-md"
              />
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void runAction(
                    () => soscApi.rotateSdimKey(rotateReason, 300),
                    'Operational Ed25519 key rotated with dual-signed continuity chain.'
                  )
                }
                className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md disabled:opacity-50 whitespace-nowrap"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Rotate Operational Key
              </button>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-100 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <Ticket className="h-4 w-4 text-blue-700" />
              Signed Enrollment Ticket Issuer
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input
                type="text"
                value={ticketLabel}
                onChange={(e) => setTicketLabel(e.target.value)}
                placeholder="Ticket label"
                className="px-3 py-1.5 text-xs border border-slate-300 rounded-md"
              />
              <select
                value={ticketMinTier}
                onChange={(e) => setTicketMinTier(e.target.value)}
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white"
              >
                <option value="tier0_software">Min: Tier 0 (Any)</option>
                <option value="tier1_os_protected">Min: Tier 1 (Vault)</option>
                <option value="tier2_tee">Min: Tier 2 (TEE/TPM)</option>
                <option value="tier3_secure_element">Min: Tier 3 (StrongBox)</option>
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void runAction(async () => {
                    const t = await soscApi.issueSdimEnrollmentTicket({
                      label: ticketLabel,
                      requiredMinTier: ticketMinTier,
                      ttlSeconds: 600,
                      maxUses: 1,
                    });
                    setTicketResult(t);
                  }, 'Issued signed single-use SDIM enrollment ticket.')
                }
                className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
              >
                Issue Ticket
              </button>
            </div>
            {ticketResult ? (
              <div className="text-xs font-mono bg-slate-50 border border-slate-200 rounded p-2.5 text-slate-700">
                ticketId: {ticketResult.payload?.ticketId} · minTier: {ticketResult.payload?.requiredMinTier} · expires:{' '}
                {ticketResult.payload?.expiresAt}
              </div>
            ) : null}
          </div>
        </section>
      </div>

      {/* Enrolled Peer Identity & Revocation Table */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Enrolled Peer Identities & Revocation Control</h2>
            <p className="text-xs text-slate-500">
              Revoking a peer emits a signed SDIM revocation record, blocks federation sync fail-closed, and reclaims active leases.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={revokeNodeId}
              onChange={(e) => setRevokeNodeId(e.target.value)}
              placeholder="udca:node:..."
              className="px-2.5 py-1.5 text-xs font-mono border border-slate-300 rounded-md w-44"
            />
            <input
              type="text"
              value={revokeReason}
              onChange={(e) => setRevokeReason(e.target.value)}
              placeholder="Revocation reason"
              className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md w-44"
            />
            <button
              type="button"
              disabled={busy || !revokeNodeId.trim()}
              onClick={() =>
                void runAction(async () => {
                  await soscApi.revokeSdimPeer(revokeNodeId.trim(), revokeReason);
                  setRevokeNodeId('');
                }, `Revoked peer ${revokeNodeId.trim()} and reclaimed active leases.`)
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-red-700 hover:bg-red-800 rounded-md disabled:opacity-50"
            >
              <Ban className="h-3.5 w-3.5" />
              Revoke Node
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-slate-500">
                <th className="py-2.5 px-4 font-medium">Peer Node</th>
                <th className="py-2.5 px-4 font-medium">Key Ver</th>
                <th className="py-2.5 px-4 font-medium">Assurance Tier</th>
                <th className="py-2.5 px-4 font-medium">Challenge Liveness</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
                <th className="py-2.5 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {peers.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 px-4 text-center text-slate-500">
                    No remote federation peers enrolled yet. Enroll a verified peer in UDCA Federation.
                  </td>
                </tr>
              ) : (
                peers.map((p) => (
                  <tr key={p.nodeId} className="hover:bg-slate-50/50">
                    <td className="py-2.5 px-4">
                      <div className="font-medium text-slate-900">{p.displayName}</div>
                      <div className="font-mono text-slate-500">{p.nodeId}</div>
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-800">v{p.keyVersion}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-700">
                      {p.assuranceTier} {p.hardwareBacked ? '(HW)' : ''}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600">
                      {p.lastChallengeVerifiedAt ? new Date(p.lastChallengeVerifiedAt).toLocaleTimeString() : 'Not verified'}
                    </td>
                    <td className="py-2.5 px-4">
                      <span
                        className={`font-mono font-medium ${
                          p.revoked
                            ? 'text-red-700'
                            : p.status === 'verified_online'
                              ? 'text-emerald-700'
                              : 'text-amber-700'
                        }`}
                      >
                        {p.revoked ? 'REVOKED' : p.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      {!p.revoked ? (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void runAction(
                              () => soscApi.revokeSdimPeer(p.nodeId, 'Revoked via SDIM console'),
                              `Revoked ${p.nodeId} and reclaimed held leases.`
                            )
                          }
                          className="text-xs font-medium text-red-700 hover:underline disabled:opacity-50"
                        >
                          Revoke
                        </button>
                      ) : (
                        <span className="text-slate-400">Denied</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Roaming Locators + Rotation/Revocation Logs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-900">Network-Independent Roaming Locators</h2>
          <p className="text-xs text-slate-500">
            Attach multiple transport endpoints to this stable logical identity so connectivity survives Wi-Fi/5G/LAN IP changes.
          </p>
          <div className="flex flex-wrap gap-2">
            <select
              value={locatorTransport}
              onChange={(e) => setLocatorTransport(e.target.value)}
              className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white"
            >
              <option value="http">http</option>
              <option value="websocket">websocket</option>
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
            </select>
            <select
              value={locatorClass}
              onChange={(e) => setLocatorClass(e.target.value)}
              className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white"
            >
              <option value="lan">lan</option>
              <option value="wifi">wifi</option>
              <option value="cellular">cellular</option>
              <option value="wan">wan</option>
            </select>
            <input
              type="text"
              value={locatorUri}
              onChange={(e) => setLocatorUri(e.target.value)}
              placeholder="http://192.168.1.40:3000"
              className="flex-1 min-w-[180px] px-2.5 py-1.5 text-xs font-mono border border-slate-300 rounded-md"
            />
            <button
              type="button"
              disabled={busy || !locatorUri.trim()}
              onClick={() => void handleAddLocator()}
              className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              Add
            </button>
          </div>
          <ul className="divide-y divide-slate-100 text-xs">
            {locators.length === 0 ? (
              <li className="py-3 text-slate-500">No roaming locators published yet.</li>
            ) : (
              locators.map((l, idx) => (
                <li key={`${l.uri}-${idx}`} className="py-2 flex items-center justify-between gap-2 font-mono">
                  <span className="text-slate-900 truncate">{l.uri}</span>
                  <span className="text-slate-500 shrink-0">
                    {l.transport} · {l.interfaceClass} · p={l.priority}
                  </span>
                </li>
              ))
            )}
          </ul>
        </section>

        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-900">Rotation Chain & Revocation Ledger</h2>
          <div className="space-y-2 text-xs">
            {rotations.length === 0 && revocations.length === 0 ? (
              <div className="text-slate-500 py-3">No key rotations or revocations recorded yet.</div>
            ) : null}
            {rotations.slice(0, 5).map((r, i) => (
              <div key={i} className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
                <div className="flex justify-between font-mono text-slate-900">
                  <span>
                    Key Rotation v{r.payload.fromKeyVersion} → v{r.payload.toKeyVersion}
                  </span>
                  <span className="text-slate-500">{new Date(r.payload.rotatedAt).toLocaleString()}</span>
                </div>
                <div className="mt-0.5 text-slate-600">{r.payload.reason}</div>
              </div>
            ))}
            {revocations.slice(0, 5).map((r) => (
              <div key={r.payload.revocationId} className="border border-red-100 rounded p-2.5 bg-red-50/40">
                <div className="flex justify-between font-mono text-red-800">
                  <span>
                    Revoked {r.payload.targetNodeId} (epoch {r.payload.revocationEpoch})
                  </span>
                  <span>{r.payload.scope}</span>
                </div>
                <div className="mt-0.5 text-red-700">{r.payload.reason}</div>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* SIM / UICC Hardware Secure Element Trust Panel */}
      <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              SIM / UICC Hardware Secure Element (Android OMAPI & Java Card Applet)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              {secureElementData?.honestHardwareNote ??
                'Strictly separates physical UICC verification from simulated test harnesses and respects OMAPI / ARA-M access rules.'}
            </p>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              void runAction(async () => {
                await soscApi.discoverSecureElementReaders();
              }, 'Completed live read-only Secure Element reader discovery.')
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 self-start disabled:opacity-50"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Probe SE Readers (Read-Only)</span>
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="p-3 rounded border border-slate-200 bg-slate-50">
            <div className="text-slate-500">Physical Hardware Verified</div>
            <div
              className={`mt-1 font-mono font-semibold ${
                secureElementData?.physicalHardwareVerified ? 'text-emerald-700' : 'text-amber-700'
              }`}
            >
              {secureElementData?.physicalHardwareVerified ? 'YES (OMAPI UICC)' : 'NO (Not Yet Verified)'}
            </div>
          </div>
          <div className="p-3 rounded border border-slate-200 bg-slate-50">
            <div className="text-slate-500">Active Provider</div>
            <div className="mt-1 font-mono text-slate-900 truncate">
              {secureElementData?.providerId ?? 'host.readonly'}
            </div>
          </div>
          <div className="p-3 rounded border border-slate-200 bg-slate-50">
            <div className="text-slate-500">Discovered Readers</div>
            <div className="mt-1 font-mono font-semibold text-slate-900">
              {secureElementData?.readers?.length ?? 0}
            </div>
          </div>
          <div className="p-3 rounded border border-slate-200 bg-slate-50">
            <div className="text-slate-500">Bound SE Identities</div>
            <div className="mt-1 font-mono font-semibold text-slate-900">
              {secureElementData?.identities?.length ?? 0}
            </div>
          </div>
        </div>

        {(secureElementData?.policies ?? []).length > 0 ? (
          <div className="text-xs space-y-1.5">
            <div className="font-medium text-slate-700">Fail-Closed Secure Element Policies</div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
              {(secureElementData?.policies ?? []).map((pol: any) => (
                <div key={pol.policyId} className="p-2.5 rounded border border-slate-200 bg-slate-50/60">
                  <div className="font-mono font-medium text-slate-900">{pol.operationPattern}</div>
                  <div className="mt-0.5 text-slate-500">
                    Required: <span className="font-mono">{pol.requireHardwareBackedAuth ? 'YES (Fail-Closed)' : 'Opt-in'}</span> ·
                    Max age: {pol.maxChallengeAgeSeconds}s
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </section>
    </div>
  );
}
