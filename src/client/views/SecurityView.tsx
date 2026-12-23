import { ArrowRight, CheckCircle2, Clock, FileSearch, KeyRound, ShieldAlert, ShieldCheck, ShieldOff } from 'lucide-react';
import { useState } from 'react';
import { NavSectionId, soscApi } from '../api';
import { KpiStripCard, PageBanner } from '../components/PanelPrimitives';
import { OriginLabel, StatusText } from '../components/StatusLabel';

interface SecurityViewProps {
  data: any;
  onRefresh: () => Promise<void>;
  onNavigate?: (id: NavSectionId) => void;
}

export function SecurityView({ data, onRefresh, onNavigate }: SecurityViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading security identities and trust policies...</div>;
  }

  const identities: any[] = data.identities ?? [];
  const requests: any[] = data.requests ?? [];
  const grants: any[] = data.grants ?? [];
  const summary = data.summary ?? {
    registeredIdentities: identities.length,
    activeGrants: grants.filter((g: any) => g.status === 'active').length,
    pendingRequests: requests.filter((r: any) => r.status === 'pending').length,
    revokedGrants: grants.filter((g: any) => g.status !== 'active').length,
    deniedChecks: 0,
  };

  async function handleTrustChange(systemId: string, trustLevel: string) {
    setBusyId(`trust:${systemId}`);
    setNotice(null);
    try {
      await soscApi.updateTrust(systemId, trustLevel, 'Operator updated trust classification');
      await onRefresh();
      setNotice(`Updated trust level of ${systemId} to "${trustLevel}".`);
    } catch (err) {
      setNotice(`Error: ${(err as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  async function handleDecision(requestId: string, decision: 'approve' | 'reject') {
    setBusyId(`${decision}:${requestId}`);
    setNotice(null);
    try {
      await soscApi.decidePermissionRequest(requestId, decision);
      await onRefresh();
      setNotice(`Permission request ${requestId} ${decision === 'approve' ? 'approved' : 'rejected'}.`);
    } catch (err) {
      setNotice(`Error: ${(err as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  async function handleRevoke(grantId: string) {
    setBusyId(`revoke:${grantId}`);
    setNotice(null);
    try {
      await soscApi.revokeGrant(grantId, 'Revoked via Security and Trust console');
      await onRefresh();
      setNotice(`Permission grant ${grantId} revoked immediately.`);
    } catch (err) {
      setNotice(`Error: ${(err as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={ShieldCheck}
        title="Permissions & Trust Governance"
        subtitle="Deterministic least-privilege backend enforcement. Manage system trust levels, approve or reject capability-scoped requests, and revoke active grants immediately."
        actions={
          onNavigate ? (
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-white/14 hover:bg-white/22 border border-white/25 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <FileSearch className="h-3.5 w-3.5" />
              <span>Open Logs &amp; History</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          ) : undefined
        }
      />

      {notice ? (
        <div className="px-4 py-2.5 rounded-xl border border-cobalt-200 bg-cobalt-50 text-xs text-cobalt-900">
          {notice}
        </div>
      ) : null}

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
        <KpiStripCard label="Identities" value={summary.registeredIdentities} tone="cobalt" icon={KeyRound} />
        <KpiStripCard label="Active Grants" value={summary.activeGrants} tone="emerald" icon={CheckCircle2} />
        <KpiStripCard label="Pending Requests" value={summary.pendingRequests} tone={summary.pendingRequests > 0 ? 'amber' : 'slate'} icon={Clock} />
        <KpiStripCard label="Revoked Grants" value={summary.revokedGrants} tone="slate" icon={ShieldOff} />
        <KpiStripCard label="Denied Checks" value={summary.deniedChecks} tone={summary.deniedChecks > 0 ? 'red' : 'slate'} icon={ShieldAlert} />
      </div>

      {/* Permission Requests */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">Permission Requests</h2>
          <span className="text-xs text-slate-500 font-mono tabular-nums">{requests.length} total</span>
        </div>
        {requests.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">
            No permission requests queued. Creating an orchestration plan or dispatching a protected operation generates a capability-scoped permission request here.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Request / Subject → Target</th>
                  <th className="py-2.5 px-4 font-medium">Capability &amp; Scopes</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium text-right">Decision</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {requests.map((req: any) => (
                  <tr key={req.requestId} className="hover:bg-slate-50/70">
                    <td className="py-3 px-4">
                      <div className="font-mono text-slate-900">
                        {req.subjectSystemId} → {req.targetSystemId}
                      </div>
                      <div className="text-slate-500 mt-0.5">{req.justification}</div>
                    </td>
                    <td className="py-3 px-4 font-mono">
                      <div className="text-slate-900">{req.capabilityId}</div>
                      <div className="text-slate-500">{(req.requestedScopes ?? []).join(', ')}</div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <StatusText
                        label={req.status}
                        mono
                        tone={
                          req.status === 'approved'
                            ? 'positive'
                            : req.status === 'pending'
                            ? 'warning'
                            : 'negative'
                        }
                      />
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                      {req.status === 'pending' ? (
                        <>
                          <button
                            type="button"
                            disabled={busyId !== null}
                            onClick={() => handleDecision(req.requestId, 'approve')}
                            className="px-2.5 py-1 text-xs font-medium text-white bg-cobalt-600 hover:bg-cobalt-700 rounded disabled:opacity-50"
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            disabled={busyId !== null}
                            onClick={() => handleDecision(req.requestId, 'reject')}
                            className="px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded disabled:opacity-50"
                          >
                            Reject
                          </button>
                        </>
                      ) : (
                        <span className="text-slate-400 font-mono">{req.decidedBy ?? '—'}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Active & Historical Grants + Identities */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Access Scopes &amp; Revocation</h2>
            <span className="text-xs font-mono text-slate-500 tabular-nums">{grants.length} grant(s)</span>
          </div>
          {grants.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">No active permission grants (least-privilege baseline).</div>
          ) : (
            <div className="divide-y divide-slate-100 text-xs">
              {grants.map((g: any) => (
                <div key={g.grantId} className="px-5 py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-mono text-slate-900 truncate">
                      {g.targetSystemId} · {g.capabilityId}
                    </div>
                    <div className="font-mono text-slate-500 mt-0.5">
                      scopes=[{(g.scopes ?? []).join(', ')}] · by {g.grantedBy}
                    </div>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <StatusText label={g.status} mono tone={g.status === 'active' ? 'positive' : 'negative'} />
                    {g.status === 'active' ? (
                      <button
                        type="button"
                        disabled={busyId !== null}
                        onClick={() => handleRevoke(g.grantId)}
                        className="px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded disabled:opacity-50"
                      >
                        Revoke
                      </button>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Registered System Identities</h2>
            <span className="text-xs font-mono text-slate-500 tabular-nums">{identities.length} system(s)</span>
          </div>
          {identities.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">
              No system identities registered yet. Identities are created automatically with least-privilege trust when systems are registered.
            </div>
          ) : (
            <div className="divide-y divide-slate-100 text-xs">
              {identities.map((id: any) => (
                <div key={id.identityId} className="px-5 py-3 flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 truncate">{id.displayName}</div>
                    <div className="font-mono text-slate-500 mt-0.5 flex items-center gap-1.5 flex-wrap">
                      <span>{id.systemId}</span>
                      <span>·</span>
                      <OriginLabel origin={id.origin} />
                      <span>·</span>
                      <span>fp:{String(id.fingerprint ?? '').slice(0, 10)}</span>
                    </div>
                  </div>
                  <select
                    aria-label={`Trust level for ${id.systemId}`}
                    value={id.trustLevel}
                    disabled={busyId !== null}
                    onChange={(e) => handleTrustChange(id.systemId, e.target.value)}
                    className="px-2.5 py-1 text-xs font-mono border border-slate-300 rounded bg-white"
                  >
                    <option value="untrusted">untrusted</option>
                    <option value="provisional">provisional</option>
                    <option value="verified">verified</option>
                    <option value="privileged">privileged</option>
                    <option value="revoked">revoked</option>
                  </select>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
