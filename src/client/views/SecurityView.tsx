import { useState } from 'react';
import { soscApi } from '../api';
import { OriginLabel, SectionHeader, StatusText } from '../components/StatusLabel';

interface SecurityViewProps {
  data: any;
  onRefresh: () => Promise<void>;
}

export function SecurityView({ data, onRefresh }: SecurityViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading security identities and audit trail...</div>;
  }

  const { summary, identities, requests, grants, audits } = data;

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
    <div className="space-y-8">
      <SectionHeader
        title="Security and Trust"
        description="Deterministic least-privilege enforcement on the backend. System registration never automatically grants access; every authorization check and decision is recorded."
      />

      {notice ? (
        <div className="px-4 py-2.5 rounded-md border border-blue-200 bg-blue-50/50 text-xs text-blue-900">
          {notice}
        </div>
      ) : null}

      <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Identities</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums">{summary.registeredIdentities}</div>
        </div>
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Active Grants</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-emerald-700">{summary.activeGrants}</div>
        </div>
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Pending Requests</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-amber-700">{summary.pendingRequests}</div>
        </div>
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Revoked Grants</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-700">{summary.revokedGrants}</div>
        </div>
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Denied Checks</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-red-700">{summary.deniedChecks}</div>
        </div>
      </div>

      {/* Permission Requests */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">Permission Requests</h2>
          <span className="text-xs text-slate-500 tabular-nums">{requests.length} total</span>
        </div>
        {requests.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">
            No permission requests yet. Creating an orchestration plan for a protected operation generates a capability-scoped permission request here.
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
                  <tr key={req.requestId}>
                    <td className="py-3 px-4">
                      <div className="font-mono text-slate-900">
                        {req.subjectSystemId} → {req.targetSystemId}
                      </div>
                      <div className="text-slate-500 mt-0.5">{req.justification}</div>
                    </td>
                    <td className="py-3 px-4 font-mono">
                      <div className="text-slate-900">{req.capabilityId}</div>
                      <div className="text-slate-500">{req.requestedScopes.join(', ')}</div>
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
                            className="px-2.5 py-1 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded disabled:opacity-50"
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
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Access Scopes &amp; Revocation</h2>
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
                      scopes=[{g.scopes.join(', ')}] · by {g.grantedBy}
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
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Registered System Identities</h2>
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
                      <span>fp:{id.fingerprint.slice(0, 10)}</span>
                    </div>
                  </div>
                  <select
                    aria-label={`Trust level for ${id.systemId}`}
                    value={id.trustLevel}
                    disabled={busyId !== null}
                    onChange={(e) => handleTrustChange(id.systemId, e.target.value)}
                    className="px-2 py-1 text-xs font-mono border border-slate-300 rounded bg-white"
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

      {/* Audit Records */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">Immutable Audit Log</h2>
          <span className="text-xs text-slate-500 tabular-nums">{audits.length} recent record(s)</span>
        </div>
        {audits.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">No audit records written yet.</div>
        ) : (
          <div className="overflow-x-auto max-h-80 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 sticky top-0">
                <tr>
                  <th className="py-2 px-4 font-medium">Timestamp</th>
                  <th className="py-2 px-4 font-medium">Category</th>
                  <th className="py-2 px-4 font-medium">Actor → Target</th>
                  <th className="py-2 px-4 font-medium">Action</th>
                  <th className="py-2 px-4 font-medium text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono">
                {audits.map((a: any) => (
                  <tr key={a.auditId}>
                    <td className="py-2 px-4 text-slate-500 whitespace-nowrap tabular-nums">{a.timestamp.slice(0, 19).replace('T', ' ')}</td>
                    <td className="py-2 px-4 text-slate-700 whitespace-nowrap">{a.category}</td>
                    <td className="py-2 px-4 text-slate-800 whitespace-nowrap">
                      {a.actorId} {a.targetSystemId ? `→ ${a.targetSystemId}` : ''}
                    </td>
                    <td className="py-2 px-4 text-slate-900">{a.action}</td>
                    <td className="py-2 px-4 text-right whitespace-nowrap">
                      <StatusText
                        label={a.outcome}
                        mono
                        tone={
                          a.outcome === 'allowed' || a.outcome === 'success'
                            ? 'positive'
                            : a.outcome === 'denied' || a.outcome === 'failure'
                            ? 'negative'
                            : 'neutral'
                        }
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
