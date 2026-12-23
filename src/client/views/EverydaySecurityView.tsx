import {
  CheckCircle2,
  Clock,
  Lock,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { soscApi } from '../api';
import { getFriendlyDeviceName } from '../utils/everydayLanguage';

interface EverydaySecurityViewProps {
  securityData: any;
  systems: any[];
  onSwitchToAdvanced: () => void;
  onRefresh: () => Promise<void>;
}

export function EverydaySecurityView({
  securityData,
  systems,
  onSwitchToAdvanced,
  onRefresh,
}: EverydaySecurityViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  const systemNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of systems) map.set(s.systemId, getFriendlyDeviceName(s));
    return map;
  }, [systems]);

  const pendingRequests: any[] = (securityData?.requests ?? []).filter((r: any) => r.status === 'pending');
  const activeGrants: any[] = (securityData?.grants ?? []).filter((g: any) => g.status === 'active');
  const identities: any[] = securityData?.identities ?? [];

  async function handleRequestDecision(requestId: string, decision: 'approve' | 'reject') {
    setBusyId(`${decision}:${requestId}`);
    setFeedback(null);
    try {
      await soscApi.decidePermissionRequest(
        requestId,
        decision,
        decision === 'approve' ? 'Access approved by user' : 'Access denied by user'
      );
      await onRefresh();
      setFeedback({
        tone: 'ok',
        text: decision === 'approve' ? 'Access approved.' : 'Access denied.',
      });
    } catch (err) {
      setFeedback({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  async function handleRevokeGrant(grantId: string) {
    setBusyId(`revoke:${grantId}`);
    setFeedback(null);
    try {
      await soscApi.revokeGrant(grantId, 'Permission revoked by user in Everyday Mode');
      await onRefresh();
      setFeedback({ tone: 'ok', text: 'Permission revoked immediately.' });
    } catch (err) {
      setFeedback({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="max-w-3xl mx-auto space-y-5 pb-20 lg:pb-8">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Security and access</h1>
          <p className="text-sm text-slate-600 mt-0.5">
            Control which devices can work together and review any access requests waiting for your approval.
          </p>
        </div>
        <button
          type="button"
          onClick={onSwitchToAdvanced}
          className="text-xs font-semibold text-cobalt-700 hover:underline pt-1"
        >
          Advanced security diagnostics
        </button>
      </div>

      {feedback ? (
        <div
          className={`px-4 py-3 rounded-xl border text-sm ${
            feedback.tone === 'ok'
              ? 'bg-cobalt-50 border-cobalt-200 text-cobalt-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          {feedback.text}
        </div>
      ) : null}

      {/* Reassuring Protection Summary */}
      <section className="rounded-2xl bg-white border border-[#DCE4F2] p-5 flex items-start gap-3.5 shadow-xs">
        <div className="h-11 w-11 rounded-2xl bg-emerald-50 text-emerald-600 flex items-center justify-center shrink-0">
          <ShieldCheck className="h-6 w-6" />
        </div>
        <div>
          <div className="text-base font-bold text-slate-900">
            {pendingRequests.length > 0 ? 'Permission required' : 'Connections protected'}
          </div>
          <p className="text-sm text-slate-600 mt-0.5">
            {pendingRequests.length > 0
              ? `${pendingRequests.length} access request${pendingRequests.length === 1 ? ' needs' : 's need'} your decision before proceeding.`
              : 'Every connected device is verified before sharing information or running tasks.'}
          </p>
        </div>
      </section>

      {/* Pending Access Requests */}
      {pendingRequests.length > 0 ? (
        <section className="rounded-2xl bg-amber-50/70 border border-amber-200 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-amber-200/80 flex items-center gap-2">
            <Clock className="h-4 w-4 text-amber-700" />
            <h2 className="text-sm font-bold text-amber-950">Waiting for your approval</h2>
          </div>
          <div className="divide-y divide-amber-200/70">
            {pendingRequests.map((req: any) => {
              const subjectName = systemNameMap.get(req.subjectSystemId) || 'A device';
              const targetName = systemNameMap.get(req.targetSystemId) || 'another device';
              return (
                <div
                  key={req.requestId}
                  className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-0.5">
                    <div className="text-sm font-bold text-slate-900">
                      {subjectName} wants access to {targetName}
                    </div>
                    <div className="text-xs text-slate-600">
                      {req.justification || 'Requested to coordinate a device feature.'}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={busyId !== null}
                      onClick={() => void handleRequestDecision(req.requestId, 'approve')}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-emerald-600 hover:bg-emerald-700 rounded-xl disabled:opacity-50"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      <span>Approve access</span>
                    </button>
                    <button
                      type="button"
                      disabled={busyId !== null}
                      onClick={() => void handleRequestDecision(req.requestId, 'reject')}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-red-700 bg-white border border-red-200 hover:bg-red-50 rounded-xl disabled:opacity-50"
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      <span>Deny</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      ) : null}

      {/* Active Permissions (Revocable with 1 click) */}
      <section className="rounded-2xl bg-white border border-[#DCE4F2] overflow-hidden shadow-xs">
        <div className="px-5 py-4 border-b border-[#E6EDF8] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-cobalt-700" />
            <h2 className="text-base font-bold text-slate-900">Active permissions</h2>
          </div>
          <span className="text-xs text-slate-500">{activeGrants.length} active</span>
        </div>

        {activeGrants.length === 0 ? (
          <div className="p-5 text-sm text-slate-500">
            No extra cross-device permissions are active right now.
          </div>
        ) : (
          <div className="divide-y divide-[#EDF2FA]">
            {activeGrants.map((grant: any) => {
              const subjectName = systemNameMap.get(grant.subjectSystemId) || grant.subjectSystemId;
              const targetName = systemNameMap.get(grant.targetSystemId) || grant.targetSystemId;
              return (
                <div
                  key={grant.grantId}
                  className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900">
                      {subjectName} → {targetName}
                    </div>
                    <div className="text-xs text-slate-500 mt-0.5">
                      Access approved · Protected connection
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={busyId !== null}
                    onClick={() => void handleRevokeGrant(grant.grantId)}
                    className="px-3 py-1.5 text-xs font-semibold text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded-lg disabled:opacity-50"
                  >
                    Remove access
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Verified Devices Summary */}
      <section className="rounded-2xl bg-white border border-[#DCE4F2] overflow-hidden shadow-xs">
        <div className="px-5 py-4 border-b border-[#E6EDF8]">
          <h2 className="text-base font-bold text-slate-900">Device trust status</h2>
        </div>
        {identities.length === 0 ? (
          <div className="p-5 text-sm text-slate-500">
            Connected devices will appear here once verified.
          </div>
        ) : (
          <div className="divide-y divide-[#EDF2FA]">
            {identities.map((id: any) => {
              const friendlyName = systemNameMap.get(id.systemId) || id.systemId;
              const trusted = id.trustLevel === 'verified' || id.trustLevel === 'trusted';
              return (
                <div key={id.systemId} className="px-5 py-3.5 flex items-center justify-between gap-3">
                  <div className="text-sm font-semibold text-slate-900 truncate">{friendlyName}</div>
                  <span
                    className={`inline-flex items-center gap-1.5 text-xs font-semibold ${
                      trusted ? 'text-emerald-700' : 'text-amber-700'
                    }`}
                  >
                    {trusted ? (
                      <ShieldCheck className="h-4 w-4 text-emerald-600" />
                    ) : (
                      <ShieldAlert className="h-4 w-4 text-amber-600" />
                    )}
                    <span>{trusted ? 'Device verified' : 'Needs review'}</span>
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
