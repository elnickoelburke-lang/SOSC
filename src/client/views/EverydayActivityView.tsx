import {
  Activity,
  AlertCircle,
  CheckCircle2,
  Clock,
  Play,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { soscApi } from '../api';
import { getFriendlyDeviceName, humanizeAuditEvent } from '../utils/everydayLanguage';

interface EverydayActivityViewProps {
  systems: any[];
  orchestrationData: any;
  supervisorData: any;
  securityData: any;
  onSwitchToAdvanced: () => void;
  onRefresh: () => Promise<void>;
}

export function EverydayActivityView({
  systems,
  orchestrationData,
  supervisorData,
  securityData,
  onSwitchToAdvanced,
  onRefresh,
}: EverydayActivityViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [goalText, setGoalText] = useState('');
  const [showTechnical, setShowTechnical] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  const pendingProposals: any[] = (supervisorData?.proposals ?? []).filter(
    (p: any) => p.status === 'pending_operator_approval'
  );
  const pendingPlans: any[] = (orchestrationData?.plans ?? []).filter((p: any) => p.status === 'awaiting_approval');

  const systemNameMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of systems) map.set(s.systemId, getFriendlyDeviceName(s));
    return map;
  }, [systems]);

  const activities = useMemo(() => {
    const audits: any[] = securityData?.audits ?? [];
    return audits.slice(0, 15).map((a) => humanizeAuditEvent(a, systemNameMap));
  }, [securityData, systemNameMap]);

  async function handleStartEverydayOperation(presetTitle?: string, presetDesc?: string) {
    const title = (presetTitle ?? goalText).trim();
    if (!title) {
      setFeedback({ tone: 'err', text: 'Describe what you would like SoSC to do first.' });
      return;
    }
    setBusyId('start-op');
    setFeedback(null);
    try {
      const created = await soscApi.createPlan({
        title,
        description: presetDesc || title,
        preferredPlanner: 'deterministic',
      });
      await onRefresh();
      setGoalText('');
      const planStatus = created?.plan?.status;
      setFeedback({
        tone: 'ok',
        text:
          planStatus === 'awaiting_approval'
            ? `"${title}" is ready. Review and approve it below to run.`
            : `"${title}" has been scheduled by SoSC.`,
      });
    } catch (err) {
      setFeedback({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  async function handlePlanAction(planId: string, action: 'approve_and_run' | 'reject') {
    setBusyId(`plan:${planId}`);
    setFeedback(null);
    try {
      if (action === 'approve_and_run') {
        await soscApi.approvePlan(planId, 'Approved by user in Everyday Mode');
        await soscApi.executePlan(planId);
        setFeedback({ tone: 'ok', text: 'Approved and completed your activity.' });
      } else {
        await soscApi.rejectPlan(planId, 'Declined by user in Everyday Mode');
        setFeedback({ tone: 'ok', text: 'Activity declined and cancelled.' });
      }
      await onRefresh();
    } catch (err) {
      setFeedback({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  async function handleProposalAction(proposalId: string, decision: 'approve' | 'reject') {
    setBusyId(`prop:${proposalId}`);
    setFeedback(null);
    try {
      await soscApi.resolveSupervisorProposal(
        proposalId,
        decision,
        decision === 'approve' ? 'Approved in Everyday Mode' : 'Declined in Everyday Mode'
      );
      await onRefresh();
      setFeedback({
        tone: 'ok',
        text: decision === 'approve' ? 'Action approved.' : 'Action declined.',
      });
    } catch (err) {
      setFeedback({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="max-w-3xl mx-auto space-y-5 pb-20 lg:pb-8">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">My activities</h1>
        <p className="text-sm text-slate-600 mt-0.5">
          Start an everyday task, review anything waiting for your confirmation, and see recent activity.
        </p>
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

      {/* Waiting for Your Approval */}
      {pendingPlans.length > 0 || pendingProposals.length > 0 ? (
        <section className="rounded-2xl bg-amber-50/70 border border-amber-200 overflow-hidden">
          <div className="px-5 py-3.5 border-b border-amber-200/80 flex items-center gap-2">
            <Clock className="h-4 w-4 text-amber-700" />
            <h2 className="text-sm font-bold text-amber-950">Action requires confirmation</h2>
          </div>
          <div className="divide-y divide-amber-200/70">
            {pendingPlans.map((plan: any) => (
              <div key={plan.planId} className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="text-sm font-bold text-slate-900">{plan.title}</div>
                  <div className="text-xs text-slate-600">{plan.description || 'Review and confirm before running.'}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={busyId !== null}
                    onClick={() => void handlePlanAction(plan.planId, 'approve_and_run')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-emerald-600 hover:bg-emerald-700 rounded-xl disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>Approve &amp; Run</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId !== null}
                    onClick={() => void handlePlanAction(plan.planId, 'reject')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-xl disabled:opacity-50"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    <span>Decline</span>
                  </button>
                </div>
              </div>
            ))}
            {pendingProposals.map((prop: any) => (
              <div key={prop.proposalId} className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="text-sm font-bold text-slate-900">{prop.title}</div>
                  <div className="text-xs text-slate-600">{prop.rationale}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={busyId !== null}
                    onClick={() => void handleProposalAction(prop.proposalId, 'approve')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-emerald-600 hover:bg-emerald-700 rounded-xl disabled:opacity-50"
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>Approve</span>
                  </button>
                  <button
                    type="button"
                    disabled={busyId !== null}
                    onClick={() => void handleProposalAction(prop.proposalId, 'reject')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-xl disabled:opacity-50"
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    <span>Decline</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {/* Start an Operation (Task-oriented) */}
      <section className="rounded-2xl bg-white border border-[#DCE4F2] p-5 space-y-4 shadow-xs">
        <div>
          <h2 className="text-base font-bold text-slate-900">Start an operation</h2>
          <p className="text-xs text-slate-600 mt-0.5">
            Tell SoSC what you want to accomplish. It will check device availability and ask your permission before doing anything sensitive.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busyId !== null}
            onClick={() =>
              void handleStartEverydayOperation(
                'Check all connected devices',
                'Verify that all connected devices are healthy and ready.'
              )
            }
            className="px-3.5 py-2 text-xs font-semibold text-cobalt-700 bg-cobalt-50 hover:bg-cobalt-100 border border-cobalt-200 rounded-xl"
          >
            Check all connected devices
          </button>
          <button
            type="button"
            disabled={busyId !== null}
            onClick={() =>
              void handleStartEverydayOperation(
                'Verify device security & connections',
                'Check that connected devices have valid permissions and active connections.'
              )
            }
            className="px-3.5 py-2 text-xs font-semibold text-cobalt-700 bg-cobalt-50 hover:bg-cobalt-100 border border-cobalt-200 rounded-xl"
          >
            Verify security &amp; connections
          </button>
        </div>

        <div className="flex flex-col sm:flex-row gap-2.5">
          <input
            type="text"
            value={goalText}
            onChange={(e) => setGoalText(e.target.value)}
            placeholder="Or describe a task (e.g. Sync status across my devices)"
            className="flex-1 px-3.5 py-2.5 rounded-xl border border-[#D4DFEF] text-sm focus:outline-none focus:border-cobalt-600"
          />
          <button
            type="button"
            disabled={busyId !== null}
            onClick={() => void handleStartEverydayOperation()}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 text-sm font-semibold text-white sosc-cobalt-btn rounded-xl whitespace-nowrap disabled:opacity-50"
          >
            <Play className="h-4 w-4" />
            <span>{busyId === 'start-op' ? 'Preparing...' : 'Prepare task'}</span>
          </button>
        </div>

        <div className="flex items-center gap-2 text-xs text-slate-500">
          <ShieldCheck className="h-4 w-4 text-emerald-600 shrink-0" />
          <span>Nothing runs silently without required permissions.</span>
        </div>
      </section>

      {/* Recent Activity Timeline */}
      <section className="rounded-2xl bg-white border border-[#DCE4F2] overflow-hidden shadow-xs">
        <div className="px-5 py-4 border-b border-[#E6EDF8] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-cobalt-700" />
            <h2 className="text-base font-bold text-slate-900">Recent activity</h2>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setShowTechnical((v) => !v)}
              className="text-xs font-medium text-slate-500 hover:text-cobalt-700"
            >
              {showTechnical ? 'Hide details' : 'Show details'}
            </button>
            <button
              type="button"
              onClick={onSwitchToAdvanced}
              className="text-xs font-semibold text-cobalt-700 hover:underline"
            >
              Full logs
            </button>
          </div>
        </div>

        {activities.length === 0 ? (
          <div className="p-6 text-sm text-slate-500">
            No activity recorded yet. Completed tasks, device connections, and security checks will appear here.
          </div>
        ) : (
          <ul className="divide-y divide-[#EDF2FA]">
            {activities.map((ev) => (
              <li key={ev.id} className="px-5 py-3.5 flex items-start justify-between gap-3">
                <div className="flex items-start gap-3 min-w-0">
                  {ev.status === 'failed' ? (
                    <AlertCircle className="h-4 w-4 text-red-600 mt-0.5 shrink-0" />
                  ) : ev.status === 'pending' ? (
                    <Clock className="h-4 w-4 text-amber-600 mt-0.5 shrink-0" />
                  ) : (
                    <CheckCircle2 className="h-4 w-4 text-emerald-600 mt-0.5 shrink-0" />
                  )}
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900">{ev.title}</div>
                    <div className="text-xs text-slate-600 mt-0.5">{ev.description}</div>
                    {showTechnical && ev.technicalDetail ? (
                      <div className="text-[11px] font-mono text-slate-400 mt-1">{ev.technicalDetail}</div>
                    ) : null}
                  </div>
                </div>
                <span className="text-xs text-slate-400 whitespace-nowrap shrink-0">{ev.timeLabel}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
