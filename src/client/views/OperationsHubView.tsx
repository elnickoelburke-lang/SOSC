import {
  Activity,
  Brain,
  CheckCircle2,
  Clock,
  Cpu,
  Play,
  ShieldAlert,
  Terminal,
  XCircle,
  Zap,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { soscApi } from '../api';
import { CobaltModuleCard, KpiStripCard, PageBanner, SubTabBar } from '../components/PanelPrimitives';
import { EacView } from './EacView';
import { OrchestrationView } from './OrchestrationView';

export type OperationsHubTab = 'orchestration' | 'actions' | 'supervisor';

interface OperationsHubViewProps {
  orchestrationData: any;
  eacData: any;
  supervisorData?: any;
  systems: any[];
  initialTab?: OperationsHubTab;
  onRefresh: () => Promise<void>;
}

export function OperationsHubView({
  orchestrationData,
  eacData,
  supervisorData,
  systems,
  initialTab = 'orchestration',
  onRefresh,
}: OperationsHubViewProps) {
  const [tab, setTab] = useState<OperationsHubTab>(initialTab);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const plans: any[] = orchestrationData?.plans ?? [];
  const commands: any[] = eacData?.commands ?? [];
  const proposals: any[] = supervisorData?.proposals ?? [];
  const pendingProposals = proposals.filter((p) => p.status === 'pending_operator_approval');
  const policies: any[] = supervisorData?.policies ?? [];
  const telemetry = supervisorData?.resourceTelemetry;

  const verifiedPlans = plans.filter((p) => p.status === 'verified').length;
  const awaitingApproval = plans.filter((p) => p.status === 'awaiting_approval').length + pendingProposals.length;
  const failedPlans = plans.filter((p) => p.status === 'failed' || p.status === 'rejected').length;

  async function handleRunSupervisorCycle() {
    setBusyId('cycle');
    setNotice(null);
    try {
      const trace = await soscApi.runSupervisorCycle();
      await onRefresh();
      setNotice({ tone: 'ok', text: trace?.summary || 'Central Intelligence cycle completed.' });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  async function handleResolveProposal(proposalId: string, decision: 'approve' | 'reject') {
    setBusyId(`${decision}:${proposalId}`);
    setNotice(null);
    try {
      await soscApi.resolveSupervisorProposal(proposalId, decision);
      await onRefresh();
      setNotice({ tone: 'ok', text: `Proposal ${proposalId} ${decision === 'approve' ? 'approved' : 'rejected'}.` });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  async function handleTogglePolicy(pol: any) {
    setBusyId(`pol:${pol.actionKind}`);
    setNotice(null);
    try {
      await soscApi.updateSupervisorPolicy(pol.actionKind, {
        autonomousAllowed: !pol.autonomousAllowed,
        requireOperatorApproval: pol.autonomousAllowed,
      });
      await onRefresh();
      setNotice({ tone: 'ok', text: `Updated autonomy boundary for ${pol.actionKind}.` });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={Zap}
        title="Operations Center"
        subtitle="Plan, authorize, and execute verified multi-system workflows, live device actions, and Central Intelligence Supervisor policies."
        actions={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setTab('supervisor')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-white/14 hover:bg-white/22 border border-white/25 rounded-lg transition-colors whitespace-nowrap"
            >
              <Brain className="h-3.5 w-3.5" />
              <span>Supervisor ({supervisorData?.cadence ?? 'normal'})</span>
            </button>
            <button
              type="button"
              onClick={() => setTab('actions')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-white/14 hover:bg-white/22 border border-white/25 rounded-lg transition-colors whitespace-nowrap"
            >
              <Terminal className="h-3.5 w-3.5" />
              <span>Actions Console</span>
            </button>
            <button
              type="button"
              onClick={() => setTab('orchestration')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-cobalt-900 bg-white hover:bg-cobalt-50 rounded-lg transition-colors whitespace-nowrap shadow-xs"
            >
              <Cpu className="h-3.5 w-3.5 text-cobalt-700" />
              <span>Orchestration Plans</span>
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiStripCard
          label="Verified Workflows"
          value={verifiedPlans}
          subtext={`${plans.length} total plan(s)`}
          tone="emerald"
          icon={CheckCircle2}
        />
        <KpiStripCard
          label="Awaiting Approval"
          value={awaitingApproval}
          subtext={`${pendingProposals.length} supervisor proposal(s)`}
          tone={awaitingApproval > 0 ? 'amber' : 'slate'}
          icon={Clock}
        />
        <KpiStripCard
          label="Actions Dispatched"
          value={commands.length}
          subtext="6-stage EAC pipeline"
          tone="violet"
          icon={Terminal}
        />
        <KpiStripCard
          label="Supervisor Cycles"
          value={supervisorData?.cyclesCompleted ?? 0}
          subtext={`Cadence: ${supervisorData?.cadence ?? 'normal'} · ${failedPlans} failed`}
          tone={failedPlans > 0 ? 'red' : 'cobalt'}
          icon={failedPlans > 0 ? ShieldAlert : Activity}
        />
      </div>

      <SubTabBar<OperationsHubTab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'orchestration', label: 'Orchestration Plans', count: plans.length, icon: Cpu },
          { id: 'actions', label: 'Actions Console (EAC)', count: commands.length, icon: Terminal },
          { id: 'supervisor', label: 'Central Intelligence Supervisor', count: pendingProposals.length, icon: Brain },
        ]}
      />

      {tab === 'orchestration' ? (
        <OrchestrationView data={orchestrationData} systems={systems} onRefresh={onRefresh} />
      ) : null}

      {tab === 'actions' ? <EacView data={eacData} onRefresh={onRefresh} /> : null}

      {tab === 'supervisor' ? (
        <div className="space-y-4">
          {notice ? (
            <div
              className={`px-4 py-2.5 rounded-xl border text-xs ${
                notice.tone === 'ok'
                  ? 'border-cobalt-200 bg-cobalt-50 text-cobalt-900'
                  : 'border-red-200 bg-red-50 text-red-900'
              }`}
            >
              {notice.text}
            </div>
          ) : null}

          <CobaltModuleCard
            title="Active Central Intelligence Supervisor (11-Stage OBSERVE → ADAPT)"
            icon={Brain}
            headerRight={
              <button
                type="button"
                disabled={busyId !== null}
                onClick={() => void handleRunSupervisorCycle()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-white/15 hover:bg-white/25 rounded-lg disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                <span>{busyId === 'cycle' ? 'Running...' : 'Trigger Cycle'}</span>
              </button>
            }
          >
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div>
                <div className="text-slate-500">Status</div>
                <div className="font-semibold text-slate-900 mt-0.5">
                  {supervisorData?.active ? 'Active' : 'Stopped'}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Adaptive Cadence</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {supervisorData?.cadence ?? 'normal'} ({Math.round((supervisorData?.baseIntervalMs ?? 15000) / 1000)}s)
                </div>
              </div>
              <div>
                <div className="text-slate-500">Autonomous Actions</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {supervisorData?.autonomousActionsTotal ?? 0}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Host Resources</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  RAM {telemetry?.memoryUtilizationPct ?? 0}% · Thermal {telemetry?.thermalStatus ?? 'unknown'}
                </div>
              </div>
            </div>
          </CobaltModuleCard>

          <CobaltModuleCard title="Decision Proposals Awaiting Operator Approval" icon={Clock}>
            {pendingProposals.length === 0 ? (
              <div className="text-xs text-slate-500">No supervisor proposals awaiting approval right now.</div>
            ) : (
              <div className="divide-y divide-[#EDF2FA]">
                {pendingProposals.map((prop: any) => (
                  <div key={prop.proposalId} className="py-3 flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="text-xs font-bold text-slate-900">
                        {prop.title} <span className="font-mono text-slate-400">({prop.recommendedAction})</span>
                      </div>
                      <div className="text-xs text-slate-600">{prop.triggerSummary}</div>
                      <div className="text-[11px] text-slate-500">
                        {prop.rationale} · Priority {prop.priorityScore} · {prop.reasoningMode}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={busyId !== null}
                        onClick={() => void handleResolveProposal(prop.proposalId, 'approve')}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold text-white bg-emerald-600 hover:bg-emerald-700 rounded-lg disabled:opacity-50"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        <span>Approve</span>
                      </button>
                      <button
                        type="button"
                        disabled={busyId !== null}
                        onClick={() => void handleResolveProposal(prop.proposalId, 'reject')}
                        className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-semibold text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded-lg disabled:opacity-50"
                      >
                        <XCircle className="h-3.5 w-3.5" />
                        <span>Reject</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CobaltModuleCard>

          <CobaltModuleCard title="Autonomy Policy Boundaries" icon={ShieldAlert}>
            <div className="divide-y divide-[#EDF2FA] text-xs">
              {policies.map((pol: any) => (
                <div key={pol.policyId} className="py-2.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="font-mono font-semibold text-slate-900">{pol.actionKind}</div>
                    <div className="text-slate-500 mt-0.5">{pol.description}</div>
                  </div>
                  <button
                    type="button"
                    disabled={busyId !== null}
                    onClick={() => void handleTogglePolicy(pol)}
                    className={`px-3 py-1.5 rounded-lg font-semibold border whitespace-nowrap disabled:opacity-50 ${
                      pol.autonomousAllowed && !pol.requireOperatorApproval
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-800 hover:bg-emerald-100'
                        : 'bg-amber-50 border-amber-200 text-amber-800 hover:bg-amber-100'
                    }`}
                  >
                    {pol.autonomousAllowed && !pol.requireOperatorApproval ? 'Autonomous' : 'Approval Required'}
                  </button>
                </div>
              ))}
            </div>
          </CobaltModuleCard>
        </div>
      ) : null}
    </div>
  );
}
