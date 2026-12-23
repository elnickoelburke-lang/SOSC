import { CheckCircle2, Clock, Cpu, ShieldAlert, Terminal, Zap } from 'lucide-react';
import { useEffect, useState } from 'react';
import { KpiStripCard, PageBanner, SubTabBar } from '../components/PanelPrimitives';
import { EacView } from './EacView';
import { OrchestrationView } from './OrchestrationView';

export type OperationsHubTab = 'orchestration' | 'actions';

interface OperationsHubViewProps {
  orchestrationData: any;
  eacData: any;
  systems: any[];
  initialTab?: OperationsHubTab;
  onRefresh: () => Promise<void>;
}

export function OperationsHubView({
  orchestrationData,
  eacData,
  systems,
  initialTab = 'orchestration',
  onRefresh,
}: OperationsHubViewProps) {
  const [tab, setTab] = useState<OperationsHubTab>(initialTab);

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  const plans: any[] = orchestrationData?.plans ?? [];
  const commands: any[] = eacData?.commands ?? [];

  const verifiedPlans = plans.filter((p) => p.status === 'verified').length;
  const awaitingApproval = plans.filter((p) => p.status === 'awaiting_approval').length;
  const failedPlans = plans.filter((p) => p.status === 'failed' || p.status === 'rejected').length;

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={Zap}
        title="Operations Center"
        subtitle="Plan, authorize, and execute verified multi-system workflows and direct operator actions with full backend security enforcement."
        actions={
          <div className="flex items-center gap-2">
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
          subtext="Operator gate required"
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
          label="Rejected / Failed"
          value={failedPlans}
          subtext="Security or execution halt"
          tone={failedPlans > 0 ? 'red' : 'slate'}
          icon={ShieldAlert}
        />
      </div>

      <SubTabBar<OperationsHubTab>
        active={tab}
        onChange={setTab}
        tabs={[
          { id: 'orchestration', label: 'Orchestration Plans', count: plans.length, icon: Cpu },
          { id: 'actions', label: 'Actions Console (EAC)', count: commands.length, icon: Terminal },
        ]}
      />

      {tab === 'orchestration' ? (
        <OrchestrationView data={orchestrationData} systems={systems} onRefresh={onRefresh} />
      ) : null}

      {tab === 'actions' ? <EacView data={eacData} onRefresh={onRefresh} /> : null}
    </div>
  );
}
