import {
  Check,
  Clock,
  Play,
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { soscApi } from '../api';
import { OperationalIntelligencePanel } from '../components/OperationalIntelligencePanel';

type EacTabId =
  | 'command_centre'
  | 'operational_intelligence'
  | 'action_library'
  | 'device_operations'
  | 'automation'
  | 'permission_approval'
  | 'execution_history';

interface DraftStep {
  draftId: string;
  actionId: string;
  parameters: Record<string, string | number | boolean>;
}

interface EacViewProps {
  data: any;
  onRefresh: () => Promise<void>;
}

const TABS: Array<{ id: EacTabId; label: string }> = [
  { id: 'command_centre', label: 'Command Centre' },
  { id: 'operational_intelligence', label: 'Operational Intelligence' },
  { id: 'action_library', label: 'Action Library' },
  { id: 'device_operations', label: 'Device Operations' },
  { id: 'automation', label: 'Automation' },
  { id: 'permission_approval', label: 'Permission & Approval' },
  { id: 'execution_history', label: 'Execution History' },
];

const STAGE_LABELS: Record<string, string> = {
  receive_command: '1. Receive Command',
  sdim_identity_and_permissions: '2. SDIM Identity & Permissions',
  saie_condition_assessment: '3. SAIE Assessment',
  sosc_resource_coordination: '4. Resource Coordination',
  agent_subsystem_execution: '5. Agent Execution',
  verify_and_record: '6. Verify & Record',
};

function statusTone(status: string): string {
  switch (status) {
    case 'completed':
    case 'succeeded':
    case 'passed':
    case 'active':
      return 'text-emerald-700';
    case 'awaiting_approval':
    case 'partially_completed':
    case 'running':
      return 'text-amber-700';
    case 'denied':
    case 'failed':
    case 'rejected':
    case 'blocked':
    case 'revoked':
      return 'text-red-700';
    default:
      return 'text-slate-600';
  }
}

function privilegeTone(level: string): string {
  if (level === 'critical') return 'text-red-700 font-medium';
  if (level === 'elevated') return 'text-amber-700 font-medium';
  return 'text-slate-600';
}

function buildDefaultParams(actionDef: any): Record<string, string | number | boolean> {
  const params: Record<string, string | number | boolean> = {};
  for (const p of actionDef?.parameters ?? []) {
    if (p.defaultValue !== undefined) {
      params[p.name] = p.defaultValue;
    } else if (p.type === 'boolean') {
      params[p.name] = false;
    } else if (p.type === 'number') {
      params[p.name] = 0;
    } else {
      params[p.name] = '';
    }
  }
  return params;
}

export function EacView({ data, onRefresh }: EacViewProps) {
  const [activeTab, setActiveTab] = useState<EacTabId>('command_centre');
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Command Centre state
  const [commandTitle, setCommandTitle] = useState('');
  const [commandPriority, setCommandPriority] = useState(60);
  const [stopOnFailure, setStopOnFailure] = useState(true);
  const [selectedElevationId, setSelectedElevationId] = useState('');
  const [draftSteps, setDraftSteps] = useState<DraftStep[]>([
    {
      draftId: 'step_init_1',
      actionId: 'eac.sdim.challenge_self',
      parameters: {},
    },
  ]);
  const [latestExecution, setLatestExecution] = useState<any | null>(null);

  // Action Library filter state
  const [libraryQuery, setLibraryQuery] = useState('');
  const [libraryCategory, setLibraryCategory] = useState<string>('all');

  // Automation builder state
  const [autoName, setAutoName] = useState('');
  const [autoDesc, setAutoDesc] = useState('');
  const [autoTrigger, setAutoTrigger] = useState<'manual_sequence' | 'scheduled_interval' | 'conditional_trigger'>(
    'conditional_trigger'
  );
  const [autoIntervalSec, setAutoIntervalSec] = useState(300);
  const [autoMetric, setAutoMetric] = useState('saie_degradation_risk_gte');
  const [autoThreshold, setAutoThreshold] = useState(0.5);
  const [autoActionId, setAutoActionId] = useState('eac.saie.checkpoint_model');

  // Permission & Approval elevation form state
  const [elevLevel, setElevLevel] = useState<'elevated' | 'critical'>('elevated');
  const [elevTtl, setElevTtl] = useState(600);
  const [elevJustification, setElevJustification] = useState('');
  const [decisionReasons, setDecisionReasons] = useState<Record<string, string>>({});

  // Execution History filter state
  const [historyStatusFilter, setHistoryStatusFilter] = useState<string>('all');
  const [historySearch, setHistorySearch] = useState('');
  const [expandedExecId, setExpandedExecId] = useState<string | null>(null);

  const actionLibrary: any[] = data?.actionLibrary ?? [];
  const deviceTargets: any[] = data?.deviceTargets ?? [];
  const pendingApprovals: any[] = data?.pendingApprovals ?? [];
  const elevations: any[] = data?.elevations ?? [];
  const automations: any[] = data?.automations ?? [];
  const executions: any[] = data?.executions ?? [];
  const metrics = data?.metrics;

  const activeElevations = useMemo(
    () => elevations.filter((e) => e.status === 'active'),
    [elevations]
  );

  const actionMap = useMemo(() => {
    const m = new Map<string, any>();
    for (const a of actionLibrary) m.set(a.actionId, a);
    return m;
  }, [actionLibrary]);

  const filteredLibrary = useMemo(() => {
    const q = libraryQuery.trim().toLowerCase();
    return actionLibrary.filter((a) => {
      if (libraryCategory !== 'all' && a.category !== libraryCategory) return false;
      if (!q) return true;
      return (
        a.title.toLowerCase().includes(q) ||
        a.actionId.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q)
      );
    });
  }, [actionLibrary, libraryCategory, libraryQuery]);

  const filteredHistory = useMemo(() => {
    const q = historySearch.trim().toLowerCase();
    return executions.filter((ex) => {
      if (historyStatusFilter !== 'all' && ex.status !== historyStatusFilter) return false;
      if (!q) return true;
      return (
        ex.title.toLowerCase().includes(q) ||
        ex.executionId.toLowerCase().includes(q) ||
        ex.requestedBy.toLowerCase().includes(q)
      );
    });
  }, [executions, historyStatusFilter, historySearch]);

  if (!data) {
    return (
      <div className="py-12 text-sm text-slate-500">
        Loading Executable Actions Console state from SoSC backend...
      </div>
    );
  }

  function addActionToCommand(actionDef: any, switchToCentre = true) {
    setDraftSteps((prev) => [
      ...prev,
      {
        draftId: `step_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        actionId: actionDef.actionId,
        parameters: buildDefaultParams(actionDef),
      },
    ]);
    if (switchToCentre) {
      setActiveTab('command_centre');
    }
    setNotice({ kind: 'ok', text: `Added "${actionDef.title}" to Command Centre queue.` });
  }

  function updateStepAction(draftId: string, newActionId: string) {
    const def = actionMap.get(newActionId);
    setDraftSteps((prev) =>
      prev.map((s) =>
        s.draftId === draftId
          ? { ...s, actionId: newActionId, parameters: buildDefaultParams(def) }
          : s
      )
    );
  }

  function updateStepParam(draftId: string, name: string, value: string | number | boolean) {
    setDraftSteps((prev) =>
      prev.map((s) =>
        s.draftId === draftId ? { ...s, parameters: { ...s.parameters, [name]: value } } : s
      )
    );
  }

  function removeDraftStep(draftId: string) {
    setDraftSteps((prev) => prev.filter((s) => s.draftId !== draftId));
  }

  async function handleSubmitCommand() {
    if (draftSteps.length === 0) {
      setNotice({ kind: 'err', text: 'Add at least one action step before issuing a command.' });
      return;
    }
    setBusy('submit_command');
    setNotice(null);
    try {
      const result = await soscApi.submitEacCommand({
        title: commandTitle.trim() || undefined,
        steps: draftSteps.map((s) => ({
          actionId: s.actionId,
          parameters: s.parameters,
        })),
        priority: commandPriority,
        stopOnFailure,
        elevationGrantId: selectedElevationId || undefined,
        source: 'operator_console',
      });
      setLatestExecution(result);
      await onRefresh();
      if (result.status === 'awaiting_approval') {
        setNotice({
          kind: 'ok',
          text: `Command ${result.executionId} paused for authorisation in Permission & Approval.`,
        });
      } else {
        setNotice({
          kind: result.status === 'completed' ? 'ok' : 'err',
          text: `Command ${result.executionId} finished with status "${result.status}".`,
        });
      }
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
      await onRefresh();
    } finally {
      setBusy(null);
    }
  }

  async function handleDeviceQuickAction(target: any, act: any) {
    setBusy(`dev_${target.targetId}_${act.actionId}`);
    setNotice(null);
    try {
      const def = actionMap.get(act.actionId);
      const mergedParams = {
        ...buildDefaultParams(def),
        ...(act.parameters ?? {}),
      };
      const result = await soscApi.submitEacCommand({
        title: `${act.label} — ${target.displayName}`,
        steps: [
          {
            actionId: act.actionId,
            targetSystemId: target.targetKind === 'registered_system' ? target.targetId : undefined,
            targetNodeId: target.targetKind === 'federated_peer' ? target.targetId : undefined,
            parameters: mergedParams,
          },
        ],
        elevationGrantId: selectedElevationId || undefined,
        source: 'device_operations',
      });
      setLatestExecution(result);
      await onRefresh();
      setNotice({
        kind: result.status === 'completed' || result.status === 'awaiting_approval' ? 'ok' : 'err',
        text:
          result.status === 'awaiting_approval'
            ? `Device operation ${result.executionId} requires approval in Permission & Approval.`
            : `Device operation ${result.executionId} finished: ${result.status}.`,
      });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
      await onRefresh();
    } finally {
      setBusy(null);
    }
  }

  async function handleApprovalDecision(executionId: string, approve: boolean) {
    setBusy(`decision_${executionId}`);
    setNotice(null);
    try {
      const reason = decisionReasons[executionId]?.trim() || undefined;
      const result = approve
        ? await soscApi.approveEacExecution(executionId, reason)
        : await soscApi.rejectEacExecution(executionId, reason);
      setLatestExecution(result);
      await onRefresh();
      setNotice({
        kind: approve && result.status === 'completed' ? 'ok' : 'err',
        text: `Execution ${executionId} ${approve ? 'approved' : 'rejected'} -> ${result.status}.`,
      });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleGrantElevation() {
    if (!elevJustification.trim()) {
      setNotice({ kind: 'err', text: 'Provide an audit justification before granting privilege elevation.' });
      return;
    }
    setBusy('grant_elevation');
    setNotice(null);
    try {
      const grant = await soscApi.grantEacElevation({
        level: elevLevel,
        ttlSeconds: elevTtl,
        justification: elevJustification.trim(),
      });
      setElevJustification('');
      setSelectedElevationId(grant.elevationId);
      await onRefresh();
      setNotice({
        kind: 'ok',
        text: `Granted ${grant.level} privilege elevation (${grant.elevationId}) for ${elevTtl}s.`,
      });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleRevokeElevation(elevationId: string) {
    setBusy(`revoke_elev_${elevationId}`);
    setNotice(null);
    try {
      await soscApi.revokeEacElevation(elevationId, 'Revoked via Actions Console');
      if (selectedElevationId === elevationId) setSelectedElevationId('');
      await onRefresh();
      setNotice({ kind: 'ok', text: `Elevation grant ${elevationId} revoked immediately.` });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleCreateAutomation() {
    if (!autoName.trim()) {
      setNotice({ kind: 'err', text: 'Automation rule name is required.' });
      return;
    }
    setBusy('create_automation');
    setNotice(null);
    try {
      const def = actionMap.get(autoActionId);
      const created = await soscApi.createEacAutomation({
        name: autoName.trim(),
        description: autoDesc.trim() || undefined,
        triggerType: autoTrigger,
        intervalSeconds: autoTrigger === 'scheduled_interval' ? autoIntervalSec : undefined,
        condition:
          autoTrigger === 'conditional_trigger'
            ? { metric: autoMetric, threshold: autoThreshold }
            : undefined,
        steps: [{ actionId: autoActionId, parameters: buildDefaultParams(def) }],
        enabled: true,
      });
      setAutoName('');
      setAutoDesc('');
      await onRefresh();
      setNotice({ kind: 'ok', text: `Created automation rule "${created.name}" (${created.ruleId}).` });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleToggleAutomation(ruleId: string, enabled: boolean) {
    setBusy(`toggle_${ruleId}`);
    setNotice(null);
    try {
      await soscApi.toggleEacAutomation(ruleId, enabled);
      await onRefresh();
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleRunAutomation(ruleId: string, force: boolean) {
    setBusy(`run_${ruleId}`);
    setNotice(null);
    try {
      const res = await soscApi.runEacAutomation(ruleId, force);
      if (res.execution) setLatestExecution(res.execution);
      await onRefresh();
      setNotice({
        kind: 'ok',
        text: res.triggered
          ? `Automation executed (${res.execution?.executionId} -> ${res.execution?.status}).`
          : `Condition evaluated: not triggered (${res.conditionEvaluation?.detail ?? 'rule disabled'}).`,
      });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleDeleteAutomation(ruleId: string) {
    setBusy(`del_${ruleId}`);
    setNotice(null);
    try {
      await soscApi.deleteEacAutomation(ruleId);
      await onRefresh();
      setNotice({ kind: 'ok', text: `Deleted automation rule ${ruleId}.` });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleRecoverExecution(executionId: string, recoveryAction: string, targetId?: string) {
    setBusy(`rec_${executionId}_${recoveryAction}`);
    setNotice(null);
    try {
      if (recoveryAction === 'request_elevation') {
        setActiveTab('permission_approval');
        setNotice({ kind: 'ok', text: 'Review pending approval or issue privilege elevation below.' });
        return;
      }
      const outcome = await soscApi.recoverEacExecution(executionId, recoveryAction, targetId);
      await onRefresh();
      setNotice({
        kind: 'ok',
        text: `Recovery action "${outcome.recoveryAction}" executed for ${executionId}.`,
      });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-5">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Executable Actions Console
          </h1>
          <p className="mt-1 text-sm text-slate-600 max-w-3xl">
            Controlled operational command interface to the SoSC coordination brain. Every intention is validated by
            SDIM, assessed by SAIE, coordinated via UDCA resource arbitration, executed through real agents, and
            recorded with verifiable outcomes.
          </p>
        </div>
        <div className="text-xs text-slate-500 font-mono tabular-nums whitespace-nowrap">
          <span>EAC v{data.specVersion}</span>
          <span className="mx-2 text-slate-300">/</span>
          <span>SDIM fail-closed</span>
          <span className="mx-2 text-slate-300">/</span>
          <span>SAIE advisory</span>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="p-4 border border-slate-200 rounded-md bg-white">
          <div className="text-xs text-slate-500">Action Library</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.readyActions ?? 0}
            <span className="text-sm font-normal text-slate-400"> / {metrics?.totalActionsDiscovered ?? 0}</span>
          </div>
          <div className="mt-0.5 text-xs text-slate-500">Ready executable operations</div>
        </div>
        <div className="p-4 border border-slate-200 rounded-md bg-white">
          <div className="text-xs text-slate-500">Executions</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.completedExecutions ?? 0}
            <span className="text-sm font-normal text-slate-400"> / {metrics?.totalExecutions ?? 0}</span>
          </div>
          <div className="mt-0.5 text-xs text-slate-500">Verified completions</div>
        </div>
        <div className="p-4 border border-slate-200 rounded-md bg-white">
          <div className="text-xs text-slate-500">Pending Approvals</div>
          <div
            className={`mt-1 text-xl font-semibold font-mono tabular-nums ${
              (metrics?.awaitingApprovalCount ?? 0) > 0 ? 'text-amber-700' : 'text-slate-900'
            }`}
          >
            {metrics?.awaitingApprovalCount ?? 0}
          </div>
          <div className="mt-0.5 text-xs text-slate-500">Awaiting authorisation</div>
        </div>
        <div className="p-4 border border-slate-200 rounded-md bg-white">
          <div className="text-xs text-slate-500">Active Elevations</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.activeElevationsCount ?? 0}
          </div>
          <div className="mt-0.5 text-xs text-slate-500">Time-bounded grants</div>
        </div>
        <div className="p-4 border border-slate-200 rounded-md bg-white">
          <div className="text-xs text-slate-500">Automations</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900">
            {metrics?.enabledAutomationsCount ?? 0}
            <span className="text-sm font-normal text-slate-400"> / {metrics?.totalAutomationsCount ?? 0}</span>
          </div>
          <div className="mt-0.5 text-xs text-slate-500">Active rules & schedules</div>
        </div>
      </div>

      {/* Section Navigation (6 Operational Sections) */}
      <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md overflow-x-auto">
        {TABS.map((tab) => {
          const isActive = activeTab === tab.id;
          const pendingSuffix =
            tab.id === 'permission_approval' && pendingApprovals.length > 0
              ? ` (${pendingApprovals.length})`
              : '';
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                isActive
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
              {pendingSuffix}
            </button>
          );
        })}
      </div>

      {notice ? (
        <div
          className={`px-4 py-2.5 rounded-md border text-sm flex items-center justify-between gap-4 ${
            notice.kind === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          <span>{notice.text}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-xs opacity-70 hover:opacity-100"
            aria-label="Dismiss notice"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      ) : null}

      {/* =================================================================== */}
      {/* SECTION 1: COMMAND CENTRE                                           */}
      {/* =================================================================== */}
      {activeTab === 'command_centre' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-7 border border-slate-200 rounded-md bg-white p-5 space-y-5">
            <div className="flex items-center justify-between gap-4 border-b border-slate-100 pb-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Issue Authorised Command</h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Compose a single operation or an ordered multi-step sequence for SoSC to coordinate.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  const first = actionLibrary[0];
                  if (first) addActionToCommand(first, false);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>Add Step</span>
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Command title (optional)
                </label>
                <input
                  type="text"
                  value={commandTitle}
                  onChange={(e) => setCommandTitle(e.target.value)}
                  placeholder="e.g. Verify host identity and checkpoint SAIE"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:border-blue-600"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Active privilege elevation (optional)
                </label>
                <select
                  value={selectedElevationId}
                  onChange={(e) => setSelectedElevationId(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white focus:outline-none focus:border-blue-600"
                >
                  <option value="">None (use standard approval gate)</option>
                  {activeElevations.map((g) => (
                    <option key={g.elevationId} value={g.elevationId}>
                      {g.elevationId} · {g.level} (expires {new Date(g.expiresAt).toLocaleTimeString()})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Arbitration priority (1–100)
                </label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={commandPriority}
                  onChange={(e) => setCommandPriority(Number(e.target.value) || 50)}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                />
              </div>
              <div className="flex items-end pb-2">
                <label className="inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={stopOnFailure}
                    onChange={(e) => setStopOnFailure(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Stop remaining steps if a step fails</span>
                </label>
              </div>
            </div>

            {/* Ordered Steps */}
            <div className="space-y-3">
              <div className="text-xs font-medium text-slate-700">
                Execution sequence ({draftSteps.length} {draftSteps.length === 1 ? 'step' : 'steps'})
              </div>
              {draftSteps.length === 0 ? (
                <div className="p-4 border border-dashed border-slate-300 rounded-md text-xs text-slate-500">
                  No steps queued. Click "Add Step" or choose an operation from the Action Library.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 border border-slate-200 rounded-md">
                  {draftSteps.map((step, idx) => {
                    const def = actionMap.get(step.actionId);
                    return (
                      <div key={step.draftId} className="p-3.5 space-y-3">
                        <div className="flex items-center justify-between gap-3">
                          <div className="flex items-center gap-2 flex-1 min-w-0">
                            <span className="text-xs font-mono tabular-nums text-slate-400 shrink-0">
                              0{idx + 1}.
                            </span>
                            <select
                              value={step.actionId}
                              onChange={(e) => updateStepAction(step.draftId, e.target.value)}
                              className="flex-1 min-w-0 px-2.5 py-1.5 text-sm border border-slate-300 rounded-md bg-white"
                            >
                              {actionLibrary.map((a) => (
                                <option key={a.actionId} value={a.actionId}>
                                  {a.title} [{a.privilegeLevel}] {!a.ready ? '(prerequisite missing)' : ''}
                                </option>
                              ))}
                            </select>
                          </div>
                          <button
                            type="button"
                            onClick={() => removeDraftStep(step.draftId)}
                            className="p-1.5 text-slate-400 hover:text-red-700"
                            aria-label="Remove step"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </div>

                        {def ? (
                          <div className="text-xs text-slate-500 flex flex-wrap items-center gap-2">
                            <span className="font-mono">{def.actionId}</span>
                            <span>·</span>
                            <span className={privilegeTone(def.privilegeLevel)}>
                              {def.privilegeLevel} privilege
                            </span>
                            {def.requiresApprovalByDefault ? (
                              <>
                                <span>·</span>
                                <span>Approval gated</span>
                              </>
                            ) : null}
                            {!def.ready && def.prerequisite ? (
                              <>
                                <span>·</span>
                                <span className="text-amber-700">{def.prerequisite}</span>
                              </>
                            ) : null}
                          </div>
                        ) : null}

                        {def?.parameters?.length > 0 ? (
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                            {def.parameters.map((param: any) => (
                              <div key={param.name}>
                                <label className="block text-xs text-slate-600 mb-1">
                                  {param.label}
                                  {param.required ? ' *' : ''}
                                </label>
                                {param.type === 'select' ? (
                                  <select
                                    value={String(step.parameters[param.name] ?? param.defaultValue ?? '')}
                                    onChange={(e) => updateStepParam(step.draftId, param.name, e.target.value)}
                                    className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded bg-white"
                                  >
                                    {(param.options ?? []).map((opt: string) => (
                                      <option key={opt} value={opt}>
                                        {opt}
                                      </option>
                                    ))}
                                  </select>
                                ) : param.type === 'boolean' ? (
                                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 py-1.5">
                                    <input
                                      type="checkbox"
                                      checked={Boolean(step.parameters[param.name])}
                                      onChange={(e) => updateStepParam(step.draftId, param.name, e.target.checked)}
                                    />
                                    <span>Enabled</span>
                                  </label>
                                ) : (
                                  <input
                                    type={param.type === 'number' ? 'number' : 'text'}
                                    value={String(step.parameters[param.name] ?? '')}
                                    onChange={(e) =>
                                      updateStepParam(
                                        step.draftId,
                                        param.name,
                                        param.type === 'number' ? Number(e.target.value) : e.target.value
                                      )
                                    }
                                    className="w-full px-2.5 py-1.5 text-xs font-mono border border-slate-300 rounded"
                                  />
                                )}
                              </div>
                            ))}
                          </div>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-slate-100">
              <div className="text-xs text-slate-500">
                Elevated or critical commands automatically pause for explicit authorisation unless an active
                elevation grant is selected.
              </div>
              <button
                type="button"
                disabled={busy === 'submit_command' || draftSteps.length === 0}
                onClick={() => void handleSubmitCommand()}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Play className="h-3.5 w-3.5" />
                <span>{busy === 'submit_command' ? 'Dispatching...' : 'Execute Command'}</span>
              </button>
            </div>
          </div>

          {/* Right Column: Live 6-Stage Execution Lifecycle Monitor */}
          <div className="lg:col-span-5 border border-slate-200 rounded-md bg-white p-5 space-y-4">
            <div className="border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">Execution Lifecycle Monitor</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Live stage-by-stage verification from receipt through SDIM, SAIE, UDCA arbitration, and audit.
              </p>
            </div>

            {latestExecution || executions[0] ? (
              (() => {
                const ex = latestExecution ?? executions[0];
                return (
                  <div className="space-y-4">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-slate-900 truncate">{ex.title}</div>
                        <div className="text-xs font-mono text-slate-500 mt-0.5">
                          {ex.executionId} · {ex.requestedBy} · {ex.totalDurationMs}ms
                        </div>
                      </div>
                      <span className={`text-xs font-mono font-medium whitespace-nowrap ${statusTone(ex.status)}`}>
                        {ex.status}
                      </span>
                    </div>

                    <ol className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                      {(ex.lifecycleTrace ?? []).map((stage: any, idx: number) => (
                        <li key={`${stage.stage}_${idx}`} className="p-3 text-xs space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-slate-800">
                              {STAGE_LABELS[stage.stage] ?? stage.stage}
                            </span>
                            <span className={`font-mono ${statusTone(stage.status)}`}>
                              {stage.status} · {stage.durationMs}ms
                            </span>
                          </div>
                          <p className="text-slate-600 leading-relaxed">{stage.summary}</p>
                        </li>
                      ))}
                    </ol>

                    {ex.saieAdvisory?.warnings?.length > 0 ? (
                      <div className="p-3 rounded-md border border-amber-200 bg-amber-50/60 text-xs text-amber-900 space-y-1">
                        <div className="font-medium">SAIE advisory notices (non-override)</div>
                        {ex.saieAdvisory.warnings.map((w: string, i: number) => (
                          <div key={i}>· {w}</div>
                        ))}
                      </div>
                    ) : null}

                    {ex.status === 'awaiting_approval' ? (
                      <div className="flex items-center gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => void handleApprovalDecision(ex.executionId, true)}
                          disabled={busy === `decision_${ex.executionId}`}
                          className="px-3 py-1.5 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded-md whitespace-nowrap"
                        >
                          Approve & Execute
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleApprovalDecision(ex.executionId, false)}
                          disabled={busy === `decision_${ex.executionId}`}
                          className="px-3 py-1.5 text-xs font-medium text-red-700 border border-red-300 bg-white hover:bg-red-50 rounded-md whitespace-nowrap"
                        >
                          Reject
                        </button>
                      </div>
                    ) : null}
                  </div>
                );
              })()
            ) : (
              <div className="py-8 text-xs text-slate-500">
                No executions recorded yet. Issue a command on the left to inspect all six lifecycle stages in real
                time.
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* =================================================================== */}
      {/* SECTION 2: ACTION LIBRARY                                           */}
      {/* =================================================================== */}
      {activeTab === 'action_library' ? (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="h-4 w-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={libraryQuery}
                onChange={(e) => setLibraryQuery(e.target.value)}
                placeholder="Search discovered actions by name, ID, or capability..."
                className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <select
              value={libraryCategory}
              onChange={(e) => setLibraryCategory(e.target.value)}
              className="px-3 py-2 text-sm border border-slate-300 rounded-md bg-white"
            >
              <option value="all">All categories ({actionLibrary.length})</option>
              <option value="device_operations">Device operations</option>
              <option value="connector_operations">Connector operations</option>
              <option value="federation_operations">Federation operations</option>
              <option value="security_identity">Security & identity</option>
              <option value="resource_arbitration">Resource arbitration</option>
              <option value="orchestration_intelligence">Orchestration & SAIE</option>
            </select>
          </div>

          <div className="border border-slate-200 rounded-md bg-white overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-xs text-slate-500 bg-slate-50/70">
                  <th className="py-2.5 px-4 font-medium">Action</th>
                  <th className="py-2.5 px-4 font-medium">Source & Category</th>
                  <th className="py-2.5 px-4 font-medium">Privilege</th>
                  <th className="py-2.5 px-4 font-medium">Readiness</th>
                  <th className="py-2.5 px-4 font-medium text-right">Dispatch</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {filteredLibrary.map((act) => (
                  <tr key={act.actionId} className="hover:bg-slate-50/60">
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-900">{act.title}</div>
                      <div className="text-xs font-mono text-slate-500">{act.actionId}</div>
                      <div className="text-xs text-slate-600 mt-0.5">{act.description}</div>
                    </td>
                    <td className="py-3 px-4 text-xs text-slate-600 whitespace-nowrap">
                      <div>{act.category.replace(/_/g, ' ')}</div>
                      <div className="text-slate-400 font-mono">{act.source}</div>
                    </td>
                    <td className="py-3 px-4 text-xs whitespace-nowrap">
                      <div className={privilegeTone(act.privilegeLevel)}>{act.privilegeLevel}</div>
                      <div className="text-slate-500">
                        {act.requiresApprovalByDefault ? 'Approval required' : 'Direct authorised'}
                      </div>
                    </td>
                    <td className="py-3 px-4 text-xs">
                      <div className={act.ready ? 'text-emerald-700 font-medium' : 'text-amber-700 font-medium'}>
                        {act.ready ? 'Ready' : 'Prerequisite needed'}
                      </div>
                      {act.prerequisite ? <div className="text-slate-500 mt-0.5">{act.prerequisite}</div> : null}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => addActionToCommand(act, true)}
                        className="px-3 py-1.5 text-xs font-medium text-blue-700 border border-blue-200 bg-blue-50/50 hover:bg-blue-50 rounded-md whitespace-nowrap"
                      >
                        Queue in Command Centre
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {/* =================================================================== */}
      {/* SECTION 3: DEVICE OPERATIONS                                        */}
      {/* =================================================================== */}
      {activeTab === 'device_operations' ? (
        <div className="space-y-4">
          <div className="text-sm text-slate-600">
            Authorised operational targets discovered across the local SoSC host, registered USIC systems, and
            enrolled UDCA federated peers. Revoked devices are denied fail-closed.
          </div>
          <div className="divide-y divide-slate-200 border border-slate-200 rounded-md bg-white">
            {deviceTargets.map((target) => (
              <div key={target.targetId} className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-slate-900">{target.displayName}</span>
                    <span className="text-xs text-slate-400">·</span>
                    <span className="text-xs font-mono text-slate-500">{target.targetKind}</span>
                    <span className="text-xs text-slate-400">·</span>
                    <span className={`text-xs font-mono font-medium ${statusTone(target.status)}`}>
                      {target.status}
                    </span>
                  </div>
                  <div className="text-xs font-mono text-slate-500 truncate">{target.subtitle}</div>
                  <div className="text-xs text-slate-600 flex flex-wrap items-center gap-2">
                    {target.assuranceTier ? (
                      <>
                        <span>Assurance: {target.assuranceTier}</span>
                        <span>·</span>
                      </>
                    ) : null}
                    {target.challengeLivenessVerified !== undefined ? (
                      <>
                        <span>
                          Challenge liveness: {target.challengeLivenessVerified ? 'verified' : 'unverified'}
                        </span>
                        <span>·</span>
                      </>
                    ) : null}
                    <span>Capabilities: {target.capabilities?.length ?? 0}</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  {target.revoked ? (
                    <span className="text-xs font-medium text-red-700 inline-flex items-center gap-1.5">
                      <ShieldAlert className="h-4 w-4" />
                      Revoked — operations blocked fail-closed
                    </span>
                  ) : target.availableActions?.length > 0 ? (
                    target.availableActions.map((act: any) => (
                      <button
                        key={`${target.targetId}_${act.actionId}_${act.label}`}
                        type="button"
                        disabled={busy === `dev_${target.targetId}_${act.actionId}`}
                        onClick={() => void handleDeviceQuickAction(target, act)}
                        className={`px-3 py-1.5 text-xs font-medium rounded-md border whitespace-nowrap ${
                          act.privilegeLevel === 'critical'
                            ? 'text-red-700 border-red-200 bg-white hover:bg-red-50'
                            : act.privilegeLevel === 'elevated'
                              ? 'text-amber-800 border-amber-200 bg-white hover:bg-amber-50'
                              : 'text-slate-700 border-slate-300 bg-white hover:bg-slate-50'
                        }`}
                      >
                        {act.label}
                      </button>
                    ))
                  ) : (
                    <span className="text-xs text-slate-400">No direct actions</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      {/* =================================================================== */}
      {/* SECTION 4: AUTOMATION                                               */}
      {/* =================================================================== */}
      {activeTab === 'automation' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 border border-slate-200 rounded-md bg-white p-5 space-y-4">
            <div className="border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">Create Automation Rule</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Define conditional, scheduled, or reusable manual sequences. Every trigger still enforces SDIM and
                approval boundaries.
              </p>
            </div>

            <div className="space-y-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Rule name</label>
                <input
                  type="text"
                  value={autoName}
                  onChange={(e) => setAutoName(e.target.value)}
                  placeholder="e.g. Checkpoint SAIE on high degradation risk"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Description</label>
                <input
                  type="text"
                  value={autoDesc}
                  onChange={(e) => setAutoDesc(e.target.value)}
                  placeholder="Operational purpose of this automation rule"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Trigger type</label>
                <select
                  value={autoTrigger}
                  onChange={(e) => setAutoTrigger(e.target.value as any)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white"
                >
                  <option value="conditional_trigger">Conditional trigger (live SoSC state)</option>
                  <option value="scheduled_interval">Scheduled recurring interval</option>
                  <option value="manual_sequence">Manual reusable sequence</option>
                </select>
              </div>

              {autoTrigger === 'scheduled_interval' ? (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Interval (seconds, min 15)
                  </label>
                  <input
                    type="number"
                    min={15}
                    max={86400}
                    value={autoIntervalSec}
                    onChange={(e) => setAutoIntervalSec(Number(e.target.value) || 300)}
                    className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                  />
                </div>
              ) : null}

              {autoTrigger === 'conditional_trigger' ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">Condition metric</label>
                    <select
                      value={autoMetric}
                      onChange={(e) => setAutoMetric(e.target.value)}
                      className="w-full px-2.5 py-2 text-xs border border-slate-300 rounded-md bg-white"
                    >
                      <option value="saie_degradation_risk_gte">SAIE degradation risk &gt;=</option>
                      <option value="saie_shortage_risk_gte">SAIE shortage risk &gt;=</option>
                      <option value="contended_resources_gte">Contended resources &gt;=</option>
                      <option value="offline_connectors_gte">Offline systems &gt;=</option>
                      <option value="unverified_capabilities_gte">Unverified capabilities &gt;=</option>
                      <option value="hybrid_local_fallback">Hybrid local fallback active</option>
                    </select>
                  </div>
                  {autoMetric !== 'hybrid_local_fallback' ? (
                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1">Threshold</label>
                      <input
                        type="number"
                        step="0.05"
                        value={autoThreshold}
                        onChange={(e) => setAutoThreshold(Number(e.target.value))}
                        className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                      />
                    </div>
                  ) : null}
                </div>
              ) : null}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Action to execute</label>
                <select
                  value={autoActionId}
                  onChange={(e) => setAutoActionId(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white"
                >
                  {actionLibrary.map((a) => (
                    <option key={a.actionId} value={a.actionId}>
                      {a.title} [{a.privilegeLevel}]
                    </option>
                  ))}
                </select>
              </div>

              <button
                type="button"
                disabled={busy === 'create_automation'}
                onClick={() => void handleCreateAutomation()}
                className="w-full px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                {busy === 'create_automation' ? 'Saving...' : 'Save Automation Rule'}
              </button>
            </div>
          </div>

          <div className="lg:col-span-7 border border-slate-200 rounded-md bg-white">
            <div className="p-4 border-b border-slate-200 flex items-center justify-between">
              <h2 className="text-base font-semibold text-slate-900">
                Configured Automations ({automations.length})
              </h2>
            </div>
            {automations.length === 0 ? (
              <div className="p-8 text-sm text-slate-500">
                No automation rules configured yet. Create a conditional, scheduled, or manual sequence on the left.
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {automations.map((rule) => (
                  <div key={rule.ruleId} className="p-4 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div>
                        <div className="text-sm font-semibold text-slate-900">{rule.name}</div>
                        <div className="text-xs text-slate-500 mt-0.5">
                          <span className="font-mono">{rule.triggerType}</span>
                          {rule.intervalSeconds ? ` · every ${rule.intervalSeconds}s` : ''}
                          {rule.condition
                            ? ` · ${rule.condition.metric}${rule.condition.threshold !== undefined ? ` (${rule.condition.threshold})` : ''}`
                            : ''}
                          <span> · Runs: {rule.runCount}</span>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleToggleAutomation(rule.ruleId, !rule.enabled)}
                          className="px-2.5 py-1 text-xs border border-slate-300 rounded hover:bg-slate-50 whitespace-nowrap"
                        >
                          {rule.enabled ? 'Disable' : 'Enable'}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleRunAutomation(rule.ruleId, false)}
                          className="px-2.5 py-1 text-xs font-medium text-blue-700 border border-blue-200 bg-blue-50/50 hover:bg-blue-50 rounded whitespace-nowrap"
                        >
                          Evaluate & Run
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteAutomation(rule.ruleId)}
                          className="p-1.5 text-slate-400 hover:text-red-700"
                          aria-label="Delete rule"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                    <div className="text-xs text-slate-600">{rule.description}</div>
                    {rule.lastConditionResult ? (
                      <div className="text-xs font-mono text-slate-500">
                        Last check: {rule.lastConditionResult.matched ? 'MATCHED' : 'not matched'} ·{' '}
                        {rule.lastConditionResult.detail}
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* =================================================================== */}
      {/* SECTION 5: PERMISSION & APPROVAL                                    */}
      {/* =================================================================== */}
      {activeTab === 'permission_approval' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Pending Approvals */}
          <div className="lg:col-span-7 border border-slate-200 rounded-md bg-white">
            <div className="p-4 border-b border-slate-200">
              <h2 className="text-base font-semibold text-slate-900">
                Pending Execution Approvals ({pendingApprovals.length})
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Elevated and critical commands held fail-closed until explicitly authorised or rejected.
              </p>
            </div>
            {pendingApprovals.length === 0 ? (
              <div className="p-8 text-sm text-slate-500">
                No commands are currently awaiting approval.
              </div>
            ) : (
              <div className="divide-y divide-slate-200">
                {pendingApprovals.map((ex) => (
                  <div key={ex.executionId} className="p-4 space-y-3">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="text-sm font-semibold text-slate-900">{ex.title}</div>
                        <div className="text-xs font-mono text-slate-500 mt-0.5">
                          {ex.executionId} · requested by {ex.requestedBy} ·{' '}
                          <span className={privilegeTone(ex.highestPrivilegeLevel)}>
                            {ex.highestPrivilegeLevel}
                          </span>
                        </div>
                      </div>
                      <span className="text-xs font-mono text-amber-700 whitespace-nowrap">awaiting_approval</span>
                    </div>

                    <div className="text-xs text-slate-600">{ex.intentSummary}</div>
                    {ex.saieAdvisory ? (
                      <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2.5">
                        <span className="font-medium text-slate-800">SAIE Advisory: </span>
                        {ex.saieAdvisory.explanation}
                      </div>
                    ) : null}

                    <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
                      <input
                        type="text"
                        value={decisionReasons[ex.executionId] ?? ''}
                        onChange={(e) =>
                          setDecisionReasons((prev) => ({ ...prev, [ex.executionId]: e.target.value }))
                        }
                        placeholder="Authorisation or rejection audit note..."
                        className="flex-1 px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                      />
                      <button
                        type="button"
                        disabled={busy === `decision_${ex.executionId}`}
                        onClick={() => void handleApprovalDecision(ex.executionId, true)}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded-md whitespace-nowrap"
                      >
                        <Check className="h-3.5 w-3.5" />
                        <span>Approve & Run</span>
                      </button>
                      <button
                        type="button"
                        disabled={busy === `decision_${ex.executionId}`}
                        onClick={() => void handleApprovalDecision(ex.executionId, false)}
                        className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-700 border border-red-300 bg-white hover:bg-red-50 rounded-md whitespace-nowrap"
                      >
                        <X className="h-3.5 w-3.5" />
                        <span>Reject</span>
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Privilege Elevation Grants */}
          <div className="lg:col-span-5 border border-slate-200 rounded-md bg-white p-5 space-y-5">
            <div className="border-b border-slate-100 pb-3">
              <h2 className="text-base font-semibold text-slate-900">Privilege Elevation</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Issue short-lived, revocable elevation grants for authorised maintenance windows.
              </p>
            </div>

            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Privilege tier</label>
                  <select
                    value={elevLevel}
                    onChange={(e) => setElevLevel(e.target.value as 'elevated' | 'critical')}
                    className="w-full px-2.5 py-2 text-sm border border-slate-300 rounded-md bg-white"
                  >
                    <option value="elevated">Elevated</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">TTL (seconds)</label>
                  <input
                    type="number"
                    min={30}
                    max={3600}
                    value={elevTtl}
                    onChange={(e) => setElevTtl(Number(e.target.value) || 600)}
                    className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Audit justification</label>
                <input
                  type="text"
                  value={elevJustification}
                  onChange={(e) => setElevJustification(e.target.value)}
                  placeholder="e.g. Scheduled key rotation and connector recovery window"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </div>
              <button
                type="button"
                disabled={busy === 'grant_elevation'}
                onClick={() => void handleGrantElevation()}
                className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                <span>Grant Time-Bounded Elevation</span>
              </button>
            </div>

            <div className="pt-3 border-t border-slate-100 space-y-2">
              <div className="text-xs font-medium text-slate-700">Elevation Grants ({elevations.length})</div>
              {elevations.length === 0 ? (
                <div className="text-xs text-slate-500">No privilege elevations issued yet.</div>
              ) : (
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                  {elevations.slice(0, 8).map((g) => (
                    <div key={g.elevationId} className="p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-medium text-slate-800">{g.elevationId}</span>
                        <span className={`font-mono ${statusTone(g.status)}`}>{g.status}</span>
                      </div>
                      <div className="text-slate-600">
                        {g.operatorId} · {g.level} · expires {new Date(g.expiresAt).toLocaleTimeString()}
                      </div>
                      <div className="text-slate-500">{g.justification}</div>
                      {g.status === 'active' ? (
                        <button
                          type="button"
                          onClick={() => void handleRevokeElevation(g.elevationId)}
                          className="mt-1 text-xs text-red-700 hover:underline"
                        >
                          Revoke immediately
                        </button>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}

      {/* =================================================================== */}
      {/* SECTION 6: EXECUTION HISTORY                                        */}
      {/* =================================================================== */}
      {activeTab === 'execution_history' ? (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="h-4 w-4 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={historySearch}
                onChange={(e) => setHistorySearch(e.target.value)}
                placeholder="Filter history by execution ID, title, or operator..."
                className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <select
              value={historyStatusFilter}
              onChange={(e) => setHistoryStatusFilter(e.target.value)}
              className="px-3 py-2 text-sm border border-slate-300 rounded-md bg-white"
            >
              <option value="all">All statuses ({executions.length})</option>
              <option value="completed">Completed</option>
              <option value="awaiting_approval">Awaiting approval</option>
              <option value="failed">Failed</option>
              <option value="denied">Denied</option>
              <option value="rejected">Rejected</option>
            </select>
          </div>

          {filteredHistory.length === 0 ? (
            <div className="p-8 border border-slate-200 rounded-md bg-white text-sm text-slate-500">
              No execution records match the current filter.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 border border-slate-200 rounded-md bg-white">
              {filteredHistory.map((ex) => {
                const expanded = expandedExecId === ex.executionId;
                return (
                  <div key={ex.executionId} className="p-4 space-y-3">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => setExpandedExecId(expanded ? null : ex.executionId)}
                        className="text-left min-w-0 flex-1"
                      >
                        <div className="text-sm font-semibold text-slate-900">{ex.title}</div>
                        <div className="text-xs font-mono text-slate-500 mt-0.5 flex flex-wrap items-center gap-2">
                          <span>{ex.executionId}</span>
                          <span>·</span>
                          <span>{ex.requestedBy}</span>
                          <span>·</span>
                          <span>{ex.source}</span>
                          <span>·</span>
                          <span className="inline-flex items-center gap-1">
                            <Clock className="h-3 w-3" />
                            {new Date(ex.createdAt).toLocaleString()}
                          </span>
                          <span>·</span>
                          <span>{ex.totalDurationMs}ms</span>
                        </div>
                      </button>
                      <div className="flex items-center gap-3 shrink-0">
                        <span className={`text-xs font-mono font-medium ${statusTone(ex.status)}`}>
                          {ex.status}
                        </span>
                        <button
                          type="button"
                          onClick={() => setExpandedExecId(expanded ? null : ex.executionId)}
                          className="text-xs text-blue-700 hover:underline whitespace-nowrap"
                        >
                          {expanded ? 'Hide details' : 'Inspect audit & steps'}
                        </button>
                      </div>
                    </div>

                    {expanded ? (
                      <div className="pt-3 border-t border-slate-100 space-y-4">
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                          <div className="space-y-1">
                            <div className="font-medium text-slate-800">SDIM Identity & Permission Check</div>
                            <div className="text-slate-600">{ex.sdimCheck?.reason}</div>
                            <div className="font-mono text-slate-500">
                              Node: {ex.sdimCheck?.localNodeId} · Tier: {ex.sdimCheck?.localAssuranceTier}
                            </div>
                          </div>
                          <div className="space-y-1">
                            <div className="font-medium text-slate-800">SAIE Advisory & Feedback</div>
                            <div className="text-slate-600">
                              {ex.saieAdvisory?.explanation ?? 'Command terminated prior to SAIE stage.'}
                            </div>
                            <div className="font-mono text-slate-500">
                              Feedback recorded in SAIE: {ex.feedbackRecordedInSaie ? 'yes' : 'no'} · Audit logged:{' '}
                              {ex.auditRecorded ? 'yes' : 'no'}
                            </div>
                          </div>
                        </div>

                        {ex.stepResults?.length > 0 ? (
                          <div className="space-y-2">
                            <div className="text-xs font-medium text-slate-800">Step Verification Results</div>
                            <div className="divide-y divide-slate-100 border border-slate-200 rounded">
                              {ex.stepResults.map((st: any) => (
                                <div key={`${ex.executionId}_${st.stepIndex}`} className="p-2.5 text-xs space-y-1">
                                  <div className="flex items-center justify-between gap-2">
                                    <span className="font-medium text-slate-900">
                                      {st.stepIndex + 1}. {st.actionTitle}{' '}
                                      <span className="font-mono text-slate-400">({st.actionId})</span>
                                    </span>
                                    <span className={`font-mono ${statusTone(st.status)}`}>
                                      {st.status} · {st.durationMs}ms
                                    </span>
                                  </div>
                                  <div className="text-slate-600">{st.verificationNote}</div>
                                  {st.outputDigestSha256 ? (
                                    <div className="font-mono text-[11px] text-slate-400 truncate">
                                      SHA-256: {st.outputDigestSha256}
                                    </div>
                                  ) : null}
                                </div>
                              ))}
                            </div>
                          </div>
                        ) : null}

                        {ex.recoveryOptions?.length > 0 ? (
                          <div className="space-y-2">
                            <div className="text-xs font-medium text-slate-800">Recovery Options</div>
                            <div className="flex flex-wrap items-center gap-2">
                              {ex.recoveryOptions.map((opt: any, i: number) => (
                                <button
                                  key={`${ex.executionId}_rec_${i}`}
                                  type="button"
                                  disabled={busy === `rec_${ex.executionId}_${opt.recoveryAction}`}
                                  onClick={() =>
                                    void handleRecoverExecution(
                                      ex.executionId,
                                      opt.recoveryAction,
                                      opt.targetId
                                    )
                                  }
                                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50"
                                >
                                  <RotateCcw className="h-3.5 w-3.5" />
                                  <span>{opt.label}</span>
                                </button>
                              ))}
                            </div>
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : null}

      {activeTab === 'operational_intelligence' ? <OperationalIntelligencePanel /> : null}
    </div>
  );
}
