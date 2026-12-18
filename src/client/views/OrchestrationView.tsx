import { useState } from 'react';
import { soscApi } from '../api';
import { OriginLabel, SectionHeader, StatusText } from '../components/StatusLabel';

interface OrchestrationViewProps {
  data: any;
  systems: any[];
  onRefresh: () => Promise<void>;
}

export function OrchestrationView({ data, systems, onRefresh }: OrchestrationViewProps) {
  const [fileName, setFileName] = useState('runtime-export.json');
  const [fileContent, setFileContent] = useState(
    '{\n  "source": "operator",\n  "note": "Real workspace file staged on disk for verified transfer"\n}\n'
  );
  const [title, setTitle] = useState('Collect live host OS telemetry');
  const [description, setDescription] = useState(
    'Query real host runtime telemetry metrics via the registered HostRuntimeConnector.'
  );
  const [paramFileName, setParamFileName] = useState('runtime-export.json');
  const [paramPath, setParamPath] = useState('/get');
  const [paramText, setParamText] = useState('Systems-of-Systems Coordination UIF v1.0');
  const [planner, setPlanner] = useState<'deterministic' | 'gemini'>('deterministic');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ tone: 'positive' | 'negative'; text: string } | null>(null);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading orchestration engine state...</div>;
  }

  const { plans, aiProviders } = data;
  const geminiProvider = aiProviders.find((p: any) => p.providerType === 'ai_assisted');
  const hasHostRuntime = systems.some((s) => s.systemId === 'sys.host.linux-runtime');

  async function handleWriteFile(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const res = await soscApi.writeWorkspaceFile(fileName.trim(), fileContent);
      setParamFileName(res.fileName);
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: `Wrote ${res.sizeBytes} byte(s) to disk (${res.fileName}) · SHA-256 ${res.sha256.slice(0, 16)}...`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleCreatePlan(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const plan = await soscApi.createPlan({
        title,
        description,
        preferredPlanner: planner,
        parameters: {
          fileName: paramFileName.trim() || undefined,
          path: paramPath.trim() || '/',
          text: paramText || undefined,
        },
      });
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: `Execution plan ${plan.planId} validated (${plan.steps.length} step(s), status=${plan.status}).`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handlePlanAction(planId: string, action: 'approve' | 'reject' | 'execute') {
    setBusy(true);
    setNotice(null);
    try {
      const updated =
        action === 'approve'
          ? await soscApi.approvePlan(planId)
          : action === 'reject'
          ? await soscApi.rejectPlan(planId)
          : await soscApi.executePlan(planId);
      await onRefresh();
      setNotice({
        tone: updated.status === 'failed' || updated.status === 'rejected' ? 'negative' : 'positive',
        text: `Plan ${planId} is now "${updated.status}".`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  function applyObjectivePreset(kind: 'telemetry' | 'transfer' | 'http' | 'text') {
    if (kind === 'telemetry') {
      setTitle('Collect live host OS telemetry');
      setDescription('Query real host CPU, memory, load average, and uptime metrics from HostRuntimeConnector.');
    } else if (kind === 'transfer') {
      setTitle(`Transfer ${paramFileName || 'runtime-export.json'} from host export workspace to inbox`);
      setDescription(
        'Export staged file bytes from HostRuntimeConnector, write bytes to WorkspaceInboxConnector on disk, and verify SHA-256 integrity.'
      );
    } else if (kind === 'http') {
      setTitle(`Probe remote HTTP endpoint (${paramPath || '/'})`);
      setDescription('Execute a live outbound HTTPS GET probe using the registered GenericRestConnector.');
    } else {
      setTitle('Normalize text and compute SHA-256 digest');
      setDescription('Invoke the registered ExternalTextProcessorConnector to normalize input text and compute its SHA-256 digest.');
    }
  }

  return (
    <div className="space-y-8">
      <SectionHeader
        title="Orchestration Centre"
        description="Coordinate genuine multi-system workflows with strict separation between strategy recommendation (deterministic or optional Gemini advisory) and backend security validation."
      />

      {notice ? (
        <div
          className={`px-4 py-3 rounded-md border text-xs ${
            notice.tone === 'positive'
              ? 'border-emerald-200 bg-emerald-50/50 text-emerald-900'
              : 'border-red-200 bg-red-50/50 text-red-900'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      {/* Real Workspace Disk File Staging */}
      <form onSubmit={handleWriteFile} className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Stage Real File in Host Export Workspace</h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Writes actual bytes to <span className="font-mono">.sosc-workspace/exports</span> on disk so cross-connector file transfer plans operate on real files and verify real SHA-256 digests.
            </p>
          </div>
          <StatusText
            label={hasHostRuntime ? 'HostRuntimeConnector registered' : 'Register HostRuntimeConnector in Discovery first'}
            tone={hasHostRuntime ? 'positive' : 'neutral'}
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <label className="space-y-1">
            <span className="text-slate-600">File Name (confined to exports/)</span>
            <input
              type="text"
              required
              value={fileName}
              onChange={(e) => setFileName(e.target.value)}
              placeholder="runtime-export.json"
              className="w-full px-3 py-2 font-mono border border-slate-300 rounded-md"
            />
          </label>
          <label className="md:col-span-2 space-y-1">
            <span className="text-slate-600">File Content (UTF-8)</span>
            <textarea
              rows={2}
              required
              value={fileContent}
              onChange={(e) => setFileContent(e.target.value)}
              className="w-full px-3 py-2 font-mono border border-slate-300 rounded-md"
            />
          </label>
        </div>

        <button
          type="submit"
          disabled={busy || !hasHostRuntime}
          className="px-4 py-2 text-xs font-medium text-slate-900 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
        >
          Write File to Disk Workspace
        </button>
      </form>

      {/* Custom Objective Submission */}
      <form onSubmit={handleCreatePlan} className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900">Submit Orchestration Objective</h2>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="text-slate-500 mr-1">Workflows:</span>
            <button
              type="button"
              onClick={() => applyObjectivePreset('telemetry')}
              className="px-2 py-1 border border-slate-200 hover:bg-slate-50 rounded text-slate-700"
            >
              Host Telemetry
            </button>
            <button
              type="button"
              onClick={() => applyObjectivePreset('transfer')}
              className="px-2 py-1 border border-slate-200 hover:bg-slate-50 rounded text-slate-700"
            >
              Disk File Transfer
            </button>
            <button
              type="button"
              onClick={() => applyObjectivePreset('http')}
              className="px-2 py-1 border border-slate-200 hover:bg-slate-50 rounded text-slate-700"
            >
              HTTPS Probe
            </button>
            <button
              type="button"
              onClick={() => applyObjectivePreset('text')}
              className="px-2 py-1 border border-slate-200 hover:bg-slate-50 rounded text-slate-700"
            >
              SDK Text Digest
            </button>
          </div>
        </div>

        {systems.length === 0 ? (
          <div className="px-3.5 py-2.5 rounded border border-slate-200 bg-slate-50 text-xs text-slate-600">
            No systems are registered yet. Register at least one connector in <span className="font-medium text-slate-900">Discovery</span> before building an execution plan.
          </div>
        ) : null}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <label className="space-y-1">
            <span className="text-slate-600">Objective Title</span>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full px-3 py-2 border border-slate-300 rounded-md"
            />
          </label>
          <label className="space-y-1">
            <span className="text-slate-600">Strategy Planner Provider</span>
            <select
              value={planner}
              onChange={(e) => setPlanner(e.target.value as 'deterministic' | 'gemini')}
              className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white"
            >
              <option value="deterministic">Deterministic Capability Planner (Built-In · Always Available)</option>
              <option value="gemini" disabled={!geminiProvider?.available}>
                Gemini Strategy Advisor (Server-Side · {geminiProvider?.available ? 'Available' : 'Requires Server Key'})
              </option>
            </select>
          </label>
        </div>

        <label className="block space-y-1 text-xs">
          <span className="text-slate-600">Objective Description</span>
          <textarea
            rows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="w-full px-3 py-2 border border-slate-300 rounded-md"
          />
        </label>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <label className="space-y-1">
            <span className="text-slate-600">File Name Parameter (for File Transfer)</span>
            <input
              type="text"
              value={paramFileName}
              onChange={(e) => setParamFileName(e.target.value)}
              className="w-full px-3 py-2 font-mono border border-slate-300 rounded-md"
            />
          </label>
          <label className="space-y-1">
            <span className="text-slate-600">HTTP Path Parameter (for HTTPS Probe)</span>
            <input
              type="text"
              value={paramPath}
              onChange={(e) => setParamPath(e.target.value)}
              placeholder="/get"
              className="w-full px-3 py-2 font-mono border border-slate-300 rounded-md"
            />
          </label>
          <label className="space-y-1">
            <span className="text-slate-600">Text Parameter (for SDK Digest)</span>
            <input
              type="text"
              value={paramText}
              onChange={(e) => setParamText(e.target.value)}
              className="w-full px-3 py-2 border border-slate-300 rounded-md"
            />
          </label>
        </div>

        <div className="flex items-center justify-between gap-4">
          <button
            type="submit"
            disabled={busy || systems.length === 0}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
          >
            Analyze Capabilities &amp; Build Validated Plan
          </button>
          <span className="text-xs text-slate-500">
            AI advisory never bypasses backend SecurityEngine authorization
          </span>
        </div>
      </form>

      {/* Execution Plans & History */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">Execution Plans &amp; Operation History</h2>
          <span className="text-xs text-slate-500 tabular-nums">{plans.length} plan(s)</span>
        </div>
        {plans.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">No execution plans created yet.</div>
        ) : (
          <div className="divide-y divide-slate-200">
            {plans.map((plan: any) => (
              <div key={plan.planId} className="p-5 space-y-3 text-xs">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="text-sm font-semibold text-slate-900">{plan.objective.title}</div>
                    <div className="font-mono text-slate-500 mt-0.5">
                      {plan.planId} · planner={plan.strategySource.providerName} · corr={plan.correlationId}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <StatusText
                      label={plan.status}
                      mono
                      tone={
                        plan.status === 'verified'
                          ? 'positive'
                          : plan.status === 'failed' || plan.status === 'rejected'
                          ? 'negative'
                          : 'warning'
                      }
                    />
                    {plan.status === 'awaiting_approval' ? (
                      <>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handlePlanAction(plan.planId, 'approve')}
                          className="px-2.5 py-1 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded disabled:opacity-50"
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => handlePlanAction(plan.planId, 'reject')}
                          className="px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded disabled:opacity-50"
                        >
                          Reject
                        </button>
                      </>
                    ) : null}
                    {plan.status === 'approved' ? (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handlePlanAction(plan.planId, 'execute')}
                        className="px-2.5 py-1 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded disabled:opacity-50"
                      >
                        Execute Verified Plan
                      </button>
                    ) : null}
                  </div>
                </div>

                <div className="overflow-x-auto border border-slate-200 rounded">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                      <tr>
                        <th className="py-2 px-3 font-medium">Step</th>
                        <th className="py-2 px-3 font-medium">Target System</th>
                        <th className="py-2 px-3 font-medium">Operation / Plane</th>
                        <th className="py-2 px-3 font-medium">Permission</th>
                        <th className="py-2 px-3 font-medium text-right">Outcome</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {plan.steps.map((s: any) => {
                        const res = plan.results.find((r: any) => r.stepId === s.stepId);
                        return (
                          <tr key={s.stepId}>
                            <td className="py-2 px-3">
                              <div className="font-medium text-slate-900">{s.title}</div>
                              {res?.error ? (
                                <div className="text-red-700 font-mono mt-0.5">
                                  {typeof res.error === 'string'
                                    ? res.error
                                    : `${res.error.code}: ${res.error.message}`}
                                </div>
                              ) : res?.output ? (
                                <pre className="mt-1 p-2 rounded bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-700 overflow-x-auto max-w-xl">
                                  {JSON.stringify(res.output, null, 2)}
                                </pre>
                              ) : null}
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-700 align-top whitespace-nowrap">
                              {s.systemId} · <OriginLabel origin={s.systemOrigin} />
                            </td>
                            <td className="py-2 px-3 font-mono text-slate-600 align-top whitespace-nowrap">
                              {s.operationId} ({s.plane})
                            </td>
                            <td className="py-2 px-3 font-mono align-top whitespace-nowrap">
                              <StatusText
                                label={s.permissionStatus}
                                mono
                                tone={s.permissionStatus === 'authorized' ? 'positive' : s.permissionStatus === 'denied' ? 'negative' : 'warning'}
                              />
                            </td>
                            <td className="py-2 px-3 text-right font-mono align-top whitespace-nowrap">
                              <StatusText
                                label={res?.status ?? 'pending'}
                                mono
                                tone={res?.status === 'completed' ? 'positive' : res?.status === 'failed' ? 'negative' : 'neutral'}
                              />
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {plan.verificationSummary ? (
                  <div className="text-xs text-slate-700">
                    <span className="font-semibold">Verification: </span>
                    {plan.verificationSummary.details}
                  </div>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
