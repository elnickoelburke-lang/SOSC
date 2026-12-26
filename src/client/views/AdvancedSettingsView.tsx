import { Check, KeyRound, PauseCircle, Shield, X } from 'lucide-react';
import { useState } from 'react';
import { OperatorAuthStatus, soscApi } from '../api';

type PolicySectionId =
  | 'autonomy'
  | 'automation'
  | 'permissions'
  | 'resources'
  | 'security'
  | 'recovery'
  | 'notifications';

interface AdvancedSettingsViewProps {
  authStatus: OperatorAuthStatus | null;
  settingsData: any;
  securityData: any;
  supervisorData: any;
  udcaData: any;
  sdimData: any;
  intelligenceData: any;
  autonomyData: any;
  pendingEscalations: any[];
  onOpenAuth: () => void;
  onRefresh: () => Promise<void>;
}

const POLICY_SECTIONS: Array<{ id: PolicySectionId; label: string; summary: string }> = [
  { id: 'autonomy', label: 'Autonomy Levels', summary: 'Graduated decision authority' },
  { id: 'automation', label: 'Automation Preferences', summary: 'Self-directed action rules' },
  { id: 'permissions', label: 'Permissions & Approvals', summary: 'Sign-off policies & active grants' },
  { id: 'resources', label: 'Resource Allocation', summary: 'Contention & budget preferences' },
  { id: 'security', label: 'Security & Privacy', summary: 'Data sharing & identity controls' },
  { id: 'recovery', label: 'Failure Recovery', summary: 'Fallback & intervention controls' },
  { id: 'notifications', label: 'Notifications & Overrides', summary: 'Alerts, voice & retention defaults' },
];

const AUTONOMY_LEVELS: Array<{ level: 0 | 1 | 2 | 3 | 4; name: string; description: string }> = [
  {
    level: 0,
    name: 'Level 0 · Observe',
    description: 'Read-only awareness and questions. Every active check or change requires your approval.',
  },
  {
    level: 1,
    name: 'Level 1 · Investigate',
    description: 'Runs passive discovery and diagnostics automatically. State-changing actions require approval.',
  },
  {
    level: 2,
    name: 'Level 2 · Plan',
    description: 'Creates coordination plans and schedules automatically. Execution waits for operator sign-off.',
  },
  {
    level: 3,
    name: 'Level 3 · Execute',
    description: 'Executes pre-authorized routine operations inside approved envelopes.',
  },
  {
    level: 4,
    name: 'Level 4 · Delegate',
    description: 'Manages bounded multi-step goals end-to-end and escalates whenever policy boundaries are reached.',
  },
];

function formatPolicyName(raw: string): string {
  return raw
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function AdvancedSettingsView({
  authStatus,
  settingsData,
  securityData,
  supervisorData,
  udcaData,
  sdimData,
  intelligenceData,
  autonomyData,
  pendingEscalations,
  onOpenAuth,
  onRefresh,
}: AdvancedSettingsViewProps) {
  const [section, setSection] = useState<PolicySectionId>('autonomy');
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);

  const settings = settingsData?.settings ?? {
    logLevel: 'info',
    registrationTtlSeconds: 3600,
    defaultPlanner: 'deterministic',
    enforceApprovalForHighSensitivity: true,
  };
  const opPrefs = settings.operationalPreferences ?? {
    failureRecovery: {
      autoRetryTransient: true,
      maxAutoRetries: 2,
      fallbackToLocalOnDisconnect: true,
      pauseOnSecurityRevocation: true,
    },
    notifications: {
      notifyOnApprovalRequired: true,
      notifyOnTaskComplete: true,
      notifyOnConnectivityChange: true,
      voiceNarrationDefault: false,
    },
    resourceAllocation: {
      defaultLeasePolicy: 'serialized',
      allowPreemptionForHighPriority: false,
    },
  };

  const hybrid = settingsData?.hybrid;
  const globalAutonomyLevel: number =
    typeof autonomyData?.globalAutonomyLevel === 'number' ? autonomyData.globalAutonomyLevel : 4;
  const envelopes = Array.isArray(autonomyData?.envelopes) ? autonomyData.envelopes : [];
  const supervisorPolicies = Array.isArray(supervisorData?.policies) ? supervisorData.policies : [];
  const pendingRequests = (securityData?.requests ?? []).filter((r: any) => r.status === 'pending');
  const activeGrants = (securityData?.grants ?? []).filter((g: any) => g.status === 'active');
  const governance = intelligenceData?.governance ?? {};
  const activeLeases = (udcaData?.leases ?? []).filter((l: any) => l.status === 'active');

  const runPolicyAction = async (key: string, fn: () => Promise<string>) => {
    if (!authStatus?.authenticated) {
      onOpenAuth();
      return;
    }
    setBusy(key);
    setNotice(null);
    try {
      const text = await fn();
      await onRefresh();
      setNotice({ tone: 'info', text });
    } catch (err) {
      setNotice({ tone: 'error', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  };

  const saveOpPrefs = (patch: Record<string, unknown>, label: string) =>
    runPolicyAction(label, async () => {
      await soscApi.updateSettings({ operationalPreferences: patch });
      return `${label} updated.`;
    });

  return (
    <div className="w-full max-w-[1200px] mx-auto px-5 sm:px-8 py-8 space-y-8">
      {/* Header */}
      <header className="pb-6 border-b border-slate-800/80 space-y-1.5 max-w-2xl">
        <div className="text-xs font-medium text-sky-400">Advanced Settings · Operational Policy</div>
        <h1 className="text-2xl sm:text-3xl font-semibold text-slate-50">
          Operational Decisions &amp; Governance
        </h1>
        <p className="text-sm text-slate-400 leading-relaxed">
          Configure autonomy boundaries, approval rules, resource allocation, privacy controls, and recovery behavior. The SoSC Central Brain enforces these policies consistently across every task.
        </p>
      </header>

      {notice ? (
        <div
          className={`px-4 py-3 rounded-xl border text-xs ${
            notice.tone === 'error'
              ? 'bg-rose-950/60 border-rose-500/40 text-rose-200'
              : 'bg-sky-950/50 border-sky-500/35 text-sky-100'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Category Rail */}
        <nav
          aria-label="Operational policy categories"
          className="lg:col-span-4 sosc-panel-solid p-2 space-y-1"
        >
          {POLICY_SECTIONS.map((item) => {
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`w-full text-left px-4 py-3 rounded-lg transition-colors cursor-pointer ${
                  active
                    ? 'bg-sky-400/15 text-sky-200 border border-sky-400/30'
                    : 'text-slate-300 hover:bg-slate-800/60 border border-transparent'
                }`}
              >
                <div className="text-sm font-medium">{item.label}</div>
                <div className="text-xs text-slate-400 mt-0.5">{item.summary}</div>
              </button>
            );
          })}
        </nav>

        {/* Active Policy Panel */}
        <div className="lg:col-span-8 space-y-6">
          {/* 1. AUTONOMY LEVELS */}
          {section === 'autonomy' ? (
            <div className="space-y-6">
              <section className="sosc-panel-solid divide-y divide-slate-800/80">
                <div className="px-6 py-4">
                  <h2 className="text-base font-semibold text-slate-100">Global Autonomy Level</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Choose how independently the Central Brain may plan and execute actions before asking for approval.
                  </p>
                </div>

                {AUTONOMY_LEVELS.map((item) => {
                  const selected = globalAutonomyLevel === item.level;
                  return (
                    <button
                      key={item.level}
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        void runPolicyAction(`autonomy_${item.level}`, async () => {
                          await soscApi.setGlobalAutonomyLevel(item.level);
                          return `Global autonomy updated to ${item.name}.`;
                        })
                      }
                      className={`w-full px-6 py-4 text-left flex items-start justify-between gap-4 transition-colors cursor-pointer disabled:opacity-50 ${
                        selected ? 'bg-sky-400/8' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <div className="space-y-0.5">
                        <div className="text-sm font-medium text-slate-100">{item.name}</div>
                        <p className="text-xs text-slate-400 leading-relaxed">{item.description}</p>
                      </div>
                      <span
                        className={`text-xs font-medium shrink-0 mt-0.5 ${
                          selected ? 'text-sky-300' : 'text-slate-500'
                        }`}
                      >
                        {selected ? 'Active' : 'Select'}
                      </span>
                    </button>
                  );
                })}
              </section>

              <section className="sosc-panel-solid divide-y divide-slate-800/80">
                <div className="px-6 py-4 flex items-center justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-100">Delegated Autonomy Envelopes</h3>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Bounded scopes where SoSC is permitted to act without repeated prompts.
                    </p>
                  </div>
                  <span className="text-xs text-slate-400 tabular-nums">{envelopes.length} configured</span>
                </div>
                {envelopes.length === 0 ? (
                  <div className="px-6 py-5 text-xs text-slate-400">
                    {authStatus?.authenticated
                      ? 'No custom autonomy envelopes are active. Default global autonomy rules apply.'
                      : 'Sign in as an operator to view and manage delegated autonomy envelopes.'}
                  </div>
                ) : (
                  envelopes.map((env: any) => (
                    <div key={env.envelopeId} className="px-6 py-4 flex items-center justify-between gap-4">
                      <div>
                        <div className="text-sm font-medium text-slate-100">{env.name || env.envelopeId}</div>
                        <div className="text-xs text-slate-400 mt-0.5">
                          Level {env.maxAutonomyLevel ?? globalAutonomyLevel} · {env.status || 'active'}
                        </div>
                      </div>
                      {env.status !== 'revoked' ? (
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() =>
                            void runPolicyAction(`revoke_env_${env.envelopeId}`, async () => {
                              await soscApi.revokeAutonomyEnvelope(
                                env.envelopeId,
                                'Revoked from Advanced Settings'
                              );
                              return `Revoked autonomy envelope "${env.name || env.envelopeId}".`;
                            })
                          }
                          className="px-3 py-1.5 rounded-lg border border-rose-500/40 text-rose-200 hover:bg-rose-950/60 text-xs font-medium cursor-pointer whitespace-nowrap disabled:opacity-50"
                        >
                          Revoke
                        </button>
                      ) : null}
                    </div>
                  ))
                )}
              </section>
            </div>
          ) : null}

          {/* 2. AUTOMATION PREFERENCES */}
          {section === 'automation' ? (
            <section className="sosc-panel-solid divide-y divide-slate-800/80">
              <div className="px-6 py-4">
                <h2 className="text-base font-semibold text-slate-100">Automation Preferences</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Control which coordination categories may execute automatically versus waiting for operator approval.
                </p>
              </div>

              <div className="px-6 py-4 flex items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">Continuous background intelligence</div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Allow SoSC to refresh operational knowledge and device awareness in the background.
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={Boolean(governance.allowBackgroundContinuousKnowledge)}
                  disabled={busy !== null}
                  onClick={() =>
                    void runPolicyAction('bg_knowledge', async () => {
                      const next = !governance.allowBackgroundContinuousKnowledge;
                      await soscApi.updateIntelligenceGovernance({
                        allowBackgroundContinuousKnowledge: next,
                      });
                      return next
                        ? 'Enabled continuous background intelligence.'
                        : 'Disabled continuous background intelligence.';
                    })
                  }
                  className={`w-11 h-6 rounded-full transition-colors relative shrink-0 cursor-pointer disabled:opacity-50 ${
                    governance.allowBackgroundContinuousKnowledge ? 'bg-sky-400' : 'bg-slate-700'
                  }`}
                >
                  <span
                    className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                      governance.allowBackgroundContinuousKnowledge ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>

              {supervisorPolicies.length === 0 ? (
                <div className="px-6 py-6 text-xs text-slate-400">
                  No custom automation categories loaded yet.
                </div>
              ) : (
                supervisorPolicies.map((pol: any) => (
                  <div
                    key={pol.actionKind}
                    className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                  >
                    <div>
                      <div className="text-sm font-medium text-slate-100">
                        {formatPolicyName(String(pol.actionKind))}
                      </div>
                      <div className="text-xs text-slate-400 mt-0.5">
                        {pol.autonomousAllowed
                          ? 'Autonomous execution permitted'
                          : 'Manual approval required'}
                        {' · '}
                        {pol.requireOperatorApproval ? 'Always asks before executing' : 'Auto-executes in policy bounds'}
                      </div>
                    </div>
                    <div className="flex items-center gap-3 shrink-0">
                      <button
                        type="button"
                        disabled={busy !== null}
                        onClick={() =>
                          void runPolicyAction(`pol_${pol.actionKind}`, async () => {
                            const nextAuto = !pol.autonomousAllowed;
                            await soscApi.updateSupervisorPolicy(pol.actionKind, {
                              autonomousAllowed: nextAuto,
                              requireOperatorApproval: !nextAuto,
                            });
                            return `Updated automation policy for ${formatPolicyName(pol.actionKind)}.`;
                          })
                        }
                        className="px-3.5 py-1.5 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 cursor-pointer whitespace-nowrap disabled:opacity-50"
                      >
                        {pol.autonomousAllowed ? 'Require Approval' : 'Allow Autonomous'}
                      </button>
                    </div>
                  </div>
                ))
              )}
            </section>
          ) : null}

          {/* 3. PERMISSIONS & APPROVALS */}
          {section === 'permissions' ? (
            <div className="space-y-6">
              <section className="sosc-panel-solid divide-y divide-slate-800/80">
                <div className="px-6 py-4">
                  <h2 className="text-base font-semibold text-slate-100">Permission &amp; Approval Policies</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Govern operator sign-off rules, pending approval queues, and active capability grants.
                  </p>
                </div>

                <div className="px-6 py-4 flex items-center justify-between gap-4">
                  <div>
                    <div className="text-sm font-medium text-slate-100">
                      Require explicit approval for high-sensitivity actions
                    </div>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Always prompt the operator before executing sensitive or privileged operations.
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={Boolean(settings.enforceApprovalForHighSensitivity)}
                    disabled={busy !== null}
                    onClick={() =>
                      void runPolicyAction('high_sens', async () => {
                        const next = !settings.enforceApprovalForHighSensitivity;
                        await soscApi.updateSettings({ enforceApprovalForHighSensitivity: next });
                        return next
                          ? 'High-sensitivity approval enforcement enabled.'
                          : 'High-sensitivity approval enforcement relaxed.';
                      })
                    }
                    className={`w-11 h-6 rounded-full transition-colors relative shrink-0 cursor-pointer disabled:opacity-50 ${
                      settings.enforceApprovalForHighSensitivity ? 'bg-sky-400' : 'bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                        settings.enforceApprovalForHighSensitivity ? 'translate-x-6' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>
              </section>

              {/* Pending Approvals */}
              {(pendingRequests.length > 0 || pendingEscalations.length > 0) ? (
                <section className="sosc-panel-solid divide-y divide-slate-800/80 border-amber-500/35">
                  <div className="px-6 py-4">
                    <h3 className="text-sm font-semibold text-amber-300">Pending Approvals</h3>
                  </div>
                  {pendingEscalations.map((esc) => (
                    <div key={esc.escalationId} className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                      <div>
                        <div className="text-sm font-medium text-slate-100">{esc.title}</div>
                        <p className="text-xs text-slate-400 mt-0.5">{esc.denialReason}</p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() =>
                            void runPolicyAction(`esc_app_${esc.escalationId}`, async () => {
                              await soscApi.resolveBciEscalation(esc.escalationId, 'approve_once');
                              return `Approved "${esc.title}".`;
                            })
                          }
                          className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold inline-flex items-center gap-1 cursor-pointer"
                        >
                          <Check className="w-3.5 h-3.5" />
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() =>
                            void runPolicyAction(`esc_rej_${esc.escalationId}`, async () => {
                              await soscApi.resolveBciEscalation(esc.escalationId, 'reject');
                              return `Rejected "${esc.title}".`;
                            })
                          }
                          className="px-3 py-1.5 rounded-lg border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium inline-flex items-center gap-1 cursor-pointer"
                        >
                          <X className="w-3.5 h-3.5" />
                          Reject
                        </button>
                      </div>
                    </div>
                  ))}
                  {pendingRequests.map((req: any) => (
                    <div key={req.requestId} className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                      <div>
                        <div className="text-sm font-medium text-slate-100">
                          {req.subjectSystemId} → {req.targetSystemId}
                        </div>
                        <p className="text-xs text-slate-400 mt-0.5">
                          {req.capabilityId} · {(req.requestedScopes ?? []).join(', ')}
                        </p>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() =>
                            void runPolicyAction(`req_app_${req.requestId}`, async () => {
                              await soscApi.decidePermissionRequest(req.requestId, 'approve', 'Approved in Advanced Settings');
                              return 'Permission request approved.';
                            })
                          }
                          className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold cursor-pointer"
                        >
                          Approve
                        </button>
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() =>
                            void runPolicyAction(`req_rej_${req.requestId}`, async () => {
                              await soscApi.decidePermissionRequest(req.requestId, 'reject', 'Rejected in Advanced Settings');
                              return 'Permission request rejected.';
                            })
                          }
                          className="px-3 py-1.5 rounded-lg border border-slate-700 hover:bg-slate-800 text-slate-200 text-xs font-medium cursor-pointer"
                        >
                          Reject
                        </button>
                      </div>
                    </div>
                  ))}
                </section>
              ) : null}

              {/* Active Grants */}
              <section className="sosc-panel-solid divide-y divide-slate-800/80">
                <div className="px-6 py-4 flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-100">Active Permission Grants</h3>
                  <span className="text-xs text-slate-400 tabular-nums">{activeGrants.length} active</span>
                </div>
                {activeGrants.length === 0 ? (
                  <div className="px-6 py-5 text-xs text-slate-400">No active permission grants.</div>
                ) : (
                  activeGrants.slice(0, 8).map((grant: any) => (
                    <div key={grant.grantId} className="px-6 py-3.5 flex items-center justify-between gap-4">
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-slate-100 truncate">
                          {grant.subjectSystemId} → {grant.targetSystemId}
                        </div>
                        <div className="text-xs text-slate-400 mt-0.5 truncate">
                          {grant.capabilityId} · {(grant.scopes ?? []).join(', ')}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={busy !== null}
                        onClick={() =>
                          void runPolicyAction(`revoke_grant_${grant.grantId}`, async () => {
                            await soscApi.revokeGrant(grant.grantId, 'Revoked from Advanced Settings');
                            return `Revoked grant for ${grant.subjectSystemId}.`;
                          })
                        }
                        className="px-3 py-1.5 rounded-lg border border-rose-500/40 text-rose-200 hover:bg-rose-950/60 text-xs font-medium cursor-pointer whitespace-nowrap disabled:opacity-50"
                      >
                        Revoke
                      </button>
                    </div>
                  ))
                )}
              </section>
            </div>
          ) : null}

          {/* 4. RESOURCE ALLOCATION */}
          {section === 'resources' ? (
            <section className="sosc-panel-solid divide-y divide-slate-800/80">
              <div className="px-6 py-4 flex items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-100">Resource Allocation Preferences</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Define how SoSC resolves competing hardware or compute requests across tasks.
                  </p>
                </div>
                <span className="text-xs text-slate-400 tabular-nums">{activeLeases.length} active leases</span>
              </div>

              <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">Default Resource Sharing Policy</div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Applied when multiple tasks request access to the same hardware or subsystem.
                  </p>
                </div>
                <select
                  value={opPrefs.resourceAllocation.defaultLeasePolicy}
                  disabled={busy !== null}
                  onChange={(e) =>
                    void saveOpPrefs(
                      { resourceAllocation: { defaultLeasePolicy: e.target.value } },
                      'Default resource sharing policy'
                    )
                  }
                  className="px-3.5 py-2 bg-[#070b14] border border-slate-700 rounded-lg text-xs text-slate-100 focus:outline-none focus:border-sky-400"
                >
                  <option value="serialized">Serialized Queue (Recommended)</option>
                  <option value="shared">Shared Concurrent Access</option>
                  <option value="exclusive_reject">Strict Exclusive (Reject Contention)</option>
                </select>
              </div>

              <div className="px-6 py-4 flex items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">Allow high-priority task preemption</div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Permit urgent operator requests to safely reclaim lower-priority resource leases.
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={Boolean(opPrefs.resourceAllocation.allowPreemptionForHighPriority)}
                  disabled={busy !== null}
                  onClick={() =>
                    void saveOpPrefs(
                      {
                        resourceAllocation: {
                          allowPreemptionForHighPriority: !opPrefs.resourceAllocation.allowPreemptionForHighPriority,
                        },
                      },
                      'High-priority preemption policy'
                    )
                  }
                  className={`w-11 h-6 rounded-full transition-colors relative shrink-0 cursor-pointer disabled:opacity-50 ${
                    opPrefs.resourceAllocation.allowPreemptionForHighPriority ? 'bg-sky-400' : 'bg-slate-700'
                  }`}
                >
                  <span
                    className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                      opPrefs.resourceAllocation.allowPreemptionForHighPriority ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>

              <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">Reasoning Session Cost Cap</div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Maximum spend ceiling for multi-step external reasoning sessions.
                  </p>
                </div>
                <select
                  value={governance.defaultSessionBudgetUsd ?? 0.5}
                  disabled={busy !== null}
                  onChange={(e) =>
                    void runPolicyAction('session_budget', async () => {
                      await soscApi.updateIntelligenceGovernance({
                        defaultSessionBudgetUsd: Number(e.target.value),
                      });
                      return `Reasoning session budget cap set to $${Number(e.target.value).toFixed(2)}.`;
                    })
                  }
                  className="px-3.5 py-2 bg-[#070b14] border border-slate-700 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-sky-400"
                >
                  <option value={0.1}>$0.10</option>
                  <option value={0.25}>$0.25</option>
                  <option value={0.5}>$0.50</option>
                  <option value={1}>$1.00</option>
                  <option value={2.5}>$2.50</option>
                </select>
              </div>
            </section>
          ) : null}

          {/* 5. SECURITY & PRIVACY */}
          {section === 'security' ? (
            <section className="sosc-panel-solid divide-y divide-slate-800/80">
              <div className="px-6 py-4 flex items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-100">Security &amp; Privacy Controls</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Manage external data sharing boundaries and device cryptographic identity health.
                  </p>
                </div>
                <Shield className="w-4 h-4 text-emerald-400 shrink-0" />
              </div>

              <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">External Data Sharing Policy</div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Restrict what technical context may leave this node during collaborative reasoning.
                  </p>
                </div>
                <select
                  value={governance.defaultExternalDataSharing ?? 'redacted_technical'}
                  disabled={busy !== null}
                  onChange={(e) =>
                    void runPolicyAction('data_sharing', async () => {
                      await soscApi.updateIntelligenceGovernance({
                        defaultExternalDataSharing: e.target.value as
                          | 'local_only'
                          | 'redacted_technical'
                          | 'full_non_secret',
                      });
                      return 'Updated external data sharing policy.';
                    })
                  }
                  className="px-3.5 py-2 bg-[#070b14] border border-slate-700 rounded-lg text-xs text-slate-100 focus:outline-none focus:border-sky-400"
                >
                  <option value="local_only">Local Only (Strict Privacy)</option>
                  <option value="redacted_technical">Redacted Technical Summary</option>
                  <option value="full_non_secret">Full Non-Secret Context</option>
                </select>
              </div>

              <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">Node Cryptographic Identity (SDIM)</div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Status: <span className="text-slate-200">{sdimData?.lifecycle?.lifecycleState || 'Active'}</span>
                    {' · '}
                    Key version <span className="font-mono tabular-nums">v{sdimData?.identity?.keyVersion ?? 1}</span>
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runPolicyAction('rotate_sdim', async () => {
                      await soscApi.rotateSdimKey('Scheduled operator rotation from Advanced Settings');
                      return 'Rotated node cryptographic identity key cleanly.';
                    })
                  }
                  className="px-4 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  Rotate Identity Key
                </button>
              </div>
            </section>
          ) : null}

          {/* 6. FAILURE RECOVERY & INTERVENTION */}
          {section === 'recovery' ? (
            <section className="sosc-panel-solid divide-y divide-slate-800/80">
              <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-semibold text-slate-100">Failure Recovery &amp; Intervention</h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Define how SoSC reacts to transient errors, disconnections, or operator intervention.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runPolicyAction('pause_all', async () => {
                      await soscApi.interruptBci({ action: 'pause_task' });
                      return 'Paused active autonomous tasks safely.';
                    })
                  }
                  className="px-3.5 py-2 rounded-lg border border-amber-500/45 text-amber-200 hover:bg-amber-950/50 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
                >
                  <PauseCircle className="w-3.5 h-3.5" />
                  Pause Active Tasks
                </button>
              </div>

              {[
                {
                  key: 'autoRetryTransient',
                  label: 'Automatic retry on transient errors',
                  desc: 'Retry temporary timeouts or link hiccups automatically before escalating.',
                },
                {
                  key: 'fallbackToLocalOnDisconnect',
                  label: 'Continue locally during network loss',
                  desc: 'Preserve local operation in standalone fallback mode if remote coordinators become unreachable.',
                },
                {
                  key: 'pauseOnSecurityRevocation',
                  label: 'Pause immediately on security revocation',
                  desc: 'Halt affected tasks immediately whenever a grant, peer, or envelope is revoked.',
                },
              ].map((item) => {
                const checked = Boolean(opPrefs.failureRecovery[item.key]);
                return (
                  <div key={item.key} className="px-6 py-4 flex items-center justify-between gap-4">
                    <div>
                      <div className="text-sm font-medium text-slate-100">{item.label}</div>
                      <p className="text-xs text-slate-400 mt-0.5">{item.desc}</p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={checked}
                      disabled={busy !== null}
                      onClick={() =>
                        void saveOpPrefs(
                          { failureRecovery: { [item.key]: !checked } },
                          item.label
                        )
                      }
                      className={`w-11 h-6 rounded-full transition-colors relative shrink-0 cursor-pointer disabled:opacity-50 ${
                        checked ? 'bg-sky-400' : 'bg-slate-700'
                      }`}
                    >
                      <span
                        className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                          checked ? 'translate-x-6' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                );
              })}

              <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">Standalone Fallback Mode</div>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Current state: {hybrid?.mode === 'local_fallback' ? 'Local Standalone Active' : 'Hybrid Normal Operation'}.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void runPolicyAction('standalone_fallback', async () => {
                      const nextLocal = hybrid?.mode !== 'local_fallback';
                      await soscApi.setHybridMode(nextLocal);
                      return nextLocal
                        ? 'Entered Local Standalone mode.'
                        : 'Restored Hybrid mode and reconciled queued state.';
                    })
                  }
                  className="px-4 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 cursor-pointer whitespace-nowrap disabled:opacity-50"
                >
                  {hybrid?.mode === 'local_fallback' ? 'Restore Hybrid Mode' : 'Enter Local Standalone'}
                </button>
              </div>
            </section>
          ) : null}

          {/* 7. NOTIFICATIONS & USER OVERRIDES */}
          {section === 'notifications' ? (
            <section className="sosc-panel-solid divide-y divide-slate-800/80">
              <div className="px-6 py-4">
                <h2 className="text-base font-semibold text-slate-100">Notifications &amp; User Overrides</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Configure operator alerts, voice defaults, and system retention parameters.
                </p>
              </div>

              {[
                {
                  key: 'notifyOnApprovalRequired',
                  label: 'Highlight approval checkpoints',
                  desc: 'Surface pending Level 5 approval requests immediately in IOR.',
                },
                {
                  key: 'notifyOnTaskComplete',
                  label: 'Announce completed tasks',
                  desc: 'Summarize completed autonomous goals in your active conversation.',
                },
                {
                  key: 'notifyOnConnectivityChange',
                  label: 'Alert on connectivity disruptions',
                  desc: 'Notify when an active device disconnects or falls back to local mode.',
                },
                {
                  key: 'voiceNarrationDefault',
                  label: 'Enable spoken voice replies by default',
                  desc: 'Read SoSC responses aloud when interacting in IOR.',
                },
              ].map((item) => {
                const checked = Boolean(opPrefs.notifications[item.key]);
                return (
                  <div key={item.key} className="px-6 py-4 flex items-center justify-between gap-4">
                    <div>
                      <div className="text-sm font-medium text-slate-100">{item.label}</div>
                      <p className="text-xs text-slate-400 mt-0.5">{item.desc}</p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={checked}
                      disabled={busy !== null}
                      onClick={() =>
                        void saveOpPrefs(
                          { notifications: { [item.key]: !checked } },
                          item.label
                        )
                      }
                      className={`w-11 h-6 rounded-full transition-colors relative shrink-0 cursor-pointer disabled:opacity-50 ${
                        checked ? 'bg-sky-400' : 'bg-slate-700'
                      }`}
                    >
                      <span
                        className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                          checked ? 'translate-x-6' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>
                );
              })}

              <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">Audit &amp; Diagnostic Logging Level</div>
                  <p className="text-xs text-slate-400 mt-0.5">Controls server-side operational log detail.</p>
                </div>
                <select
                  value={settings.logLevel}
                  disabled={busy !== null}
                  onChange={(e) =>
                    void runPolicyAction('log_level', async () => {
                      await soscApi.updateSettings({ logLevel: e.target.value });
                      return `Logging verbosity set to ${e.target.value}.`;
                    })
                  }
                  className="px-3.5 py-2 bg-[#070b14] border border-slate-700 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-sky-400"
                >
                  <option value="error">error</option>
                  <option value="warn">warn</option>
                  <option value="info">info</option>
                  <option value="debug">debug</option>
                </select>
              </div>

              <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                <div>
                  <div className="text-sm font-medium text-slate-100">Device Registration Retention</div>
                  <p className="text-xs text-slate-400 mt-0.5">How long inactive device registrations remain valid before expiry.</p>
                </div>
                <select
                  value={settings.registrationTtlSeconds}
                  disabled={busy !== null}
                  onChange={(e) =>
                    void runPolicyAction('reg_ttl', async () => {
                      await soscApi.updateSettings({ registrationTtlSeconds: Number(e.target.value) });
                      return `Registration TTL updated to ${e.target.value}s.`;
                    })
                  }
                  className="px-3.5 py-2 bg-[#070b14] border border-slate-700 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-sky-400"
                >
                  <option value={300}>5 minutes</option>
                  <option value={1800}>30 minutes</option>
                  <option value={3600}>1 hour</option>
                  <option value={86400}>24 hours</option>
                </select>
              </div>
            </section>
          ) : null}
        </div>
      </div>
    </div>
  );
}
