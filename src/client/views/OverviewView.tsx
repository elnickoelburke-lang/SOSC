import { ArrowRight, Compass } from 'lucide-react';
import { NavSectionId } from '../api';
import { SectionHeader, StatusText } from '../components/StatusLabel';

interface OverviewViewProps {
  data: any;
  onNavigate: (id: NavSectionId) => void;
}

export function OverviewView({ data, onNavigate }: OverviewViewProps) {
  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading framework state from backend...</div>;
  }

  const { framework, counts, communication, security, orchestration, hybrid, cab, recentAudits, recentPlans } = data;

  const metrics = [
    {
      label: 'Registered Systems',
      value: counts.registeredSystems,
      detail: `${counts.connectedSystems} connected · ${counts.localHostSystems} local host · ${counts.remoteNetworkSystems} remote HTTPS · ${counts.externalSdkSystems} SDK`,
      target: 'registry' as NavSectionId,
    },
    {
      label: 'Capabilities',
      value: counts.totalCapabilities,
      detail: `${counts.verifiedCapabilities} verified · ${counts.availableCapabilities} available`,
      target: 'capabilities' as NavSectionId,
    },
    {
      label: 'Active Connectors',
      value: `${counts.activeConnectors}/${counts.totalConnectors}`,
      detail: `${counts.healthySystems} healthy endpoints`,
      target: 'connectors' as NavSectionId,
    },
    {
      label: 'Bus Deliveries',
      value: communication.totalMessages,
      detail: `${communication.controlPlaneMessages} control · ${communication.dataPlaneMessages} data`,
      target: 'communication' as NavSectionId,
    },
    {
      label: 'Security & Trust',
      value: security.activeGrants,
      detail: `Active grants · ${security.pendingRequests} pending · ${security.deniedChecks} denied`,
      target: 'security' as NavSectionId,
    },
    {
      label: 'Orchestration',
      value: orchestration.verifiedWorkflows,
      detail: `Verified runs · ${orchestration.awaitingApproval} awaiting approval · ${orchestration.failedWorkflows} failed`,
      target: 'orchestration' as NavSectionId,
    },
  ];

  return (
    <div className="space-y-8">
      <SectionHeader
        title="System Overview"
        description="Live operational telemetry directly from the SoSC UIF v1.0 backend framework. Zero simulated or pre-seeded systems — every metric reflects real registered endpoints and executed operations."
        actions={
          <button
            type="button"
            onClick={() => onNavigate('discovery')}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Compass className="h-3.5 w-3.5" />
            <span>Discover &amp; Register Systems</span>
          </button>
        }
      />

      {/* Framework Operational Posture */}
      <div className="border border-slate-200 rounded-lg bg-slate-50/50 px-5 py-4 flex flex-wrap items-center justify-between gap-4 text-xs">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <div>
            <span className="text-slate-500">Status: </span>
            <StatusText
              label={framework.operationalStatus === 'operational' ? 'Operational' : 'Local Fallback Active'}
              tone={framework.operationalStatus === 'operational' ? 'positive' : 'warning'}
            />
          </div>
          <span className="text-slate-300" aria-hidden="true">·</span>
          <div>
            <span className="text-slate-500">USIC Schema: </span>
            <span className="font-mono text-slate-900">v{framework.usicVersion}</span>
          </div>
          <span className="text-slate-300" aria-hidden="true">·</span>
          <div>
            <span className="text-slate-500">Host Runtime: </span>
            <span className="font-mono text-slate-900">{framework.hostPlatform} ({framework.hostname})</span>
          </div>
          <span className="text-slate-300" aria-hidden="true">·</span>
          <div>
            <span className="text-slate-500">Storage: </span>
            <span className="font-mono text-slate-900">{framework.storageDriver}</span>
          </div>
          <span className="text-slate-300" aria-hidden="true">·</span>
          <div>
            <span className="text-slate-500">Coordination: </span>
            <StatusText
              label={
                hybrid.centralCoordinatorReachable
                  ? hybrid.peerNodesCount > 0
                    ? `Hybrid (${hybrid.peerNodesCount} peers)`
                    : 'Single-Node Active'
                  : 'Local Standalone'
              }
              tone={hybrid.centralCoordinatorReachable ? 'positive' : 'warning'}
            />
          </div>
        </div>
        <div className="text-slate-500 font-mono tabular-nums">Node {framework.nodeVersion}</div>
      </div>

      {/* Empty State Banner when 0 systems registered */}
      {counts.registeredSystems === 0 ? (
        <section className="border border-slate-200 rounded-lg bg-white p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-sm font-semibold text-slate-900">Registry is clean (0 systems registered)</h2>
            <p className="text-xs text-slate-600 max-w-2xl">
              SoSC does not seed fake or simulated devices on startup. Open System Discovery to inspect the live host runtime, probe a real public HTTPS service, or submit a USIC v1.0 contract in Developer Environment.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('discovery')}
            className="px-4 py-2 text-xs font-medium text-blue-700 border border-blue-200 bg-blue-50/50 hover:bg-blue-50 rounded-md whitespace-nowrap shrink-0"
          >
            Go to System Discovery
          </button>
        </section>
      ) : null}

      {/* Real Metric Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4">
        {metrics.map((m) => (
          <button
            key={m.label}
            type="button"
            onClick={() => onNavigate(m.target)}
            className="text-left border border-slate-200 rounded-lg bg-white p-5 hover:border-blue-300 transition-colors group"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-500">{m.label}</span>
              <ArrowRight className="h-3.5 w-3.5 text-slate-400 group-hover:text-blue-700 transition-colors" />
            </div>
            <div className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">{m.value}</div>
            <div className="mt-2 text-xs text-slate-600">{m.detail}</div>
          </button>
        ))}
      </div>

      {/* Central Application Brain (CAB) Live Environment & Anticipatory Posture */}
      {cab ? (
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Central Application Brain (CAB) — Live Operational Environment
              </h2>
              <p className="text-xs text-slate-500">
                Observed host &amp; URAL telemetry (<span className="font-mono">live_measured</span>) separated from SAIE predictive risk (<span className="font-mono">predicted</span>).
              </p>
            </div>
            <span className="text-xs font-mono text-slate-500">
              node={cab.localNodeId} · mode={cab.operatingMode}
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
              <div className="text-slate-500">Host Load / Memory</div>
              <div className="font-mono font-semibold text-slate-900 mt-0.5">
                {cab.observedEnvironment.localCpuLoad1m} ({cab.observedEnvironment.localCpuCount}c) · {cab.observedEnvironment.localMemoryUtilizationPct}%
              </div>
            </div>
            <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
              <div className="text-slate-500">URAL Resources &amp; Leases</div>
              <div className="font-mono font-semibold text-slate-900 mt-0.5">
                {cab.observedEnvironment.registeredResources} res · {cab.observedEnvironment.activeLeases} active · {cab.observedEnvironment.queuedWaiters} queued
              </div>
            </div>
            <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
              <div className="text-slate-500">Federation &amp; Fences</div>
              <div className="font-mono font-semibold text-slate-900 mt-0.5">
                {cab.observedEnvironment.onlinePeers} online · {cab.observedEnvironment.fencedResources.length} fenced
              </div>
            </div>
            <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
              <div className="text-slate-500">SAIE Predicted Risk Peak</div>
              <div className="font-mono font-semibold text-slate-900 mt-0.5">
                conn {Math.round(cab.predictiveIntelligence.highestConnectivityRisk * 100)}% · short {Math.round(cab.predictiveIntelligence.highestShortageRisk * 100)}%
              </div>
            </div>
          </div>
          {cab.anticipatoryRecommendations?.length > 0 ? (
            <div className="space-y-1.5 pt-1">
              {cab.anticipatoryRecommendations.slice(0, 3).map((rec: any) => (
                <div key={rec.recommendationId} className="text-xs px-3 py-2 rounded border border-amber-200 bg-amber-50/50 text-amber-950">
                  <span className="font-semibold uppercase text-[10px] mr-2">[{rec.category}]</span>
                  {rec.summary} <span className="text-amber-800">{rec.recommendedAction}</span>
                </div>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Recent Orchestration Plans & Audit Log */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Recent Orchestration Workflows</h2>
            <button
              type="button"
              onClick={() => onNavigate('orchestration')}
              className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap"
            >
              View all
            </button>
          </div>
          {recentPlans.length === 0 ? (
            <div className="p-6 text-sm text-slate-500">
              No workflows executed yet. Register real systems and submit an objective in Orchestration Centre.
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {recentPlans.map((plan: any) => (
                <div key={plan.planId} className="px-5 py-3.5 flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-900 truncate">{plan.objective.title}</div>
                    <div className="mt-0.5 text-xs text-slate-500 font-mono">
                      {plan.planId} · {plan.steps.length} steps · {plan.strategySource.providerType}
                    </div>
                  </div>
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
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Recent Security &amp; Audit Events</h2>
            <button
              type="button"
              onClick={() => onNavigate('security')}
              className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap"
            >
              Audit log
            </button>
          </div>
          {recentAudits.length === 0 ? (
            <div className="p-6 text-sm text-slate-500">No audit records recorded.</div>
          ) : (
            <div className="divide-y divide-slate-100">
              {recentAudits.map((aud: any) => (
                <div key={aud.auditId} className="px-5 py-3 flex items-center justify-between gap-4 text-xs">
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 truncate">
                      {aud.action} {aud.targetSystemId ? `→ ${aud.targetSystemId}` : ''}
                    </div>
                    <div className="text-slate-500 font-mono mt-0.5">
                      {aud.category} · actor={aud.actorId}
                    </div>
                  </div>
                  <StatusText
                    label={aud.outcome}
                    mono
                    tone={
                      aud.outcome === 'allowed' || aud.outcome === 'success'
                        ? 'positive'
                        : aud.outcome === 'denied' || aud.outcome === 'failure'
                        ? 'negative'
                        : 'neutral'
                    }
                  />
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
