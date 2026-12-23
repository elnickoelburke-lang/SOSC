import { Settings } from 'lucide-react';
import { useState } from 'react';
import { soscApi } from '../api';
import { PageBanner } from '../components/PanelPrimitives';
import { StatusText } from '../components/StatusLabel';

interface SettingsViewProps {
  data: any;
  onRefresh: () => Promise<void>;
}

export function SettingsView({ data, onRefresh }: SettingsViewProps) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading framework settings...</div>;
  }

  const { settings, hybrid, storage, aiProviders, environment } = data;

  async function updateSetting(patch: Record<string, unknown>) {
    setBusy(true);
    setNotice(null);
    try {
      await soscApi.updateSettings(patch);
      await onRefresh();
      setNotice('Framework settings updated on server.');
    } catch (err) {
      setNotice(`Error: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function setLocalStandaloneMode(localOnly: boolean) {
    setBusy(true);
    setNotice(null);
    try {
      await soscApi.setHybridMode(localOnly);
      await onRefresh();
      setNotice(
        localOnly
          ? 'Switched coordination mode to Local Standalone (local_fallback); local subsystems continue operating independently.'
          : 'Switched coordination mode to Hybrid and reconciled queued local mutations.'
      );
    } catch (err) {
      setNotice(`Error: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={Settings}
        title="Settings & Hybrid Topology"
        subtitle="Configure framework logging, registration TTL, storage backend inspection, AI provider modularity, and Domain 7 hybrid vs. local-standalone operating mode."
      />

      {notice ? (
        <div className="px-4 py-2.5 rounded-md border border-blue-200 bg-blue-50/50 text-xs text-blue-900">
          {notice}
        </div>
      ) : null}

      {/* Domain 7: Distributed and Hybrid Coordination */}
      <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">
              Hybrid Coordination &amp; Local Standalone Mode (Domain 7)
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">{hybrid.implementationBoundary}</p>
          </div>
          <div className="flex items-center gap-2">
            {hybrid.centralCoordinatorReachable ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => setLocalStandaloneMode(true)}
                className="px-3.5 py-2 text-xs font-medium text-amber-800 border border-amber-300 bg-amber-50 hover:bg-amber-100 rounded-md whitespace-nowrap disabled:opacity-50"
              >
                Switch to Local Standalone Mode
              </button>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => setLocalStandaloneMode(false)}
                className="px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap disabled:opacity-50"
              >
                Switch to Hybrid Mode &amp; Sync Queue
              </button>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs">
          <div>
            <div className="text-slate-500">Active Coordination Mode</div>
            <div className="mt-1">
              <StatusText
                label={hybrid.mode}
                mono
                tone={hybrid.mode === 'local_fallback' ? 'warning' : 'positive'}
              />
            </div>
          </div>
          <div>
            <div className="text-slate-500">Peer Nodes</div>
            <div className="mt-1 font-mono text-slate-900">
              {hybrid.peerNodesCount > 0 ? `${hybrid.peerNodesCount} connected` : 'Not available (single-node)'}
            </div>
          </div>
          <div>
            <div className="text-slate-500">Local Subsystems Preserved</div>
            <div className="mt-1 font-mono text-slate-900 tabular-nums">
              {hybrid.localSubsystems.filter((n: any) => n.localStatus !== 'offline').length} / {hybrid.localSubsystems.length}
            </div>
          </div>
          <div>
            <div className="text-slate-500">Queued Offline Mutations</div>
            <div className="mt-1 font-mono text-slate-900 tabular-nums">
              {hybrid.pendingSyncMutations.filter((m: any) => !m.synced).length} unsynced ({hybrid.pendingSyncMutations.length} total)
            </div>
          </div>
        </div>
      </section>

      {/* Framework Configuration */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4 text-xs">
          <h2 className="text-sm font-semibold text-slate-900">Framework &amp; Logging Configuration</h2>
          <div className="space-y-3">
            <label className="flex items-center justify-between gap-4">
              <span className="text-slate-700">Logging Verbosity</span>
              <select
                value={settings.logLevel}
                disabled={busy}
                onChange={(e) => updateSetting({ logLevel: e.target.value })}
                className="px-2.5 py-1.5 border border-slate-300 rounded bg-white font-mono"
              >
                <option value="debug">debug</option>
                <option value="info">info</option>
                <option value="warn">warn</option>
                <option value="error">error</option>
              </select>
            </label>

            <label className="flex items-center justify-between gap-4">
              <span className="text-slate-700">Registry TTL (seconds)</span>
              <select
                value={settings.registrationTtlSeconds}
                disabled={busy}
                onChange={(e) => updateSetting({ registrationTtlSeconds: Number(e.target.value) })}
                className="px-2.5 py-1.5 border border-slate-300 rounded bg-white font-mono"
              >
                <option value={300}>300</option>
                <option value={1800}>1800</option>
                <option value={3600}>3600</option>
                <option value={86400}>86400</option>
              </select>
            </label>

            <label className="flex items-center justify-between gap-4">
              <span className="text-slate-700">Enforce Approval for High-Sensitivity Scopes</span>
              <input
                type="checkbox"
                checked={settings.enforceApprovalForHighSensitivity}
                disabled={busy}
                onChange={(e) => updateSetting({ enforceApprovalForHighSensitivity: e.target.checked })}
                className="h-4 w-4 accent-blue-700"
              />
            </label>
          </div>
        </section>

        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4 text-xs">
          <h2 className="text-sm font-semibold text-slate-900">Storage, AI Providers &amp; Runtime Environment</h2>
          <dl className="space-y-2.5">
            <div className="flex justify-between gap-4">
              <dt className="text-slate-500">Storage Driver</dt>
              <dd className="font-mono text-slate-900">{storage.driver}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-slate-500">State Storage Path</dt>
              <dd className="font-mono text-slate-700 truncate max-w-xs">{storage.location}</dd>
            </div>
            {storage.workspaceRoot ? (
              <div className="flex justify-between gap-4">
                <dt className="text-slate-500">Workspace Root</dt>
                <dd className="font-mono text-slate-700 truncate max-w-xs">{storage.workspaceRoot}</dd>
              </div>
            ) : null}
            <div className="flex justify-between gap-4">
              <dt className="text-slate-500">Operator Auth Mode</dt>
              <dd className="font-mono text-slate-900">{environment.operatorAuthMode ?? 'Not available'}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-slate-500">Host &amp; Runtime</dt>
              <dd className="font-mono text-slate-900">
                {environment.hostname ? `${environment.hostname} · ` : ''}
                {environment.nodeVersion} ({environment.platform}
                {environment.arch ? `/${environment.arch}` : ''})
              </dd>
            </div>
            <div className="pt-2 border-t border-slate-100 space-y-1.5">
              <div className="text-slate-500">Registered Strategy Planners</div>
              {aiProviders.map((p: any) => (
                <div key={p.providerId} className="flex items-center justify-between gap-2">
                  <span className="text-slate-800">{p.providerName}</span>
                  <StatusText
                    label={p.available ? 'Available' : 'Unavailable'}
                    tone={p.available ? 'positive' : 'neutral'}
                  />
                </div>
              ))}
            </div>
          </dl>
        </section>
      </div>
    </div>
  );
}
