import {
  CheckCircle2,
  Cpu,
  History,
  Layers,
  PackageCheck,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { useState } from 'react';
import { soscApi } from '../api';
import { CobaltModuleCard, KpiStripCard, SurfaceCard } from '../components/PanelPrimitives';
import { StatusText } from '../components/StatusLabel';

interface UmadeViewProps {
  data: any;
  onRefresh: () => Promise<void>;
}

export function UmadeView({ data, onRefresh }: UmadeViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading UMADE multi-architecture runtime profile...</div>;
  }

  const host = data.hostProfile ?? {};
  const summary = data.summary ?? {};
  const targetsMatrix: any[] = data.supportedTargetsMatrix ?? [];
  const binaries: any[] = data.binaries ?? [];
  const liveSelections: any[] = data.liveSelections ?? [];
  const translationEngines: any[] = host.translationEngines ?? [];
  const deployments: any[] = data.deployments ?? [];
  const activeComponents: any[] = data.activeComponents ?? [];

  async function handleRollback(componentId: string, targetNodeId: string) {
    setBusyId(`rb:${componentId}`);
    setNotice(null);
    try {
      const res = await soscApi.rollbackUmadeComponent({
        componentId,
        targetNodeId,
        reason: 'Operator initiated verified rollback from UMADE console',
      });
      await onRefresh();
      setNotice({
        tone: res.status === 'rolled_back' ? 'ok' : 'err',
        text:
          res.status === 'rolled_back'
            ? `Rolled back ${componentId} from v${res.fromVersion} to v${res.toVersion}.`
            : res.reason || 'Rollback rejected.',
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyId(null);
    }
  }

  return (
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

      {/* Summary KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiStripCard
          label="Detected Host Target"
          value={`${host.os || 'unknown'}/${host.cpuArch || 'unknown'}`}
          subtext={host.abi || 'unknown ABI'}
          tone="cobalt"
          icon={Cpu}
        />
        <KpiStripCard
          label="Supported CI Targets"
          value={summary.supportedTargetsCount ?? targetsMatrix.length}
          subtext="Android · Linux · Win · macOS"
          tone="slate"
          icon={Layers}
        />
        <KpiStripCard
          label="Signed Manifest Binaries"
          value={summary.availableBinaries ?? binaries.length}
          subtext={`${summary.trustedPublishers ?? 0} trusted publisher(s)`}
          tone="emerald"
          icon={PackageCheck}
        />
        <KpiStripCard
          label="Translation Engines Ready"
          value={`${summary.availableTranslationEngines ?? 0}/${translationEngines.length}`}
          subtext={`${summary.deploymentsCount ?? deployments.length} deployment record(s)`}
          tone="violet"
          icon={Wrench}
        />
      </div>

      {/* Detected Device Architecture + Translation Availability */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        <CobaltModuleCard
          title="Detected Device Architecture & ABI"
          icon={Cpu}
          className="xl:col-span-6"
        >
          <div className="space-y-3 text-xs">
            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <dt className="text-slate-500">CPU Architecture / Word Size</dt>
                <dd className="font-mono font-semibold text-slate-900 mt-0.5">
                  {host.cpuArch} ({host.wordSizeBits}-bit, {host.endianness})
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Operating System &amp; Version</dt>
                <dd className="font-mono font-semibold text-slate-900 mt-0.5">
                  {host.osName} ({host.osVersion})
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">ABI Identifier</dt>
                <dd className="font-mono font-semibold text-cobalt-700 mt-0.5">{host.abi}</dd>
              </div>
              <div>
                <dt className="text-slate-500">Calling Convention &amp; Libc</dt>
                <dd className="font-mono text-slate-900 mt-0.5">
                  {host.callingConvention}
                  {host.libcVersion ? ` (${host.libcVersion})` : ''}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Runtime Environment</dt>
                <dd className="font-mono text-slate-900 mt-0.5">
                  {host.runtimeEnvironment?.runtime} {host.runtimeEnvironment?.version}
                  {host.runtimeEnvironment?.isContainerized ? ' · container' : ''}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500">Native Execution &amp; Hardware Check</dt>
                <dd className="mt-0.5">
                  <StatusText
                    label={`${host.nativeExecutionSupported ? 'Native Ready' : 'Unsupported'} · ${host.hardwareValidation}`}
                    tone={host.nativeExecutionSupported ? 'positive' : 'negative'}
                    mono
                  />
                </dd>
              </div>
            </dl>

            <div className="pt-2 border-t border-[#E6EDF8]">
              <div className="text-slate-500 font-medium mb-1">Verified Dependencies Present</div>
              <div className="font-mono text-[11px] text-slate-700">
                {(host.availableDependencies ?? []).join(' · ') || 'None detected'}
              </div>
            </div>

            <div className="pt-2 border-t border-[#E6EDF8]">
              <div className="text-slate-500 font-medium mb-1">Detected Instruction-Set Capabilities</div>
              <div className="font-mono text-[11px] text-slate-600 break-words">
                {(host.instructionSetCapabilities ?? []).slice(0, 18).join(' · ') || 'Base ISA only'}
              </div>
            </div>

            <div className="pt-2 border-t border-[#E6EDF8]">
              <div className="text-slate-500 font-medium mb-1">Security &amp; OS Restrictions</div>
              <ul className="space-y-1 text-[11px] text-slate-600">
                {(host.restrictions?.notes ?? []).map((note: string, idx: number) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <ShieldCheck className="h-3.5 w-3.5 text-cobalt-600 shrink-0 mt-0.5" />
                    <span>{note}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </CobaltModuleCard>

        <CobaltModuleCard
          title="Translation & Emulation Infrastructure"
          icon={Wrench}
          className="xl:col-span-6"
        >
          <div className="space-y-2.5 text-xs">
            <p className="text-slate-600">
              Integrated directly with SoSC runtime probes (`FEX-Emu`, `Box64`, `QEMU User-Mode`, `Rosetta 2`, `Windows Prism`). Translation is only proposed when no compatible native binary exists and always requires explicit operator authorization.
            </p>
            <div className="divide-y divide-[#EDF2FA] border border-[#E6EDF8] rounded-lg overflow-hidden">
              {translationEngines.map((eng: any) => (
                <div key={eng.engineId} className="px-3.5 py-2.5 bg-white flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900">
                      {eng.name}{' '}
                      <span className="font-mono text-[11px] text-slate-400">({eng.engineId})</span>
                    </div>
                    <div className="text-[11px] text-slate-600 mt-0.5">{eng.notes}</div>
                    <div className="font-mono text-[10.5px] text-slate-500 mt-0.5">
                      Overhead: {eng.estimatedOverhead} · ~{eng.memoryOverheadMb}MB · Guests:{' '}
                      {(eng.supportedGuestTargets ?? [])
                        .map((g: any) => `${g.os}/${g.cpuArch}`)
                        .join(', ')}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <StatusText
                      label={eng.available ? 'AVAILABLE' : 'NOT INSTALLED'}
                      tone={eng.available ? 'positive' : 'neutral'}
                      mono
                    />
                    <div className="text-[10.5px] font-mono text-slate-500 mt-0.5">
                      {eng.authorized ? 'Policy: Allowed' : 'Policy: Blocked'}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </CobaltModuleCard>
      </div>

      {/* Supported Multi-Architecture Target Matrix */}
      <SurfaceCard
        title="Supported Multi-Architecture Build & Execution Matrix"
        subtitle="Real source-backed targets built by GitHub Actions (hardware validation marked PENDING where physical hardware was not tested)"
        icon={Layers}
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#F6F9FE] border-b border-[#E5ECF7] text-slate-600">
              <tr>
                <th className="py-2.5 px-4 font-semibold">Operating System</th>
                <th className="py-2.5 px-4 font-semibold">CPU Architecture</th>
                <th className="py-2.5 px-4 font-semibold">ABI Target</th>
                <th className="py-2.5 px-4 font-semibold">Source Component &amp; Toolchain</th>
                <th className="py-2.5 px-4 font-semibold text-right">Hardware Validation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EDF2FA]">
              {targetsMatrix.map((row: any) => (
                <tr key={`${row.os}-${row.abi}`} className="hover:bg-cobalt-50/40">
                  <td className="py-2.5 px-4 font-semibold capitalize text-slate-900">{row.os}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-800">{row.arch}</td>
                  <td className="py-2.5 px-4 font-mono text-cobalt-700">{row.abi}</td>
                  <td className="py-2.5 px-4 text-slate-600">{row.sourceComponent}</td>
                  <td className="py-2.5 px-4 text-right font-mono">
                    <StatusText
                      label={row.hardwareValidation}
                      mono
                      tone={row.hardwareValidation === 'VERIFIED_ON_HOST' ? 'positive' : 'warning'}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </SurfaceCard>

      {/* Available Signed Binaries & Live Selection Targets */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <SurfaceCard
          title="Available Signed Manifest Binaries"
          subtitle="Schema-validated (v1.0.0) binary entries with Ed25519 signature and SHA-256 checksums"
          icon={PackageCheck}
          className="xl:col-span-7"
        >
          {binaries.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">
              No signed UMADE deployment manifests registered in this session yet. Register a trusted Ed25519 publisher and signed manifest via `/api/v1/umade/publishers` and `/api/v1/umade/manifests` or import the CI release manifest.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#F6F9FE] border-b border-[#E5ECF7] text-slate-600">
                  <tr>
                    <th className="py-2.5 px-4 font-semibold">Component</th>
                    <th className="py-2.5 px-3 font-semibold">OS / Arch / ABI</th>
                    <th className="py-2.5 px-3 font-semibold">SHA-256</th>
                    <th className="py-2.5 px-4 font-semibold text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EDF2FA] font-mono">
                  {binaries.map((b: any) => (
                    <tr key={b.entryId} className="hover:bg-cobalt-50/40">
                      <td className="py-2.5 px-4">
                        <div className="font-sans font-semibold text-slate-900">{b.componentId}</div>
                        <div className="text-[11px] text-slate-500">v{b.version} · {b.fileFormat}</div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-700 whitespace-nowrap">
                        {b.os}/{b.cpuArch} ({b.abi})
                      </td>
                      <td className="py-2.5 px-3 text-slate-500">{String(b.sha256 || '').slice(0, 14)}…</td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <StatusText
                          label={b.compatibilityStatus}
                          mono
                          tone={
                            b.compatibilityStatus === 'verified_native'
                              ? 'positive'
                              : b.compatibilityStatus === 'revoked' || b.compatibilityStatus === 'incompatible'
                              ? 'negative'
                              : 'cobalt'
                          }
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </SurfaceCard>

        <SurfaceCard
          title="Selected Execution Targets & Rollback"
          subtitle="Live compatibility evaluation for this host and active component versions"
          icon={CheckCircle2}
          className="xl:col-span-5"
          bodyClassName="p-4 space-y-4 text-xs"
        >
          {liveSelections.length === 0 ? (
            <div className="text-slate-500">
              Once a signed manifest is registered, UMADE evaluates every component against this device&apos;s verified OS, CPU architecture, ABI, dependencies, and trust state here.
            </div>
          ) : (
            <div className="space-y-2.5">
              {liveSelections.map((sel: any) => (
                <div key={sel.componentId} className="p-3 rounded-lg border border-[#E5ECF7] bg-[#FAFBFD] space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-900">{sel.componentId}</span>
                    <StatusText
                      label={sel.selectedMode}
                      mono
                      tone={
                        sel.selectedMode === 'native'
                          ? 'positive'
                          : sel.selectedMode === 'translation_available'
                          ? 'violet'
                          : 'negative'
                      }
                    />
                  </div>
                  {sel.selectedEntry ? (
                    <div className="font-mono text-[11px] text-cobalt-700">
                      Target: {sel.selectedEntry.os}/{sel.selectedEntry.cpuArch} ({sel.selectedEntry.abi}) v{sel.selectedEntry.version}
                    </div>
                  ) : (
                    <div className="text-[11px] text-red-700">
                      {(sel.rejectionReasons ?? []).slice(0, 2).join(' ')}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {activeComponents.length > 0 ? (
            <div className="pt-3 border-t border-[#E6EDF8] space-y-2">
              <div className="font-semibold text-slate-800">Active Deployed Versions</div>
              {activeComponents.map((ac: any) => (
                <div key={ac.key} className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-white border border-[#E5ECF7]">
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900 truncate">{ac.componentId}</div>
                    <div className="font-mono text-[11px] text-slate-500">
                      v{ac.currentVersion} · node={ac.targetNodeId} · {ac.history?.length ?? 1} rev(s)
                    </div>
                  </div>
                  {(ac.history?.length ?? 0) >= 2 ? (
                    <button
                      type="button"
                      disabled={busyId !== null}
                      onClick={() => void handleRollback(ac.componentId, ac.targetNodeId)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold text-violet-700 bg-violet-50 border border-violet-200 hover:bg-violet-100 rounded-md whitespace-nowrap disabled:opacity-50"
                    >
                      <RotateCcw className="h-3 w-3" />
                      <span>Rollback</span>
                    </button>
                  ) : null}
                </div>
              ))}
            </div>
          ) : null}
        </SurfaceCard>
      </div>

      {/* Deployment History, Verification & Execution Status */}
      <SurfaceCard
        title="Deployment History, Verification Results & Execution Status"
        subtitle="Every deployment passes Ed25519 signature, SHA-256 integrity, SecurityEngine authorization, and URAL arbitration"
        icon={History}
      >
        {deployments.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">
            No UMADE deployment executions recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F6F9FE] border-b border-[#E5ECF7] text-slate-600">
                <tr>
                  <th className="py-2.5 px-4 font-semibold">Deployment</th>
                  <th className="py-2.5 px-3 font-semibold">Target / Mode</th>
                  <th className="py-2.5 px-3 font-semibold">Verification Gates</th>
                  <th className="py-2.5 px-3 font-semibold">Execution</th>
                  <th className="py-2.5 px-4 font-semibold text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EDF2FA]">
                {deployments.map((dep: any) => (
                  <tr key={dep.deploymentId} className="hover:bg-cobalt-50/40">
                    <td className="py-2.5 px-4">
                      <div className="font-semibold text-slate-900">
                        {dep.componentId} <span className="font-mono text-slate-500">v{dep.version}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{dep.reason}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-700 whitespace-nowrap">
                      {dep.actualEnvironment?.os}/{dep.actualEnvironment?.cpuArch} · {dep.executionMode}
                      {dep.translationEngineUsed ? ` (${dep.translationEngineUsed})` : ''}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                      sig:{dep.verification?.signatureValid ? 'ok' : 'no'} · sha:{dep.verification?.checksumVerified ? 'ok' : 'no'} · auth:{dep.verification?.permissionAuthorized ? 'ok' : 'no'} · ural:{dep.verification?.arbitrationGranted ? 'ok' : 'no'}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600">
                      {dep.executionResult?.executed
                        ? `exit=${dep.executionResult.exitCode} (${dep.executionResult.durationMs}ms)`
                        : 'staged'}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <StatusText
                        label={dep.status}
                        mono
                        tone={dep.status === 'succeeded' ? 'positive' : 'negative'}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SurfaceCard>
    </div>
  );
}
