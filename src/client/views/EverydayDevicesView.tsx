import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Globe,
  Laptop,
  Plus,
  Search,
  ShieldCheck,
  Smartphone,
  Tablet,
  Trash2,
  Wifi,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { NavSectionId, soscApi } from '../api';
import {
  classifyEverydayDeviceKind,
  getEverydayCapabilitySummary,
  getEverydayDeviceStatus,
  getFriendlyDeviceName,
  getFriendlyDeviceTypeLabel,
} from '../utils/everydayLanguage';

interface EverydayDevicesViewProps {
  systems: any[];
  discoveryHistory: any[];
  securityData: any;
  initialMode?: 'connected' | 'find';
  initialSelectedSystemId?: string | null;
  onNavigate: (target: NavSectionId) => void;
  onSwitchToAdvanced: () => void;
  onRefresh: () => Promise<void>;
}

export function EverydayDevicesView({
  systems,
  discoveryHistory,
  securityData,
  initialMode = 'connected',
  initialSelectedSystemId = null,
  onNavigate,
  onSwitchToAdvanced,
  onRefresh,
}: EverydayDevicesViewProps) {
  const [tab, setTab] = useState<'connected' | 'find'>(initialMode);
  const [selectedId, setSelectedId] = useState<string | null>(initialSelectedSystemId);
  const [remoteUrl, setRemoteUrl] = useState('');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [showTechIds, setShowTechIds] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    setTab(initialMode);
  }, [initialMode]);

  useEffect(() => {
    if (initialSelectedSystemId) {
      setSelectedId(initialSelectedSystemId);
      setTab('connected');
    }
  }, [initialSelectedSystemId]);

  const pendingTargetIds = useMemo(
    () =>
      new Set<string>(
        (securityData?.requests ?? [])
          .filter((r: any) => r.status === 'pending')
          .map((r: any) => String(r.targetSystemId || ''))
      ),
    [securityData]
  );

  // Deduplicated discovered candidates from real discovery history
  const discoveredCandidates = useMemo(() => {
    const registeredIds = new Set(systems.map((s) => s.systemId));
    const map = new Map<string, any>();
    for (const ev of discoveryHistory ?? []) {
      for (const cand of ev?.discoveredSystems ?? []) {
        if (!cand?.systemId) continue;
        if (!map.has(cand.systemId)) {
          map.set(cand.systemId, {
            ...cand,
            alreadyConnected: registeredIds.has(cand.systemId) || Boolean(cand.alreadyRegistered),
          });
        }
      }
    }
    return Array.from(map.values());
  }, [discoveryHistory, systems]);

  async function runFindAction(kind: 'local' | 'lan' | 'remote') {
    setBusyAction(kind);
    setFeedback(null);
    try {
      if (kind === 'local') {
        const res = await soscApi.discoverLocalHost();
        await onRefresh();
        const count = res?.discoveredSystems?.length ?? 0;
        setFeedback({
          tone: 'ok',
          text:
            count > 0
              ? `Found ${count} device option${count === 1 ? '' : 's'} on this computer. Select Connect below.`
              : 'This device was checked and is already up to date.',
        });
      } else if (kind === 'lan') {
        const res = await soscApi.discoverLanMdns(1500);
        await onRefresh();
        const count = res?.discoveredSystems?.length ?? 0;
        setFeedback({
          tone: 'ok',
          text:
            count > 0
              ? `Found ${count} nearby device${count === 1 ? '' : 's'} on your network.`
              : 'No new nearby devices responded on this network right now. Make sure the other device is turned on and on the same Wi-Fi.',
        });
      } else if (kind === 'remote') {
        if (!remoteUrl.trim()) {
          setFeedback({ tone: 'err', text: 'Enter the web address of the device you want to connect.' });
          return;
        }
        const res = await soscApi.discoverRemoteHttp(remoteUrl.trim());
        await onRefresh();
        setFeedback({
          tone: res?.probeSucceeded === false ? 'err' : 'ok',
          text:
            res?.probeSucceeded === false
              ? res?.notes || 'Could not reach that address. Check the address and try again.'
              : 'Device found! You can connect it from the list below.',
        });
      }
    } catch (err) {
      setFeedback({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyAction(null);
    }
  }

  async function handleConnectCandidate(cand: any) {
    setBusyAction(`connect:${cand.systemId}`);
    setFeedback(null);
    try {
      const origin = String(cand.origin || '');
      if (origin === 'local_host') {
        await soscApi.registerConnector('host_runtime', cand.endpointUri);
      } else if (cand.endpointUri && /^https?:\/\//i.test(String(cand.endpointUri))) {
        await soscApi.registerConnector('remote_rest', cand.endpointUri);
      } else {
        await soscApi.registerConnector('workspace_inbox', cand.endpointUri);
      }
      await onRefresh();
      setFeedback({
        tone: 'ok',
        text: `${cand.name || 'Device'} is now connected and ready to use.`,
      });
      setTab('connected');
    } catch (err) {
      setFeedback({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyAction(null);
    }
  }

  async function handleDisconnectDevice(systemId: string, friendlyName: string) {
    setBusyAction(`remove:${systemId}`);
    setFeedback(null);
    try {
      await soscApi.unregisterSystem(systemId);
      await onRefresh();
      setFeedback({ tone: 'ok', text: `Disconnected ${friendlyName}.` });
      if (selectedId === systemId) setSelectedId(null);
    } catch (err) {
      setFeedback({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusyAction(null);
    }
  }

  return (
    <div className="max-w-3xl mx-auto space-y-5 pb-20 lg:pb-8">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Your devices</h1>
          <p className="text-sm text-slate-600 mt-0.5">
            See connected devices, discover new ones, and check what each device can do.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setTab(tab === 'connected' ? 'find' : 'connected')}
          className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-semibold text-white sosc-cobalt-btn rounded-xl shadow-xs"
        >
          {tab === 'connected' ? <Plus className="h-4 w-4" /> : <CheckCircle2 className="h-4 w-4" />}
          <span>{tab === 'connected' ? 'Connect another device' : 'View connected devices'}</span>
        </button>
      </div>

      {/* Simple 2-Tab Switcher */}
      <div className="inline-flex rounded-xl bg-white border border-[#DCE4F2] p-1 gap-1">
        <button
          type="button"
          onClick={() => setTab('connected')}
          className={`px-4 py-2 rounded-lg text-sm font-semibold transition-colors ${
            tab === 'connected'
              ? 'sosc-cobalt-header text-white'
              : 'text-slate-600 hover:text-cobalt-700'
          }`}
        >
          Connected ({systems.length})
        </button>
        <button
          type="button"
          onClick={() => setTab('find')}
          className={`px-4 py-2 rounded-lg text-sm font-semibold transition-colors ${
            tab === 'find'
              ? 'sosc-cobalt-header text-white'
              : 'text-slate-600 hover:text-cobalt-700'
          }`}
        >
          Find devices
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

      {tab === 'connected' ? (
        systems.length === 0 ? (
          <div className="rounded-2xl bg-white border border-[#DCE4F2] p-6 text-center space-y-3">
            <div className="text-base font-bold text-slate-900">No devices connected yet</div>
            <p className="text-sm text-slate-600 max-w-md mx-auto">
              Switch to Find devices to connect this computer, your phone, or another device on your network.
            </p>
            <button
              type="button"
              onClick={() => setTab('find')}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-white sosc-cobalt-btn rounded-xl"
            >
              <Search className="h-4 w-4" />
              <span>Find devices</span>
            </button>
          </div>
        ) : (
          <div className="space-y-3">
            {systems.map((sys: any) => {
              const kind = classifyEverydayDeviceKind(sys);
              const friendlyName = getFriendlyDeviceName(sys);
              const status = getEverydayDeviceStatus(sys, pendingTargetIds);
              const capabilities = getEverydayCapabilitySummary(sys);
              const isExpanded = selectedId === sys.systemId;

              return (
                <div
                  key={sys.systemId}
                  className="rounded-2xl bg-white border border-[#DCE4F2] shadow-xs overflow-hidden"
                >
                  <button
                    type="button"
                    onClick={() => setSelectedId(isExpanded ? null : sys.systemId)}
                    className="w-full p-4 sm:p-5 flex items-center justify-between gap-3 text-left hover:bg-[#FAFBFD] transition-colors"
                  >
                    <div className="flex items-center gap-3.5 min-w-0">
                      <div className="h-11 w-11 rounded-xl bg-[#EDF3FC] text-cobalt-700 flex items-center justify-center shrink-0">
                        {kind === 'phone' ? (
                          <Smartphone className="h-5 w-5" />
                        ) : kind === 'tablet' ? (
                          <Tablet className="h-5 w-5" />
                        ) : kind === 'computer' ? (
                          <Laptop className="h-5 w-5" />
                        ) : (
                          <Wifi className="h-5 w-5" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <div className="text-sm sm:text-base font-bold text-slate-900 truncate">
                          {friendlyName}
                        </div>
                        <div className="text-xs text-slate-500 mt-0.5">
                          {getFriendlyDeviceTypeLabel(kind)} · {status}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0">
                      <span
                        className={`inline-flex items-center gap-1.5 text-xs font-semibold ${
                          status === 'Connected'
                            ? 'text-emerald-700'
                            : status === 'Needs permission'
                            ? 'text-amber-700'
                            : 'text-slate-500'
                        }`}
                      >
                        <span
                          className={`h-2 w-2 rounded-full ${
                            status === 'Connected'
                              ? 'bg-emerald-500'
                              : status === 'Needs permission'
                              ? 'bg-amber-500'
                              : 'bg-slate-400'
                          }`}
                        />
                        {status === 'Connected' ? 'Online' : status}
                      </span>
                      {isExpanded ? (
                        <ChevronUp className="h-4 w-4 text-slate-400" />
                      ) : (
                        <ChevronDown className="h-4 w-4 text-slate-400" />
                      )}
                    </div>
                  </button>

                  {isExpanded ? (
                    <div className="px-5 pb-5 pt-3 border-t border-[#EDF2FA] bg-[#FAFBFD] space-y-4">
                      <div>
                        <div className="text-xs font-bold text-slate-700 mb-2">What this device can do</div>
                        <ul className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs text-slate-700">
                          {capabilities.map((cap) => (
                            <li key={cap} className="flex items-center gap-2">
                              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600 shrink-0" />
                              <span>{cap}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div className="text-xs text-slate-600 flex items-center gap-2">
                        <ShieldCheck className="h-4 w-4 text-emerald-600 shrink-0" />
                        <span>Device verified. SoSC is automatically maintaining the best available connection.</span>
                      </div>

                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            onClick={() => onNavigate('share')}
                            className="px-3.5 py-2 text-xs font-semibold text-white sosc-cobalt-btn rounded-lg"
                          >
                            Share information
                          </button>
                          <button
                            type="button"
                            onClick={() => onNavigate('security')}
                            className="px-3.5 py-2 text-xs font-semibold text-cobalt-700 bg-white border border-cobalt-200 hover:bg-cobalt-50 rounded-lg"
                          >
                            Manage access
                          </button>
                        </div>

                        <button
                          type="button"
                          disabled={busyAction !== null}
                          onClick={() => void handleDisconnectDevice(sys.systemId, friendlyName)}
                          className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-red-700 bg-red-50 border border-red-200 hover:bg-red-100 rounded-lg disabled:opacity-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>Disconnect</span>
                        </button>
                      </div>

                      <button
                        type="button"
                        onClick={() => setShowTechIds((v) => !v)}
                        className="text-[11px] text-slate-400 hover:text-cobalt-700"
                      >
                        {showTechIds ? 'Hide technical details' : 'Show technical details'}
                      </button>
                      {showTechIds ? (
                        <div className="text-[11px] font-mono text-slate-500">
                          ID: {sys.systemId} · Origin: {sys.contract?.origin || 'standard'}
                        </div>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        )
      ) : (
        <div className="space-y-4">
          {/* Guided Find Devices Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <div className="rounded-2xl bg-white border border-[#DCE4F2] p-5 space-y-3">
              <div className="h-10 w-10 rounded-xl bg-cobalt-50 text-cobalt-700 flex items-center justify-center">
                <Laptop className="h-5 w-5" />
              </div>
              <div>
                <div className="text-sm font-bold text-slate-900">Check this device</div>
                <p className="text-xs text-slate-600 mt-0.5">
                  Detect this computer or phone so it can share and coordinate with your other devices.
                </p>
              </div>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => void runFindAction('local')}
                className="w-full py-2 text-xs font-semibold text-white sosc-cobalt-btn rounded-xl disabled:opacity-50"
              >
                {busyAction === 'local' ? 'Checking...' : 'Check this device'}
              </button>
            </div>

            <div className="rounded-2xl bg-white border border-[#DCE4F2] p-5 space-y-3">
              <div className="h-10 w-10 rounded-xl bg-cobalt-50 text-cobalt-700 flex items-center justify-center">
                <Wifi className="h-5 w-5" />
              </div>
              <div>
                <div className="text-sm font-bold text-slate-900">Search nearby network</div>
                <p className="text-xs text-slate-600 mt-0.5">
                  Look for phones, laptops, or smart devices connected to the same Wi-Fi network.
                </p>
              </div>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => void runFindAction('lan')}
                className="w-full py-2 text-xs font-semibold text-cobalt-700 bg-cobalt-50 hover:bg-cobalt-100 border border-cobalt-200 rounded-xl disabled:opacity-50"
              >
                {busyAction === 'lan' ? 'Searching...' : 'Search nearby devices'}
              </button>
            </div>
          </div>

          {/* Connect by Address */}
          <div className="rounded-2xl bg-white border border-[#DCE4F2] p-5 space-y-3">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Globe className="h-4 w-4 text-cobalt-700" />
              <span>Connect a device by address</span>
            </div>
            <p className="text-xs text-slate-600">
              If another device running SoSC gave you a connection address, enter it below.
            </p>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <input
                type="text"
                value={remoteUrl}
                onChange={(e) => setRemoteUrl(e.target.value)}
                placeholder="https://device-address:3000"
                className="flex-1 px-3.5 py-2 rounded-xl border border-[#D4DFEF] text-sm focus:outline-none focus:border-cobalt-600"
              />
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => void runFindAction('remote')}
                className="px-4 py-2 text-xs font-semibold text-white sosc-cobalt-btn rounded-xl whitespace-nowrap disabled:opacity-50"
              >
                {busyAction === 'remote' ? 'Checking...' : 'Find device'}
              </button>
            </div>
          </div>

          {/* Discovered Candidates Ready to Connect */}
          {discoveredCandidates.length > 0 ? (
            <div className="rounded-2xl bg-white border border-[#DCE4F2] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-[#E6EDF8] text-sm font-bold text-slate-900">
                Available devices found
              </div>
              <div className="divide-y divide-[#EDF2FA]">
                {discoveredCandidates.map((cand: any) => (
                  <div
                    key={cand.systemId}
                    className="px-5 py-3.5 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-slate-900 truncate">
                        {cand.name || 'Available device'}
                      </div>
                      <div className="text-xs text-slate-500">
                        {cand.alreadyConnected ? 'Already connected' : 'Ready to connect'}
                      </div>
                    </div>
                    {cand.alreadyConnected ? (
                      <span className="text-xs font-semibold text-emerald-700">Connected</span>
                    ) : (
                      <button
                        type="button"
                        disabled={busyAction !== null}
                        onClick={() => void handleConnectCandidate(cand)}
                        className="px-3.5 py-1.5 text-xs font-semibold text-white sosc-cobalt-btn rounded-lg disabled:opacity-50"
                      >
                        {busyAction === `connect:${cand.systemId}` ? 'Connecting...' : 'Connect'}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          <div className="text-xs text-slate-500 flex items-center justify-between px-1">
            <span>Looking for Bluetooth, USB, or hardware diagnostic scans?</span>
            <button
              type="button"
              onClick={onSwitchToAdvanced}
              className="font-semibold text-cobalt-700 hover:underline"
            >
              Open Advanced Mode
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
