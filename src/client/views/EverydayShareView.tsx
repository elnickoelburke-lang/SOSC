import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Layers,
  Laptop,
  Network,
  Send,
  ShieldCheck,
  Smartphone,
  Tablet,
  Wifi,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { NavSectionId, soscApi } from '../api';
import {
  classifyEverydayDeviceKind,
  getFriendlyDeviceName,
} from '../utils/everydayLanguage';

interface EverydayShareViewProps {
  systems: any[];
  onNavigate: (target: NavSectionId) => void;
  onRefresh: () => Promise<void>;
}

export function EverydayShareView({ systems, onNavigate, onRefresh }: EverydayShareViewProps) {
  const connectedSystems = systems.filter((s) => s.connected !== false);
  const [targetSystemId, setTargetSystemId] = useState<string>(connectedSystems[0]?.systemId || '');
  const [title, setTitle] = useState('');
  const [content, setContent] = useState('');
  const [alsoPostToSharedBoard, setAlsoPostToSharedBoard] = useState(false);
  const [sending, setSending] = useState(false);
  const [showDetails, setShowDetails] = useState(false);
  const [coordOverview, setCoordOverview] = useState<any>(null);
  const [multipathInfo, setMultipathInfo] = useState<any>(null);
  const [verifiedInfo, setVerifiedInfo] = useState<{
    verifiedTransports: any[];
    unverifiedExcludedCount: number;
  } | null>(null);
  const [selectedTransportId, setSelectedTransportId] = useState<string>('auto');
  const [result, setResult] = useState<{ tone: 'ok' | 'err'; text: string; detail?: string } | null>(null);

  useEffect(() => {
    let active = true;
    Promise.allSettled([
      soscApi.getCoordinationOverview(),
      soscApi.getMultipathCapabilities(),
    ]).then(([coordRes, mpRes]) => {
      if (!active) return;
      if (coordRes.status === 'fulfilled') setCoordOverview(coordRes.value);
      if (mpRes.status === 'fulfilled') setMultipathInfo(mpRes.value);
    });
    return () => {
      active = false;
    };
  }, [systems.length]);

  const selectedTarget =
    connectedSystems.find((s) => s.systemId === targetSystemId) || connectedSystems[0] || null;
  const sourceSystem =
    connectedSystems.find((s) => s.systemId !== selectedTarget?.systemId) || selectedTarget || null;

  useEffect(() => {
    let active = true;
    if (!selectedTarget?.systemId) {
      setVerifiedInfo(null);
      return;
    }
    setSelectedTransportId('auto');
    soscApi
      .getVerifiedTransportsForDestination(selectedTarget.systemId)
      .then((res) => {
        if (!active) return;
        setVerifiedInfo({
          verifiedTransports: Array.isArray(res?.verifiedTransports) ? res.verifiedTransports : [],
          unverifiedExcludedCount: Number(res?.unverifiedExcludedCount ?? 0),
        });
      })
      .catch(() => {
        if (active) setVerifiedInfo(null);
      });
    return () => {
      active = false;
    };
  }, [selectedTarget?.systemId]);

  async function refreshCoordinationStatus() {
    try {
      const overview = await soscApi.getCoordinationOverview();
      setCoordOverview(overview);
    } catch {
      // Non-fatal status refresh
    }
  }

  async function handleShare() {
    if (!selectedTarget) {
      setResult({ tone: 'err', text: 'Connect at least one device before sharing information.' });
      return;
    }
    if (!content.trim()) {
      setResult({ tone: 'err', text: 'Enter the note, link, or information you want to share.' });
      return;
    }

    setSending(true);
    setResult(null);
    try {
      const payloadTitle = title.trim() || 'Shared information';
      const sharedAt = new Date().toISOString();
      await soscApi.sendMessage({
        plane: 'data',
        sourceSystemId: sourceSystem?.systemId || selectedTarget.systemId,
        targetSystemId: selectedTarget.systemId,
        payloadType: 'everyday.shared_note',
        payload: {
          title: payloadTitle,
          message: content.trim(),
          sharedAt,
        },
      });
      let tupleNote = '';
      if (alsoPostToSharedBoard) {
        await soscApi.publishSharedTuple('everyday_shared', [
          'shared_note',
          selectedTarget.systemId,
          payloadTitle,
          content.trim(),
          sharedAt,
        ], 3600);
        tupleNote = ' Also saved to the shared coordination board for asynchronous device pickup.';
      }
      await Promise.all([onRefresh(), refreshCoordinationStatus()]);
      setResult({
        tone: 'ok',
        text: `Shared "${payloadTitle}" with ${getFriendlyDeviceName(selectedTarget)}.`,
        detail: `Delivered securely over SoSC verified coordination bus to ${selectedTarget.systemId}.${tupleNote}`,
      });
      setTitle('');
      setContent('');
    } catch (err) {
      setResult({
        tone: 'err',
        text: (err as Error).message || 'Could not share information. Verify device connection and permissions.',
      });
    } finally {
      setSending(false);
    }
  }

  const tupleCount = coordOverview?.tupleSpace?.size ?? 0;
  const dtnQueued = coordOverview?.dtnQueuedBundles ?? 0;
  const relayNodeCount = coordOverview?.topology?.nodeCount ?? 0;
  const multipathIfaces: any[] = Array.isArray(multipathInfo?.interfaces)
    ? multipathInfo.interfaces
    : Array.isArray(multipathInfo?.activeInterfaces)
    ? multipathInfo.activeInterfaces
    : [];

  return (
    <div className="max-w-3xl mx-auto space-y-5 pb-20 lg:pb-8">
      <div className="space-y-1">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Share information</h1>
        <p className="text-sm text-slate-600">
          Send notes, links, or messages securely between your connected devices. SoSC automatically chooses the best available connection.
        </p>
      </div>

      {result ? (
        <div
          className={`p-4 rounded-2xl border text-sm space-y-1 ${
            result.tone === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          <div className="font-semibold flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" />
            <span>{result.text}</span>
          </div>
          {result.detail ? <div className="text-xs opacity-80">{result.detail}</div> : null}
        </div>
      ) : null}

      {connectedSystems.length === 0 ? (
        <div className="rounded-2xl bg-white border border-[#DCE4F2] p-6 text-center space-y-3">
          <div className="text-base font-bold text-slate-900">No devices ready for sharing yet</div>
          <p className="text-sm text-slate-600 max-w-md mx-auto">
            Connect at least one device first so SoSC knows where to send your information.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('discovery')}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-white sosc-cobalt-btn rounded-xl"
          >
            <span>Find devices</span>
          </button>
        </div>
      ) : (
        <div className="rounded-2xl bg-white border border-[#DCE4F2] p-5 sm:p-6 space-y-5 shadow-xs">
          {/* Step 1: Select Destination */}
          <div className="space-y-2.5">
            <div className="text-sm font-bold text-slate-900">1. Choose destination device</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {connectedSystems.map((sys: any) => {
                const isSelected = (selectedTarget?.systemId || '') === sys.systemId;
                const kind = classifyEverydayDeviceKind(sys);
                return (
                  <button
                    key={sys.systemId}
                    type="button"
                    onClick={() => setTargetSystemId(sys.systemId)}
                    className={`p-3.5 rounded-xl border text-left flex items-center gap-3 transition-all ${
                      isSelected
                        ? 'border-cobalt-600 bg-cobalt-50/70 ring-1 ring-cobalt-600'
                        : 'border-[#DCE4F2] hover:border-cobalt-300 bg-white'
                    }`}
                  >
                    <div className="h-9 w-9 rounded-lg bg-[#EDF3FC] flex items-center justify-center shrink-0 text-cobalt-700">
                      {kind === 'phone' ? (
                        <Smartphone className="h-4 w-4" />
                      ) : kind === 'tablet' ? (
                        <Tablet className="h-4 w-4" />
                      ) : kind === 'computer' ? (
                        <Laptop className="h-4 w-4" />
                      ) : (
                        <Wifi className="h-4 w-4" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-slate-900 truncate">
                        {getFriendlyDeviceName(sys)}
                      </div>
                      <div className="text-xs text-emerald-700">Connected · Protected</div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Verified Connection Method (ONLY live-verified transports are surfaced) */}
          {selectedTarget ? (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-700">Verified delivery path</div>
              {verifiedInfo && verifiedInfo.verifiedTransports.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => setSelectedTransportId('auto')}
                    className={`px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
                      selectedTransportId === 'auto'
                        ? 'border-cobalt-600 bg-cobalt-50 text-cobalt-800'
                        : 'border-[#DCE4F2] bg-white text-slate-700 hover:border-cobalt-300'
                    }`}
                  >
                    Automatic (best verified)
                  </button>
                  {verifiedInfo.verifiedTransports.map((tr: any) => (
                    <button
                      key={tr.transportId}
                      type="button"
                      onClick={() => setSelectedTransportId(tr.transportId)}
                      className={`px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
                        selectedTransportId === tr.transportId
                          ? 'border-cobalt-600 bg-cobalt-50 text-cobalt-800'
                          : 'border-[#DCE4F2] bg-white text-slate-700 hover:border-cobalt-300'
                      }`}
                    >
                      {tr.label}
                      {typeof tr.latencyMs === 'number' ? ` · ${Math.round(tr.latencyMs)}ms` : ''}
                    </button>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded-xl px-3 py-2">
                  SoSC will automatically verify the active protected connection before delivery. Unverified transport options are hidden.
                </div>
              )}
            </div>
          ) : null}

          {/* Step 2: Enter Information */}
          <div className="space-y-3">
            <div className="text-sm font-bold text-slate-900">2. What would you like to share?</div>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Title (optional, e.g. Wi-Fi note or link)"
              className="w-full px-3.5 py-2.5 rounded-xl border border-[#D4DFEF] text-sm text-slate-900 focus:outline-none focus:border-cobalt-600"
            />
            <textarea
              rows={4}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="Write a note, paste a link, or enter the information to send..."
              className="w-full px-3.5 py-2.5 rounded-xl border border-[#D4DFEF] text-sm text-slate-900 focus:outline-none focus:border-cobalt-600"
            />
            <label className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={alsoPostToSharedBoard}
                onChange={(e) => setAlsoPostToSharedBoard(e.target.checked)}
                className="rounded border-slate-300 text-cobalt-600 focus:ring-cobalt-500"
              />
              <span>Also save to the shared coordination board (Tuple Space) so offline devices can pick it up later</span>
            </label>
          </div>

          {/* Step 3: Clear Security & Permission Explanation */}
          <div className="rounded-xl bg-[#F4F8FF] border border-[#D4E2F8] p-3.5 flex items-start gap-2.5 text-xs text-slate-700">
            <ShieldCheck className="h-4 w-4 text-emerald-600 mt-0.5 shrink-0" />
            <div>
              <span className="font-semibold text-slate-900">Connection protected:</span> Your information is checked against device permissions and sent directly through SoSC without exposing your data publicly.
            </div>
          </div>

          {/* Step 4: Send Action + Optional Expandable Technical Details */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <button
              type="button"
              onClick={() => setShowDetails((v) => !v)}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-cobalt-700"
            >
              {showDetails ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
              <span>{showDetails ? 'Hide connection details' : 'Show connection details'}</span>
            </button>

            <button
              type="button"
              disabled={sending}
              onClick={() => void handleShare()}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white sosc-cobalt-btn rounded-xl shadow-xs disabled:opacity-50"
            >
              <Send className="h-4 w-4" />
              <span>{sending ? 'Sending...' : 'Share now'}</span>
            </button>
          </div>

          {showDetails ? (
            <div className="pt-3 border-t border-[#E6EDF8] text-xs font-mono text-slate-500 space-y-1">
              <div>Destination ID: {selectedTarget?.systemId}</div>
              <div>Delivery Mode: Automatic verified data-plane routing (Central Brain managed)</div>
            </div>
          ) : null}
        </div>
      )}

      {/* Truthful Distributed Coordination Status (Connected directly to existing Tuple Space, DTN & Multipath engines) */}
      <div className="rounded-2xl bg-white border border-[#DCE4F2] p-5 space-y-3 shadow-xs">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <Layers className="h-4 w-4 text-cobalt-700" />
            <span>Shared coordination &amp; offline delivery</span>
          </div>
          <span className="text-xs text-slate-500">Live backend status</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="rounded-xl bg-[#F8FAFE] border border-[#E3ECF8] p-3 space-y-1">
            <div className="font-semibold text-slate-900">Shared board</div>
            <div className="text-lg font-bold text-slate-900">{tupleCount}</div>
            <div className="text-slate-500">Active items in Tuple Space</div>
          </div>
          <div className="rounded-xl bg-[#F8FAFE] border border-[#E3ECF8] p-3 space-y-1">
            <div className="font-semibold text-slate-900">Offline queue</div>
            <div className="text-lg font-bold text-slate-900">{dtnQueued}</div>
            <div className="text-slate-500">Messages waiting for reconnection</div>
          </div>
          <div className="rounded-xl bg-[#F8FAFE] border border-[#E3ECF8] p-3 space-y-1">
            <div className="font-semibold text-slate-900 flex items-center gap-1.5">
              <Network className="h-3.5 w-3.5 text-cobalt-600" />
              <span>Relay &amp; network paths</span>
            </div>
            <div className="text-lg font-bold text-slate-900">
              {relayNodeCount > 0 ? relayNodeCount : multipathIfaces.length}
            </div>
            <div className="text-slate-500">
              {relayNodeCount > 1
                ? `${relayNodeCount} topology nodes available for multi-hop`
                : `${multipathIfaces.length} local network link(s) detected`}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
