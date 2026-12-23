import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Laptop,
  Send,
  ShieldCheck,
  Smartphone,
  Tablet,
  Wifi,
} from 'lucide-react';
import { useState } from 'react';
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
  const [sending, setSending] = useState(false);
  const [showDetails, setShowDetails] = useState(false);
  const [result, setResult] = useState<{ tone: 'ok' | 'err'; text: string; detail?: string } | null>(null);

  const selectedTarget =
    connectedSystems.find((s) => s.systemId === targetSystemId) || connectedSystems[0] || null;
  const sourceSystem =
    connectedSystems.find((s) => s.systemId !== selectedTarget?.systemId) || selectedTarget || null;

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
      await soscApi.sendMessage({
        plane: 'data',
        sourceSystemId: sourceSystem?.systemId || selectedTarget.systemId,
        targetSystemId: selectedTarget.systemId,
        payloadType: 'everyday.shared_note',
        payload: {
          title: payloadTitle,
          message: content.trim(),
          sharedAt: new Date().toISOString(),
        },
      });
      await onRefresh();
      setResult({
        tone: 'ok',
        text: `Shared "${payloadTitle}" with ${getFriendlyDeviceName(selectedTarget)}.`,
        detail: `Delivered securely over SoSC verified coordination bus to ${selectedTarget.systemId}.`,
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
    </div>
  );
}
