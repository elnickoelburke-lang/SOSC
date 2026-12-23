import { Check, Copy, X } from 'lucide-react';
import { useState } from 'react';
import { NavSectionId } from '../api';
import { NAV_ITEMS } from './Sidebar';

interface InspectorDrawerProps {
  open: boolean;
  onClose: () => void;
  active: NavSectionId;
  endpointPath: string;
  payload: unknown;
  lastUpdatedIso: string | null;
}

export function InspectorDrawer({
  open,
  onClose,
  active,
  endpointPath,
  payload,
  lastUpdatedIso,
}: InspectorDrawerProps) {
  const [copied, setCopied] = useState(false);

  if (!open) return null;

  const navItem = NAV_ITEMS.find((i) => i.id === active);
  const serialized = JSON.stringify(payload ?? { status: 'no_data_loaded' }, null, 2);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(serialized);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard unavailable in restricted context
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex justify-end" role="dialog" aria-label="Technical State Inspector">
      <button
        type="button"
        aria-label="Close technical inspector"
        onClick={onClose}
        className="flex-1 bg-slate-900/20"
      />
      <aside className="w-full max-w-xl bg-white border-l border-slate-200 h-full flex flex-col shadow-xl">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="text-xs font-medium text-violet-700">Technical Observability</div>
            <h2 className="text-sm font-semibold text-slate-900 truncate">
              {navItem?.label ?? active} — Live Underlying State
            </h2>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copied ? 'Copied' : 'Copy JSON'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close inspector"
              className="p-1.5 text-slate-500 hover:text-slate-900 rounded"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="px-5 py-3 bg-slate-50 border-b border-slate-200 text-xs flex flex-wrap items-center justify-between gap-2 font-mono">
          <span className="text-cobalt-700">GET {endpointPath}</span>
          <span className="text-slate-500 tabular-nums">
            {lastUpdatedIso ? `Synced ${lastUpdatedIso.slice(11, 19)} UTC` : 'Pending sync'}
          </span>
        </div>

        <div className="flex-1 overflow-auto p-5 bg-white">
          <pre className="text-xs font-mono text-slate-800 leading-relaxed whitespace-pre-wrap break-words">
            {serialized}
          </pre>
        </div>
      </aside>
    </div>
  );
}
