import {
  Boxes,
  Code2,
  Cpu,
  Info,
  Network,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { NavSectionId } from '../api';
import { CobaltModuleCard, ModuleActionButton, PageBanner, SurfaceCard } from '../components/PanelPrimitives';

interface AboutViewProps {
  overview: any;
  settingsData: any;
  onNavigate: (id: NavSectionId) => void;
  onOpenInspector: () => void;
}

export function AboutView({ overview, settingsData, onNavigate, onOpenInspector }: AboutViewProps) {
  const framework = overview?.framework ?? {};
  const env = settingsData?.environment ?? {};
  const storage = settingsData?.storage ?? {};

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={Info}
        title="About SoSC"
        subtitle="Systems-of-Systems Coordination — Unified Interoperability Framework (UIF), Universal Device Capability Abstraction (UDCA), and Universal Multi-Architecture Deployment & Execution (UMADE)."
        actions={
          <button
            type="button"
            onClick={onOpenInspector}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-white/14 hover:bg-white/22 border border-white/25 rounded-lg transition-colors whitespace-nowrap"
          >
            <Code2 className="h-3.5 w-3.5" />
            <span>Inspect Live State</span>
          </button>
        }
      />

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <CobaltModuleCard
          title="Core Runtime & Host"
          icon={Cpu}
          footer={<ModuleActionButton label="Open Settings" onClick={() => onNavigate('settings')} />}
        >
          <dl className="space-y-2 text-xs">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-500">USIC Contract</dt>
              <dd className="font-mono font-semibold text-slate-900">v{framework.usicVersion ?? '1.0.0'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-500">Host Platform</dt>
              <dd className="font-mono text-slate-900">{env.platform || framework.hostPlatform || 'node'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-500">CPU Architecture</dt>
              <dd className="font-mono text-slate-900">{env.arch || 'detected'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-500">Hostname</dt>
              <dd className="font-mono text-slate-900 truncate max-w-[160px]">{env.hostname || framework.hostname || 'local'}</dd>
            </div>
            <div className="flex justify-between gap-2">
              <dt className="text-slate-500">Storage Driver</dt>
              <dd className="font-mono text-slate-900">{storage.driver || framework.storageDriver || 'file'}</dd>
            </div>
          </dl>
        </CobaltModuleCard>

        <CobaltModuleCard
          title="Security & Arbitration"
          icon={ShieldCheck}
          footer={<ModuleActionButton label="Open Permissions" onClick={() => onNavigate('security')} />}
        >
          <ul className="space-y-2 text-xs text-slate-700 leading-relaxed">
            <li><strong className="text-slate-900">SDIM Identity:</strong> Ed25519 signed envelopes &amp; hardware-backed key verification.</li>
            <li><strong className="text-slate-900">Least Privilege:</strong> Capability-scoped permission requests, explicit approval gates, and immediate revocation.</li>
            <li><strong className="text-slate-900">URAL Arbitration:</strong> Exclusive and shared resource leases preventing concurrent execution conflicts.</li>
          </ul>
        </CobaltModuleCard>

        <CobaltModuleCard
          title="Interoperability & Deployment"
          icon={Boxes}
          footer={<ModuleActionButton label="Open Subsystems" tone="violet" onClick={() => onNavigate('subsystems')} />}
        >
          <ul className="space-y-2 text-xs text-slate-700 leading-relaxed">
            <li><strong className="text-slate-900">7-Layer OSI &amp; UPF:</strong> Live TCP, UDP, HTTP/REST, WebSocket, mDNS/LAN, BLE, and USB discovery.</li>
            <li><strong className="text-slate-900">UMADE Multi-Arch:</strong> Architecture/ABI detection, signed manifests, native selection, and translation governance.</li>
            <li><strong className="text-slate-900">SAIE &amp; Knowledge:</strong> Adaptive capability ranking and structured operational intelligence.</li>
          </ul>
        </CobaltModuleCard>
      </div>

      <SurfaceCard
        title="Quick Technical Navigation"
        subtitle="Jump directly to developer contracts, audit telemetry, or network diagnostics"
        icon={Terminal}
        bodyClassName="p-4 grid grid-cols-1 sm:grid-cols-3 gap-3"
      >
        <button
          type="button"
          onClick={() => onNavigate('developer')}
          className="p-3.5 rounded-lg border border-[#DCE4F2] hover:border-cobalt-400 hover:bg-cobalt-50/50 text-left transition-colors"
        >
          <div className="text-xs font-bold text-slate-900">Developer &amp; USIC Schemas</div>
          <div className="text-[11px] text-slate-500 mt-1">Register custom USIC v1.0 contracts and inspect JSON schemas.</div>
        </button>
        <button
          type="button"
          onClick={() => onNavigate('topology')}
          className="p-3.5 rounded-lg border border-[#DCE4F2] hover:border-cobalt-400 hover:bg-cobalt-50/50 text-left transition-colors"
        >
          <div className="text-xs font-bold text-slate-900">Network Topology &amp; OSI</div>
          <div className="text-[11px] text-slate-500 mt-1">Inspect live system links, OSI L1–L7 telemetry, and UDCA peers.</div>
        </button>
        <button
          type="button"
          onClick={() => onNavigate('audit')}
          className="p-3.5 rounded-lg border border-[#DCE4F2] hover:border-violet-400 hover:bg-violet-50/50 text-left transition-colors"
        >
          <div className="text-xs font-bold text-slate-900">Immutable Audit Ledger</div>
          <div className="text-[11px] text-slate-500 mt-1">Inspect every authorization check, trust update, and execution event.</div>
        </button>
      </SurfaceCard>
    </div>
  );
}
