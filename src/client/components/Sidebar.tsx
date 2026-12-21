import {
  Activity,
  BookOpen,
  BrainCircuit,
  Code2,
  Compass,
  Cpu,
  Database,
  KeyRound,
  Layers,
  MessageSquareShare,
  Network,
  Plug,
  Settings,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import React from 'react';
import { NavSectionId } from '../api';

export interface NavItem {
  id: NavSectionId;
  label: string;
  group: 'Core' | 'Infrastructure' | 'Platform';
  icon: React.ComponentType<{ className?: string }>;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'System Overview', group: 'Core', icon: Activity },
  { id: 'intelligence', label: 'Intelligence & Knowledge', group: 'Core', icon: BookOpen },
  { id: 'eac', label: 'Actions Console', group: 'Core', icon: Terminal },
  { id: 'discovery', label: 'System Discovery', group: 'Core', icon: Compass },
  { id: 'registry', label: 'System Registry', group: 'Core', icon: Database },
  { id: 'capabilities', label: 'Capability Explorer', group: 'Core', icon: Layers },
  { id: 'connectors', label: 'Connector Management', group: 'Infrastructure', icon: Plug },
  { id: 'communication', label: 'Communication Centre', group: 'Infrastructure', icon: MessageSquareShare },
  { id: 'upf', label: '7-Layer Protocol Fabric', group: 'Infrastructure', icon: Layers },
  { id: 'security', label: 'Security and Trust', group: 'Infrastructure', icon: ShieldCheck },
  { id: 'orchestration', label: 'Orchestration Centre', group: 'Infrastructure', icon: Cpu },
  { id: 'udca', label: 'UDCA Federation', group: 'Infrastructure', icon: Network },
  { id: 'sdim', label: 'Device Identity (SDIM)', group: 'Infrastructure', icon: KeyRound },
  { id: 'saie', label: 'Adaptive Intelligence', group: 'Infrastructure', icon: BrainCircuit },
  { id: 'developer', label: 'Developer Environment', group: 'Platform', icon: Code2 },
  { id: 'settings', label: 'Settings', group: 'Platform', icon: Settings },
];

interface SidebarProps {
  active: NavSectionId;
  onSelect: (id: NavSectionId) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  operationalMode?: string;
}

export function Sidebar({ active, onSelect, mobileOpen, onCloseMobile, operationalMode }: SidebarProps) {
  const groups: Array<NavItem['group']> = ['Core', 'Infrastructure', 'Platform'];

  const content = (
    <div className="flex h-full flex-col bg-slate-50/70 border-r border-slate-200">
      <div className="flex items-center justify-between h-14 px-5 border-b border-slate-200 bg-white">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="h-6 w-6 rounded bg-blue-700 text-white flex items-center justify-center text-xs font-mono font-semibold shrink-0">
            S
          </div>
          <span className="font-semibold tracking-tight text-slate-900 text-sm whitespace-nowrap truncate">
            SoSC Console
          </span>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation"
          className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 rounded"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5" aria-label="Primary navigation">
        {groups.map((group) => (
          <div key={group}>
            <div className="px-2.5 pb-1.5 text-xs font-medium text-slate-500">{group}</div>
            <ul className="space-y-0.5">
              {NAV_ITEMS.filter((item) => item.group === group).map((item) => {
                const Icon = item.icon;
                const isActive = active === item.id;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => {
                        onSelect(item.id);
                        onCloseMobile();
                      }}
                      className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-md text-sm transition-colors text-left whitespace-nowrap ${
                        isActive
                          ? 'bg-blue-50 text-blue-700 font-medium'
                          : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900'
                      }`}
                    >
                      <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-blue-700' : 'text-slate-400'}`} />
                      <span className="truncate">{item.label}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="px-5 py-3.5 border-t border-slate-200 bg-white text-xs text-slate-500 space-y-1">
        <div className="flex items-center justify-between">
          <span>Specification</span>
          <span className="font-mono text-slate-800">UIF / UDCA v1.1</span>
        </div>
        <div className="flex items-center justify-between">
          <span>Coordination</span>
          <span className={`font-mono ${operationalMode === 'local_fallback' ? 'text-amber-700' : 'text-slate-800'}`}>
            {operationalMode === 'local_fallback' ? 'Local fallback' : 'Active'}
          </span>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-64 shrink-0 h-screen sticky top-0">{content}</aside>
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 max-w-[80vw] h-full">{content}</div>
          <button
            type="button"
            aria-label="Close navigation backdrop"
            className="flex-1 bg-slate-900/30"
            onClick={onCloseMobile}
          />
        </div>
      ) : null}
    </>
  );
}
