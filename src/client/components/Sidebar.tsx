import {
  Activity,
  Boxes,
  Compass,
  Cpu,
  FileText,
  HelpCircle,
  Home,
  Info,
  MonitorSmartphone,
  Network,
  PlusCircle,
  Send,
  Settings,
  ShieldCheck,
  Sliders,
  Sparkles,
  X,
  Zap,
} from 'lucide-react';
import React from 'react';
import { NavSectionId } from '../api';
import { SoscLogoMark } from './PanelPrimitives';
import { ExperienceMode } from './TopBar';

export type PrimaryNavId =
  | 'overview'
  | 'devices'
  | 'share'
  | 'topology'
  | 'operations'
  | 'subsystems'
  | 'security'
  | 'audit'
  | 'settings'
  | 'about';

export interface NavItem {
  id: PrimaryNavId;
  label: string;
  shortHint: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const ADVANCED_NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Home', shortHint: 'SoSC Control Dashboard', icon: Home },
  { id: 'devices', label: 'Device Explorer', shortHint: 'Connected devices, discovery & capabilities', icon: MonitorSmartphone },
  { id: 'topology', label: 'Network Topology', shortHint: 'Live topology, OSI stack, UPF & UDCA', icon: Network },
  { id: 'operations', label: 'Operations', shortHint: 'Orchestration plans, proposals & actions console', icon: Cpu },
  { id: 'subsystems', label: 'Subsystems', shortHint: 'UECTE, connectors, intelligence, SAIE, SDIM & developer', icon: Boxes },
  { id: 'security', label: 'Permissions', shortHint: 'Permission requests, grants & trust levels', icon: ShieldCheck },
  { id: 'audit', label: 'Logs & History', shortHint: 'Immutable audit events & execution ledger', icon: FileText },
  { id: 'settings', label: 'Settings', shortHint: 'Runtime, storage & hybrid topology config', icon: Settings },
  { id: 'about', label: 'About', shortHint: 'SoSC architecture & host runtime summary', icon: Info },
];

export const NAV_ITEMS: NavItem[] = ADVANCED_NAV_ITEMS;

export const EVERYDAY_NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Home', shortHint: 'Your Everyday Home', icon: Home },
  { id: 'devices', label: 'Devices', shortHint: 'View and connect your devices', icon: MonitorSmartphone },
  { id: 'share', label: 'Share Information', shortHint: 'Send notes and info between devices', icon: Send },
  { id: 'operations', label: 'My Activities', shortHint: 'Start tasks and review approvals', icon: Activity },
  { id: 'security', label: 'Security & Access', shortHint: 'Manage who has access', icon: ShieldCheck },
  { id: 'settings', label: 'Settings', shortHint: 'Preferences and mode settings', icon: Settings },
  { id: 'about', label: 'Help & Support', shortHint: 'Simple guides and system info', icon: HelpCircle },
];

export function resolvePrimaryNav(section: NavSectionId): PrimaryNavId {
  switch (section) {
    case 'overview':
      return 'overview';
    case 'share':
      return 'share';
    case 'devices':
    case 'registry':
    case 'discovery':
    case 'capabilities':
      return 'devices';
    case 'topology':
    case 'communication':
    case 'upf':
    case 'udca':
      return 'topology';
    case 'operations':
    case 'orchestration':
    case 'eac':
      return 'operations';
    case 'subsystems':
    case 'ubde':
    case 'connectors':
    case 'intelligence':
    case 'saie':
    case 'sdim':
    case 'developer':
      return 'subsystems';
    case 'security':
      return 'security';
    case 'audit':
      return 'audit';
    case 'settings':
      return 'settings';
    case 'about':
      return 'about';
    default:
      return 'overview';
  }
}

export interface SidebarCounts {
  systems?: number;
  pendingRequests?: number;
  auditEvents?: number;
}

interface SidebarProps {
  experienceMode: ExperienceMode;
  onToggleExperienceMode: () => void;
  active: NavSectionId;
  onSelect: (id: NavSectionId) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  counts?: SidebarCounts;
}

export function Sidebar({
  experienceMode,
  onToggleExperienceMode,
  active,
  onSelect,
  mobileOpen,
  onCloseMobile,
  counts,
}: SidebarProps) {
  const isEveryday = experienceMode === 'everyday';
  const activePrimary = resolvePrimaryNav(active);
  const navItems = isEveryday ? EVERYDAY_NAV_ITEMS : ADVANCED_NAV_ITEMS;

  function handleNav(target: NavSectionId) {
    onSelect(target);
    onCloseMobile();
  }

  function getItemCount(id: PrimaryNavId): number | undefined {
    if (id === 'devices' && counts?.systems && counts.systems > 0) return counts.systems;
    if (id === 'security' && counts?.pendingRequests && counts.pendingRequests > 0) return counts.pendingRequests;
    return undefined;
  }

  const content = (
    <div className="flex h-full flex-col bg-white border-r border-[#DCE4F2]">
      {/* Mobile-only drawer header */}
      <div className="flex lg:hidden items-center justify-between h-14 px-4 border-b border-[#DCE4F2]">
        <div className="flex items-center gap-2.5 min-w-0">
          <SoscLogoMark className="h-8 w-8 shrink-0" />
          <div className="min-w-0">
            <div className="text-base font-extrabold tracking-tight text-cobalt-700 leading-none">SoSC</div>
            <div className="text-[10.5px] text-slate-500 truncate mt-0.5">
              {isEveryday ? 'Everyday Mode' : 'Advanced Mode'}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation"
          className="p-1.5 text-slate-500 hover:text-slate-900 rounded-md"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Primary navigation */}
      <nav className="flex-1 overflow-y-auto px-3 py-4" aria-label="Primary navigation">
        <ul className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive =
              activePrimary === item.id ||
              (isEveryday && item.id === 'operations' && activePrimary === 'audit');
            const count = getItemCount(item.id);
            return (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => handleNav(item.id)}
                  title={item.shortHint}
                  className={`w-full flex items-center justify-between gap-2 px-3.5 py-2.5 rounded-lg text-[13.5px] font-medium transition-all text-left whitespace-nowrap ${
                    isActive
                      ? 'sosc-cobalt-header text-white font-semibold shadow-[0_3px_10px_rgba(11,82,212,0.28)]'
                      : 'text-slate-700 hover:bg-[#F2F6FD] hover:text-cobalt-700'
                  }`}
                >
                  <span className="flex items-center gap-3 min-w-0">
                    <Icon
                      className={`h-[18px] w-[18px] shrink-0 ${
                        isActive ? 'text-white' : 'text-cobalt-600'
                      }`}
                    />
                    <span className="truncate">{item.label}</span>
                  </span>
                  {count !== undefined ? (
                    <span
                      className={`text-xs font-mono font-semibold tabular-nums shrink-0 ${
                        isActive
                          ? 'text-blue-100'
                          : item.id === 'security'
                          ? 'text-amber-700'
                          : 'text-slate-400'
                      }`}
                    >
                      {count}
                    </span>
                  ) : null}
                </button>
              </li>
            );
          })}
        </ul>
      </nav>

      {/* Bottom Quick Actions & Mode Switch */}
      <div className="p-3 border-t border-[#E6EDF8] space-y-2.5">
        {isEveryday ? (
          <div className="rounded-xl bg-[#EDF3FC] border border-[#D4E2F8] p-3 space-y-2">
            <div className="text-xs font-bold text-slate-800 px-0.5">Quick Actions</div>
            <button
              type="button"
              onClick={() => handleNav('discovery')}
              className="w-full sosc-cobalt-btn text-white px-3 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-2 shadow-xs transition-all whitespace-nowrap"
            >
              <PlusCircle className="h-3.5 w-3.5 shrink-0" />
              <span>Connect a Device</span>
            </button>
            <button
              type="button"
              onClick={() => handleNav('share')}
              className="w-full bg-white hover:bg-cobalt-50 text-cobalt-700 border border-[#C5D8F8] px-3 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-2 transition-colors whitespace-nowrap"
            >
              <Send className="h-3.5 w-3.5 shrink-0" />
              <span>Share Information</span>
            </button>
          </div>
        ) : (
          <div className="rounded-xl bg-[#EDF3FC] border border-[#D4E2F8] p-3 space-y-2">
            <div className="text-xs font-bold text-slate-800 px-0.5">Quick Actions</div>
            <button
              type="button"
              onClick={() => handleNav('discovery')}
              className="w-full sosc-cobalt-btn text-white px-3 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-2 shadow-xs transition-all whitespace-nowrap"
            >
              <PlusCircle className="h-3.5 w-3.5 shrink-0" />
              <span>Connect Device</span>
            </button>
            <button
              type="button"
              onClick={() => handleNav('operations')}
              className="w-full sosc-violet-btn text-white px-3 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-2 shadow-xs transition-all whitespace-nowrap"
            >
              <Zap className="h-3.5 w-3.5 shrink-0" />
              <span>Run Operation</span>
            </button>
            <button
              type="button"
              onClick={() => handleNav('topology')}
              className="w-full bg-white hover:bg-cobalt-50 text-cobalt-700 border border-[#C5D8F8] px-3 py-2 rounded-lg text-xs font-semibold flex items-center justify-center gap-2 transition-colors whitespace-nowrap"
            >
              <Compass className="h-3.5 w-3.5 shrink-0" />
              <span>View Network</span>
            </button>
          </div>
        )}

        <button
          type="button"
          onClick={() => {
            onToggleExperienceMode();
            onCloseMobile();
          }}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg border border-[#DCE4F2] bg-white hover:bg-[#F4F8FF] text-xs font-semibold text-slate-700 hover:text-cobalt-700 transition-colors"
        >
          {isEveryday ? <Sliders className="h-3.5 w-3.5 text-cobalt-600" /> : <Sparkles className="h-3.5 w-3.5 text-violet-600" />}
          <span>{isEveryday ? 'Switch to Advanced Mode' : 'Switch to Everyday Mode'}</span>
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-56 xl:w-60 shrink-0 h-[calc(100vh-4rem)] sticky top-16">
        {content}
      </aside>
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-68 max-w-[82vw] h-full shadow-xl">{content}</div>
          <button
            type="button"
            aria-label="Close navigation backdrop"
            className="flex-1 bg-slate-900/35"
            onClick={onCloseMobile}
          />
        </div>
      ) : null}
    </>
  );
}
