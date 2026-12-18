import { Lock, LogOut, Menu, RefreshCw } from 'lucide-react';
import { NavSectionId, OperatorAuthStatus } from '../api';
import { NAV_ITEMS } from './Sidebar';

interface TopBarProps {
  active: NavSectionId;
  onOpenMobile: () => void;
  onRefresh: () => void;
  refreshing: boolean;
  authStatus: OperatorAuthStatus | null;
  onOpenAuth: () => void;
  onLogout: () => void;
}

export function TopBar({
  active,
  onOpenMobile,
  onRefresh,
  refreshing,
  authStatus,
  onOpenAuth,
  onLogout,
}: TopBarProps) {
  const current = NAV_ITEMS.find((i) => i.id === active);

  return (
    <header className="sticky top-0 z-20 h-14 bg-white border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-4">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobile}
          aria-label="Open navigation"
          className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900 rounded"
        >
          <Menu className="h-5 w-5" />
        </button>
        <div className="flex items-center gap-2 text-sm min-w-0">
          <span className="text-slate-500 whitespace-nowrap">SoSC</span>
          <span className="text-slate-300" aria-hidden="true">/</span>
          <span className="font-medium text-slate-900 truncate">{current?.label ?? 'System Overview'}</span>
        </div>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        {authStatus?.authenticated ? (
          <>
            <span className="hidden sm:inline text-xs font-mono text-slate-600 whitespace-nowrap">
              {authStatus.operatorId}
            </span>
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign Out</span>
            </button>
          </>
        ) : (
          <button
            type="button"
            onClick={onOpenAuth}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Lock className="h-3.5 w-3.5" />
            <span>{authStatus?.mode === 'unclaimed' ? 'Claim Admin Password' : 'Operator Sign In'}</span>
          </button>
        )}

        <button
          type="button"
          onClick={onRefresh}
          disabled={refreshing}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
          <span>Refresh State</span>
        </button>
      </div>
    </header>
  );
}
