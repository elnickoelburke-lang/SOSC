import { Activity, Home, MonitorSmartphone, Settings } from 'lucide-react';
import { NavSectionId } from '../api';

interface EverydayBottomNavProps {
  active: NavSectionId;
  pendingCount: number;
  onSelect: (target: NavSectionId) => void;
}

export function EverydayBottomNav({ active, pendingCount, onSelect }: EverydayBottomNavProps) {
  const isHome = active === 'overview';
  const isDevices =
    active === 'devices' || active === 'discovery' || active === 'registry' || active === 'capabilities';
  const isActivity =
    active === 'operations' || active === 'audit' || active === 'share' || active === 'security' || active === 'orchestration' || active === 'eac';
  const isSettings = active === 'settings' || active === 'about';

  const items: Array<{
    id: NavSectionId;
    label: string;
    active: boolean;
    badge?: number;
    icon: typeof Home;
  }> = [
    { id: 'overview', label: 'Home', active: isHome, icon: Home },
    { id: 'devices', label: 'Devices', active: isDevices, icon: MonitorSmartphone },
    {
      id: 'operations',
      label: 'Activity',
      active: isActivity,
      badge: pendingCount > 0 ? pendingCount : undefined,
      icon: Activity,
    },
    { id: 'settings', label: 'Settings', active: isSettings, icon: Settings },
  ];

  return (
    <nav
      aria-label="Primary bottom navigation"
      className="fixed bottom-0 inset-x-0 z-30 lg:hidden bg-white/95 backdrop-blur-md border-t border-[#DCE4F2] shadow-[0_-2px_10px_rgba(15,23,42,0.06)]"
    >
      <div className="max-w-lg mx-auto grid grid-cols-4 h-16 px-2">
        {items.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.id)}
              className={`relative flex flex-col items-center justify-center gap-1 transition-colors ${
                item.active ? 'text-cobalt-700' : 'text-slate-500 hover:text-cobalt-700'
              }`}
            >
              <span className="relative">
                <Icon className="h-5 w-5" />
                {item.badge ? (
                  <span className="absolute -top-1.5 -right-2.5 min-w-[16px] h-4 px-1 rounded-full bg-amber-500 text-white text-[10px] font-bold flex items-center justify-center leading-none">
                    {item.badge > 9 ? '9+' : item.badge}
                  </span>
                ) : null}
              </span>
              <span className={`text-[11px] leading-none ${item.active ? 'font-bold' : 'font-medium'}`}>
                {item.label}
              </span>
              {item.active ? (
                <span className="absolute top-0 inset-x-4 h-0.5 rounded-b-full bg-cobalt-700" aria-hidden="true" />
              ) : null}
            </button>
          );
        })}
      </div>
    </nav>
  );
}
