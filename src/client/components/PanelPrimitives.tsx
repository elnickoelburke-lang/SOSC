import { ArrowRight } from 'lucide-react';
import React, { useState } from 'react';

export function SoscLogoMark({ className = 'h-9 w-9' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 44 44"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="soscGlobeFill" x1="6" y1="6" x2="38" y2="38" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1D6BF3" />
          <stop offset="60%" stopColor="#0B52D4" />
          <stop offset="100%" stopColor="#6D28D9" />
        </linearGradient>
        <linearGradient id="soscOrbitStroke" x1="4" y1="36" x2="40" y2="8" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38BDF8" />
          <stop offset="50%" stopColor="#2563EB" />
          <stop offset="100%" stopColor="#8B5CF6" />
        </linearGradient>
      </defs>
      <circle cx="22" cy="22" r="14.5" fill="url(#soscGlobeFill)" />
      <ellipse cx="22" cy="22" rx="14.5" ry="6.5" stroke="#BFDBFE" strokeWidth="1.2" strokeOpacity="0.7" />
      <ellipse cx="22" cy="22" rx="7" ry="14.5" stroke="#BFDBFE" strokeWidth="1.2" strokeOpacity="0.65" />
      <path
        d="M6.5 29.5C11.5 34 23 33.5 32.5 25.5C39.5 19.5 41.5 12.5 37.5 8.5C33.5 4.5 24 6.5 15.5 13.5"
        stroke="url(#soscOrbitStroke)"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <circle cx="37.5" cy="9.5" r="2.6" fill="#7C3AED" stroke="#FFFFFF" strokeWidth="1.2" />
      <circle cx="7.5" cy="29.5" r="2.2" fill="#38BDF8" stroke="#FFFFFF" strokeWidth="1.1" />
    </svg>
  );
}

interface PageBannerProps {
  title: string;
  subtitle: string;
  icon?: React.ComponentType<{ className?: string }>;
  actions?: React.ReactNode;
  compact?: boolean;
}

export function PageBanner({ title, subtitle, icon: Icon, actions, compact = false }: PageBannerProps) {
  const [imgFailed, setImgFailed] = useState(false);

  return (
    <section
      className={`relative overflow-hidden rounded-xl border border-[#1E3A8A]/25 bg-gradient-to-r from-[#071842] via-[#0B2E7A] to-[#4C1D95] text-white shadow-[0_4px_16px_rgba(11,46,122,0.16)] ${
        compact ? 'px-5 py-4 sm:px-6 sm:py-5' : 'px-6 py-5 sm:px-7 sm:py-6'
      }`}
    >
      {!imgFailed ? (
        <img
          src="/assets/images/sosc_hero_globe_banner.jpg"
          alt=""
          aria-hidden="true"
          referrerPolicy="no-referrer"
          onError={() => setImgFailed(true)}
          className="pointer-events-none absolute inset-0 h-full w-full object-cover object-right opacity-55 mix-blend-screen"
        />
      ) : null}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#061539]/95 via-[#0A2B72]/78 to-[#3B1882]/45"
      />

      <div className="relative z-10 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 flex items-start gap-3">
          {Icon ? (
            <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-white/12 ring-1 ring-white/20">
              <Icon className="h-5 w-5 text-blue-100" />
            </div>
          ) : null}
          <div className="min-w-0">
            <h1
              className={`font-bold tracking-tight text-white ${
                compact ? 'text-lg sm:text-xl' : 'text-xl sm:text-2xl'
              }`}
            >
              {title}
            </h1>
            <p className="mt-0.5 text-xs sm:text-sm text-blue-100/90 max-w-2xl leading-relaxed">
              {subtitle}
            </p>
          </div>
        </div>
        {actions ? (
          <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>
        ) : null}
      </div>
    </section>
  );
}

interface CobaltModuleCardProps {
  title: string;
  icon: React.ComponentType<{ className?: string }>;
  headerRight?: React.ReactNode;
  footer?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

export function CobaltModuleCard({
  title,
  icon: Icon,
  headerRight,
  footer,
  children,
  className = '',
}: CobaltModuleCardProps) {
  return (
    <section className={`sosc-card overflow-hidden flex flex-col ${className}`}>
      <header className="sosc-cobalt-header px-4 py-2.5 flex items-center justify-between gap-2 text-white">
        <div className="flex items-center gap-2 min-w-0">
          <Icon className="h-4 w-4 text-blue-100 shrink-0" />
          <h2 className="text-sm font-semibold tracking-tight truncate text-white">{title}</h2>
        </div>
        {headerRight ? <div className="shrink-0">{headerRight}</div> : null}
      </header>
      <div className="p-4 flex-1 flex flex-col justify-between">{children}</div>
      {footer ? (
        <div className="px-4 py-2.5 border-t border-[#E6EDF8] bg-[#FAFBFD] flex items-center justify-center">
          {footer}
        </div>
      ) : null}
    </section>
  );
}

interface SurfaceCardProps {
  title: string;
  subtitle?: string;
  icon?: React.ComponentType<{ className?: string }>;
  headerRight?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
}

export function SurfaceCard({
  title,
  subtitle,
  icon: Icon,
  headerRight,
  children,
  className = '',
  bodyClassName = '',
}: SurfaceCardProps) {
  return (
    <section className={`sosc-card overflow-hidden flex flex-col ${className}`}>
      <header className="px-4 py-3 border-b border-[#E6EDF8] bg-white flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0">
          {Icon ? <Icon className="h-4 w-4 text-cobalt-600 shrink-0" /> : null}
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-slate-900 truncate">{title}</h2>
            {subtitle ? <p className="text-xs text-slate-500 truncate mt-0.5">{subtitle}</p> : null}
          </div>
        </div>
        {headerRight ? <div className="shrink-0">{headerRight}</div> : null}
      </header>
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export function ModuleActionButton({
  label,
  onClick,
  tone = 'cobalt',
}: {
  label: string;
  onClick: () => void;
  tone?: 'cobalt' | 'violet';
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-md border text-xs font-semibold transition-colors whitespace-nowrap shrink-0 ${
        tone === 'violet'
          ? 'border-violet-200 bg-white text-violet-700 hover:bg-violet-50 hover:border-violet-300'
          : 'border-cobalt-200 bg-white text-cobalt-700 hover:bg-cobalt-50 hover:border-cobalt-300'
      }`}
    >
      <span>{label}</span>
      <ArrowRight className="h-3.5 w-3.5" />
    </button>
  );
}

export interface SubTabOption<T extends string> {
  id: T;
  label: string;
  count?: number;
  icon?: React.ComponentType<{ className?: string }>;
}

export function SubTabBar<T extends string>({
  tabs,
  active,
  onChange,
}: {
  tabs: SubTabOption<T>[];
  active: T;
  onChange: (id: T) => void;
}) {
  return (
    <div
      role="tablist"
      className="inline-flex flex-wrap items-center gap-1 p-1 rounded-xl bg-white border border-[#DCE4F2] shadow-[0_1px_4px_rgba(15,23,42,0.03)]"
    >
      {tabs.map((tab) => {
        const Icon = tab.icon;
        const isActive = tab.id === active;
        return (
          <button
            key={tab.id}
            role="tab"
            type="button"
            aria-selected={isActive}
            onClick={() => onChange(tab.id)}
            className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all whitespace-nowrap shrink-0 ${
              isActive
                ? 'sosc-cobalt-header text-white shadow-xs'
                : 'text-slate-600 hover:text-cobalt-700 hover:bg-cobalt-50/70'
            }`}
          >
            {Icon ? (
              <Icon className={`h-3.5 w-3.5 ${isActive ? 'text-blue-100' : 'text-slate-400'}`} />
            ) : null}
            <span>{tab.label}</span>
            {tab.count !== undefined ? (
              <span
                className={`font-mono tabular-nums text-[11px] ${
                  isActive ? 'text-blue-100' : 'text-slate-400'
                }`}
              >
                {tab.count}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

export function KpiStripCard({
  label,
  value,
  subtext,
  tone = 'slate',
  icon: Icon,
}: {
  label: string;
  value: string | number;
  subtext?: string;
  tone?: 'slate' | 'cobalt' | 'violet' | 'emerald' | 'amber' | 'red';
  icon?: React.ComponentType<{ className?: string }>;
}) {
  const valueTone: Record<string, string> = {
    slate: 'text-slate-900',
    cobalt: 'text-cobalt-700',
    violet: 'text-violet-700',
    emerald: 'text-emerald-700',
    amber: 'text-amber-700',
    red: 'text-red-700',
  };
  const iconTone: Record<string, string> = {
    slate: 'text-slate-500 bg-slate-100',
    cobalt: 'text-cobalt-600 bg-cobalt-50',
    violet: 'text-violet-600 bg-violet-50',
    emerald: 'text-emerald-600 bg-emerald-50',
    amber: 'text-amber-600 bg-amber-50',
    red: 'text-red-600 bg-red-50',
  };

  return (
    <div className="sosc-card px-4 py-3.5 flex items-center justify-between gap-3">
      <div className="min-w-0">
        <div className="text-xs font-medium text-slate-500 truncate">{label}</div>
        <div className={`mt-1 text-2xl font-bold font-mono tabular-nums leading-tight ${valueTone[tone]}`}>
          {value}
        </div>
        {subtext ? <div className="mt-0.5 text-[11px] text-slate-500 truncate">{subtext}</div> : null}
      </div>
      {Icon ? (
        <div className={`h-10 w-10 rounded-lg flex items-center justify-center shrink-0 ${iconTone[tone]}`}>
          <Icon className="h-5 w-5" />
        </div>
      ) : null}
    </div>
  );
}
