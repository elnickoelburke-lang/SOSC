import React from 'react';

type Tone = 'positive' | 'warning' | 'negative' | 'cobalt' | 'violet' | 'neutral';

const TONE_CLASSES: Record<Tone, string> = {
  positive: 'text-emerald-700',
  warning: 'text-amber-700',
  negative: 'text-red-700',
  cobalt: 'text-cobalt-600',
  violet: 'text-violet-700',
  neutral: 'text-slate-600',
};

export function StatusText({ label, tone = 'neutral', mono = false }: { label: string; tone?: Tone; mono?: boolean }) {
  return (
    <span className={`text-xs font-medium ${mono ? 'font-mono' : ''} ${TONE_CLASSES[tone]}`}>
      {label}
    </span>
  );
}

export function OriginLabel({ origin }: { origin: string }) {
  if (origin === 'remote_network') {
    return <StatusText label="Remote HTTPS" tone="cobalt" />;
  }
  if (origin === 'local_host') {
    return <StatusText label="Local Host" tone="positive" />;
  }
  if (origin === 'android_native') {
    return <StatusText label="Android Native" tone="cobalt" />;
  }
  if (origin === 'external_sdk') {
    return <StatusText label="External SDK" tone="violet" />;
  }
  return <StatusText label={origin || 'unknown'} tone="neutral" />;
}

export function VerificationLabel({ status }: { status: string }) {
  switch (status) {
    case 'VERIFIED':
      return <StatusText label="VERIFIED" tone="positive" mono />;
    case 'AVAILABLE':
      return <StatusText label="AVAILABLE" tone="cobalt" mono />;
    case 'DECLARED':
      return <StatusText label="DECLARED" tone="warning" mono />;
    case 'UNAVAILABLE':
      return <StatusText label="UNAVAILABLE" tone="negative" mono />;
    default:
      return <StatusText label={status || 'UNKNOWN'} tone="neutral" mono />;
  }
}

export function SectionHeader({
  kicker,
  title,
  description,
  actions,
}: {
  kicker?: string;
  title: string;
  description: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="sosc-card px-5 py-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0">
        {kicker ? (
          <div className="text-xs font-semibold text-cobalt-600 mb-0.5">{kicker}</div>
        ) : null}
        <h2 className="text-base sm:text-lg font-bold tracking-tight text-slate-900">{title}</h2>
        <p className="mt-1 text-xs sm:text-sm text-slate-600 max-w-3xl leading-relaxed">{description}</p>
      </div>
      {actions ? <div className="flex items-center gap-2 shrink-0">{actions}</div> : null}
    </div>
  );
}
