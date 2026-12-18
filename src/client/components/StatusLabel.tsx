import React from 'react';

type Tone = 'positive' | 'warning' | 'negative' | 'cobalt' | 'violet' | 'neutral';

const TONE_CLASSES: Record<Tone, string> = {
  positive: 'text-emerald-700',
  warning: 'text-amber-700',
  negative: 'text-red-700',
  cobalt: 'text-blue-700',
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
  if (origin === 'external_sdk') {
    return <StatusText label="External SDK" tone="violet" />;
  }
  return <StatusText label={origin} tone="neutral" />;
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
      return <StatusText label={status} tone="neutral" mono />;
  }
}

export function SectionHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between pb-5 border-b border-slate-200">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-slate-900">{title}</h1>
        <p className="mt-1 text-sm text-slate-600 max-w-3xl">{description}</p>
      </div>
      {actions ? <div className="flex items-center gap-2 shrink-0">{actions}</div> : null}
    </div>
  );
}
