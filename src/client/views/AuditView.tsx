import { ArrowRight, CheckCircle2, FileText, Layers, ShieldAlert, ShieldCheck } from 'lucide-react';
import { useMemo, useState } from 'react';
import { NavSectionId } from '../api';
import { KpiStripCard, PageBanner } from '../components/PanelPrimitives';
import { StatusText } from '../components/StatusLabel';

interface AuditViewProps {
  data: any;
  onNavigate?: (id: NavSectionId) => void;
}

type OutcomeFilter = 'all' | 'positive' | 'negative';

export function AuditView({ data, onNavigate }: AuditViewProps) {
  const [search, setSearch] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState<OutcomeFilter>('all');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [selectedAuditId, setSelectedAuditId] = useState<string | null>(null);

  const audits: any[] = data?.audits ?? [];

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const a of audits) {
      if (a?.category) set.add(String(a.category));
    }
    return Array.from(set).sort();
  }, [audits]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return audits.filter((a) => {
      const outcome = String(a?.outcome ?? '').toLowerCase();
      const isPositive = outcome === 'allowed' || outcome === 'success' || outcome === 'approved';
      const isNegative = outcome === 'denied' || outcome === 'failure' || outcome === 'rejected' || outcome === 'revoked';

      if (outcomeFilter === 'positive' && !isPositive) return false;
      if (outcomeFilter === 'negative' && !isNegative) return false;
      if (categoryFilter !== 'all' && a?.category !== categoryFilter) return false;
      if (!q) return true;

      return (
        String(a?.action ?? '').toLowerCase().includes(q) ||
        String(a?.actorId ?? '').toLowerCase().includes(q) ||
        String(a?.targetSystemId ?? '').toLowerCase().includes(q) ||
        String(a?.category ?? '').toLowerCase().includes(q) ||
        String(a?.auditId ?? '').toLowerCase().includes(q)
      );
    });
  }, [audits, outcomeFilter, categoryFilter, search]);

  const selected = filtered.find((a) => a.auditId === selectedAuditId) ?? filtered[0] ?? null;

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading immutable audit ledger...</div>;
  }

  const allowedCount = audits.filter((a) => {
    const o = String(a?.outcome ?? '').toLowerCase();
    return o === 'allowed' || o === 'success' || o === 'approved';
  }).length;

  const deniedCount = audits.filter((a) => {
    const o = String(a?.outcome ?? '').toLowerCase();
    return o === 'denied' || o === 'failure' || o === 'rejected' || o === 'revoked';
  }).length;

  return (
    <div className="space-y-4">
      <PageBanner
        compact
        icon={FileText}
        title="Logs & Audit History"
        subtitle="Dedicated immutable record of every authorization check, identity trust change, system registration, deployment, and execution outcome across SoSC."
        actions={
          onNavigate ? (
            <button
              type="button"
              onClick={() => onNavigate('security')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-white/14 hover:bg-white/22 border border-white/25 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              <span>Permissions Controls</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          ) : undefined
        }
      />

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <KpiStripCard label="Total Audit Records" value={audits.length} tone="cobalt" icon={FileText} />
        <KpiStripCard label="Allowed / Succeeded" value={allowedCount} tone="emerald" icon={CheckCircle2} />
        <KpiStripCard label="Denied / Failed" value={deniedCount} tone={deniedCount > 0 ? 'red' : 'slate'} icon={ShieldAlert} />
        <KpiStripCard label="Event Categories" value={categories.length} tone="violet" icon={Layers} />
      </div>

      {/* Filters */}
      <div className="flex flex-col md:flex-row gap-3 items-stretch md:items-center justify-between">
        <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center flex-1">
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search action, actor, target system, or audit ID..."
            className="sm:w-80 px-3 py-2 text-xs border border-slate-300 rounded-md bg-white"
          />
          <select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="px-3 py-2 text-xs border border-slate-300 rounded-md bg-white"
          >
            <option value="all">All categories ({categories.length})</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>

        <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-md self-start overflow-x-auto">
          {([
            ['all', 'All Outcomes'],
            ['positive', 'Allowed / Success'],
            ['negative', 'Denied / Failed'],
          ] as const).map(([val, label]) => (
            <button
              key={val}
              type="button"
              onClick={() => setOutcomeFilter(val)}
              className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                outcomeFilter === val
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Split Ledger & Raw Technical Event Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-8 border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Event Stream</h2>
            <span className="text-xs font-mono text-slate-500 tabular-nums">
              Showing {filtered.length} of {audits.length}
            </span>
          </div>

          {filtered.length === 0 ? (
            <div className="p-8 text-xs text-slate-500">
              {audits.length === 0
                ? 'No audit events have been recorded yet. Discovery probes, registrations, trust updates, and executions will appear here.'
                : 'No audit records match the active search and filter criteria.'}
            </div>
          ) : (
            <div className="overflow-x-auto max-h-[34rem] overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 sticky top-0">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Timestamp</th>
                    <th className="py-2.5 px-4 font-medium">Category</th>
                    <th className="py-2.5 px-4 font-medium">Actor → Target</th>
                    <th className="py-2.5 px-4 font-medium">Action</th>
                    <th className="py-2.5 px-4 font-medium text-right">Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono">
                  {filtered.map((a: any) => {
                    const isSel = selected?.auditId === a.auditId;
                    return (
                      <tr
                        key={a.auditId}
                        onClick={() => setSelectedAuditId(a.auditId)}
                        className={`cursor-pointer transition-colors ${
                          isSel ? 'bg-violet-50/60' : 'hover:bg-slate-50'
                        }`}
                      >
                        <td className="py-2.5 px-4 text-slate-500 whitespace-nowrap tabular-nums">
                          {String(a.timestamp ?? '').slice(0, 19).replace('T', ' ')}
                        </td>
                        <td className="py-2.5 px-4 text-slate-700 whitespace-nowrap">{a.category}</td>
                        <td className="py-2.5 px-4 text-slate-800 whitespace-nowrap">
                          {a.actorId} {a.targetSystemId ? `→ ${a.targetSystemId}` : ''}
                        </td>
                        <td className="py-2.5 px-4 text-slate-900">{a.action}</td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap">
                          <StatusText
                            label={a.outcome}
                            mono
                            tone={
                              a.outcome === 'allowed' || a.outcome === 'success' || a.outcome === 'approved'
                                ? 'positive'
                                : a.outcome === 'denied' || a.outcome === 'failure' || a.outcome === 'rejected'
                                ? 'negative'
                                : 'neutral'
                            }
                          />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="xl:col-span-4 border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="pb-3 border-b border-slate-200">
            <div className="text-xs font-medium text-violet-700">Event Inspector</div>
            <h2 className="text-sm font-semibold text-slate-900 mt-0.5">Underlying Audit Record</h2>
          </div>

          {!selected ? (
            <div className="text-xs text-slate-500">
              Select any audit event row to inspect its exact payload, actor provenance, and metadata.
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <div className="text-slate-500">Audit ID</div>
                  <div className="mt-0.5 font-mono text-slate-900 break-all">{selected.auditId}</div>
                </div>
                <div>
                  <div className="text-slate-500">Outcome</div>
                  <div className="mt-0.5">
                    <StatusText
                      label={selected.outcome}
                      mono
                      tone={
                        selected.outcome === 'allowed' || selected.outcome === 'success'
                          ? 'positive'
                          : selected.outcome === 'denied' || selected.outcome === 'failure'
                          ? 'negative'
                          : 'neutral'
                      }
                    />
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">Actor</div>
                  <div className="mt-0.5 font-mono text-slate-900 break-all">{selected.actorId}</div>
                </div>
                <div>
                  <div className="text-slate-500">Target</div>
                  <div className="mt-0.5 font-mono text-slate-900 break-all">
                    {selected.targetSystemId || '—'}
                  </div>
                </div>
              </div>

              <div>
                <div className="text-slate-500 mb-1.5">Raw JSON Record</div>
                <pre className="p-3 rounded-md bg-slate-50 border border-slate-200 font-mono text-[11px] text-slate-800 overflow-x-auto max-h-80">
                  {JSON.stringify(selected, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
