import { useState } from 'react';
import { soscApi } from '../api';
import { OriginLabel, SectionHeader, StatusText } from '../components/StatusLabel';

interface ConnectorsViewProps {
  data: { connectors: any[]; categories: any[]; logs: any[] } | null;
  onRefresh: () => Promise<void>;
}

export function ConnectorsView({ data, onRefresh }: ConnectorsViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [testReport, setTestReport] = useState<any>(null);
  const [message, setMessage] = useState<string | null>(null);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading connector directory...</div>;
  }

  async function runAction(
    connectorId: string,
    action: 'connect' | 'disconnect' | 'recover' | 'test'
  ) {
    setBusyId(`${connectorId}:${action}`);
    setMessage(null);
    try {
      const res = await soscApi.connectorAction(connectorId, action);
      if (action === 'test') {
        setTestReport(res);
      } else {
        setMessage(`Connector ${connectorId}: ${action} completed.`);
      }
      await onRefresh();
    } catch (err) {
      setMessage(`Error: ${(err as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  async function registerExternalAdapter() {
    setBusyId('register:ext');
    setMessage(null);
    try {
      await soscApi.registerConnector('external_sdk');
      await onRefresh();
      setMessage('Registered ExternalTextProcessorConnector via BaseConnector SDK without core framework edits.');
    } catch (err) {
      setMessage(`Error: ${(err as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-8">
      <SectionHeader
        title="Connector Management"
        description="Manage universal connectors translating genuine systems into USIC v1.0. Register, connect, disconnect, recover, test, and inspect all 14 connector categories."
        actions={
          <button
            type="button"
            disabled={busyId === 'register:ext'}
            onClick={registerExternalAdapter}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
          >
            Register External SDK Adapter
          </button>
        }
      />

      {message ? (
        <div className="px-4 py-2.5 rounded-md border border-blue-200 bg-blue-50/50 text-xs text-blue-900">
          {message}
        </div>
      ) : null}

      {testReport ? (
        <section className="border border-slate-200 rounded-lg bg-slate-50/60 p-4 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-900">
              Connector Verification Test: <span className="font-mono">{testReport.connectorId}</span>
            </span>
            <StatusText
              label={testReport.passed ? `PASSED (${testReport.durationMs}ms)` : 'FAILED'}
              tone={testReport.passed ? 'positive' : 'negative'}
              mono
            />
          </div>
          <div className="space-y-1">
            {testReport.checks.map((chk: any, idx: number) => (
              <div key={idx} className="flex items-start justify-between gap-4 py-1 border-t border-slate-200/70">
                <div>
                  <span className="font-medium text-slate-900">{chk.name}: </span>
                  <span className="text-slate-600">{chk.detail}</span>
                </div>
                <StatusText label={chk.passed ? 'PASS' : 'FAIL'} tone={chk.passed ? 'positive' : 'negative'} mono />
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {/* Registered Connectors */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">Registered Connectors</h2>
          <span className="text-xs text-slate-500 tabular-nums">{data.connectors.length} active registration(s)</span>
        </div>
        {data.connectors.length === 0 ? (
          <div className="p-8 text-xs text-slate-500">
            No connectors are registered yet. Open <span className="font-medium text-slate-700">Discovery</span> to probe the local host runtime or a remote HTTPS endpoint, or register the external SDK adapter above.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Connector / System</th>
                  <th className="py-2.5 px-4 font-medium">Category</th>
                  <th className="py-2.5 px-4 font-medium">Origin</th>
                  <th className="py-2.5 px-4 font-medium">Status / Health</th>
                  <th className="py-2.5 px-4 font-medium text-right">Lifecycle Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.connectors.map((c) => {
                  const connected = c.status === 'connected' || c.status === 'authenticated';
                  return (
                    <tr key={c.connectorId} className="hover:bg-slate-50/70">
                      <td className="py-3 px-4">
                        <div className="font-medium text-slate-900">
                          {c.name} {c.externalSdk ? <span className="text-violet-700 font-normal">· External SDK</span> : null}
                        </div>
                        <div className="font-mono text-slate-500 mt-0.5">
                          {c.connectorId} → {c.systemId}
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">{c.category}</td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <OriginLabel origin={c.origin} />
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <StatusText
                          label={`${c.status} · ${c.healthStatus}`}
                          tone={connected ? 'positive' : 'negative'}
                          mono
                        />
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap space-x-2">
                        {connected ? (
                          <button
                            type="button"
                            disabled={busyId !== null}
                            onClick={() => runAction(c.connectorId, 'disconnect')}
                            className="px-2.5 py-1 text-xs font-medium text-slate-700 border border-slate-300 hover:bg-slate-50 rounded disabled:opacity-50"
                          >
                            Disconnect
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={busyId !== null}
                            onClick={() => runAction(c.connectorId, 'recover')}
                            className="px-2.5 py-1 text-xs font-medium text-blue-700 border border-blue-200 hover:bg-blue-50 rounded disabled:opacity-50"
                          >
                            Recover
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={busyId !== null}
                          onClick={() => runAction(c.connectorId, 'test')}
                          className="px-2.5 py-1 text-xs font-medium text-blue-700 border border-blue-200 bg-blue-50/50 hover:bg-blue-50 rounded disabled:opacity-50"
                        >
                          Run Test
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 14 Prescribed Connector Categories */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">14 UIF v1.0 Connector Categories &amp; Implementation Boundaries</h2>
          <span className="text-xs text-slate-500">Honest access disclosure</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
              <tr>
                <th className="py-2.5 px-4 font-medium">Category</th>
                <th className="py-2.5 px-4 font-medium">Status</th>
                <th className="py-2.5 px-4 font-medium">Native Access</th>
                <th className="py-2.5 px-4 font-medium">Architectural Boundary Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {data.categories.map((cat: any) => (
                <tr key={cat.category}>
                  <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                    {cat.label} <span className="font-mono text-slate-400 font-normal">({cat.category})</span>
                  </td>
                  <td className="py-2.5 px-4 whitespace-nowrap">
                    <StatusText
                      label={cat.implementationStatus === 'implemented' ? 'Implemented' : 'Interface only'}
                      tone={cat.implementationStatus === 'implemented' ? 'cobalt' : 'neutral'}
                    />
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                    {cat.nativeAccessAvailable ? 'Yes (host/HTTP/SDK)' : 'Not available here'}
                  </td>
                  <td className="py-2.5 px-4 text-slate-600">{cat.notes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Connector Logs */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">Connector Lifecycle Logs</h2>
        </div>
        {data.logs.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">No connector lifecycle events recorded yet.</div>
        ) : (
          <div className="divide-y divide-slate-100 max-h-64 overflow-y-auto text-xs font-mono">
            {data.logs.map((log: any) => (
              <div key={log.id} className="px-5 py-2 flex items-start justify-between gap-4">
                <div className="min-w-0">
                  <span className={log.level === 'error' ? 'text-red-700' : log.level === 'warn' ? 'text-amber-700' : 'text-blue-700'}>
                    [{log.level}]
                  </span>{' '}
                  <span className="text-slate-500">{log.connectorId}</span>{' '}
                  <span className="text-slate-800">{log.message}</span>
                </div>
                <span className="text-slate-400 shrink-0 tabular-nums">{log.timestamp.slice(11, 19)}</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
