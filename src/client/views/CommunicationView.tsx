import { useEffect, useState } from 'react';
import { soscApi } from '../api';
import { SectionHeader, StatusText } from '../components/StatusLabel';

interface CommunicationViewProps {
  data: any;
  systems: any[];
  onRefresh: () => Promise<void>;
}

type ActiveBusTransport = 'in_process_bus' | 'tcp' | 'udp' | 'http' | 'rest' | 'websocket';

export function CommunicationView({ data, systems, onRefresh }: CommunicationViewProps) {
  const [plane, setPlane] = useState<'control' | 'data'>('control');
  const [sourceSystemId, setSourceSystemId] = useState(systems[0]?.systemId ?? '');
  const [targetSystemId, setTargetSystemId] = useState(systems[1]?.systemId ?? systems[0]?.systemId ?? '');
  const [messageType, setMessageType] = useState('capability_exchange');
  const [transport, setTransport] = useState<ActiveBusTransport>('tcp');
  const [presentationEncoding, setPresentationEncoding] = useState<'json' | 'gzip+json'>('json');
  const [idempotencyKey, setIdempotencyKey] = useState('');
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState<string | null>(null);
  const [lastReceipt, setLastReceipt] = useState<any>(null);

  useEffect(() => {
    if (systems.length === 0) {
      setSourceSystemId('');
      setTargetSystemId('');
      return;
    }
    const ids = new Set(systems.map((s) => s.systemId));
    if (!ids.has(sourceSystemId)) {
      setSourceSystemId(systems[0].systemId);
    }
    if (!ids.has(targetSystemId)) {
      setTargetSystemId(systems[1]?.systemId ?? systems[0].systemId);
    }
  }, [systems, sourceSystemId, targetSystemId]);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading communication bus telemetry...</div>;
  }

  const targetSystem = systems.find((s) => s.systemId === targetSystemId);
  const firstTargetOp = targetSystem?.contract?.operations?.[0]?.operationId ?? '';

  async function handleSend(e: React.FormEvent) {
    e.preventDefault();
    if (!sourceSystemId || !targetSystemId) return;
    if (plane === 'data' && !firstTargetOp) {
      setSendError('Selected target endpoint exposes no executable Data Plane operations.');
      return;
    }
    setSending(true);
    setSendError(null);
    try {
      const res = await soscApi.sendMessage({
        plane,
        sourceSystemId,
        targetSystemId,
        messageType: plane === 'control' ? messageType : undefined,
        payloadType: plane === 'data' ? 'structured_information' : undefined,
        payload:
          plane === 'control'
            ? { initiatedFrom: 'communication_centre', requestedAt: new Date().toISOString() }
            : { operationId: firstTargetOp, input: {} },
        idempotencyKey: idempotencyKey.trim() || undefined,
        transport,
        presentationEncoding,
      });
      setLastReceipt(res.receipt);
      await onRefresh();
    } catch (err) {
      setSendError((err as Error).message);
    } finally {
      setSending(false);
    }
  }

  const { stats, transports = [], osiLayers = [], controlMessages = [], dataMessages = [], receipts = [], errors = [] } = data;

  return (
    <div className="space-y-8">
      <SectionHeader
        title="Communication Centre &amp; 7-Layer OSI Stack"
        description="Protocol-independent messaging separating Control Plane from Data Plane over real Layer 4 (TCP, UDP) and Layer 7 (HTTP, REST, RFC 6455 WebSocket, In-Process) transports with live Layer 1–7 telemetry."
      />

      {/* Bus Summary Metrics */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Control Plane</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-blue-700">
            {stats.controlPlaneMessages}
          </div>
        </div>
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Data Plane</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-violet-700">
            {stats.dataPlaneMessages}
          </div>
        </div>
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Acknowledged</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-emerald-700">
            {stats.acknowledgedDeliveries}
          </div>
        </div>
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Duplicates Ignored</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-slate-900">
            {stats.duplicatesIgnored}
          </div>
        </div>
        <div className="border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Delivery Errors</div>
          <div className="mt-1 text-xl font-semibold font-mono tabular-nums text-red-700">
            {stats.failedDeliveries}
          </div>
        </div>
      </div>

      {/* Live Endpoint-to-Endpoint Dispatch Form */}
      {systems.length === 0 ? (
        <section className="border border-slate-200 rounded-lg bg-white p-6 text-xs text-slate-600">
          <div className="text-sm font-semibold text-slate-900 mb-1">No Active Endpoints Registered</div>
          Register at least one real endpoint in <span className="font-medium text-slate-900">Discovery</span> before dispatching Control or Data Plane messages over TCP, UDP, HTTP, REST, WebSocket, or In-Process transports.
        </section>
      ) : (
        <form onSubmit={handleSend} className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900">Send Verified Endpoint-to-Endpoint Message</h2>
            <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              <button
                type="button"
                onClick={() => setPlane('control')}
                className={`px-3 py-1 text-xs font-medium rounded ${
                  plane === 'control' ? 'bg-white text-blue-700 shadow-xs' : 'text-slate-600'
                }`}
              >
                Control Plane
              </button>
              <button
                type="button"
                onClick={() => setPlane('data')}
                className={`px-3 py-1 text-xs font-medium rounded ${
                  plane === 'data' ? 'bg-white text-violet-700 shadow-xs' : 'text-slate-600'
                }`}
              >
                Data Plane
              </button>
            </div>
          </div>

          {sendError ? (
            <div className="px-3.5 py-2 rounded border border-red-200 bg-red-50/50 text-xs text-red-900">
              {sendError}
            </div>
          ) : null}

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-slate-600">Source Endpoint</span>
              <select
                value={sourceSystemId}
                onChange={(e) => setSourceSystemId(e.target.value)}
                className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
              >
                {systems.map((s) => (
                  <option key={s.systemId} value={s.systemId}>
                    {s.systemId}
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-600">Target Endpoint</span>
              <select
                value={targetSystemId}
                onChange={(e) => setTargetSystemId(e.target.value)}
                className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
              >
                {systems.map((s) => (
                  <option key={s.systemId} value={s.systemId}>
                    {s.systemId}
                  </option>
                ))}
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-600">OSI Transport (L4 / L7)</span>
              <select
                value={transport}
                onChange={(e) => setTransport(e.target.value as ActiveBusTransport)}
                className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
              >
                <option value="tcp">L4 · TCP Socket (node:net)</option>
                <option value="udp">L4 · UDP Datagram (node:dgram)</option>
                <option value="http">L7 · HTTP/1.1 (node:http)</option>
                <option value="rest">L7 · REST over HTTP (node:http)</option>
                <option value="websocket">L7 · WebSocket (RFC 6455)</option>
                <option value="in_process_bus">L7 · In-Process Bus</option>
              </select>
            </label>

            <label className="space-y-1">
              <span className="text-slate-600">Presentation Encoding (OSI L6)</span>
              <select
                value={presentationEncoding}
                onChange={(e) => setPresentationEncoding(e.target.value as 'json' | 'gzip+json')}
                className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
              >
                <option value="json">json (UTF-8)</option>
                <option value="gzip+json">gzip+json (zlib RFC 1952)</option>
              </select>
            </label>

            {plane === 'control' ? (
              <label className="space-y-1">
                <span className="text-slate-600">Control Message Type</span>
                <select
                  value={messageType}
                  onChange={(e) => setMessageType(e.target.value)}
                  className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono bg-white"
                >
                  <option value="capability_exchange">capability_exchange</option>
                  <option value="discovery">discovery</option>
                  <option value="identity_exchange">identity_exchange</option>
                  <option value="system_state_update">system_state_update</option>
                  <option value="coordination_message">coordination_message</option>
                </select>
              </label>
            ) : (
              <div className="space-y-1">
                <span className="text-slate-600">Data Operation</span>
                <div className="px-2.5 py-2 border border-slate-200 bg-slate-50 rounded-md font-mono text-slate-700 truncate">
                  {firstTargetOp || 'Not available'}
                </div>
              </div>
            )}

            <label className="space-y-1">
              <span className="text-slate-600">Idempotency Key (Optional)</span>
              <input
                type="text"
                value={idempotencyKey}
                onChange={(e) => setIdempotencyKey(e.target.value)}
                placeholder="e.g. req-001"
                className="w-full px-2.5 py-2 border border-slate-300 rounded-md font-mono"
              />
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4">
            <button
              type="submit"
              disabled={sending || !sourceSystemId || !targetSystemId || (plane === 'data' && !firstTargetOp)}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              {sending ? 'Dispatching...' : `Dispatch via ${transport} (${presentationEncoding})`}
            </button>
            {lastReceipt ? (
              <div className="text-xs font-mono text-slate-600">
                {lastReceipt.messageId} · {lastReceipt.transport}
                {lastReceipt.osiLayer ? ` (L${lastReceipt.osiLayer})` : ''} · {lastReceipt.wireBytes ?? 0}B:{' '}
                <StatusText
                  label={`${lastReceipt.status} (${lastReceipt.latencyMs}ms)`}
                  tone={lastReceipt.status === 'acknowledged' ? 'positive' : lastReceipt.status === 'duplicate_ignored' ? 'warning' : 'negative'}
                  mono
                />
              </div>
            ) : null}
          </div>
        </form>
      )}

      {/* Live 7-Layer OSI Protocol Stack */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">7-Layer OSI Protocol &amp; Transport Stack (Live)</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Measured directly from host OS interfaces, bound sockets, sessions, TLS runtime, and registered bus transports.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500 whitespace-nowrap">{osiLayers.length} layers</span>
        </div>
        {osiLayers.length === 0 ? (
          <div className="p-6 text-xs text-slate-500">OSI stack telemetry not available.</div>
        ) : (
          <div className="divide-y divide-slate-100 text-xs">
            {osiLayers.map((layer: any) => (
              <div key={layer.layer} className="px-5 py-3.5 grid grid-cols-1 lg:grid-cols-12 gap-3 items-start">
                <div className="lg:col-span-3">
                  <div className="font-mono font-semibold text-slate-900">
                    L{layer.layer} · {layer.name}
                  </div>
                  <div className="mt-0.5">
                    <StatusText
                      label={
                        layer.status === 'active_live'
                          ? 'Live Active'
                          : layer.status === 'active_inspection'
                            ? 'Live Inspection Only'
                            : 'Not available'
                      }
                      tone={layer.status === 'active_live' ? 'positive' : 'neutral'}
                    />
                  </div>
                </div>
                <div className="lg:col-span-5 space-y-1">
                  <div className="text-slate-700">{layer.summary}</div>
                  <div className="font-mono text-[11px] text-slate-500">
                    {Array.isArray(layer.protocols) && layer.protocols.length > 0
                      ? layer.protocols.join(' · ')
                      : 'Not available'}
                  </div>
                </div>
                <div className="lg:col-span-4">
                  <pre className="p-2.5 rounded bg-slate-50 border border-slate-200 text-[11px] font-mono text-slate-700 overflow-x-auto max-h-28">
                    {JSON.stringify(layer.liveTelemetry, null, 2)}
                  </pre>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Delivery Receipts & Transport Registry */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Verified Delivery Confirmations</h2>
            <span className="text-xs text-slate-500 tabular-nums">{receipts.length} receipt(s)</span>
          </div>
          {receipts.length === 0 ? (
            <div className="p-6 text-xs text-slate-500">No message receipts recorded yet.</div>
          ) : (
            <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto text-xs">
              {receipts.map((r: any, idx: number) => (
                <div key={`${r.messageId}-${idx}`} className="px-5 py-3 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-slate-900">
                      {r.sourceSystemId} → {r.targetSystemId}
                    </span>
                    <StatusText
                      label={`${r.status} · ${r.latencyMs}ms`}
                      tone={r.status === 'acknowledged' ? 'positive' : r.status === 'duplicate_ignored' ? 'warning' : 'negative'}
                      mono
                    />
                  </div>
                  <div className="font-mono text-slate-500">
                    plane={r.plane} · transport={r.transport}
                    {r.osiLayer ? ` (L${r.osiLayer})` : ''}
                    {r.presentationEncoding ? ` · enc=${r.presentationEncoding}` : ''}
                    {typeof r.wireBytes === 'number' ? ` · ${r.wireBytes}B` : ''} · attempts={r.attempts}
                  </div>
                  {r.error ? <div className="text-red-700">{r.error.code}: {r.error.message}</div> : null}
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Transport Adapters Registry</h2>
            <span className="text-xs text-slate-500 tabular-nums">
              {controlMessages.length} control · {dataMessages.length} data · {errors.length} err
            </span>
          </div>
          <div className="divide-y divide-slate-100 max-h-96 overflow-y-auto text-xs">
            {transports.map((t: any) => {
              const statusLabel =
                t.status === 'active_bus_transport'
                  ? 'Active Bus Transport'
                  : t.status === 'api_connector_only'
                    ? 'Connector Only'
                    : 'Not available';
              return (
                <div key={t.protocol} className="px-5 py-3 flex items-start justify-between gap-4">
                  <div>
                    <div className="font-medium text-slate-900">
                      {t.label}{' '}
                      <span className="font-mono text-slate-400">
                        ({t.protocol} · OSI L{t.osiLayer})
                      </span>
                    </div>
                    <div className="text-slate-600 mt-0.5">{t.notes}</div>
                  </div>
                  <StatusText
                    label={statusLabel}
                    tone={t.status === 'active_bus_transport' ? 'positive' : 'neutral'}
                  />
                </div>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
}
