import { RefreshCw, Search, ShieldCheck, Trash2, Usb, Wifi } from 'lucide-react';
import { useMemo, useState } from 'react';
import { OperatorAuthStatus, soscApi } from '../api';

type AtlasTab = 'transports' | 'protocols' | 'discovery' | 'routing' | 'hardware';

interface AtlasConfigViewProps {
  authStatus: OperatorAuthStatus | null;
  settingsData: any;
  systems: any[];
  commData: any;
  upfData: any;
  udcaData: any;
  udcrData: any;
  secureElementData: any;
  atlasOverview: any;
  atlasRelays: any[];
  onOpenAuth: () => void;
  onRefresh: () => Promise<void>;
}

const TRANSPORT_CATALOG: Array<{
  key: string;
  label: string;
  scope: string;
  description: string;
}> = [
  {
    key: 'wired_ethernet',
    label: 'Wired Ethernet',
    scope: 'Local & LAN',
    description: 'Low-latency direct local network links for high-throughput coordination.',
  },
  {
    key: 'wifi',
    label: 'Wi-Fi / Wireless LAN',
    scope: 'Local Wireless',
    description: 'Standard local wireless discovery and peer communication across nearby devices.',
  },
  {
    key: 'bluetooth_ble',
    label: 'Bluetooth / BLE',
    scope: 'Short-Range Proximity',
    description: 'Low-power proximity discovery and peripheral device control.',
  },
  {
    key: 'usb',
    label: 'USB Direct',
    scope: 'Physical Direct Link',
    description: 'Direct physical connection for tethered devices, peripherals, and mobile endpoints.',
  },
  {
    key: 'serial_industrial',
    label: 'Serial & Industrial Bus',
    scope: 'Specialized Hardware',
    description: 'Direct serial interfaces and authorized industrial control links.',
  },
  {
    key: 'federated_http',
    label: 'Federated Network Links',
    scope: 'Multi-Node',
    description: 'Authenticated node-to-node links across distributed SoSC peers.',
  },
  {
    key: 'dtn_store_and_forward',
    label: 'Store-and-Forward (DTN)',
    scope: 'Intermittent Fallback',
    description: 'Deferred delivery queue when direct links are temporarily unavailable.',
  },
];

const PROTOCOL_CATALOG: Array<{ id: string; label: string; category: string }> = [
  { id: 'http_rest', label: 'HTTP / REST', category: 'Application API' },
  { id: 'websocket', label: 'WebSocket', category: 'Realtime Stream' },
  { id: 'mqtt', label: 'MQTT', category: 'Pub/Sub Messaging' },
  { id: 'coap', label: 'CoAP', category: 'Constrained IoT' },
  { id: 'modbus_tcp', label: 'Modbus TCP', category: 'Industrial Control' },
  { id: 'ble_gatt', label: 'BLE GATT', category: 'Proximity Profile' },
];

const ATLAS_TABS: Array<{ id: AtlasTab; label: string }> = [
  { id: 'transports', label: 'Transports' },
  { id: 'protocols', label: 'Protocols' },
  { id: 'discovery', label: 'Discovery & Devices' },
  { id: 'routing', label: 'Routing & Multi-Hop' },
  { id: 'hardware', label: 'Hardware Integration' },
];

export function AtlasConfigView({
  authStatus,
  settingsData,
  systems,
  commData,
  upfData,
  udcaData,
  udcrData,
  secureElementData,
  atlasOverview,
  atlasRelays,
  onOpenAuth,
  onRefresh,
}: AtlasConfigViewProps) {
  const [activeTab, setActiveTab] = useState<AtlasTab>('transports');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);
  const [remoteUrl, setRemoteUrl] = useState('');

  const policy = settingsData?.settings?.connectivityPolicy ?? {
    enabledTransports: {
      wired_ethernet: true,
      wifi: true,
      bluetooth_ble: true,
      usb: true,
      serial_industrial: false,
      federated_http: true,
      dtn_store_and_forward: true,
    },
    protocolPreferences: {
      http_rest: 'preferred',
      websocket: 'preferred',
      mqtt: 'standard',
      coap: 'standard',
      modbus_tcp: 'standard',
      ble_gatt: 'standard',
    },
    discoveryPolicy: {
      autoDiscoverLocal: true,
      autoVerifyCapabilities: true,
      allowLanDiscovery: true,
    },
    routingPolicy: {
      strategy: 'balanced',
      allowMultiHopRelay: true,
      allowAutomaticFailover: true,
      allowStoreAndForward: true,
      maxHops: 4,
    },
    hardwareIntegration: {
      allowUsb: true,
      allowBluetooth: true,
      allowSerial: false,
      requireHardwareAuthorization: true,
    },
  };

  const hybrid = settingsData?.hybrid;

  const ensureAuth = (): boolean => {
    if (!authStatus?.authenticated) {
      onOpenAuth();
      return false;
    }
    return true;
  };

  const saveConnectivityPatch = async (patch: Record<string, unknown>, label: string) => {
    if (!ensureAuth()) return;
    setBusyAction(label);
    setNotice(null);
    try {
      await soscApi.updateSettings({ connectivityPolicy: patch });
      await onRefresh();
      setNotice({ tone: 'info', text: `${label} saved. The Central Brain will apply this policy automatically.` });
    } catch (err) {
      setNotice({ tone: 'error', text: (err as Error).message });
    } finally {
      setBusyAction(null);
    }
  };

  const runAction = async (label: string, fn: () => Promise<string>) => {
    if (!ensureAuth()) return;
    setBusyAction(label);
    setNotice(null);
    try {
      const msg = await fn();
      await onRefresh();
      setNotice({ tone: 'info', text: msg });
    } catch (err) {
      setNotice({ tone: 'error', text: (err as Error).message });
    } finally {
      setBusyAction(null);
    }
  };

  const detectedAdapters = useMemo(() => {
    const raw = Array.isArray(upfData?.adapters) ? upfData.adapters : [];
    const byId = new Map<string, any>();
    for (const item of raw) {
      if (item?.protocolId) byId.set(String(item.protocolId), item);
    }
    return byId;
  }, [upfData?.adapters]);

  const activeBusTransports = useMemo(() => {
    return (commData?.transports ?? []).filter(
      (t: any) => t.status === 'active_bus_transport' || t.status === 'api_connector_only'
    ).length;
  }, [commData?.transports]);

  const peers = Array.isArray(udcaData?.peers) ? udcaData.peers : [];
  const udcrDevices = Array.isArray(udcrData?.devices) ? udcrData.devices : [];
  const seReaders = Array.isArray(secureElementData?.readers) ? secureElementData.readers : [];

  const handleBrowserHardwareRequest = async (kind: 'usb' | 'bluetooth' | 'serial') => {
    if (!ensureAuth()) return;
    setBusyAction(`hw_${kind}`);
    setNotice(null);
    try {
      const nav = navigator as any;
      if (kind === 'usb' && nav.usb?.requestDevice) {
        const dev = await nav.usb.requestDevice({ filters: [] });
        await soscApi.recordBrowserHardwareDiscovery({
          channel: 'web_usb',
          source: 'atlas_hardware_config',
          notes: 'Authorized via browser USB chooser',
          devices: [
            {
              systemId: `usb.${dev.vendorId}.${dev.productId}`,
              name: dev.productName || `USB Device ${dev.vendorId}:${dev.productId}`,
              classification: 'hardware_device',
              connectorCategory: 'usb',
              endpointUri: `usb://${dev.vendorId}/${dev.productId}`,
            },
          ],
        });
        await onRefresh();
        setNotice({ tone: 'info', text: `Authorized USB device "${dev.productName || dev.productId}".` });
      } else if (kind === 'bluetooth' && nav.bluetooth?.requestDevice) {
        const dev = await nav.bluetooth.requestDevice({ acceptAllDevices: true });
        await soscApi.recordBrowserHardwareDiscovery({
          channel: 'web_bluetooth',
          source: 'atlas_hardware_config',
          notes: 'Authorized via browser Bluetooth chooser',
          devices: [
            {
              systemId: `ble.${dev.id}`,
              name: dev.name || `Bluetooth Device ${dev.id}`,
              classification: 'hardware_device',
              connectorCategory: 'bluetooth',
              endpointUri: `ble://${dev.id}`,
            },
          ],
        });
        await onRefresh();
        setNotice({ tone: 'info', text: `Authorized Bluetooth device "${dev.name || dev.id}".` });
      } else if (kind === 'serial' && nav.serial?.requestPort) {
        const port = await nav.serial.requestPort();
        const info = port.getInfo?.() ?? {};
        await soscApi.recordBrowserHardwareDiscovery({
          channel: 'web_serial',
          source: 'atlas_hardware_config',
          notes: 'Authorized via browser Serial chooser',
          devices: [
            {
              systemId: `serial.${info.usbVendorId ?? 'port'}.${Date.now()}`,
              name: 'Authorized Serial Port',
              classification: 'hardware_device',
              connectorCategory: 'serial',
              endpointUri: 'serial://local',
            },
          ],
        });
        await onRefresh();
        setNotice({ tone: 'info', text: 'Authorized serial port recorded in Atlas.' });
      } else {
        await soscApi.discoverLocalHost();
        await onRefresh();
        setNotice({
          tone: 'info',
          text: `Browser ${kind.toUpperCase()} chooser is unavailable in this environment; ran host-side hardware discovery instead.`,
        });
      }
    } catch (err) {
      setNotice({ tone: 'error', text: (err as Error).message });
    } finally {
      setBusyAction(null);
    }
  };

  return (
    <div className="w-full max-w-[1200px] mx-auto px-5 sm:px-8 py-8 space-y-8">
      {/* Header */}
      <header className="flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-slate-800/80">
        <div className="space-y-1.5 max-w-2xl">
          <div className="text-xs font-medium text-sky-400">ATLAS · Connectivity Configuration</div>
          <h1 className="text-2xl sm:text-3xl font-semibold text-slate-50">
            Transport &amp; Protocol Configuration
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Configure available transports, protocol preferences, discovery policies, multi-hop relays, and hardware access. The SoSC Central Brain selects which method to use for each task.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() =>
              void runAction('sync_atlas', async () => {
                const res = await soscApi.syncAtlasPlatform();
                return `Synchronized ${res.syncedNodes ?? 0} nodes and ${res.syncedEdges ?? 0} links with Atlas.`;
              })
            }
            className="px-4 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 hover:text-white transition-colors inline-flex items-center gap-2 cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busyAction === 'sync_atlas' ? 'animate-spin' : ''}`} />
            Sync Connectivity Map
          </button>
        </div>
      </header>

      {/* Quiet Summary Strip (zero pill capsules) */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-6 py-2">
        <div className="space-y-1">
          <div className="text-xs text-slate-400">Active Transports</div>
          <div className="text-xl font-semibold text-slate-100 font-mono tabular-nums">
            {Object.values(policy.enabledTransports).filter(Boolean).length}
            <span className="text-xs font-sans font-normal text-slate-400 ml-2">
              enabled · {activeBusTransports} live
            </span>
          </div>
        </div>
        <div className="space-y-1">
          <div className="text-xs text-slate-400">Connected Systems</div>
          <div className="text-xl font-semibold text-slate-100 font-mono tabular-nums">
            {systems.filter((s) => s.connected).length}
            <span className="text-xs font-sans font-normal text-slate-400 ml-2">
              of {systems.length} known
            </span>
          </div>
        </div>
        <div className="space-y-1">
          <div className="text-xs text-slate-400">Federated Peers &amp; Relays</div>
          <div className="text-xl font-semibold text-slate-100 font-mono tabular-nums">
            {peers.length} / {atlasRelays.filter((r) => r.status === 'active').length}
            <span className="text-xs font-sans font-normal text-slate-400 ml-2">peers / relays</span>
          </div>
        </div>
        <div className="space-y-1">
          <div className="text-xs text-slate-400">Atlas Map Entries</div>
          <div className="text-xl font-semibold text-slate-100 font-mono tabular-nums">
            {atlasOverview?.totalNodes ?? systems.length}
            <span className="text-xs font-sans font-normal text-slate-400 ml-2">
              nodes · {atlasOverview?.totalEdges ?? 0} links
            </span>
          </div>
        </div>
      </div>

      {/* Segmented Category Tabs */}
      <nav aria-label="Atlas Configuration Categories" className="flex items-center gap-1 p-1 bg-[#0e1525] border border-slate-800 rounded-xl overflow-x-auto">
        {ATLAS_TABS.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`px-4 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                active
                  ? 'bg-sky-400/15 text-sky-300 border border-sky-400/30'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              {tab.label}
            </button>
          );
        })}
      </nav>

      {notice ? (
        <div
          className={`px-4 py-3 rounded-xl border text-xs ${
            notice.tone === 'error'
              ? 'bg-rose-950/60 border-rose-500/40 text-rose-200'
              : 'bg-sky-950/50 border-sky-500/35 text-sky-100'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      {/* TAB 1: TRANSPORTS */}
      {activeTab === 'transports' ? (
        <section className="sosc-panel-solid divide-y divide-slate-800/80">
          <div className="px-6 py-4 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Available Transport Technologies</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Enable or restrict transport layers available to the Central Brain.
              </p>
            </div>
            <Wifi className="w-4 h-4 text-slate-400 shrink-0" />
          </div>

          {TRANSPORT_CATALOG.map((item) => {
            const enabled = Boolean(policy.enabledTransports[item.key]);
            return (
              <div
                key={item.key}
                className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
                    <span>{item.label}</span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="text-xs font-normal text-slate-400">{item.scope}</span>
                  </div>
                  <p className="text-xs text-slate-400">{item.description}</p>
                </div>

                <div className="flex items-center gap-4 shrink-0">
                  <span className={`text-xs font-medium ${enabled ? 'text-emerald-400' : 'text-slate-500'}`}>
                    {enabled ? 'Available' : 'Disabled'}
                  </span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enabled}
                    disabled={busyAction !== null}
                    onClick={() =>
                      void saveConnectivityPatch(
                        { enabledTransports: { [item.key]: !enabled } },
                        `${item.label} transport`
                      )
                    }
                    className={`w-11 h-6 rounded-full transition-colors relative cursor-pointer disabled:opacity-50 ${
                      enabled ? 'bg-sky-400' : 'bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                        enabled ? 'translate-x-6' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>
              </div>
            );
          })}
        </section>
      ) : null}

      {/* TAB 2: PROTOCOLS */}
      {activeTab === 'protocols' ? (
        <section className="sosc-panel-solid divide-y divide-slate-800/80">
          <div className="px-6 py-4">
            <h2 className="text-base font-semibold text-slate-100">Protocol Support &amp; Preferences</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Set preference order when multiple protocols can reach the same device or service.
            </p>
          </div>

          {PROTOCOL_CATALOG.map((proto) => {
            const pref = (policy.protocolPreferences[proto.id] ?? 'standard') as
              | 'preferred'
              | 'standard'
              | 'fallback';
            const liveAdapter = detectedAdapters.get(proto.id);
            return (
              <div
                key={proto.id}
                className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
              >
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
                    <span>{proto.label}</span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="text-xs font-normal text-slate-400">{proto.category}</span>
                    {liveAdapter ? (
                      <>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span className="text-xs font-normal text-emerald-400">Adapter Ready</span>
                      </>
                    ) : null}
                  </div>
                </div>

                <div className="flex items-center gap-1 p-1 bg-[#070b14] border border-slate-800 rounded-lg shrink-0">
                  {(['preferred', 'standard', 'fallback'] as const).map((level) => (
                    <button
                      key={level}
                      type="button"
                      disabled={busyAction !== null}
                      onClick={() =>
                        void saveConnectivityPatch(
                          { protocolPreferences: { [proto.id]: level } },
                          `${proto.label} preference`
                        )
                      }
                      className={`px-3 py-1.5 rounded-md text-xs font-medium capitalize transition-colors cursor-pointer whitespace-nowrap ${
                        pref === level
                          ? 'bg-sky-400/20 text-sky-300'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {level === 'fallback' ? 'Fallback Only' : level}
                    </button>
                  ))}
                </div>
              </div>
            );
          })}
        </section>
      ) : null}

      {/* TAB 3: DISCOVERY & DEVICES */}
      {activeTab === 'discovery' ? (
        <div className="space-y-6">
          <section className="sosc-panel-solid divide-y divide-slate-800/80">
            <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">Device Discovery Policies</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Control how SoSC discovers nearby systems and verifies their capabilities.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={busyAction !== null}
                  onClick={() =>
                    void runAction('discover_local', async () => {
                      await soscApi.discoverLocalHost();
                      return 'Completed local host discovery.';
                    })
                  }
                  className="px-3.5 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 cursor-pointer whitespace-nowrap disabled:opacity-50"
                >
                  Discover Local Host
                </button>
                <button
                  type="button"
                  disabled={busyAction !== null}
                  onClick={() =>
                    void runAction('discover_lan', async () => {
                      await soscApi.discoverLanMdns(1200);
                      return 'Completed local network discovery scan.';
                    })
                  }
                  className="px-3.5 py-2 rounded-lg bg-sky-400 hover:bg-sky-300 text-slate-950 text-xs font-semibold cursor-pointer whitespace-nowrap disabled:opacity-50 inline-flex items-center gap-1.5"
                >
                  <Search className="w-3.5 h-3.5" />
                  Scan Network
                </button>
              </div>
            </div>

            {[
              {
                key: 'autoDiscoverLocal',
                label: 'Automatic local host discovery',
                desc: 'Keep local runtime services and interfaces synchronized automatically.',
              },
              {
                key: 'autoVerifyCapabilities',
                label: 'Verify capabilities before routing',
                desc: 'Confirm device capabilities before the Central Brain assigns tasks.',
              },
              {
                key: 'allowLanDiscovery',
                label: 'Allow local network (LAN / mDNS) discovery',
                desc: 'Detect authorized peers and devices on the local network.',
              },
            ].map((item) => {
              const checked = Boolean(policy.discoveryPolicy[item.key]);
              return (
                <div key={item.key} className="px-6 py-4 flex items-center justify-between gap-4">
                  <div>
                    <div className="text-sm font-medium text-slate-100">{item.label}</div>
                    <p className="text-xs text-slate-400 mt-0.5">{item.desc}</p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={checked}
                    disabled={busyAction !== null}
                    onClick={() =>
                      void saveConnectivityPatch(
                        { discoveryPolicy: { [item.key]: !checked } },
                        item.label
                      )
                    }
                    className={`w-11 h-6 rounded-full transition-colors relative shrink-0 cursor-pointer disabled:opacity-50 ${
                      checked ? 'bg-sky-400' : 'bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                        checked ? 'translate-x-6' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>
              );
            })}

            {/* Add Remote Endpoint */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!remoteUrl.trim()) return;
                const url = remoteUrl.trim();
                void runAction('discover_remote', async () => {
                  await soscApi.discoverRemoteHttp(url);
                  setRemoteUrl('');
                  return `Probed remote endpoint ${url}.`;
                });
              }}
              className="px-6 py-4 flex flex-col sm:flex-row sm:items-center gap-3"
            >
              <input
                type="url"
                value={remoteUrl}
                onChange={(e) => setRemoteUrl(e.target.value)}
                placeholder="https://peer-node.local:3000"
                aria-label="Remote system URL to probe"
                className="flex-1 px-3.5 py-2 bg-[#070b14] border border-slate-700/70 rounded-lg text-sm font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-400"
              />
              <button
                type="submit"
                disabled={busyAction !== null || !remoteUrl.trim()}
                className="px-4 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 cursor-pointer whitespace-nowrap disabled:opacity-50"
              >
                Probe Remote Endpoint
              </button>
            </form>
          </section>

          {/* Discovered & Connected Systems */}
          <section className="sosc-panel-solid divide-y divide-slate-800/80">
            <div className="px-6 py-4 flex items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-slate-100">Known Systems &amp; Endpoints</h2>
              <span className="text-xs text-slate-400 tabular-nums">{systems.length} total</span>
            </div>
            {systems.length === 0 ? (
              <div className="px-6 py-8 text-sm text-slate-400">
                No systems registered yet. Use Discover Local Host or Scan Network above to populate Atlas.
              </div>
            ) : (
              systems.map((sys) => (
                <div
                  key={sys.systemId}
                  className="px-6 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-slate-100 truncate">
                      {sys.contract?.name || sys.systemId}
                    </div>
                    <div className="text-xs text-slate-400 flex flex-wrap items-center gap-2 mt-0.5">
                      <span className="font-mono">{sys.systemId}</span>
                      <span aria-hidden="true">·</span>
                      <span>{sys.contract?.classification?.replace(/_/g, ' ') || 'system'}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">
                        {(sys.contract?.capabilities?.length ?? 0)} capabilities
                      </span>
                    </div>
                  </div>
                  <span
                    className={`text-xs font-medium shrink-0 ${
                      sys.connected ? 'text-emerald-400' : 'text-slate-500'
                    }`}
                  >
                    {sys.connected ? 'Connected' : 'Standby'}
                  </span>
                </div>
              ))
            )}
          </section>
        </div>
      ) : null}

      {/* TAB 4: ROUTING & MULTI-HOP */}
      {activeTab === 'routing' ? (
        <div className="space-y-6">
          <section className="sosc-panel-solid divide-y divide-slate-800/80">
            <div className="px-6 py-4">
              <h2 className="text-base font-semibold text-slate-100">Routing Preferences &amp; Fallback</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Guide how the Central Brain ranks paths and recovers when primary links degrade.
              </p>
            </div>

            <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <div className="text-sm font-medium text-slate-100">Path Selection Strategy</div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Default optimization target across eligible transports and relays.
                </p>
              </div>
              <select
                value={policy.routingPolicy.strategy}
                disabled={busyAction !== null}
                onChange={(e) =>
                  void saveConnectivityPatch(
                    { routingPolicy: { strategy: e.target.value } },
                    'Routing strategy'
                  )
                }
                className="px-3.5 py-2 bg-[#070b14] border border-slate-700 rounded-lg text-xs text-slate-100 focus:outline-none focus:border-sky-400"
              >
                <option value="balanced">Balanced (Recommended)</option>
                <option value="lowest_latency">Lowest Latency</option>
                <option value="highest_reliability">Highest Reliability</option>
                <option value="local_preferred">Local-First Preferred</option>
              </select>
            </div>

            <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <div className="text-sm font-medium text-slate-100">Maximum Multi-Hop Depth</div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Upper limit on authorized intermediate relay hops for a single operation.
                </p>
              </div>
              <select
                value={policy.routingPolicy.maxHops}
                disabled={busyAction !== null}
                onChange={(e) =>
                  void saveConnectivityPatch(
                    { routingPolicy: { maxHops: Number(e.target.value) } },
                    'Max relay hops'
                  )
                }
                className="px-3.5 py-2 bg-[#070b14] border border-slate-700 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-sky-400"
              >
                {[1, 2, 3, 4, 5, 6].map((n) => (
                  <option key={n} value={n}>
                    {n} {n === 1 ? 'hop' : 'hops'}
                  </option>
                ))}
              </select>
            </div>

            {[
              {
                key: 'allowMultiHopRelay',
                label: 'Allow authorized multi-hop relays',
                desc: 'Permit forwarding through explicitly authorized participating relays when direct links are unavailable.',
              },
              {
                key: 'allowAutomaticFailover',
                label: 'Automatic path failover',
                desc: 'Switch to secondary verified routes automatically if an active transport drops.',
              },
              {
                key: 'allowStoreAndForward',
                label: 'Store-and-forward fallback (DTN)',
                desc: 'Queue non-interactive operations for deferred delivery during temporary outages.',
              },
            ].map((item) => {
              const checked = Boolean(policy.routingPolicy[item.key]);
              return (
                <div key={item.key} className="px-6 py-4 flex items-center justify-between gap-4">
                  <div>
                    <div className="text-sm font-medium text-slate-100">{item.label}</div>
                    <p className="text-xs text-slate-400 mt-0.5">{item.desc}</p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={checked}
                    disabled={busyAction !== null}
                    onClick={() =>
                      void saveConnectivityPatch(
                        { routingPolicy: { [item.key]: !checked } },
                        item.label
                      )
                    }
                    className={`w-11 h-6 rounded-full transition-colors relative shrink-0 cursor-pointer disabled:opacity-50 ${
                      checked ? 'bg-sky-400' : 'bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                        checked ? 'translate-x-6' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>
              );
            })}

            {/* Coordination Scope: Hybrid vs Local Standalone */}
            <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <div className="text-sm font-medium text-slate-100">Multi-Node Coordination Mode</div>
                <p className="text-xs text-slate-400 mt-0.5">
                  Currently operating in{' '}
                  <span className="text-slate-200 font-medium">
                    {hybrid?.mode === 'local_fallback' ? 'Local Standalone' : 'Hybrid Multi-Node'}
                  </span>{' '}
                  mode.
                </p>
              </div>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() =>
                  void runAction('hybrid_toggle', async () => {
                    const nextLocalOnly = hybrid?.mode !== 'local_fallback';
                    await soscApi.setHybridMode(nextLocalOnly);
                    return nextLocalOnly
                      ? 'Switched to Local Standalone mode.'
                      : 'Switched to Hybrid Multi-Node mode and synchronized state.';
                  })
                }
                className="px-4 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 cursor-pointer whitespace-nowrap disabled:opacity-50"
              >
                {hybrid?.mode === 'local_fallback' ? 'Enable Hybrid Multi-Node' : 'Switch to Local Standalone'}
              </button>
            </div>
          </section>

          {/* Authorized Participating Relays & Maintenance */}
          <section className="sosc-panel-solid divide-y divide-slate-800/80">
            <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">Authorized Multi-Hop Relays</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Only relays with active security grants and valid resource leases may forward traffic.
                </p>
              </div>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() =>
                  void runAction('prune_atlas', async () => {
                    const res = await soscApi.pruneAtlasExpired();
                    return `Pruned ${res.prunedNodeIds?.length ?? 0} expired nodes and ${res.prunedEdgeIds?.length ?? 0} expired links.`;
                  })
                }
                className="px-3.5 py-2 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-300 hover:text-white inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Prune Expired Records
              </button>
            </div>

            {atlasRelays.length === 0 ? (
              <div className="px-6 py-6 text-sm text-slate-400">
                No participating relays are currently registered. Direct links are used by default.
              </div>
            ) : (
              atlasRelays.map((relay) => (
                <div
                  key={relay.nodeId}
                  className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-0.5">
                    <div className="text-sm font-medium text-slate-100">{relay.displayName || relay.nodeId}</div>
                    <div className="text-xs text-slate-400 flex flex-wrap items-center gap-2">
                      <span className="font-mono">{relay.nodeId}</span>
                      <span aria-hidden="true">·</span>
                      <span>{relay.status === 'active' ? 'Authorized' : 'Revoked'}</span>
                      <span aria-hidden="true">·</span>
                      <span>{(relay.allowedMedia ?? []).join(', ') || 'standard media'}</span>
                    </div>
                  </div>
                  {relay.status === 'active' ? (
                    <button
                      type="button"
                      disabled={busyAction !== null}
                      onClick={() =>
                        void runAction(`revoke_relay_${relay.nodeId}`, async () => {
                          await soscApi.revokeAtlasRelay(relay.nodeId);
                          return `Revoked relay authorization for ${relay.nodeId}.`;
                        })
                      }
                      className="px-3 py-1.5 rounded-lg border border-rose-500/40 text-rose-200 hover:bg-rose-950/60 text-xs font-medium cursor-pointer whitespace-nowrap disabled:opacity-50"
                    >
                      Revoke Relay
                    </button>
                  ) : null}
                </div>
              ))
            )}
          </section>
        </div>
      ) : null}

      {/* TAB 5: AUTHORIZED HARDWARE INTEGRATION */}
      {activeTab === 'hardware' ? (
        <section className="sosc-panel-solid divide-y divide-slate-800/80">
          <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-100">Authorized Hardware Integration</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Configure physical hardware access policies and authorize local interfaces.
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span className="tabular-nums">
                {udcrDevices.length} hardware profiles · {seReaders.length} secure readers
              </span>
            </div>
          </div>

          {[
            {
              key: 'allowUsb',
              label: 'USB Hardware Access',
              desc: 'Allow explicitly authorized USB devices and tethered peripherals.',
              actionKind: 'usb' as const,
            },
            {
              key: 'allowBluetooth',
              label: 'Bluetooth / BLE Hardware Access',
              desc: 'Allow proximity pairing with authorized Bluetooth peripherals.',
              actionKind: 'bluetooth' as const,
            },
            {
              key: 'allowSerial',
              label: 'Serial Port Access',
              desc: 'Allow direct serial communication for authorized controllers and sensors.',
              actionKind: 'serial' as const,
            },
          ].map((item) => {
            const enabled = Boolean(policy.hardwareIntegration[item.key]);
            return (
              <div
                key={item.key}
                className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
              >
                <div>
                  <div className="text-sm font-medium text-slate-100">{item.label}</div>
                  <p className="text-xs text-slate-400 mt-0.5">{item.desc}</p>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  {enabled ? (
                    <button
                      type="button"
                      disabled={busyAction !== null}
                      onClick={() => void handleBrowserHardwareRequest(item.actionKind)}
                      className="px-3 py-1.5 rounded-lg border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap disabled:opacity-50"
                    >
                      <Usb className="w-3.5 h-3.5" />
                      Authorize Device
                    </button>
                  ) : null}
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enabled}
                    disabled={busyAction !== null}
                    onClick={() =>
                      void saveConnectivityPatch(
                        { hardwareIntegration: { [item.key]: !enabled } },
                        item.label
                      )
                    }
                    className={`w-11 h-6 rounded-full transition-colors relative cursor-pointer disabled:opacity-50 ${
                      enabled ? 'bg-sky-400' : 'bg-slate-700'
                    }`}
                  >
                    <span
                      className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                        enabled ? 'translate-x-6' : 'translate-x-1'
                      }`}
                    />
                  </button>
                </div>
              </div>
            );
          })}

          <div className="px-6 py-4 flex items-center justify-between gap-4">
            <div>
              <div className="text-sm font-medium text-slate-100">Require explicit authorization for hardware actions</div>
              <p className="text-xs text-slate-400 mt-0.5">
                Enforce verified security grants and exclusive hardware arbitration before device actuation.
              </p>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={Boolean(policy.hardwareIntegration.requireHardwareAuthorization)}
              disabled={busyAction !== null}
              onClick={() =>
                void saveConnectivityPatch(
                  {
                    hardwareIntegration: {
                      requireHardwareAuthorization: !policy.hardwareIntegration.requireHardwareAuthorization,
                    },
                  },
                  'Hardware authorization requirement'
                )
              }
              className={`w-11 h-6 rounded-full transition-colors relative shrink-0 cursor-pointer disabled:opacity-50 ${
                policy.hardwareIntegration.requireHardwareAuthorization ? 'bg-sky-400' : 'bg-slate-700'
              }`}
            >
              <span
                className={`block w-4 h-4 rounded-full bg-slate-950 transition-transform ${
                  policy.hardwareIntegration.requireHardwareAuthorization ? 'translate-x-6' : 'translate-x-1'
                }`}
              />
            </button>
          </div>
        </section>
      ) : null}
    </div>
  );
}
