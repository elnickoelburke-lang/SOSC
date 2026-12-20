import { Bluetooth, Cable, Cpu, Globe, Radio, Router, Usb, Wifi } from 'lucide-react';
import { useState } from 'react';
import { soscApi } from '../api';
import { OriginLabel, SectionHeader, StatusText } from '../components/StatusLabel';

interface DiscoveryViewProps {
  history: any[];
  systems: any[];
  onRefresh: () => Promise<void>;
}

const PROTOCOL_DEFAULT_PORTS: Record<'tcp' | 'udp' | 'websocket' | 'mqtt' | 'coap' | 'http', number> = {
  tcp: 443,
  udp: 53,
  websocket: 443,
  mqtt: 1883,
  coap: 5683,
  http: 443,
};

function sanitizeSlug(raw: string): string {
  return (
    raw
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 48) || 'device'
  );
}

function buildUsicContractForDiscoveredDevice(candidate: any) {
  const endpointUri = String(candidate.endpointUri || `device://${candidate.systemId}`);
  const protocolMap: Record<string, string> = {
    web_bluetooth: 'bluetooth',
    web_usb: 'native_ipc',
    web_serial: 'native_ipc',
    web_hid: 'native_ipc',
    media_devices: 'native_ipc',
    browser_client: 'http',
    websocket: 'websocket',
    mqtt: 'mqtt',
    coap: 'udp',
    udp: 'udp',
    tcp: 'tcp',
    http: 'http',
    android: 'http',
    reverse_hotspot: 'wifi',
  };
  const endpointProtocol = protocolMap[candidate.connectorCategory] ?? 'http';
  const safeCapSlug = sanitizeSlug(candidate.connectorCategory || 'device');
  const nowIso = new Date().toISOString();
  const validOrigin =
    candidate.origin === 'local_host' || candidate.origin === 'remote_network' || candidate.origin === 'external_sdk'
      ? candidate.origin
      : 'remote_network';

  return {
    contractVersion: '1.0.0',
    systemId: candidate.systemId,
    name: candidate.name,
    description: `Registered via live SoSC Multi-Transport Discovery (${candidate.connectorCategory}) at ${endpointUri}.`,
    classification: candidate.classification || 'hardware_device',
    origin: validOrigin,
    manufacturer: {
      name: String(candidate.liveDetails?.manufacturer || candidate.connectorCategory || 'Discovered Device'),
    },
    interfaces: [
      {
        id: 'iface.primary',
        name: `${candidate.name} Primary Interface`,
        protocol: endpointProtocol,
        version: '1.0.0',
        description: `Live discovered ${candidate.connectorCategory} transport interface.`,
        encoding: 'json',
      },
    ],
    capabilities: [
      {
        capabilityId: `cap.device.${safeCapSlug}.inspect`,
        name: `${candidate.name} Telemetry & Status`,
        category: safeCapSlug,
        version: '1.0.0',
        description: `Live discovered ${candidate.connectorCategory} endpoint capability.`,
        requiredPermissions: [`device.${safeCapSlug}.read`],
        operations: [`op.device.${safeCapSlug}.status`],
        inputSchema: { type: 'object', properties: {} },
        outputSchema: { type: 'object', properties: { status: { type: 'string' } } },
        dataPlaneSupported: false,
      },
    ],
    requiredCapabilities: [],
    resources: [
      {
        resourceId: `res.${safeCapSlug}.endpoint`,
        type: 'network',
        description: `Endpoint access for ${candidate.name} (${endpointUri})`,
      },
    ],
    resourceRequirements: [],
    endpoints: [
      {
        endpointId: 'ep.primary',
        protocol: endpointProtocol,
        uri: endpointUri,
        plane: 'dual',
        tlsRequired: endpointUri.startsWith('https://') || endpointUri.startsWith('wss://'),
      },
    ],
    supportedProtocols: [endpointProtocol],
    authentication: {
      required: false,
      schemes: ['session_token'],
      description: 'Controlled by SoSC operator session and least-privilege capability grants.',
    },
    permissions: [
      {
        scope: `device.${safeCapSlug}.read`,
        description: `Inspect status and verified metadata on ${candidate.name}.`,
        sensitivity: 'low',
        requiresUserApproval: false,
      },
    ],
    operationalState: 'ready',
    healthStatus: 'healthy',
    operations: [
      {
        operationId: `op.device.${safeCapSlug}.status`,
        name: 'Inspect Device Status',
        description: 'Reads verified metadata and operational status of the discovered device.',
        capabilityId: `cap.device.${safeCapSlug}.inspect`,
        requiredPermissions: [`device.${safeCapSlug}.read`],
        requiresApproval: false,
        idempotent: true,
        inputSchema: { type: 'object', properties: {} },
        outputSchema: { type: 'object', properties: { status: { type: 'string' } } },
        errorDefinitions: [
          {
            code: 'DEVICE_UNREACHABLE',
            description: 'Discovered device endpoint did not respond.',
            retryable: true,
          },
        ],
        timeoutMs: 5000,
      },
    ],
    errorDefinitions: [
      {
        code: 'DEVICE_UNREACHABLE',
        description: 'Discovered device endpoint did not respond.',
        retryable: true,
      },
    ],
    compatibility: {
      usicMinVersion: '1.0.0',
      requiredProtocols: [endpointProtocol],
      platformTags: ['multi_transport_discovery', safeCapSlug],
    },
    extensions: {
      discovery: {
        namespace: 'discovery',
        version: '1.0.0',
        data: {
          discoveredVia: candidate.connectorCategory,
          liveDetails: candidate.liveDetails ?? {},
        },
      },
    },
    createdAt: nowIso,
    updatedAt: nowIso,
  };
}

export function DiscoveryView({ history, systems, onRefresh }: DiscoveryViewProps) {
  const [restUrl, setRestUrl] = useState('https://api.github.com');
  const [peerUrl, setPeerUrl] = useState('');
  const [socketProtocol, setSocketProtocol] = useState<'tcp' | 'udp' | 'websocket' | 'mqtt' | 'coap' | 'http'>('tcp');
  const [socketHost, setSocketHost] = useState('api.github.com');
  const [socketPort, setSocketPort] = useState('443');
  const [socketPath, setSocketPath] = useState('/');
  const [probedPeer, setProbedPeer] = useState<any>(null);
  const [enrollmentTicket, setEnrollmentTicket] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ tone: 'positive' | 'negative'; text: string } | null>(null);
  const [latestEvent, setLatestEvent] = useState<any>(history[0] ?? null);

  const registeredIds = new Set(systems.map((s) => s.systemId));
  const nav = typeof navigator !== 'undefined' ? (navigator as any) : {};
  const hasWebBluetooth = Boolean(nav.bluetooth?.requestDevice);
  const hasWebUsb = Boolean(nav.usb?.requestDevice);
  const hasWebSerial = Boolean(nav.serial?.requestPort);
  const hasWebHid = Boolean(nav.hid?.requestDevice);
  const hasMediaDevices = Boolean(nav.mediaDevices?.enumerateDevices);

  async function handleInspectLocalHost() {
    setBusy(true);
    setNotice(null);
    try {
      const event = await soscApi.discoverLocalHost();
      setLatestEvent(event);
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: event.notes,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleProbeRemoteHttp(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const event = await soscApi.discoverRemoteHttp(restUrl);
      setLatestEvent(event);
      await onRefresh();
      setNotice({
        tone: event.probeSucceeded ? 'positive' : 'negative',
        text: event.notes,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleLanMulticastScan() {
    setBusy(true);
    setNotice(null);
    try {
      const event = await soscApi.discoverLanMdns(1400);
      setLatestEvent(event);
      await onRefresh();
      setNotice({
        tone: event.probeSucceeded ? 'positive' : 'negative',
        text: event.notes,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleReverseHotspotScan() {
    setBusy(true);
    setNotice(null);
    try {
      const event = await soscApi.discoverReverseHotspot();
      setLatestEvent(event);
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: event.notes,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleIssueEnrollmentTicket() {
    setBusy(true);
    setNotice(null);
    try {
      const ticket = await soscApi.issueSdimEnrollmentTicket({
        label: 'Reverse Hotspot / WAN Companion Device',
        ttlSeconds: 900,
        maxUses: 3,
      });
      setEnrollmentTicket(ticket);
      setNotice({
        tone: 'positive',
        text: `Issued SDIM enrollment ticket (${ticket.ticketId}) valid for 15 minutes for WAN, hotspot, or Android companion pairing.`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleProbeUdcaPeer(e: React.FormEvent) {
    e.preventDefault();
    if (!peerUrl.trim()) return;
    setBusy(true);
    setNotice(null);
    setProbedPeer(null);
    try {
      const res = await soscApi.probeUdcaPeer(peerUrl.trim());
      setProbedPeer(res);
      setNotice({
        tone: res.reachable && res.signatureValid ? 'positive' : 'negative',
        text: res.reachable
          ? `Probed UDCA peer ${res.manifest?.payload?.displayName ?? peerUrl} (${res.rttMs}ms, signatureValid=${String(res.signatureValid)}).`
          : res.error || 'Peer unreachable.',
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleEnrollProbedPeer() {
    if (!probedPeer?.manifest) return;
    setBusy(true);
    setNotice(null);
    try {
      await soscApi.registerUdcaPeer({
        manifest: probedPeer.manifest,
        endpointUrl: peerUrl.trim(),
        rttMs: probedPeer.rttMs,
        discoveryMethod: peerUrl.trim().startsWith('https://') ? 'wan_https_probe' : 'hotspot_lan_probe',
      });
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: `Enrolled cryptographically verified UDCA peer "${probedPeer.manifest.payload.displayName}" into SoSC federation.`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleSocketProbe(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setNotice(null);
    try {
      const event = await soscApi.discoverSocketEndpoint({
        host: socketHost.trim(),
        port: Number(socketPort),
        protocol: socketProtocol,
        path: socketPath,
      });
      setLatestEvent(event);
      await onRefresh();
      setNotice({
        tone: event.probeSucceeded ? 'positive' : 'negative',
        text: event.notes,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  // --- Genuine Browser-Native Hardware API Scanners (Zero Simulation) ---

  async function handleScanWebBluetooth() {
    setNotice(null);
    if (!hasWebBluetooth) {
      setNotice({
        tone: 'negative',
        text: 'Web Bluetooth LE is unavailable in this browser/iframe context. Open this app directly in Chrome/Edge over HTTPS or use the native SoSC Android Agent for BLE GATT scanning.',
      });
      return;
    }
    setBusy(true);
    try {
      const device = await nav.bluetooth.requestDevice({
        acceptAllDevices: true,
        optionalServices: ['battery_service', 'device_information', 'generic_access', 'heart_rate'],
      });
      let gattConnected = false;
      let gattServices: string[] = [];
      try {
        if (device.gatt) {
          const server = await device.gatt.connect();
          gattConnected = Boolean(server?.connected);
          const services = await server.getPrimaryServices();
          gattServices = services.map((s: any) => String(s.uuid)).slice(0, 8);
          server.disconnect();
        }
      } catch {
        // Device may be broadcast-only or reject unbonded GATT connection; keep real discovered device info
      }

      const idSlug = sanitizeSlug(device.id || device.name || 'ble');
      const event = await soscApi.recordBrowserHardwareDiscovery({
        channel: 'web_bluetooth',
        source: `Web Bluetooth LE GATT Scan (${device.name || 'Unnamed BLE Device'})`,
        notes: `Paired/selected real BLE device "${device.name || 'Unnamed BLE'}" (id=${device.id}, gattConnected=${gattConnected}, services=${gattServices.length}).`,
        devices: [
          {
            systemId: `sys.ble.${idSlug}`,
            name: device.name || `Bluetooth LE Device (${idSlug.slice(0, 8)})`,
            classification: 'iot_device',
            connectorCategory: 'web_bluetooth',
            endpointUri: `ble://${idSlug}`,
            liveDetails: {
              bluetoothId: device.id,
              gattConnected,
              serviceCount: gattServices.length,
              services: gattServices.join(', ') || 'advertised-only',
            },
          },
        ],
      });
      setLatestEvent(event);
      await onRefresh();
      setNotice({ tone: 'positive', text: event.notes });
    } catch (err) {
      setNotice({ tone: 'negative', text: `Bluetooth LE scan: ${(err as Error).message}` });
    } finally {
      setBusy(false);
    }
  }

  async function handleScanWebUsb() {
    setNotice(null);
    if (!hasWebUsb) {
      setNotice({
        tone: 'negative',
        text: 'WebUSB is unavailable in this browser/iframe context. Open directly in Chrome/Edge over HTTPS or use the native Android USB Host bridge.',
      });
      return;
    }
    setBusy(true);
    try {
      const device = await nav.usb.requestDevice({ filters: [] });
      const vid = Number(device.vendorId).toString(16).padStart(4, '0');
      const pid = Number(device.productId).toString(16).padStart(4, '0');
      const label = device.productName || `USB Device ${vid}:${pid}`;
      const event = await soscApi.recordBrowserHardwareDiscovery({
        channel: 'web_usb',
        source: `WebUSB Hardware Inspection (${label})`,
        notes: `Selected real USB hardware "${label}" (VID=0x${vid}, PID=0x${pid}, manufacturer=${device.manufacturerName || 'unknown'}).`,
        devices: [
          {
            systemId: `sys.usb.${vid}-${pid}`,
            name: label,
            classification: 'hardware_device',
            connectorCategory: 'web_usb',
            endpointUri: `usb://${vid}:${pid}`,
            liveDetails: {
              vendorId: `0x${vid}`,
              productId: `0x${pid}`,
              manufacturer: device.manufacturerName || 'unknown',
              serialNumber: device.serialNumber || 'n/a',
            },
          },
        ],
      });
      setLatestEvent(event);
      await onRefresh();
      setNotice({ tone: 'positive', text: event.notes });
    } catch (err) {
      setNotice({ tone: 'negative', text: `WebUSB scan: ${(err as Error).message}` });
    } finally {
      setBusy(false);
    }
  }

  async function handleScanWebSerial() {
    setNotice(null);
    if (!hasWebSerial) {
      setNotice({
        tone: 'negative',
        text: 'Web Serial (UART/IoT) requires Chrome/Edge in a top-level HTTPS tab.',
      });
      return;
    }
    setBusy(true);
    try {
      const port = await nav.serial.requestPort();
      const info = port.getInfo ? port.getInfo() : {};
      const vid = info.usbVendorId ? Number(info.usbVendorId).toString(16).padStart(4, '0') : 'uart';
      const pid = info.usbProductId ? Number(info.usbProductId).toString(16).padStart(4, '0') : 'port';
      const event = await soscApi.recordBrowserHardwareDiscovery({
        channel: 'web_serial',
        source: `Web Serial / UART Port (${vid}:${pid})`,
        notes: `Selected real Serial/UART port (usbVendorId=${vid}, usbProductId=${pid}).`,
        devices: [
          {
            systemId: `sys.serial.${vid}-${pid}`,
            name: `Serial / UART Device (${vid}:${pid})`,
            classification: 'iot_device',
            connectorCategory: 'web_serial',
            endpointUri: `serial://${vid}:${pid}`,
            liveDetails: {
              usbVendorId: vid,
              usbProductId: pid,
            },
          },
        ],
      });
      setLatestEvent(event);
      await onRefresh();
      setNotice({ tone: 'positive', text: event.notes });
    } catch (err) {
      setNotice({ tone: 'negative', text: `Web Serial scan: ${(err as Error).message}` });
    } finally {
      setBusy(false);
    }
  }

  async function handleScanWebHid() {
    setNotice(null);
    if (!hasWebHid) {
      setNotice({
        tone: 'negative',
        text: 'WebHID requires Chrome/Edge in a top-level HTTPS tab.',
      });
      return;
    }
    setBusy(true);
    try {
      const devices = await nav.hid.requestDevice({ filters: [] });
      if (!devices || devices.length === 0) {
        setNotice({ tone: 'negative', text: 'No HID device selected.' });
        return;
      }
      const mapped = devices.map((d: any) => {
        const vid = Number(d.vendorId).toString(16).padStart(4, '0');
        const pid = Number(d.productId).toString(16).padStart(4, '0');
        return {
          systemId: `sys.hid.${vid}-${pid}`,
          name: d.productName || `HID Peripheral ${vid}:${pid}`,
          classification: 'hardware_device' as const,
          connectorCategory: 'web_hid',
          endpointUri: `hid://${vid}:${pid}`,
          liveDetails: { vendorId: `0x${vid}`, productId: `0x${pid}` },
        };
      });
      const event = await soscApi.recordBrowserHardwareDiscovery({
        channel: 'web_hid',
        source: `WebHID Scan (${mapped.length} device(s))`,
        notes: `Selected ${mapped.length} real HID peripheral(s) from browser hardware chooser.`,
        devices: mapped,
      });
      setLatestEvent(event);
      await onRefresh();
      setNotice({ tone: 'positive', text: event.notes });
    } catch (err) {
      setNotice({ tone: 'negative', text: `WebHID scan: ${(err as Error).message}` });
    } finally {
      setBusy(false);
    }
  }

  async function handleScanMediaDevices() {
    setNotice(null);
    if (!hasMediaDevices) {
      setNotice({ tone: 'negative', text: 'MediaDevices API is unavailable in this browser context.' });
      return;
    }
    setBusy(true);
    try {
      const list = await nav.mediaDevices.enumerateDevices();
      const mapped = (list || []).slice(0, 12).map((m: MediaDeviceInfo, idx: number) => ({
        systemId: `sys.media.${sanitizeSlug(m.kind)}-${sanitizeSlug(m.deviceId || String(idx)).slice(0, 12)}`,
        name: m.label || `${m.kind} #${idx + 1}`,
        classification: 'hardware_device' as const,
        connectorCategory: 'media_devices',
        endpointUri: `media://${m.kind}/${idx}`,
        liveDetails: {
          kind: m.kind,
          labelVisible: Boolean(m.label),
          groupId: m.groupId ? m.groupId.slice(0, 10) : 'n/a',
        },
      }));
      const event = await soscApi.recordBrowserHardwareDiscovery({
        channel: 'media_devices',
        source: `Local Media Hardware Enumeration (${mapped.length} device(s))`,
        notes: `Enumerated ${mapped.length} real browser-visible camera/microphone/audio device(s).`,
        devices: mapped,
      });
      setLatestEvent(event);
      await onRefresh();
      setNotice({ tone: 'positive', text: event.notes });
    } catch (err) {
      setNotice({ tone: 'negative', text: `Media device scan: ${(err as Error).message}` });
    } finally {
      setBusy(false);
    }
  }

  async function handleInspectThisClientDevice() {
    setBusy(true);
    setNotice(null);
    try {
      const ua = nav.userAgent || 'Browser Client';
      const platform = nav.userAgentData?.platform || nav.platform || 'Unknown OS';
      const isMobile = /Android|iPhone|iPad|Mobile/i.test(ua);
      const cores = nav.hardwareConcurrency || 'unknown';
      const memGb = nav.deviceMemory ? `${nav.deviceMemory}GB` : 'unknown';
      const conn = nav.connection || nav.mozConnection || nav.webkitConnection;
      let batteryInfo = 'n/a';
      try {
        if (typeof nav.getBattery === 'function') {
          const bat = await nav.getBattery();
          batteryInfo = `${Math.round(bat.level * 100)}% (${bat.charging ? 'charging' : 'battery'})`;
        }
      } catch {
        // Battery API unavailable
      }
      const slug = sanitizeSlug(`${platform}-${isMobile ? 'mobile' : 'desktop'}-${cores}c`);
      const event = await soscApi.recordBrowserHardwareDiscovery({
        channel: 'browser_client',
        source: `Client Device Telemetry (${platform})`,
        notes: `Inspected live client device (${platform}, cores=${cores}, mem=${memGb}, net=${conn?.effectiveType ?? 'unknown'}, rtt=${conn?.rtt ?? 'n/a'}ms, battery=${batteryInfo}).`,
        devices: [
          {
            systemId: `sys.client.${slug}`,
            name: `${isMobile ? 'Mobile' : 'Workstation'} Client (${platform})`,
            classification: 'edge_node',
            connectorCategory: 'browser_client',
            endpointUri: typeof window !== 'undefined' ? window.location.origin : 'https://client.local',
            liveDetails: {
              platform,
              cores,
              memory: memGb,
              networkType: conn?.effectiveType ?? conn?.type ?? 'unknown',
              downlinkMbps: conn?.downlink ?? 'n/a',
              rttMs: conn?.rtt ?? 'n/a',
              battery: batteryInfo,
            },
          },
        ],
      });
      setLatestEvent(event);
      await onRefresh();
      setNotice({ tone: 'positive', text: event.notes });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(
    type: 'host_runtime' | 'workspace_inbox' | 'remote_rest' | 'external_sdk',
    endpointUri?: string
  ) {
    setBusy(true);
    setNotice(null);
    try {
      await soscApi.registerConnector(type, endpointUri);
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: `Registered genuine endpoint (${type}) into Connector Manager, Security Engine, and Capability Registry.`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function registerDiscoveredCandidate(candidate: any) {
    if (candidate.systemId === 'sys.host.linux-runtime') {
      return handleRegister('host_runtime');
    }
    if (candidate.systemId === 'sys.storage.workspace-inbox') {
      return handleRegister('workspace_inbox');
    }
    if (candidate.systemId === 'sys.sdk.text-processor-01') {
      return handleRegister('external_sdk');
    }
    if (
      candidate.origin === 'remote_network' &&
      (candidate.endpointUri?.startsWith('http://') || candidate.endpointUri?.startsWith('https://')) &&
      candidate.connectorCategory === 'rest_service'
    ) {
      return handleRegister('remote_rest', candidate.endpointUri);
    }

    // Register any discovered BLE, USB, Serial, HID, Media, Browser, Hotspot, TCP/UDP/WS/MQTT/CoAP device
    // as a valid USIC v1.0 contract + formal URAL resource!
    setBusy(true);
    setNotice(null);
    try {
      const contract = buildUsicContractForDiscoveredDevice(candidate);
      await soscApi.registerCustomContract(contract, true);
      await soscApi.registerUdcaResource({
        resourceKey: `device:${candidate.systemId}`,
        displayName: candidate.name,
        category:
          candidate.connectorCategory === 'web_bluetooth' ||
          candidate.connectorCategory === 'web_usb' ||
          candidate.connectorCategory === 'web_serial' ||
          candidate.connectorCategory === 'web_hid' ||
          candidate.connectorCategory === 'media_devices'
            ? 'hardware'
            : 'network',
        ownerSystemId: candidate.systemId,
        exclusiveByDefault: true,
        tags: [candidate.connectorCategory, candidate.origin],
      });
      await onRefresh();
      setNotice({
        tone: 'positive',
        text: `Registered "${candidate.name}" (${candidate.systemId}) into USIC Registry, Security Identity, and URAL Resource Registry.`,
      });
    } catch (err) {
      setNotice({ tone: 'negative', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  const currentOrigin = typeof window !== 'undefined' ? window.location.origin : '';

  return (
    <div className="space-y-8">
      <SectionHeader
        title="Multi-Transport Device Discovery"
        description="Discover genuine local, wireless, tethered, LAN, and WAN systems across Bluetooth LE (GATT), WebUSB, Web Serial, WebHID, MediaDevices, Reverse Hotspot / USB Tethering, LAN mDNS + SSDP/UPnP, UDCA Federated Peers, HTTPS REST, and TCP/UDP/WebSocket/MQTT/CoAP transports. Zero simulated devices."
      />

      {notice ? (
        <div
          className={`px-4 py-3 rounded-md border text-xs ${
            notice.tone === 'positive'
              ? 'border-emerald-200 bg-emerald-50/50 text-emerald-900'
              : 'border-red-200 bg-red-50/50 text-red-900'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      {/* 1. Bluetooth LE & Direct Browser Hardware Bus Discovery */}
      <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Bluetooth className="h-4 w-4 text-blue-700" />
            <h2 className="text-sm font-semibold text-slate-900">
              Bluetooth LE (GATT) &amp; Direct Hardware Discovery (This Device&apos;s Browser)
            </h2>
          </div>
          <span className="text-[11px] font-mono text-slate-500">
            BLE={hasWebBluetooth ? 'ready' : 'restricted'} · USB={hasWebUsb ? 'ready' : 'restricted'} · Serial=
            {hasWebSerial ? 'ready' : 'restricted'} · HID={hasWebHid ? 'ready' : 'restricted'}
          </span>
        </div>
        <p className="text-xs text-slate-600 leading-relaxed">
          Invokes genuine W3C hardware APIs directly on the laptop, desktop, or phone running this console — scan real
          nearby Bluetooth Low Energy peripherals, USB devices, UART/IoT serial boards, HID controllers, cameras/mics,
          or register this device&apos;s live hardware &amp; cellular/Wi-Fi telemetry.
        </p>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleScanWebBluetooth()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
          >
            <Bluetooth className="h-3.5 w-3.5" />
            Scan Bluetooth LE (BLE)
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleScanWebUsb()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
          >
            <Usb className="h-3.5 w-3.5" />
            Scan WebUSB
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleScanWebSerial()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
          >
            <Cable className="h-3.5 w-3.5" />
            Scan Web Serial (UART/IoT)
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleScanWebHid()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
          >
            <Cpu className="h-3.5 w-3.5" />
            Scan WebHID
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleScanMediaDevices()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
          >
            <Radio className="h-3.5 w-3.5" />
            Scan Cameras &amp; Audio
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleInspectThisClientDevice()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-blue-700 border border-blue-200 bg-blue-50/50 hover:bg-blue-50 rounded-md disabled:opacity-50"
          >
            Register This Phone / PC
          </button>
        </div>
      </section>

      {/* 2. WAN, Reverse Hotspot, USB Tethering & UDCA Peer Discovery */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Wifi className="h-4 w-4 text-blue-700" />
              <h2 className="text-sm font-semibold text-slate-900">
                Reverse Hotspot, USB Tether &amp; WAN / VPN Links
              </h2>
            </div>
            <OriginLabel origin="remote_network" />
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Inspects live host interfaces and routing gateways for USB reverse tethering (
            <code className="font-mono">usb0/rndis0/192.168.42.x</code>), mobile hotspots (
            <code className="font-mono">192.168.43.x / 172.20.10.x</code>), and WireGuard/Tailscale WAN overlays, and
            issues SDIM pairing tickets so remote or tethered devices can join this node.
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleReverseHotspotScan()}
              className="px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              Scan Hotspot / Tether Gateways
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleIssueEnrollmentTicket()}
              className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
            >
              Issue WAN / Hotspot Pairing Ticket
            </button>
          </div>
          <div className="p-3 bg-slate-50 border border-slate-200 rounded text-[11px] font-mono text-slate-700 space-y-1">
            <div>WAN / Reverse-Connect URL: {currentOrigin || 'http://localhost:3000'}</div>
            <div>USB ADB Reverse Bridge: adb reverse tcp:3000 tcp:3000</div>
            {enrollmentTicket ? (
              <div className="text-emerald-800 pt-1">
                Active Ticket: {enrollmentTicket.ticketId} (code={enrollmentTicket.enrollmentCode}, expires=
                {new Date(enrollmentTicket.expiresAt).toLocaleTimeString()})
              </div>
            ) : null}
          </div>
        </section>

        <form onSubmit={handleProbeUdcaPeer} className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-blue-700" />
              <h2 className="text-sm font-semibold text-slate-900">
                WAN / Hotspot UDCA Peer &amp; Android Agent Probe
              </h2>
            </div>
            <OriginLabel origin="remote_network" />
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Connect to any remote SoSC node over WAN HTTPS, WireGuard/Tailscale, Wi-Fi reverse hotspot, or an Android
            UDCA companion agent (<code className="font-mono">:8787</code>) and verify its signed Ed25519 identity.
          </p>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="url"
              required
              value={peerUrl}
              onChange={(e) => setPeerUrl(e.target.value)}
              placeholder="https://peer.example.com or http://192.168.43.1:8787"
              className="flex-1 px-3 py-2 text-xs font-mono border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap disabled:opacity-50"
            >
              Probe UDCA Peer
            </button>
          </div>
          {probedPeer ? (
            <div className="p-3 border border-slate-200 rounded bg-slate-50 text-xs flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-slate-700">
                {probedPeer.reachable
                  ? `${probedPeer.manifest?.payload?.displayName} (${probedPeer.rttMs}ms · Ed25519=${String(probedPeer.signatureValid)})`
                  : probedPeer.error}
              </div>
              {probedPeer.reachable && probedPeer.signatureValid ? (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleEnrollProbedPeer()}
                  className="px-3 py-1 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded"
                >
                  Enroll Verified Peer
                </button>
              ) : null}
            </div>
          ) : null}
        </form>
      </div>

      {/* 3. Multi-Transport Protocol Prober + LAN mDNS/SSDP Multicast */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleSocketProbe} className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Router className="h-4 w-4 text-blue-700" />
              <h2 className="text-sm font-semibold text-slate-900">
                Multi-Transport Probe (TCP / UDP / WS / MQTT / CoAP / HTTP)
              </h2>
            </div>
            <OriginLabel origin="remote_network" />
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Runs a genuine L4/L7 handshake or UDP/CoAP datagram probe (RFC 7252 <code className="font-mono">/.well-known/core</code>) with DNS-resolving SSRF protection.
          </p>
          <div className="grid grid-cols-2 sm:grid-cols-6 gap-2">
            <select
              value={socketProtocol}
              onChange={(e) => {
                const next = e.target.value as 'tcp' | 'udp' | 'websocket' | 'mqtt' | 'coap' | 'http';
                setSocketProtocol(next);
                setSocketPort(String(PROTOCOL_DEFAULT_PORTS[next]));
              }}
              className="col-span-2 sm:col-span-2 px-2.5 py-2 text-xs font-mono border border-slate-300 rounded-md bg-white"
            >
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="websocket">WebSocket</option>
              <option value="mqtt">MQTT (IoT)</option>
              <option value="coap">CoAP (IoT UDP)</option>
              <option value="http">HTTP / HTTPS</option>
            </select>
            <input
              type="text"
              required
              value={socketHost}
              onChange={(e) => setSocketHost(e.target.value)}
              placeholder="Host or IP"
              className="col-span-2 sm:col-span-2 px-3 py-2 text-xs font-mono border border-slate-300 rounded-md"
            />
            <input
              type="number"
              required
              min={1}
              max={65535}
              value={socketPort}
              onChange={(e) => setSocketPort(e.target.value)}
              placeholder="Port"
              className="col-span-1 sm:col-span-1 px-2.5 py-2 text-xs font-mono border border-slate-300 rounded-md"
            />
            <button
              type="submit"
              disabled={busy}
              className="col-span-1 sm:col-span-1 px-3 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              Probe
            </button>
          </div>
          {socketProtocol === 'websocket' || socketProtocol === 'http' ? (
            <input
              type="text"
              value={socketPath}
              onChange={(e) => setSocketPath(e.target.value)}
              placeholder="/ws"
              className="w-full px-3 py-1.5 text-xs font-mono border border-slate-200 rounded-md"
            />
          ) : null}
        </form>

        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Radio className="h-4 w-4 text-blue-700" />
              <h2 className="text-sm font-semibold text-slate-900">LAN Multicast (mDNS / DNS-SD &amp; SSDP / UPnP)</h2>
            </div>
            <OriginLabel origin="local_host" />
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Transmits live UDP multicast discovery queries on <code className="font-mono">224.0.0.251:5353</code>{' '}
            (<code className="font-mono">_sosc-udca._tcp.local</code>, <code className="font-mono">_http._tcp.local</code>)
            and <code className="font-mono">239.255.255.250:1900</code> (<code className="font-mono">ssdp:all</code>) for
            zero-config LAN devices, smart hubs, routers, and companion agents.
          </p>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleLanMulticastScan()}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors disabled:opacity-50"
          >
            Scan LAN via mDNS + SSDP/UPnP
          </button>
        </section>
      </div>

      {/* 4. Local Host Runtime & Live Remote HTTPS Service Probe */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Local Host OS, Bluetooth HCI &amp; Disk Inspection</h2>
            <OriginLabel origin="local_host" />
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Queries live host OS via <code className="font-mono">node:os</code>, Linux{' '}
            <code className="font-mono">/sys/class/bluetooth</code> &amp; <code className="font-mono">/dev</code>{' '}
            hardware nodes, confined disk directories (<code className="font-mono">.sosc-workspace/exports</code> &amp;{' '}
            <code className="font-mono">inbox</code>), and External SDK modules.
          </p>
          <button
            type="button"
            disabled={busy}
            onClick={handleInspectLocalHost}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors disabled:opacity-50"
          >
            Inspect Local Host Runtime
          </button>
        </section>

        <form onSubmit={handleProbeRemoteHttp} className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Live WAN HTTPS / REST Service Probe</h2>
            <OriginLabel origin="remote_network" />
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Sends a live HTTP/HTTPS GET probe to a public URL, verifies reachability and round-trip latency, and blocks
            cloud metadata &amp; unauthorized private IP ranges.
          </p>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="url"
              required
              value={restUrl}
              onChange={(e) => setRestUrl(e.target.value)}
              placeholder="https://api.github.com"
              className="flex-1 px-3 py-2 text-xs font-mono border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap disabled:opacity-50"
            >
              Probe Live URL
            </button>
          </div>
        </form>
      </div>

      {/* Latest Live Discovery Results */}
      {latestEvent ? (
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900">Latest Discovery Result: {latestEvent.source}</h2>
            <StatusText
              label={latestEvent.probeSucceeded ? 'Probe Succeeded' : 'No Responder / Unreachable'}
              tone={latestEvent.probeSucceeded ? 'positive' : 'negative'}
            />
          </div>
          {latestEvent.discoveredSystems.length === 0 ? (
            <div className="p-6 text-xs text-slate-600">{latestEvent.notes}</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Discovered Device / System</th>
                    <th className="py-2.5 px-4 font-medium">Origin</th>
                    <th className="py-2.5 px-4 font-medium">Transport URI</th>
                    <th className="py-2.5 px-4 font-medium">Measured Details</th>
                    <th className="py-2.5 px-4 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {latestEvent.discoveredSystems.map((cand: any) => {
                    const isReg = registeredIds.has(cand.systemId);
                    return (
                      <tr key={cand.systemId} className="hover:bg-slate-50/70">
                        <td className="py-3 px-4">
                          <div className="font-medium text-slate-900">{cand.name}</div>
                          <div className="font-mono text-slate-500 mt-0.5">{cand.systemId}</div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <OriginLabel origin={cand.origin} />
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-700 break-all">{cand.endpointUri}</td>
                        <td className="py-3 px-4 font-mono text-slate-600 max-w-sm">
                          {cand.liveDetails
                            ? Object.entries(cand.liveDetails)
                                .slice(0, 4)
                                .map(([k, v]) => `${k}=${String(v)}`)
                                .join(' · ')
                            : 'Ready for registration'}
                        </td>
                        <td className="py-3 px-4 text-right whitespace-nowrap">
                          {isReg ? (
                            <StatusText label="Registered" tone="positive" />
                          ) : (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void registerDiscoveredCandidate(cand)}
                              className="px-3 py-1.5 text-xs font-medium text-blue-700 border border-blue-200 bg-blue-50/50 hover:bg-blue-50 rounded-md disabled:opacity-50"
                            >
                              Register Device
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {/* Discovery History */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">Discovery History</h2>
          <span className="text-xs text-slate-500 tabular-nums">{history.length} probe(s)</span>
        </div>
        {history.length === 0 ? (
          <div className="p-6 text-sm text-slate-500">
            No discovery probes executed yet. Use any of the real wireless, hardware, LAN, hotspot, or WAN discovery
            channels above.
          </div>
        ) : (
          <div className="divide-y divide-slate-100">
            {history.map((evt: any) => (
              <div key={evt.discoveryId} className="px-5 py-3.5 text-xs space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-blue-700 uppercase">{evt.mode}</span>
                    <span className="text-slate-300">·</span>
                    <span className="font-medium text-slate-900">{evt.source}</span>
                    <span className="text-slate-300">·</span>
                    <StatusText
                      label={evt.probeSucceeded ? 'Succeeded' : 'No Responder'}
                      tone={evt.probeSucceeded ? 'positive' : 'negative'}
                    />
                  </div>
                  <span className="font-mono text-slate-500 tabular-nums">{evt.timestamp}</span>
                </div>
                <p className="text-slate-600">{evt.notes}</p>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
