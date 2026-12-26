import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { CommunicationBus } from '../messaging/bus.js';
import { TransportProtocol } from '../messaging/types.js';
import { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import { SdimSecurityKernel } from '../sdim/engine.js';
import { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { ResourceArbitrator } from '../udca/arbitrator.js';
import {
  analyzeUnknownBinaryFrame,
  buildCustomBinaryAdapter,
  createBuiltInProtocolLibrary,
} from './protocol-library.js';
import {
  buildIndustrialCommandFrame,
  executeLiveIndustrialTransportExchange,
  INDUSTRIAL_PROTOCOL_FAMILY_CATALOG,
  IndustrialCommandBuildRequest,
  IndustrialCommandBuildResult,
  inspectIndustrialTransports,
  LiveIndustrialExchangeResult,
} from './industrial-protocols.js';
import {
  UniversalCatalogueEntry,
  UniversalProtocolHardwareCatalogue,
} from './universal-catalogue.js';
import {
  CrossLayerPathwayStep,
  CustomBinaryProtocolSpec,
  DecodedProtocolFrame,
  OsiLayerNumber,
  ProtocolCoverageEntry,
  ProtocolImplementationStatus,
  ProtocolReceiveOutcome,
  ProtocolReceiverAdapter,
  ProtocolTranslationResult,
  RawInboundFrame,
  SevenLayerCoverageMatrix,
  UniversalNormalizedMessage,
  UnknownProtocolStructuralProfile,
} from './types.js';

const UPF_CUSTOM_SPECS_NS = 'upf_custom_specs';
const UPF_UNKNOWN_SAMPLES_NS = 'upf_unknown_samples';

const OSI_LAYER_NAMES: Record<OsiLayerNumber, string> = {
  7: 'Application',
  6: 'Presentation',
  5: 'Session',
  4: 'Transport',
  3: 'Network',
  2: 'Data Link',
  1: 'Physical',
};

/**
 * Universal Protocol Fabric (UPF) & Universal Protocol Intelligence Engine (UPIE).
 *
 * Unifies:
 * 1. Honest Seven-Layer OSI Protocol Coverage Matrix (audited live against actual SoSC runtime)
 * 2. Multi-Receiver Fabric (simultaneous independent binary & text protocol detectors)
 * 3. Dynamically Extensible Protocol Intelligence Library (validated CustomBinaryProtocolSpec)
 * 4. Universal Translation Layer & Cross-Protocol Bridge Engine
 * 5. Adaptive Transmission Layer with Cross-Layer OSI Pathway Tracing & SDIM/SecurityEngine gating
 */
export class UniversalProtocolFabric {
  private readonly storage: StorageAdapter;
  private readonly bus: CommunicationBus;
  private readonly security: SecurityEngine;
  private readonly sdim: SdimSecurityKernel;
  private readonly saie?: AdaptiveIntelligenceEngine;
  private readonly arbitrator?: ResourceArbitrator;
  private readonly nodeIdProvider?: () => string;
  private recordCabReceipt?: (params: {
    sourcePath: 'upf_industrial';
    actorId: string;
    capabilityId: string;
    operationId: string;
    selectedSystemId: string;
    priority?: number;
    leaseId?: string;
    succeeded: boolean;
    terminalOutcome: 'verified_success' | 'executed_unverified' | 'denied' | 'failed' | 'indeterminate';
    authorizationChecked: boolean;
    durationMs: number;
    summary: string;
  }) => Promise<unknown>;
  public readonly catalogue: UniversalProtocolHardwareCatalogue;

  private adapters = new Map<string, ProtocolReceiverAdapter>();
  private customSpecs = new Map<string, CustomBinaryProtocolSpec>();
  private unknownSamples: UnknownProtocolStructuralProfile[] = [];
  private recentReceives: ProtocolReceiveOutcome[] = [];
  private recentTranslations: ProtocolTranslationResult[] = [];

  constructor(deps: {
    storage?: StorageAdapter;
    bus: CommunicationBus;
    security: SecurityEngine;
    sdim: SdimSecurityKernel;
    saie?: AdaptiveIntelligenceEngine;
    arbitrator?: ResourceArbitrator;
    nodeIdProvider?: () => string;
    recordCabReceipt?: UniversalProtocolFabric['recordCabReceipt'];
  }) {
    this.storage = deps.storage ?? new MemoryStorageAdapter();
    this.bus = deps.bus;
    this.security = deps.security;
    this.sdim = deps.sdim;
    this.saie = deps.saie;
    this.arbitrator = deps.arbitrator;
    this.nodeIdProvider = deps.nodeIdProvider;
    this.recordCabReceipt = deps.recordCabReceipt;
    this.catalogue = new UniversalProtocolHardwareCatalogue(this.storage);

    for (const adapter of createBuiltInProtocolLibrary()) {
      this.adapters.set(adapter.protocolId, adapter);
    }
  }

  setCoordinationReceiptRecorder(recorder: NonNullable<UniversalProtocolFabric['recordCabReceipt']>): void {
    this.recordCabReceipt = recorder;
  }

  async hydrate(): Promise<void> {
    await this.catalogue.hydrate();
    const savedSpecs = await this.storage.list<CustomBinaryProtocolSpec>(UPF_CUSTOM_SPECS_NS);
    for (const spec of savedSpecs) {
      try {
        this.customSpecs.set(spec.protocolId, spec);
        this.adapters.set(spec.protocolId, buildCustomBinaryAdapter(spec));
      } catch {
        // Ignore malformed persisted spec
      }
    }
    const savedUnknown = await this.storage.list<UnknownProtocolStructuralProfile>(UPF_UNKNOWN_SAMPLES_NS);
    this.unknownSamples = savedUnknown
      .sort((a, b) => b.capturedAt.localeCompare(a.capturedAt))
      .slice(0, 60);
  }

  listAdapters() {
    return Array.from(this.adapters.values()).map((a) => ({
      protocolId: a.protocolId,
      name: a.name,
      osiLayer: a.osiLayer,
      osiLayerName: OSI_LAYER_NAMES[a.osiLayer],
      spannedLayers: a.spannedLayers,
      version: a.version,
      supportsEncode: a.supportsEncode,
      declaredCapabilities: a.declaredCapabilities,
      requiredPermissions: a.requiredPermissions,
      hardwareRequirementNote: a.hardwareRequirementNote,
      customRegistered: Boolean(a.customRegistered),
    }));
  }

  listUnknownProfiles(): UnknownProtocolStructuralProfile[] {
    return [...this.unknownSamples];
  }

  /**
   * Registers a validated operator-authored binary protocol specification at runtime
   * so SoSC can recognise, decode, translate, and encode new proprietary protocols
   * without rebuilding the platform.
   */
  async registerCustomProtocolSpec(
    spec: CustomBinaryProtocolSpec,
    actorId = 'operator.admin'
  ): Promise<CustomBinaryProtocolSpec> {
    const id = spec.protocolId.trim();
    if (!/^[a-zA-Z0-9._:-]{3,64}$/.test(id)) {
      throw new Error('protocolId must be 3-64 alphanumeric/._:- characters.');
    }
    if (!spec.name?.trim()) {
      throw new Error('Protocol name is required.');
    }
    const cleanMagic = spec.magicHex.replace(/\s+/g, '').toUpperCase();
    if (!/^[0-9A-F]{4,32}$/.test(cleanMagic) || cleanMagic.length % 2 !== 0) {
      throw new Error('magicHex must be a valid even-length hex string (2 to 16 bytes).');
    }

    const normalized: CustomBinaryProtocolSpec = {
      ...spec,
      protocolId: id,
      name: spec.name.trim(),
      version: spec.version?.trim() || '1.0.0',
      magicHex: cleanMagic,
      minLength: Math.max(cleanMagic.length / 2, Math.round(spec.minLength || cleanMagic.length / 2)),
      checksum: spec.checksum ?? 'none',
      declaredCapabilities: spec.declaredCapabilities?.length ? spec.declaredCapabilities : [`cap.upf.custom.${id}`],
      requiredPermissions: spec.requiredPermissions?.length ? spec.requiredPermissions : ['data:decode'],
      registeredBy: actorId,
      registeredAt: new Date().toISOString(),
    };

    const adapter = buildCustomBinaryAdapter(normalized);
    this.customSpecs.set(id, normalized);
    this.adapters.set(id, adapter);
    await this.storage.set(UPF_CUSTOM_SPECS_NS, id, normalized);

    await this.security.recordAudit({
      category: 'orchestration',
      actorId,
      action: 'upf_register_custom_protocol',
      outcome: 'recorded',
      details: { protocolId: id, version: normalized.version, osiLayer: normalized.osiLayer, magicHex: cleanMagic },
    });

    return normalized;
  }

  /**
   * Builds a completely honest, runtime-audited Seven-Layer OSI Protocol Coverage Matrix
   * reflecting what is genuinely active in SoSC today versus codec-ready, Android-native,
   * hardware-dependent, or missing.
   */
  buildSevenLayerCoverageMatrix(): SevenLayerCoverageMatrix {
    const activeBusTransports = new Set(
      this.bus
        .getLiveTransportCatalog()
        .filter((t) => t.status === 'active_bus_transport')
        .map((t) => t.protocol)
    );
    const hasBluetoothHci = fs.existsSync('/sys/class/bluetooth') && fs.readdirSync('/sys/class/bluetooth').length > 0;
    const netIfaces = Object.keys(os.networkInterfaces());
    const hasIpv6 = Object.values(os.networkInterfaces())
      .flat()
      .some((i) => i && i.family === 'IPv6' && !i.internal);

    const entries: ProtocolCoverageEntry[] = [
      // LAYER 7 — APPLICATION
      {
        protocolId: 'http_https',
        name: 'HTTP / HTTPS / REST',
        osiLayer: 7,
        osiLayerName: 'Application',
        spannedLayers: [7, 6, 5, 4],
        status: activeBusTransports.has('http') ? 'implemented_active' : 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'CommunicationBus HttpTransportAdapter + Express /api/v1 + UPF http_text codec',
        limitations: 'TLS termination on WAN relies on reverse proxy / HTTPS origin.',
      },
      {
        protocolId: 'mqtt_v311',
        name: 'MQTT v3.1.1 / v5.0',
        osiLayer: 7,
        osiLayerName: 'Application',
        spannedLayers: [7, 5, 4],
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'UPF mqtt_v311 binary codec + live MQTT CONNACK prober in discoverSocketEndpoint()',
        limitations: 'Full persistent broker subscription loop requires an external MQTT broker endpoint.',
      },
      {
        protocolId: 'coap_rfc7252',
        name: 'CoAP (RFC 7252)',
        osiLayer: 7,
        osiLayerName: 'Application',
        spannedLayers: [7, 4],
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'UPF coap_rfc7252 binary codec + live UDP /.well-known/core prober in discoverSocketEndpoint()',
        limitations: 'DTLS-secured CoAPs (port 5684) is not yet implemented.',
      },
      {
        protocolId: 'dns_mdns',
        name: 'DNS (RFC 1035) & mDNS / SSDP',
        osiLayer: 7,
        osiLayerName: 'Application',
        spannedLayers: [7, 4],
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'UPF dns_rfc1035 binary decoder + discoverLanMdnsServices() UDP multicast 224.0.0.251:5353 & 239.255.255.250:1900',
        limitations: 'Multicast LAN discovery requires running on a local host/LAN rather than an isolated cloud container.',
      },
      {
        protocolId: 'modbus_tcp',
        name: 'Modbus TCP (MBAP IEC 61158 Port 502)',
        osiLayer: 7,
        osiLayerName: 'Application',
        spannedLayers: [7, 4, 3, 2],
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'UPF Native Industrial Protocol Layer (modbus_tcp MBAP codec + live Node TCP socket transport)',
        limitations: 'Live PLC access requires network reachability to target TCP port (default 502).',
      },
      {
        protocolId: 'opc_ua_binary',
        name: 'OPC UA Binary (IEC 62541-6 opc.tcp://)',
        osiLayer: 7,
        osiLayerName: 'Application',
        spannedLayers: [7, 6, 5, 4],
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'UPF Native Industrial Protocol Layer (opc_ua_binary HEL/ACK/ERR/MSG codec + live TCP handshake transport)',
        limitations: 'Full Basic256Sha256 X.509 encrypted SecureChannel sessions require deployed OPC UA certificates.',
      },
      {
        protocolId: 'canopen_cia301',
        name: 'CANopen (CiA 301 SDO / PDO / NMT / Heartbeat)',
        osiLayer: 7,
        osiLayerName: 'Application',
        spannedLayers: [7, 2, 1],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF Native Industrial Protocol Layer (canopen_cia301 SDO/NMT/EMCY/PDO/Heartbeat codec)',
        limitations: 'Physical CAN bus exchange requires a USB-CAN transceiver and Linux SocketCAN interface.',
      },
      {
        protocolId: 'ssh',
        name: 'SSH (RFC 4253)',
        osiLayer: 7,
        osiLayerName: 'Application',
        spannedLayers: [7, 6, 5, 4],
        status: 'missing',
        canReceive: false,
        canTransmit: false,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'Not implemented (TCP banner reachability can be probed via socket-probe only)',
        limitations: 'No SSH key exchange or channel transport implementation in SoSC yet.',
      },

      // LAYER 6 — PRESENTATION
      {
        protocolId: 'json_gzip',
        name: 'JSON (RFC 8259) & Gzip+JSON',
        osiLayer: 6,
        osiLayerName: 'Presentation',
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'CommunicationBus Layer 6 Presentation Codec (json + gzip+json) + UPF json_utf8',
        limitations: 'None.',
      },
      {
        protocolId: 'xml_text',
        name: 'XML 1.0 Presentation',
        osiLayer: 6,
        osiLayerName: 'Presentation',
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'UPF xml_text decoder/encoder',
        limitations: 'Lightweight structural XML parser (does not execute DTD/XXE external entities by design for security).',
      },
      {
        protocolId: 'asn1_der_tlv',
        name: 'ASN.1 DER / TLV (X.690)',
        osiLayer: 6,
        osiLayerName: 'Presentation',
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'UPF asn1_der_tlv codec + Node crypto SPKI/ECDSA DER verification',
        limitations: 'Supports standard DER SEQUENCE/TLV; BER indefinite-length streaming not implemented.',
      },
      {
        protocolId: 'protobuf_wire',
        name: 'Protocol Buffers (Wire v3)',
        osiLayer: 6,
        osiLayerName: 'Presentation',
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'UPF protobuf_wire varint/length-delimited binary decoder & encoder',
        limitations: 'Decodes wire field numbers without external .proto reflection schemas.',
      },
      {
        protocolId: 'tls_crypto',
        name: 'TLS / Ed25519 / ECDSA P-256 / AES-256-GCM',
        osiLayer: 6,
        osiLayerName: 'Presentation',
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'Node TLS/HTTPS + SDIM Ed25519/ECDSA-P256 domain envelopes + EncryptedVaultKeyProvider AES-256-GCM',
        limitations: 'Mutual TLS (mTLS) peer termination depends on deployment ingress/certificates.',
      },

      // LAYER 5 — SESSION
      {
        protocolId: 'sosc_session_rpc',
        name: 'SoSC Session & Correlation RPC / WebSocket (RFC 6455)',
        osiLayer: 5,
        osiLayerName: 'Session',
        spannedLayers: [7, 5, 4],
        status: activeBusTransports.has('websocket') ? 'implemented_active' : 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'CommunicationBus WebSocketTransportAdapter + correlationId/idempotencyKey + SDIM anti-replay sessions',
        limitations: 'Long-lived remote peer WebSocket federation streams are currently request/response HTTP.',
      },

      // LAYER 4 — TRANSPORT
      {
        protocolId: 'tcp_stream',
        name: 'TCP (RFC 9293)',
        osiLayer: 4,
        osiLayerName: 'Transport',
        status: activeBusTransports.has('tcp') ? 'implemented_active' : 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'CommunicationBus TcpTransportAdapter (live net.Server + length-prefixed framing) + discoverSocketEndpoint()',
        limitations: 'None on IPv4/IPv6 hosts.',
      },
      {
        protocolId: 'udp_datagram',
        name: 'UDP (RFC 768)',
        osiLayer: 4,
        osiLayerName: 'Transport',
        status: activeBusTransports.has('udp') ? 'implemented_active' : 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'CommunicationBus UdpTransportAdapter (live dgram UDP4) + mDNS/SSDP/CoAP UDP sockets',
        limitations: 'Unreliable datagram delivery handled via CommunicationBus retry/receipt layer.',
      },
      {
        protocolId: 'quic',
        name: 'QUIC (RFC 9000)',
        osiLayer: 4,
        osiLayerName: 'Transport',
        spannedLayers: [6, 5, 4],
        status: 'missing',
        canReceive: false,
        canTransmit: false,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'Declared in USIC TransportProtocol enum; no live QUIC socket adapter yet (Node QUIC experimental).',
        limitations: 'Requires native QUIC/HTTP3 runtime bindings.',
      },
      {
        protocolId: 'sctp',
        name: 'SCTP (RFC 9260)',
        osiLayer: 4,
        osiLayerName: 'Transport',
        status: 'missing',
        canReceive: false,
        canTransmit: false,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'Not implemented (requires OS kernel lksctp support and native Node addon).',
        limitations: 'Not available in standard Node.js runtime.',
      },

      // LAYER 3 — NETWORK
      {
        protocolId: 'ipv4_routing',
        name: 'IPv4 Addressing & Host Routing (/proc/net/route)',
        osiLayer: 3,
        osiLayerName: 'Network',
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: `OS IPv4 stack (${netIfaces.length} interface(s)) + discoverReverseHotspotAndGateways() + UPF ipv4_header parser`,
        limitations: 'Raw IP packet injection requires privileged CAP_NET_RAW sockets (intentionally avoided).',
      },
      {
        protocolId: 'ipv6_routing',
        name: 'IPv6 Addressing & Routing',
        osiLayer: 3,
        osiLayerName: 'Network',
        status: hasIpv6 ? 'implemented_active' : 'decoder_encoder_ready',
        canReceive: hasIpv6,
        canTransmit: hasIpv6,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: hasIpv6 ? 'Active non-internal IPv6 interface detected on host OS' : 'Node IPv6 socket support present; no routable IPv6 address on current host',
        limitations: 'IPv6 packet header binary decoder not yet added alongside IPv4.',
      },
      {
        protocolId: 'icmp',
        name: 'ICMP (RFC 792)',
        osiLayer: 3,
        osiLayerName: 'Network',
        status: 'hardware_driver_required',
        canReceive: false,
        canTransmit: false,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'Unprivileged containers cannot open raw ICMP sockets; TCP/UDP/HTTP RTT probing is used instead.',
        limitations: 'Requires CAP_NET_RAW / root permissions.',
      },

      // LAYER 2 — DATA LINK & DEVICE BUSES
      {
        protocolId: 'ethernet_wifi_mac',
        name: 'Ethernet & Wi-Fi Link / Reverse Hotspot / USB Tether',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [3, 2, 1],
        status: 'implemented_active',
        canReceive: true,
        canTransmit: true,
        canTranslate: false,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: 'os.networkInterfaces() MAC/CIDR inspection + Reverse Hotspot/USB Tethering gateway discovery',
        limitations: 'Raw 802.3/802.11 frame injection requires kernel monitor-mode driver + root.',
      },
      {
        protocolId: 'ble_gatt_adv',
        name: 'Bluetooth Low Energy (BLE GATT / AD-Structure)',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [7, 2, 1],
        status: hasBluetoothHci ? 'implemented_active' : 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: true,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF ble_gatt_adv LTV codec + Web Bluetooth GATT browser discovery + Linux /sys/class/bluetooth HCI inspection',
        limitations: 'Live RF scanning requires Chrome/Edge over top-level HTTPS, Linux HCI radio, or Android Bluetooth LE permissions.',
      },
      {
        protocolId: 'iso7816_apdu_nfc',
        name: 'ISO/IEC 7816-4 APDU (SIM/UICC OMAPI & NFC)',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [7, 2, 1],
        status: 'android_native_adapter',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: true,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF iso7816_apdu_nfc codec + SecureElementProtocol + Java Card SoSCIdentityApplet + Android OMAPI adapter',
        limitations: 'Physical SIM/UICC/NFC hardware access requires Android OMAPI/NFC device with permitted UICC/ARA-M rules.',
      },
      {
        protocolId: 'serial_modbus_rtu',
        name: 'Modbus RTU (Serial RS-485 / CRC-16 Verified)',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [7, 2, 1],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF Native Industrial Protocol Layer (serial_modbus_rtu full FC 01–16 & exception CRC-16 codec) + Web Serial / /dev/tty*',
        limitations: 'Physical RS-232/RS-485/UART electrical link requires serial hardware adapter & OS/browser permission.',
      },
      {
        protocolId: 'profinet_dcp_rt',
        name: 'PROFINET (DCP & Real-Time Ethernet 0x8892)',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [7, 2, 1],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF Native Industrial Protocol Layer (profinet_dcp_rt 0x8892 DCP TLV + RT Class 1 cyclic I/O codec)',
        limitations: 'Layer-2 DCP needs CAP_NET_RAW; deterministic RT/IRT cyclic control (<1ms jitter) requires native NIC hardware timestamping or dedicated PROFINET controller.',
      },
      {
        protocolId: 'ethercat_ecat',
        name: 'EtherCAT (Real-Time Ethernet 0x88A4 / UDP 34980)',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [7, 2, 1],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF Native Industrial Protocol Layer (ethercat_ecat 0x88A4 chained datagram codec + UDP 34980 transport)',
        limitations: 'Hard real-time distributed-clock EtherCAT cycles (<1ms) require PREEMPT_RT/RTOS + dedicated Ethernet NIC/master driver.',
      },
      {
        protocolId: 'profibus_dp',
        name: 'PROFIBUS DP (FDL SD1–SD4 Fieldbus / FCS Verified)',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [7, 2, 1],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF Native Industrial Protocol Layer (profibus_dp SD1/SD2/SD3/SD4 & DSAP/SSAP modulo-256 FCS codec)',
        limitations: 'Physical high-speed RS-485 PROFIBUS DP bus (up to 12 Mbps) requires a dedicated PROFIBUS master ASIC or USB-PROFIBUS adapter.',
      },
      {
        protocolId: 'hart_fieldcomm',
        name: 'HART (FieldComm Smart Instrumentation / XOR-8 Verified)',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [7, 2, 1],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF Native Industrial Protocol Layer (hart_fieldcomm Short/Long address, Cmd 0/1/2/3/48 PV float32 codec + HART-IP UDP transport)',
        limitations: 'Physical 4–20 mA Bell 202 FSK loop requires a USB/Serial HART modem.',
      },
      {
        protocolId: 'can_frame',
        name: 'CAN 2.0 / CAN-FD (ISO 11898 Automotive Bus)',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [2, 1],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF can_frame binary decoder/encoder',
        limitations: 'Physical vehicle/industrial CAN access requires SocketCAN interface & CAN transceiver hardware.',
      },
      {
        protocolId: 'usb_hid_report',
        name: 'USB HID / Descriptor Framing',
        osiLayer: 2,
        osiLayerName: 'Data Link',
        spannedLayers: [2, 1],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: true,
        requiresAdditionalHardware: true,
        evidenceSource: 'UPF usb_hid_report binary codec + Browser WebUSB & WebHID discovery',
        limitations: 'Direct USB transfer requires Chrome/Edge HTTPS user gesture or Android USB Host API.',
      },

      // LAYER 1 — PHYSICAL
      {
        protocolId: 'phy_ethernet_radio_usb',
        name: 'Physical Interfaces (Ethernet PHY, Wi-Fi/BLE/NFC Radio, USB Electrical, UICC ISO 7816-3)',
        osiLayer: 1,
        osiLayerName: 'Physical',
        status: 'hardware_driver_required',
        canReceive: false,
        canTransmit: false,
        canTranslate: false,
        requiresAndroidNative: true,
        requiresAdditionalHardware: true,
        evidenceSource: 'Delegated strictly to OS kernel drivers, NIC/PHY chips, Android HAL/OMAPI, and Web Hardware APIs',
        limitations: 'Software cannot directly drive physical RF waveforms or electrical pins without dedicated hardware, drivers, and OS permissions.',
      },
    ];

    // Append any operator-registered custom binary specs into the matrix honestly
    for (const spec of this.customSpecs.values()) {
      entries.push({
        protocolId: spec.protocolId,
        name: `${spec.name} (Custom Spec v${spec.version})`,
        osiLayer: spec.osiLayer,
        osiLayerName: OSI_LAYER_NAMES[spec.osiLayer],
        status: 'decoder_encoder_ready',
        canReceive: true,
        canTransmit: true,
        canTranslate: true,
        requiresAndroidNative: false,
        requiresAdditionalHardware: false,
        evidenceSource: `Operator-registered CustomBinaryProtocolSpec (magic=${spec.magicHex}, checksum=${spec.checksum ?? 'none'})`,
        limitations: 'Software frame decoder/encoder; physical transport depends on attached bus/interface.',
      });
    }

    const summaryByStatus: Record<ProtocolImplementationStatus, number> = {
      implemented_active: 0,
      decoder_encoder_ready: 0,
      android_native_adapter: 0,
      hardware_driver_required: 0,
      missing: 0,
    };
    for (const e of entries) {
      summaryByStatus[e.status] += 1;
    }

    const layers: SevenLayerCoverageMatrix['layers'] = ([7, 6, 5, 4, 3, 2, 1] as OsiLayerNumber[]).map((layer) => {
      const protos = entries.filter((e) => e.osiLayer === layer);
      return {
        layer,
        name: OSI_LAYER_NAMES[layer],
        implementedCount: protos.filter((p) => p.status === 'implemented_active').length,
        decoderReadyCount: protos.filter((p) => p.status === 'decoder_encoder_ready').length,
        hardwareOrAndroidOnlyCount: protos.filter(
          (p) => p.status === 'android_native_adapter' || p.status === 'hardware_driver_required'
        ).length,
        missingCount: protos.filter((p) => p.status === 'missing').length,
        protocols: protos,
      };
    });

    return {
      generatedAt: new Date().toISOString(),
      totalProtocolsTracked: entries.length,
      summaryByStatus,
      layers,
    };
  }

  /**
   * Multi-Receiver Fabric: runs ALL active binary & text protocol receivers simultaneously
   * against an inbound frame, selects the highest-confidence verified match, OR strictly
   * classifies it as `unknown` with a verifiable structural profile (never guessing semantics).
   */
  async receiveAndDecode(input: RawInboundFrame): Promise<ProtocolReceiveOutcome> {
    const startedMs = Date.now();
    const frameId = input.frameId ?? `upf_${crypto.randomBytes(6).toString('hex')}`;
    const receivedAt = input.receivedAt ?? new Date().toISOString();
    const sourceDeviceId = input.sourceDeviceId?.trim() || 'external.device.unknown';
    const raw = input.rawBytes;

    const matches: DecodedProtocolFrame[] = [];

    if (input.expectedProtocolId && this.adapters.has(input.expectedProtocolId)) {
      const expected = this.adapters.get(input.expectedProtocolId)!.detectAndDecode(raw);
      if (expected) matches.push(expected);
    }

    if (matches.length === 0) {
      for (const adapter of this.adapters.values()) {
        try {
          const decoded = adapter.detectAndDecode(raw);
          if (decoded && decoded.identified) {
            matches.push(decoded);
          }
        } catch {
          // Individual receiver error must never crash sibling receivers
        }
      }
    }

    matches.sort((a, b) => b.confidence - a.confidence);
    const winner = matches[0];

    let outcome: ProtocolReceiveOutcome;
    if (winner) {
      const normalized = this.normalizeDecodedFrame(winner, sourceDeviceId, receivedAt);
      outcome = {
        frameId,
        receivedAt,
        identified: true,
        decoded: winner,
        normalized,
        candidateMatches: matches.map((m) => ({ protocolId: m.protocolId, confidence: m.confidence })),
      };
    } else {
      const unknownProfile = analyzeUnknownBinaryFrame(raw, sourceDeviceId);
      this.unknownSamples.unshift(unknownProfile);
      if (this.unknownSamples.length > 60) {
        this.unknownSamples = this.unknownSamples.slice(0, 60);
      }
      await this.storage.set(UPF_UNKNOWN_SAMPLES_NS, unknownProfile.sampleId, unknownProfile);

      const unknownDecoded: DecodedProtocolFrame = {
        identified: false,
        protocolId: 'unknown',
        protocolName: 'Unrecognized Binary Protocol',
        osiLayer: 2,
        spannedLayers: [2],
        protocolVersion: 'unknown',
        confidence: 0,
        framingType: 'unknown_unverified',
        encoding: 'binary',
        fields: {
          byteLength: unknownProfile.byteLength,
          magicPrefixHex: unknownProfile.magicPrefixHex,
          shannonEntropyBits: unknownProfile.shannonEntropyBits,
          printableAsciiRatio: unknownProfile.printableAsciiRatio,
        },
        payloadBytesHex: raw.toString('hex'),
        inferredCapabilities: [],
        requiredPermissions: ['operator:protocol_review'],
        hardwareRequirementNote: unknownProfile.honestAssessment,
      };
      const normalized: UniversalNormalizedMessage = {
        universalId: `umsg_${crypto.randomBytes(6).toString('hex')}`,
        timestamp: receivedAt,
        sourceDeviceId,
        sourceProtocolId: 'unknown',
        sourceOsiLayer: 2,
        messageClass: 'unknown_raw',
        topicOrTarget: 'upf/unknown_review',
        action: 'inspect_unknown_frame',
        attributes: unknownDecoded.fields,
        payloadHex: raw.toString('hex'),
        confidence: 0,
        verifiedStructure: false,
      };
      outcome = {
        frameId,
        receivedAt,
        identified: false,
        decoded: unknownDecoded,
        normalized,
        unknownProfile,
        candidateMatches: [],
      };
    }

    this.recentReceives.unshift(outcome);
    if (this.recentReceives.length > 80) {
      this.recentReceives = this.recentReceives.slice(0, 80);
    }

    if (this.saie) {
      await this.saie.recordOutcomeFeedback({
        actorId: 'sosc.upf',
        sourceNodeId: this.sdim.getLogicalNodeId(),
        systemId: sourceDeviceId,
        capabilityId: `cap.upf.${outcome.decoded.protocolId}`,
        actionType: 'protocol_decode',
        succeeded: outcome.identified,
        latencyMs: Math.max(1, Date.now() - startedMs),
        note: outcome.identified
          ? `UPF decoded ${outcome.decoded.protocolId} (L${outcome.decoded.osiLayer}, conf=${outcome.decoded.confidence})`
          : `UPF classified unrecognized ${raw.length}B frame as unknown (magic=${outcome.unknownProfile?.magicPrefixHex ?? 'none'})`,
      });
    }

    return outcome;
  }

  private normalizeDecodedFrame(
    decoded: DecodedProtocolFrame,
    sourceDeviceId: string,
    timestamp: string
  ): UniversalNormalizedMessage {
    const f = decoded.fields;
    let messageClass: UniversalNormalizedMessage['messageClass'] = 'telemetry';
    let topicOrTarget = `device/${sourceDeviceId}`;
    let action = 'report_state';

    if (decoded.protocolId === 'mqtt_v311') {
      topicOrTarget = String(f.topic ?? `mqtt/${sourceDeviceId}`);
      action = String(f.packetType ?? 'PUBLISH').toLowerCase();
      messageClass = 'telemetry';
    } else if (decoded.protocolId === 'coap_rfc7252') {
      topicOrTarget = String(f.uriPath ?? '/');
      action = String(f.method ?? f.code ?? 'coap_msg').toLowerCase();
      messageClass = 'command';
    } else if (decoded.protocolId === 'http_text') {
      topicOrTarget = String(f.path ?? '/');
      action = String(f.method ?? 'http_response').toLowerCase();
      messageClass = 'command';
    } else if (decoded.protocolId === 'ble_gatt_adv') {
      topicOrTarget = String(f.localName ?? sourceDeviceId);
      action = 'ble_advertisement';
      messageClass = 'discovery';
    } else if (decoded.protocolId === 'iso7816_apdu_nfc') {
      topicOrTarget = 'secure-element://uicc/slot-1';
      action = `apdu_${String(f.insHex ?? 'cmd')}`;
      messageClass = 'security_apdu';
    } else if (decoded.protocolId === 'serial_modbus_rtu') {
      topicOrTarget = `industrial/modbus-rtu/slave/${String(f.slaveAddress ?? 1)}`;
      action = `modbus_rtu_fn_${String(f.functionCode ?? 0)}`;
      messageClass = 'command';
    } else if (decoded.protocolId === 'modbus_tcp') {
      topicOrTarget = `industrial/modbus-tcp/unit/${String(f.unitId ?? 1)}`;
      action = `modbus_tcp_fn_${String(f.functionCode ?? 0)}`;
      messageClass = 'command';
    } else if (decoded.protocolId === 'profinet_dcp_rt') {
      topicOrTarget = `industrial/profinet/${String(f.profinetChannel ?? 'DCP').toLowerCase()}`;
      action = `profinet_${String(f.serviceName ?? f.profinetChannel ?? 'frame').toLowerCase()}`;
      messageClass = f.profinetChannel === 'DCP' ? 'discovery' : 'telemetry';
    } else if (decoded.protocolId === 'ethercat_ecat') {
      topicOrTarget = `industrial/ethercat/${String(f.primaryCommand ?? 'ECAT').toLowerCase()}`;
      action = `ethercat_${String(f.primaryCommand ?? 'datagram').toLowerCase()}`;
      messageClass = 'command';
    } else if (decoded.protocolId === 'canopen_cia301') {
      topicOrTarget = `industrial/canopen/node/${String(f.nodeId ?? 0)}`;
      action = `canopen_${String(f.service ?? 'frame').toLowerCase()}`;
      messageClass = f.service === 'NMT_Heartbeat' || f.service === 'EMCY' ? 'telemetry' : 'command';
    } else if (decoded.protocolId === 'profibus_dp') {
      topicOrTarget = `industrial/profibus/addr/${String(f.destinationAddress ?? 0)}`;
      action = `profibus_${String(f.dsapName ?? f.frameKind ?? 'dp').toLowerCase()}`;
      messageClass = 'command';
    } else if (decoded.protocolId === 'opc_ua_binary') {
      topicOrTarget = String(f.endpointUrl ?? `industrial/opcua/${String(f.serviceName ?? f.messageType ?? 'msg')}`);
      action = `opcua_${String(f.serviceName ?? f.messageType ?? 'msg').toLowerCase()}`;
      messageClass = 'command';
    } else if (decoded.protocolId === 'hart_fieldcomm') {
      topicOrTarget = `industrial/hart/cmd/${String(f.command ?? 0)}`;
      action = `hart_cmd_${String(f.command ?? 0)}`;
      messageClass = f.frameType === 'ACK_Slave_Response' ? 'telemetry' : 'command';
    } else if (decoded.protocolId === 'can_frame') {
      topicOrTarget = `can/${String(f.arbitrationIdHex ?? '0x0')}`;
      action = 'can_bus_frame';
      messageClass = 'telemetry';
    } else if (decoded.protocolId === 'usb_hid_report') {
      topicOrTarget = `usb/hid/report/${String(f.reportId ?? 0)}`;
      action = 'usb_hid_input';
      messageClass = 'event';
    } else if (this.customSpecs.has(decoded.protocolId)) {
      const spec = this.customSpecs.get(decoded.protocolId)!;
      messageClass = spec.messageClass;
      topicOrTarget = `custom/${spec.protocolId}`;
      action = 'custom_frame_decoded';
    }

    const payloadBuf = Buffer.from(decoded.payloadBytesHex, 'hex');
    const utf8 = payloadBuf.toString('utf8');
    const printableUtf8 = payloadBuf.length > 0 && /^[\x20-\x7E\r\n\t]+$/.test(utf8) ? utf8 : undefined;

    return {
      universalId: `umsg_${crypto.randomBytes(6).toString('hex')}`,
      timestamp,
      sourceDeviceId,
      sourceProtocolId: decoded.protocolId,
      sourceOsiLayer: decoded.osiLayer,
      messageClass,
      topicOrTarget,
      action,
      attributes: f,
      payloadUtf8: printableUtf8,
      payloadHex: decoded.payloadBytesHex,
      confidence: decoded.confidence,
      verifiedStructure: true,
    };
  }

  /**
   * Cross-Protocol Translation & Adaptive Transmission Engine:
   * Translates an inbound binary/text frame (or normalized universal message) from any
   * recognized source protocol into the destination device's native protocol wire format,
   * enforces SDIM fail-closed security, builds the 7-layer OSI pathway trace, and
   * optionally transmits over CommunicationBus.
   */
  async translateAndBridge(params: {
    rawInboundBytes?: Buffer;
    normalizedMessage?: UniversalNormalizedMessage;
    sourceDeviceId?: string;
    expectedSourceProtocolId?: string;
    targetProtocolId: string;
    actorId: string;
    dispatchOverBus?: {
      sourceSystemId: string;
      targetSystemId: string;
      transport?: TransportProtocol;
    };
  }): Promise<ProtocolTranslationResult> {
    const translationId = `xlat_${crypto.randomBytes(6).toString('hex')}`;
    const timestamp = new Date().toISOString();

    let normalized: UniversalNormalizedMessage;
    if (params.rawInboundBytes) {
      const rx = await this.receiveAndDecode({
        rawBytes: params.rawInboundBytes,
        sourceDeviceId: params.sourceDeviceId,
        expectedProtocolId: params.expectedSourceProtocolId,
      });
      normalized = rx.normalized;
      if (!rx.identified) {
        return {
          translationId,
          timestamp,
          succeeded: false,
          sourceProtocolId: 'unknown',
          targetProtocolId: params.targetProtocolId,
          normalized,
          encodedByteLength: 0,
          crossLayerPathway: [],
          securityCheck: {
            enforced: true,
            allowed: false,
            reason: 'Refused to translate unrecognized binary protocol without a validated specification.',
          },
          error: 'Source frame protocol is unknown; register a validated CustomBinaryProtocolSpec before translating.',
        };
      }
    } else if (params.normalizedMessage) {
      normalized = params.normalizedMessage;
    } else {
      throw new Error('Either rawInboundBytes or normalizedMessage is required for protocol translation.');
    }

    // Security & SDIM fail-closed boundary
    if (this.sdim.getLifecycleState() === 'REVOKED') {
      return {
        translationId,
        timestamp,
        succeeded: false,
        sourceProtocolId: normalized.sourceProtocolId,
        targetProtocolId: params.targetProtocolId,
        normalized,
        encodedByteLength: 0,
        crossLayerPathway: [],
        securityCheck: {
          enforced: true,
          allowed: false,
          reason: 'Local SDIM identity is REVOKED; outbound protocol translation/transmission denied.',
        },
        error: 'SDIM local identity revoked.',
      };
    }

    const targetAdapter = this.adapters.get(params.targetProtocolId);
    if (!targetAdapter) {
      throw new Error(`Target protocol adapter "${params.targetProtocolId}" is not registered in UPF.`);
    }
    if (!targetAdapter.supportsEncode || !targetAdapter.encodeFromUniversal) {
      return {
        translationId,
        timestamp,
        succeeded: false,
        sourceProtocolId: normalized.sourceProtocolId,
        targetProtocolId: params.targetProtocolId,
        normalized,
        encodedByteLength: 0,
        crossLayerPathway: this.buildCrossLayerPathway(targetAdapter),
        securityCheck: {
          enforced: true,
          allowed: true,
          reason: 'Authorized, but target adapter is receive-only.',
        },
        error: `Target protocol "${params.targetProtocolId}" currently supports receive/decode only (no outbound encoder).`,
      };
    }

    const encoded = targetAdapter.encodeFromUniversal(normalized);
    const pathway = this.buildCrossLayerPathway(targetAdapter);

    let dispatchedOverBus: ProtocolTranslationResult['dispatchedOverBus'];
    if (params.dispatchOverBus) {
      const transport = params.dispatchOverBus.transport ?? 'tcp';
      const sent = await this.bus.sendControlMessage({
        sourceSystemId: params.dispatchOverBus.sourceSystemId,
        targetSystemId: params.dispatchOverBus.targetSystemId,
        messageType: 'capability_exchange',
        transport,
        payload: {
          upfTranslationId: translationId,
          sourceProtocolId: normalized.sourceProtocolId,
          targetProtocolId: targetAdapter.protocolId,
          encodedFrameHex: encoded.toString('hex'),
          normalized,
        },
      });
      dispatchedOverBus = {
        transport,
        receiptId: sent.receipt.messageId,
        status: sent.receipt.status,
      };
    }

    await this.security.recordAudit({
      category: 'orchestration',
      actorId: params.actorId,
      targetSystemId: params.dispatchOverBus?.targetSystemId ?? targetAdapter.protocolId,
      action: `upf_translate:${normalized.sourceProtocolId}->${targetAdapter.protocolId}`,
      outcome: 'allowed',
      details: {
        translationId,
        sourceProtocolId: normalized.sourceProtocolId,
        targetProtocolId: targetAdapter.protocolId,
        encodedByteLength: encoded.length,
        busReceiptId: dispatchedOverBus?.receiptId ?? null,
      },
    });

    const utf8Text = encoded.toString('utf8');
    const preview = /^[\x20-\x7E\r\n\t]+$/.test(utf8Text) ? utf8Text.slice(0, 280) : undefined;

    const result: ProtocolTranslationResult = {
      translationId,
      timestamp,
      succeeded: true,
      sourceProtocolId: normalized.sourceProtocolId,
      targetProtocolId: targetAdapter.protocolId,
      normalized,
      encodedTargetHex: encoded.toString('hex').toUpperCase(),
      encodedTargetUtf8Preview: preview,
      encodedByteLength: encoded.length,
      crossLayerPathway: pathway,
      securityCheck: {
        enforced: true,
        allowed: true,
        reason: `SDIM active (${this.sdim.getLifecycleState()}) and UPF adapter validated.`,
      },
      dispatchedOverBus,
    };

    this.recentTranslations.unshift(result);
    if (this.recentTranslations.length > 60) {
      this.recentTranslations = this.recentTranslations.slice(0, 60);
    }
    return result;
  }

  private buildCrossLayerPathway(target: ProtocolReceiverAdapter): CrossLayerPathwayStep[] {
    const activeBus = new Set(
      this.bus
        .getLiveTransportCatalog()
        .filter((t) => t.status === 'active_bus_transport')
        .map((t) => t.protocol)
    );
    const isNetworkProto = [
      'http_text',
      'mqtt_v311',
      'coap_rfc7252',
      'dns_rfc1035',
      'json_utf8',
      'xml_text',
      'asn1_der_tlv',
      'protobuf_wire',
      'modbus_tcp',
      'opc_ua_binary',
    ].includes(target.protocolId);

    return [
      {
        layer: 7,
        layerName: 'Application',
        protocol: target.osiLayer === 7 ? target.protocolId : 'sosc.cab.universal_intent',
        role: 'Authorized operational semantics & destination message framing',
        activeInRuntime: true,
        note: 'Coordinated by CAB + SecurityEngine + SDIM.',
      },
      {
        layer: 6,
        layerName: 'Presentation',
        protocol: target.osiLayer === 6 ? target.protocolId : 'binary/utf8+sdim_signing',
        role: 'Wire encoding, schema conformance, and cryptographic integrity',
        activeInRuntime: true,
        note: 'Encoded by UPF Binary Codec / CommunicationBus Layer 6.',
      },
      {
        layer: 5,
        layerName: 'Session',
        protocol: 'sosc.correlation_session',
        role: 'Session binding, correlation ID, and anti-replay state',
        activeInRuntime: true,
        note: 'Managed by CommunicationBus / SDIM / OMAPI logical channel.',
      },
      {
        layer: 4,
        layerName: 'Transport',
        protocol: target.protocolId === 'coap_rfc7252' ? 'udp' : isNetworkProto ? 'tcp' : 'device_bus_framing',
        role: 'Delivery framing and reliability control',
        activeInRuntime: isNetworkProto ? activeBus.has('tcp') || activeBus.has('udp') : true,
        note: isNetworkProto ? 'Active CommunicationBus L4 adapter.' : 'Direct device-bus frame transport.',
      },
      {
        layer: 3,
        layerName: 'Network',
        protocol: isNetworkProto ? 'ipv4/ipv6' : 'local_bus_addressing',
        role: 'Host routing or local bus addressing',
        activeInRuntime: isNetworkProto,
        note: isNetworkProto ? 'OS kernel IPv4/IPv6 routing table.' : 'Local hardware slot/bus addressing (no IP routing).',
      },
      {
        layer: 2,
        layerName: 'Data Link',
        protocol: target.osiLayer === 2 ? target.protocolId : 'ethernet/wifi_mac',
        role: 'Link-layer framing, CRC/checksums, and local addressing',
        activeInRuntime: isNetworkProto || target.osiLayer === 2,
        note: target.hardwareRequirementNote,
      },
      {
        layer: 1,
        layerName: 'Physical',
        protocol: isNetworkProto ? 'nic_phy_or_wifi_radio' : `${target.protocolId}_physical_interface`,
        role: 'Electrical, optical, or RF signal transmission',
        activeInRuntime: false,
        note: 'Delegated to physical NIC, RF radio, USB/Serial/CAN/UICC hardware and OS drivers.',
      },
    ];
  }

  buildIndustrialCommand(req: IndustrialCommandBuildRequest): IndustrialCommandBuildResult {
    return buildIndustrialCommandFrame(req);
  }

  async executeIndustrialTransport(params: {
    protocolId: 'modbus_tcp' | 'opc_ua_binary' | 'ethercat_ecat' | 'hart_fieldcomm';
    host: string;
    port: number;
    requestHex?: string;
    operation?: string;
    parameters?: Record<string, unknown>;
    timeoutMs?: number;
    actorId?: string;
    resourceKey?: string;
    priority?: number;
    queueIfBusy?: boolean;
    maxWaitMs?: number;
    ttlSeconds?: number;
    signal?: AbortSignal;
    existingLeaseId?: string;
    requiredPermission?: {
      subjectSystemId: string;
      targetSystemId: string;
      capabilityId: string;
      operationId: string;
      requiredScopes: string[];
    };
  }): Promise<LiveIndustrialExchangeResult> {
    if (this.sdim.getLifecycleState() === 'REVOKED') {
      throw new Error('Local SDIM identity is REVOKED; outbound industrial transport execution denied.');
    }

    const transportKind: 'tcp' | 'udp' =
      params.protocolId === 'ethercat_ecat' || params.protocolId === 'hart_fieldcomm' ? 'udp' : 'tcp';

    let requestBytes: Buffer;
    if (params.requestHex?.trim()) {
      const clean = params.requestHex.replace(/[\s:-]+/g, '');
      if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0 || clean.length > 16384) {
        throw new Error('requestHex must be a valid even-length hex string (max 8KB).');
      }
      requestBytes = Buffer.from(clean, 'hex');
    } else {
      const built = buildIndustrialCommandFrame({
        protocolId: params.protocolId,
        operation: params.operation ?? (params.protocolId === 'opc_ua_binary' ? 'hello_handshake' : 'read_holding_registers'),
        parameters: params.parameters,
      });
      requestBytes = Buffer.from(built.frameHex, 'hex');
    }

    const resourceKey =
      params.resourceKey?.trim() || `industrial://${params.protocolId}/${params.host}:${params.port}`;

    // Mandatory fail-closed SecurityEngine authorization (never skipped when requiredPermission is omitted)
    const effectivePermission = params.requiredPermission ?? {
      subjectSystemId: this.security.resolveExecutionSubject(params.actorId),
      targetSystemId: 'sosc.upf.industrial',
      capabilityId: 'cap.industrial.transport',
      operationId: `${params.protocolId}:${params.operation ?? 'raw_frame'}`,
      requiredScopes: ['industrial:execute'],
    };

    const preAuth = await this.security.authorize({
      ...effectivePermission,
      correlationId: `upf_pre_${crypto.randomBytes(4).toString('hex')}`,
    });
    if (!preAuth.allowed) {
      await this.recordCabReceipt?.({
        sourcePath: 'upf_industrial',
        actorId: effectivePermission.subjectSystemId,
        capabilityId: effectivePermission.capabilityId,
        operationId: effectivePermission.operationId,
        selectedSystemId: resourceKey,
        priority: params.priority ?? 55,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: 0,
        summary: `PERMISSION_DENIED before queuing industrial transport: ${preAuth.reason}`,
      });
      return {
        succeeded: false,
        protocolId: params.protocolId,
        transport: transportKind,
        host: params.host,
        port: params.port,
        latencyMs: 0,
        requestHex: requestBytes.toString('hex').toUpperCase(),
        error: `PERMISSION_DENIED before queuing: ${preAuth.reason}`,
      };
    }

    const actorToken = effectivePermission.subjectSystemId;
    const requesterSystemId = `upf:${actorToken}:${crypto.randomBytes(3).toString('hex')}`;
    const localNodeId = this.nodeIdProvider?.() ?? this.sdim.getLogicalNodeId();
    const priority = Math.max(0, Math.min(100, Math.round(params.priority ?? 55)));
    let acquiredLeaseId: string | undefined = params.existingLeaseId;
    let leaseOwnedByCall = false;
    let coordination: LiveIndustrialExchangeResult['coordination'];

    if (this.arbitrator && !acquiredLeaseId) {
      if (!this.arbitrator.getResource(resourceKey)) {
        await this.arbitrator.registerResource({
          resourceKey,
          ownerNodeId: localNodeId,
          ownerSystemId: 'sosc.upf.industrial',
          resourceClass: 'network',
          displayName: `Industrial Interface (${params.protocolId} @ ${params.host}:${params.port})`,
          accessPolicy: 'serialized',
          capacity: 1,
          discoveredBy: 'explicit_registration',
          metadata: { protocolId: params.protocolId, host: params.host, port: params.port },
        });
      }

      const arb = await this.arbitrator.acquireLeaseWithQueueWait(
        {
          resourceKey,
          ownerSystemId: 'sosc.upf.industrial',
          requesterSystemId,
          holderNodeId: localNodeId,
          mode: 'exclusive',
          priority,
          ttlSeconds: params.ttlSeconds ?? 30,
          purpose: `UPF ${params.protocolId} exchange (${params.operation ?? 'raw_frame'})`,
          queueIfBusy: params.queueIfBusy ?? true,
          allowPreemption: priority >= 90,
        },
        { maxWaitMs: params.maxWaitMs ?? 5000, signal: params.signal }
      );

      if (!arb.granted || !arb.lease) {
        const deniedResult: LiveIndustrialExchangeResult = {
          succeeded: false,
          protocolId: params.protocolId,
          transport: transportKind,
          host: params.host,
          port: params.port,
          latencyMs: arb.queueWaitMs,
          requestHex: requestBytes.toString('hex').toUpperCase(),
          error: `URAL resource coordination denied access to "${resourceKey}": ${arb.decision.reason}`,
          coordination: {
            arbitratedBy: 'ural',
            resourceKey,
            wasQueued: arb.wasQueued,
            queueWaitMs: arb.queueWaitMs,
            policy: arb.decision.effectivePolicy ?? 'serialized',
            deniedByArbitration: true,
          },
        };
        await this.security.recordAudit({
          category: 'orchestration',
          actorId: actorToken,
          targetSystemId: resourceKey,
          action: `upf_industrial_transport:${params.protocolId}`,
          outcome: 'denied',
          details: {
            reason: arb.decision.reason,
            policy: arb.decision.effectivePolicy,
            wasQueued: arb.wasQueued,
            cancelled: Boolean(arb.cancelled),
            queueWaitMs: arb.queueWaitMs,
          },
        });
        return deniedResult;
      }

      acquiredLeaseId = arb.lease.leaseId;
      leaseOwnedByCall = true;
      coordination = {
        arbitratedBy: 'ural',
        resourceKey,
        leaseId: arb.lease.leaseId,
        wasQueued: arb.wasQueued,
        queueWaitMs: arb.queueWaitMs,
        policy: arb.decision.effectivePolicy ?? 'serialized',
      };
    }

    let result: LiveIndustrialExchangeResult;
    try {
      // Post-queue / pre-wire re-verification: guard against revocation while waiting in URAL queue
      if (this.sdim.getLifecycleState() === 'REVOKED') {
        result = {
          succeeded: false,
          protocolId: params.protocolId,
          transport: transportKind,
          host: params.host,
          port: params.port,
          latencyMs: coordination?.queueWaitMs ?? 0,
          requestHex: requestBytes.toString('hex').toUpperCase(),
          error: 'PERMISSION_REVOKED_WHILE_QUEUED: Local SDIM identity was revoked before execution.',
          coordination: coordination ? { ...coordination, deniedByArbitration: true } : undefined,
        };
      } else if (this.arbitrator && acquiredLeaseId && !this.arbitrator.isLeaseActive(acquiredLeaseId)) {
        result = {
          succeeded: false,
          protocolId: params.protocolId,
          transport: transportKind,
          host: params.host,
          port: params.port,
          latencyMs: coordination?.queueWaitMs ?? 0,
          requestHex: requestBytes.toString('hex').toUpperCase(),
          error: `LEASE_REVOKED_BEFORE_EXECUTION: URAL lease "${acquiredLeaseId}" is no longer active.`,
          coordination: coordination ? { ...coordination, deniedByArbitration: true } : undefined,
        };
      } else {
        const postAuth = await this.security.authorize({
          ...effectivePermission,
          correlationId: `upf_post_${crypto.randomBytes(4).toString('hex')}`,
        });
        if (!postAuth.allowed) {
          result = {
            succeeded: false,
            protocolId: params.protocolId,
            transport: transportKind,
            host: params.host,
            port: params.port,
            latencyMs: coordination?.queueWaitMs ?? 0,
            requestHex: requestBytes.toString('hex').toUpperCase(),
            error: `PERMISSION_REVOKED_WHILE_QUEUED: ${postAuth.reason}`,
            coordination: coordination ? { ...coordination, deniedByArbitration: true } : undefined,
          };
        } else {
          result = await executeLiveIndustrialTransportExchange({
            protocolId: params.protocolId,
            host: params.host,
            port: params.port,
            requestBytes,
            timeoutMs: params.timeoutMs,
          });
          if (coordination) {
            result.coordination = coordination;
          }
          // Detect mid-execution lease revocation or permission revocation before committing result
          const midRevokedLease = Boolean(
            this.arbitrator && acquiredLeaseId && !this.arbitrator.isLeaseActive(acquiredLeaseId)
          );
          const midAuth = await this.security.authorize({
            ...effectivePermission,
            correlationId: `upf_mid_${crypto.randomBytes(4).toString('hex')}`,
          });
          if (midRevokedLease || !midAuth.allowed) {
            result = {
              ...result,
              succeeded: false,
              error: `PERMISSION_REVOKED_DURING_EXECUTION: ${!midAuth.allowed ? midAuth.reason : 'URAL lease was reclaimed mid-execution.'}`,
              coordination: coordination ? { ...coordination, deniedByArbitration: true } : undefined,
            };
          }
        }
      }
    } finally {
      if (this.arbitrator && leaseOwnedByCall && acquiredLeaseId) {
        await this.arbitrator.releaseLeaseWithPromotion(acquiredLeaseId, {
          actorSystemId: requesterSystemId,
        });
      }
    }

    await this.recordCabReceipt?.({
      sourcePath: 'upf_industrial',
      actorId: actorToken,
      capabilityId: effectivePermission.capabilityId,
      operationId: effectivePermission.operationId,
      selectedSystemId: resourceKey,
      priority,
      leaseId: acquiredLeaseId,
      succeeded: result.succeeded,
      terminalOutcome: result.succeeded
        ? 'verified_success'
        : String(result.error ?? '').includes('PERMISSION_') || String(result.error ?? '').includes('LEASE_REVOKED')
          ? 'denied'
          : 'failed',
      authorizationChecked: true,
      durationMs: result.latencyMs,
      summary: result.succeeded
        ? `Executed authorized ${params.protocolId} exchange with ${params.host}:${params.port} in ${result.latencyMs}ms.`
        : `Industrial ${params.protocolId} exchange failed: ${result.error ?? 'unknown error'}`,
    });

    await this.security.recordAudit({
      category: 'orchestration',
      actorId: params.actorId ?? 'operator.admin',
      targetSystemId: resourceKey,
      action: `upf_industrial_transport:${params.protocolId}`,
      outcome: result.succeeded ? 'allowed' : 'failure',
      details: {
        transport: result.transport,
        host: result.host,
        port: result.port,
        latencyMs: result.latencyMs,
        succeeded: result.succeeded,
        leaseId: coordination?.leaseId ?? null,
        wasQueued: coordination?.wasQueued ?? false,
        queueWaitMs: coordination?.queueWaitMs ?? 0,
        error: result.error ?? null,
      },
    });

    if (this.saie) {
      await this.saie.recordOutcomeFeedback({
        actorId: params.actorId ?? 'operator.admin',
        sourceNodeId: localNodeId,
        systemId: 'sosc.upf.industrial',
        capabilityId: `industrial:${params.protocolId}`,
        resourceKey,
        actionType: 'orchestration_step',
        succeeded: result.succeeded,
        latencyMs: result.latencyMs,
        contentionOccurred: Boolean(coordination?.wasQueued),
        note: `UPF ${params.protocolId} exchange on ${resourceKey}${coordination?.wasQueued ? ` (queued ${coordination.queueWaitMs}ms)` : ''}`,
      });
    }

    return result;
  }

  getIndustrialProtocolSnapshot() {
    return {
      familyName: 'Native Industrial Protocol Support Layer',
      protocolCount: INDUSTRIAL_PROTOCOL_FAMILY_CATALOG.length,
      protocols: INDUSTRIAL_PROTOCOL_FAMILY_CATALOG,
      transports: inspectIndustrialTransports(),
    };
  }

  getUniversalCatalogueSnapshot() {
    return this.catalogue.buildSnapshot(this.adapters);
  }

  async registerCatalogueEntry(
    entry: Omit<UniversalCatalogueEntry, 'source' | 'updatedAt'>
  ): Promise<UniversalCatalogueEntry> {
    return this.catalogue.registerOrUpdateEntry(entry);
  }

  getOverviewSnapshot() {
    return {
      coverageMatrix: this.buildSevenLayerCoverageMatrix(),
      adapters: this.listAdapters(),
      industrial: this.getIndustrialProtocolSnapshot(),
      universalCatalogue: this.getUniversalCatalogueSnapshot(),
      customSpecs: Array.from(this.customSpecs.values()),
      unknownProfiles: this.listUnknownProfiles().slice(0, 20),
      recentReceives: this.recentReceives.slice(0, 25),
      recentTranslations: this.recentTranslations.slice(0, 25),
    };
  }
}
