import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { ProtocolReceiverAdapter } from './types.js';

const UPHIC_CUSTOM_ENTRIES_NS = 'uphic_custom_entries';

export type UniversalHardwareDomain =
  | 'physical_interfaces'
  | 'wireless'
  | 'networking'
  | 'industrial'
  | 'device_communication'
  | 'automotive'
  | 'storage'
  | 'audio_video'
  | 'security'
  | 'os_interfaces';

/**
 * Mandatory 6-stage engineering honesty ladder.
 * A catalogue entry MUST NEVER be mistaken for working support.
 */
export type CatalogueImplementationStatus =
  | 'identified'
  | 'documented'
  | 'partially_implemented'
  | 'implemented'
  | 'tested'
  | 'hardware_verified';

export interface UniversalCatalogueEntry {
  entryId: string;
  name: string;
  domain: UniversalHardwareDomain;
  standardReference: string;
  implementationStatus: CatalogueImplementationStatus;
  capabilities: {
    discover: boolean;
    understand: boolean;
    translate: boolean;
    execute: boolean;
  };
  linkedUpfProtocolId?: string;
  installableModuleEligible: boolean;
  osSupport: Array<'linux' | 'android' | 'windows' | 'macos' | 'cross_platform' | 'embedded'>;
  evidenceNote: string;
  source: 'builtin_catalogue' | 'runtime_registered_module';
  updatedAt: string;
}

export interface UniversalCatalogueSnapshot {
  catalogueName: 'SoSC Universal Protocol & Hardware Interface Catalogue (UPHIC)';
  expandableArchitecture: true;
  totalEntries: number;
  summaryByStatus: Record<CatalogueImplementationStatus, number>;
  summaryByDomain: Record<UniversalHardwareDomain, number>;
  entries: UniversalCatalogueEntry[];
}

const UPDATED_AT = '2026-12-19T00:00:00.000Z';

export const BUILTIN_UNIVERSAL_CATALOGUE: UniversalCatalogueEntry[] = [
  // 1. Physical Interfaces
  {
    entryId: 'phy.usb',
    name: 'USB (Universal Serial Bus 2.0 / 3.x / USB4)',
    domain: 'physical_interfaces',
    standardReference: 'USB-IF Specifications',
    implementationStatus: 'partially_implemented',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'usb_hid_report',
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'windows', 'macos'],
    evidenceNote: 'WebUSB/WebHID + Linux /sys/bus/usb + OEM VID/PID identification implemented; direct bulk endpoint transfer requires OS USB driver/Android USB Host permission.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'phy.pcie',
    name: 'PCIe (PCI Express)',
    domain: 'physical_interfaces',
    standardReference: 'PCI-SIG PCIe Base Spec',
    implementationStatus: 'identified',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'windows'],
    evidenceNote: 'Catalogued only — kernel-level PCIe BAR/MMIO access requires privileged OS/kernel driver.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'phy.gpio',
    name: 'GPIO (General-Purpose Input/Output)',
    domain: 'physical_interfaces',
    standardReference: 'Linux libgpiod / Embedded HAL',
    implementationStatus: 'documented',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: 'Documented for SBC/industrial edge modules via Linux /dev/gpiochip*; not yet implemented.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'phy.i2c',
    name: 'I²C (Inter-Integrated Circuit)',
    domain: 'physical_interfaces',
    standardReference: 'NXP UM10204 I²C-bus Spec',
    implementationStatus: 'documented',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: 'Documented for /dev/i2c-* kernel adapter plugin; not yet implemented.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'phy.spi',
    name: 'SPI (Serial Peripheral Interface)',
    domain: 'physical_interfaces',
    standardReference: 'Motorola SPI / Linux spidev',
    implementationStatus: 'documented',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: 'Documented for /dev/spidev* kernel adapter plugin; not yet implemented.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'phy.uart_serial',
    name: 'UART / RS-232 / RS-485 Serial',
    domain: 'physical_interfaces',
    standardReference: 'TIA/EIA-232 & TIA/EIA-485',
    implementationStatus: 'partially_implemented',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'serial_modbus_rtu',
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'windows', 'macos'],
    evidenceNote: 'Linux /dev/tty* inspection + Web Serial browser discovery + Modbus RTU/PROFIBUS/HART framing implemented; physical electrical I/O requires attached serial hardware.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 2. Wireless
  {
    entryId: 'wireless.wifi',
    name: 'Wi-Fi (IEEE 802.11 / SoftAP / Reverse Hotspot)',
    domain: 'wireless',
    standardReference: 'IEEE 802.11',
    implementationStatus: 'implemented',
    capabilities: { discover: true, understand: true, translate: false, execute: true },
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'windows', 'macos'],
    evidenceNote: 'Live OS Wi-Fi interface, gateway, and Reverse Hotspot discovery active via IP stack.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'wireless.bluetooth_ble',
    name: 'Bluetooth Classic & BLE (GATT / AD-Structure)',
    domain: 'wireless',
    standardReference: 'Bluetooth Core Spec 5.x',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'ble_gatt_adv',
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'cross_platform'],
    evidenceNote: 'BLE AD-Structure binary codec tested; Web Bluetooth GATT browser discovery and Linux /sys/class/bluetooth HCI inspection active; live RF hardware not verified in container.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'wireless.nfc',
    name: 'NFC (ISO/IEC 14443 / ISO 7816-4 APDU)',
    domain: 'wireless',
    standardReference: 'ISO/IEC 14443 & 7816-4',
    implementationStatus: 'partially_implemented',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'iso7816_apdu_nfc',
    installableModuleEligible: true,
    osSupport: ['android', 'linux'],
    evidenceNote: 'APDU codec tested; physical NFC RF polling requires Android NFC HAL or PC/SC reader.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'wireless.uwb',
    name: 'UWB (Ultra-Wideband Ranging)',
    domain: 'wireless',
    standardReference: 'IEEE 802.15.4z / FiRa',
    implementationStatus: 'identified',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['android', 'macos'],
    evidenceNote: 'Catalogued only — requires Android Jetpack UWB / Apple NearbyInteraction hardware.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'wireless.zigbee_thread',
    name: 'Zigbee & Thread (IEEE 802.15.4 / Matter)',
    domain: 'wireless',
    standardReference: 'IEEE 802.15.4 / Thread 1.3',
    implementationStatus: 'documented',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded', 'android'],
    evidenceNote: 'Documented for OpenThread Border Router / Zigbee coordinator adapter package.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 3. Networking
  {
    entryId: 'net.ethernet_ipv4_ipv6',
    name: 'Ethernet, IPv4 & IPv6',
    domain: 'networking',
    standardReference: 'IEEE 802.3 / RFC 791 / RFC 8200',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: false, execute: true },
    linkedUpfProtocolId: 'ipv4_header',
    installableModuleEligible: false,
    osSupport: ['cross_platform'],
    evidenceNote: 'Active OS network stack, routing inspection, and IPv4 binary header decoder tested.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'net.tcp_udp_http_mqtt_coap',
    name: 'TCP, UDP, HTTP/REST, WebSocket, MQTT & CoAP',
    domain: 'networking',
    standardReference: 'RFC 9293 / 768 / 9110 / MQTT 3.1.1 / RFC 7252',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: true },
    linkedUpfProtocolId: 'mqtt_v311',
    installableModuleEligible: false,
    osSupport: ['cross_platform'],
    evidenceNote: 'Live CommunicationBus transports + UPF binary codecs and cross-protocol translation verified by automated tests.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'net.quic',
    name: 'QUIC / HTTP/3',
    domain: 'networking',
    standardReference: 'RFC 9000',
    implementationStatus: 'identified',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['cross_platform'],
    evidenceNote: 'Identified in transport enum; no live QUIC socket implementation yet.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 4. Industrial (ALL 8 NATIVE PROTOCOLS TESTED)
  {
    entryId: 'ind.modbus_rtu',
    name: 'Modbus RTU (Serial CRC-16)',
    domain: 'industrial',
    standardReference: 'Modbus Serial Line v1.02',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'serial_modbus_rtu',
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'cross_platform'],
    evidenceNote: 'Full FC 01–16 + exception CRC-16 decoder, encoder, builder & cross-translation tested; physical RS-485 hardware not verified.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'ind.modbus_tcp',
    name: 'Modbus TCP (MBAP Ethernet Port 502)',
    domain: 'industrial',
    standardReference: 'IEC 61158 / Modbus TCP v1.0b',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: true },
    linkedUpfProtocolId: 'modbus_tcp',
    installableModuleEligible: true,
    osSupport: ['cross_platform'],
    evidenceNote: 'Full MBAP binary codec, builder, cross-translation AND live Node.js TCP socket exchange tested.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'ind.profinet',
    name: 'PROFINET (DCP & Real-Time Class 1 0x8892)',
    domain: 'industrial',
    standardReference: 'IEC 61158 / IEC 61784-2',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'profinet_dcp_rt',
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: '0x8892 DCP TLV + RT Class 1 cyclic I/O binary codec tested; deterministic RT/IRT cyclic execution requires CAP_NET_RAW and dedicated NIC/controller hardware.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'ind.ethercat',
    name: 'EtherCAT (Real-Time Ethernet 0x88A4 / UDP 34980)',
    domain: 'industrial',
    standardReference: 'IEC 61158 Type 12 / ETG.1000',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: true },
    linkedUpfProtocolId: 'ethercat_ecat',
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: '0x88A4 chained datagram codec & UDP 34980 exchange tested; hard real-time (<1ms) cycles require PREEMPT_RT/RTOS + dedicated NIC.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'ind.canopen',
    name: 'CANopen (CiA 301 SDO/PDO/NMT/Heartbeat)',
    domain: 'industrial',
    standardReference: 'CiA 301 v4.2.0',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'canopen_cia301',
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: 'CiA 301 SDO/NMT/PDO/EMCY/Heartbeat codec & builder tested; live CAN bus requires SocketCAN + CAN transceiver.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'ind.profibus_dp',
    name: 'PROFIBUS DP (FDL SD1–SD4)',
    domain: 'industrial',
    standardReference: 'IEC 61158 Type 3 / EN 50170',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'profibus_dp',
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: 'SD1/SD2/SD3/SD4 & DSAP/SSAP modulo-256 FCS binary codec tested; physical RS-485 bus requires PROFIBUS master interface.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'ind.opc_ua',
    name: 'OPC UA Binary (opc.tcp://)',
    domain: 'industrial',
    standardReference: 'IEC 62541-6',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: true },
    linkedUpfProtocolId: 'opc_ua_binary',
    installableModuleEligible: true,
    osSupport: ['cross_platform'],
    evidenceNote: 'HEL/ACK/ERR/OPN/CLO/MSG binary codec AND live TCP HEL/ACK handshake verified by automated tests.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'ind.hart',
    name: 'HART (FieldComm Smart Instrumentation)',
    domain: 'industrial',
    standardReference: 'HCF_SPEC-081 / IEC 61158',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: true },
    linkedUpfProtocolId: 'hart_fieldcomm',
    installableModuleEligible: true,
    osSupport: ['linux', 'cross_platform'],
    evidenceNote: 'Short/Long-address binary codec (Cmd 0/1/2/3/48, IEEE-754 PV float32, XOR-8 parity) & HART-IP UDP transport tested; 4–20mA FSK loop requires HART modem.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 5. Device Communication
  {
    entryId: 'dev.usb_hid',
    name: 'USB HID (Human Interface Device)',
    domain: 'device_communication',
    standardReference: 'USB HID 1.11',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'usb_hid_report',
    installableModuleEligible: true,
    osSupport: ['cross_platform'],
    evidenceNote: 'Binary HID report codec tested + browser WebHID discovery available.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'dev.adb',
    name: 'ADB (Android Debug Bridge)',
    domain: 'device_communication',
    standardReference: 'AOSP ADB Protocol',
    implementationStatus: 'implemented',
    capabilities: { discover: true, understand: false, translate: false, execute: true },
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'windows', 'macos'],
    evidenceNote: 'Host ADB bridge probe and allowlisted ADB shell pathway implemented in PrivilegeExecutionRouter; requires attached authorized Android device.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'dev.mtp_ptp_scsi',
    name: 'MTP, PTP & SCSI Mass Transport',
    domain: 'device_communication',
    standardReference: 'USB-IF MTP/PTP & T10 SCSI',
    implementationStatus: 'identified',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'windows', 'macos'],
    evidenceNote: 'Catalogued only for future installable device-communication adapters.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 6. Automotive
  {
    entryId: 'auto.can_canfd',
    name: 'CAN 2.0 & CAN FD (ISO 11898)',
    domain: 'automotive',
    standardReference: 'ISO 11898-1:2015',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: false },
    linkedUpfProtocolId: 'can_frame',
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: 'SocketCAN binary frame codec tested + Linux /sys/class/net/can* inspection implemented; requires CAN transceiver hardware.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'auto.lin_automotive_eth',
    name: 'LIN & Automotive Ethernet (100/1000BASE-T1 / SOME/IP)',
    domain: 'automotive',
    standardReference: 'ISO 17987 / IEEE 802.3bw / AUTOSAR SOME/IP',
    implementationStatus: 'identified',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'embedded'],
    evidenceNote: 'Catalogued only — installable automotive protocol engine planned.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 7. Storage
  {
    entryId: 'storage.nvme_sata_sas_emmc_ufs',
    name: 'NVMe, SATA, SAS, eMMC & UFS',
    domain: 'storage',
    standardReference: 'NVM Express / SATA-IO / T10 SAS / JEDEC eMMC & UFS',
    implementationStatus: 'identified',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'windows', 'macos'],
    evidenceNote: 'Catalogued only — low-level block/controller SMART & NVMe admin ioctl access requires OS storage privileges.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 8. Audio / Video
  {
    entryId: 'av.usb_audio_hdmi_dp_rtp',
    name: 'USB Audio, HDMI, DisplayPort & RTP',
    domain: 'audio_video',
    standardReference: 'UAC2 / HDMI 2.1 / VESA DP / RFC 3550 RTP',
    implementationStatus: 'identified',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['cross_platform'],
    evidenceNote: 'Catalogued only — multimedia streaming & display negotiation adapters installable independently.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 9. Security
  {
    entryId: 'sec.tls_sdim_omapi',
    name: 'TLS, SDIM (Ed25519/ECDSA) & SIM/UICC OMAPI Hardware Security',
    domain: 'security',
    standardReference: 'RFC 8446 / GlobalPlatform OMAPI / ISO 7816-4',
    implementationStatus: 'tested',
    capabilities: { discover: true, understand: true, translate: true, execute: true },
    linkedUpfProtocolId: 'iso7816_apdu_nfc',
    installableModuleEligible: false,
    osSupport: ['linux', 'android', 'cross_platform'],
    evidenceNote: 'Software SDIM cryptographic attestation and SIM/UICC APDU test-harness verified; physical UICC SIM hardware requires live Android OMAPI device verification.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'sec.ssh_ipsec',
    name: 'SSH (RFC 4253) & IPsec (RFC 4301)',
    domain: 'security',
    standardReference: 'RFC 4253 / RFC 4301',
    implementationStatus: 'identified',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['linux', 'android', 'windows', 'macos'],
    evidenceNote: 'Catalogued only — no native SSH channel or IPsec tunnel engine implemented in SoSC yet.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },

  // 10. Operating-System Interfaces
  {
    entryId: 'os.linux_kernel_sysfs',
    name: 'Linux Kernel Interfaces (/sys, /proc, /dev, Netlink, SocketCAN)',
    domain: 'os_interfaces',
    standardReference: 'Linux Kernel Userspace ABI',
    implementationStatus: 'implemented',
    capabilities: { discover: true, understand: true, translate: false, execute: true },
    installableModuleEligible: true,
    osSupport: ['linux'],
    evidenceNote: 'Read-only inspection of /proc/net/route, /proc/self/status, /sys/bus/usb, /sys/class/bluetooth, /dev/tty*, and /sys/class/net active; kernel module loading NOT verified.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'os.android_hal_dpm',
    name: 'Android HAL, DevicePolicyManager & OMAPI Services',
    domain: 'os_interfaces',
    standardReference: 'Android AOSP SDK / HAL / OMAPI',
    implementationStatus: 'partially_implemented',
    capabilities: { discover: true, understand: true, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['android'],
    evidenceNote: 'Android Kotlin agent implements DeviceAdminInspector & OmapiSecureElementAdapter in source; live physical Android device execution not yet verified.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
  {
    entryId: 'os.windows_apple_io',
    name: 'Windows Driver Interfaces (WDF/WinUSB) & Apple IOKit/DriverKit',
    domain: 'os_interfaces',
    standardReference: 'Microsoft WDK / Apple DriverKit',
    implementationStatus: 'documented',
    capabilities: { discover: false, understand: false, translate: false, execute: false },
    installableModuleEligible: true,
    osSupport: ['windows', 'macos'],
    evidenceNote: 'Documented for platform-specific external host agent modules; not implemented in current Linux/Android build.',
    source: 'builtin_catalogue',
    updatedAt: UPDATED_AT,
  },
];

/**
 * Expandable Permanent Universal Protocol & Hardware Interface Catalogue (UPHIC).
 * New protocol engines and hardware adapters can be registered, updated, and promoted
 * through the 6-stage verification ladder independently without rebuilding SoSC.
 */
export class UniversalProtocolHardwareCatalogue {
  private readonly storage: StorageAdapter;
  private customEntries = new Map<string, UniversalCatalogueEntry>();

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<UniversalCatalogueEntry>(UPHIC_CUSTOM_ENTRIES_NS);
    for (const entry of saved) {
      this.customEntries.set(entry.entryId, entry);
    }
  }

  async registerOrUpdateEntry(
    input: Omit<UniversalCatalogueEntry, 'source' | 'updatedAt'>
  ): Promise<UniversalCatalogueEntry> {
    const id = input.entryId.trim();
    if (!/^[a-zA-Z0-9._-]{3,80}$/.test(id)) {
      throw new Error('entryId must be 3-80 alphanumeric/._- characters.');
    }
    const validStatuses: CatalogueImplementationStatus[] = [
      'identified',
      'documented',
      'partially_implemented',
      'implemented',
      'tested',
      'hardware_verified',
    ];
    if (!validStatuses.includes(input.implementationStatus)) {
      throw new Error(`Invalid implementationStatus "${input.implementationStatus}".`);
    }
    const entry: UniversalCatalogueEntry = {
      ...input,
      entryId: id,
      source: 'runtime_registered_module',
      updatedAt: new Date().toISOString(),
    };
    this.customEntries.set(id, entry);
    await this.storage.set(UPHIC_CUSTOM_ENTRIES_NS, id, entry);
    return entry;
  }

  buildSnapshot(activeAdapters: Map<string, ProtocolReceiverAdapter>): UniversalCatalogueSnapshot {
    const merged = new Map<string, UniversalCatalogueEntry>();
    for (const base of BUILTIN_UNIVERSAL_CATALOGUE) {
      const copy: UniversalCatalogueEntry = { ...base, capabilities: { ...base.capabilities } };
      if (copy.linkedUpfProtocolId && activeAdapters.has(copy.linkedUpfProtocolId)) {
        const adapter = activeAdapters.get(copy.linkedUpfProtocolId)!;
        copy.capabilities.understand = true;
        copy.capabilities.translate = adapter.supportsEncode;
      }
      merged.set(copy.entryId, copy);
    }
    for (const custom of this.customEntries.values()) {
      merged.set(custom.entryId, custom);
    }

    // Automatically surface any operator-registered CustomBinaryProtocolSpecs in the catalogue
    for (const adapter of activeAdapters.values()) {
      if (adapter.customRegistered && !merged.has(`custom.${adapter.protocolId}`)) {
        merged.set(`custom.${adapter.protocolId}`, {
          entryId: `custom.${adapter.protocolId}`,
          name: adapter.name,
          domain: 'device_communication',
          standardReference: `Runtime Custom Spec v${adapter.version}`,
          implementationStatus: 'implemented',
          capabilities: {
            discover: false,
            understand: true,
            translate: adapter.supportsEncode,
            execute: false,
          },
          linkedUpfProtocolId: adapter.protocolId,
          installableModuleEligible: true,
          osSupport: ['cross_platform'],
          evidenceNote: adapter.hardwareRequirementNote,
          source: 'runtime_registered_module',
          updatedAt: new Date().toISOString(),
        });
      }
    }

    const entries = Array.from(merged.values());
    const summaryByStatus: Record<CatalogueImplementationStatus, number> = {
      identified: 0,
      documented: 0,
      partially_implemented: 0,
      implemented: 0,
      tested: 0,
      hardware_verified: 0,
    };
    const summaryByDomain: Record<UniversalHardwareDomain, number> = {
      physical_interfaces: 0,
      wireless: 0,
      networking: 0,
      industrial: 0,
      device_communication: 0,
      automotive: 0,
      storage: 0,
      audio_video: 0,
      security: 0,
      os_interfaces: 0,
    };

    for (const e of entries) {
      summaryByStatus[e.implementationStatus] += 1;
      summaryByDomain[e.domain] += 1;
    }

    return {
      catalogueName: 'SoSC Universal Protocol & Hardware Interface Catalogue (UPHIC)',
      expandableArchitecture: true,
      totalEntries: entries.length,
      summaryByStatus,
      summaryByDomain,
      entries,
    };
  }
}
