import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { UniversalDeviceRecord } from './types.js';

const MHCR_CUSTOM_REFS_NS = 'mhcr_custom_refs';
const MHCR_PACKAGES_NS = 'mhcr_integration_packages';

export type TechnologySector =
  | 'diversified_electronics'
  | 'industrial_automation'
  | 'robotics'
  | 'semiconductors_embedded'
  | 'telecommunications'
  | 'computing_infrastructure'
  | 'imaging_optical'
  | 'appliances_connected'
  | 'automotive_mobility'
  | 'mobile_enterprise';

export type AccessRouteKind =
  | 'public_sdk'
  | 'open_protocol'
  | 'hal_driver'
  | 'open_source_linux_driver'
  | 'firmware_bsp'
  | 'diagnostic_service'
  | 'partner_program';

export type DeploymentTier =
  | 'reference_only'
  | 'downloadable_integration_package'
  | 'native_hardware_component';

export interface ManufacturerReferenceEntry {
  manufacturerId: string;
  name: string;
  sector: TechnologySector;
  usbVendorIds: string[];
  accessRoutes: AccessRouteKind[];
  sdkCatalogue: Array<{
    name: string;
    portalUrl: string;
    licensing: 'open_source' | 'public_free_sdk' | 'partner_agreement' | 'commercial_enterprise';
    deploymentTier: DeploymentTier;
    notes: string;
  }>;
  protocolCatalogue: Array<{
    protocolName: string;
    upfProtocolId?: string;
    osiLayer: number;
    requiresProprietarySdk: boolean;
  }>;
  driverCatalogue: Array<{
    driverName: string;
    platform: 'linux' | 'android' | 'cross_platform' | 'embedded';
    requiresNativeInstall: boolean;
  }>;
  capabilityCatalogue: string[];
  supportsSdkFreeCommunication: boolean;
  lastUpdatedAt: string;
  source: 'builtin_reference' | 'remote_registry_sync';
}

export interface IntegrationPackageManifest {
  packageId: string;
  manufacturerId: string;
  displayName: string;
  version: string;
  deploymentTier: 'downloadable_integration_package' | 'native_hardware_component';
  targetProtocolIds: string[];
  requiredPermissions: string[];
  minSoscVersion: string;
  artifactUrl: string;
  sha256Digest: string;
  signerId: string;
  signerPublicKeyPem: string;
  signatureBase64: string;
  approvedByOperator?: string;
  approvedAt?: string;
  approvalStatus: 'verified_approved' | 'pending_approval' | 'rejected_untrusted';
  rejectionReason?: string;
}

export interface IntegrationResolutionResult {
  resolvedAt: string;
  querySummary: string;
  matchedManufacturers: ManufacturerReferenceEntry[];
  recommendedPathway: 'open_protocol_direct' | 'approved_integration_package' | 'native_provision_required' | 'reference_lookup_only';
  openProtocolRoutes: Array<{
    manufacturerId: string;
    protocolName: string;
    upfProtocolId?: string;
    osiLayer: number;
    readyInUpf: boolean;
  }>;
  approvedPackages: IntegrationPackageManifest[];
  nativeRequirements: Array<{
    manufacturerId: string;
    driverName: string;
    platform: string;
    reason: string;
  }>;
  requiredPermissions: string[];
  honestSummary: string;
}

const BUILTIN_UPDATED_AT = '2026-12-19T00:00:00.000Z';

/**
 * Lightweight, remotely-updatable Global Manufacturer & Hardware Capability Reference Catalogue.
 * Stores metadata, SDK references, open-protocol routes, driver requirements, and capabilities
 * across all 9 global technology sectors + mobile/enterprise — WITHOUT bundling proprietary SDK binaries.
 */
export const GLOBAL_MANUFACTURER_REFERENCE_CATALOG: ManufacturerReferenceEntry[] = [
  // 1. Industrial Automation
  {
    manufacturerId: 'siemens',
    name: 'Siemens AG',
    sector: 'industrial_automation',
    usbVendorIds: ['0x0908'],
    accessRoutes: ['public_sdk', 'open_protocol', 'diagnostic_service', 'partner_program'],
    sdkCatalogue: [
      {
        name: 'Siemens Xcelerator Developer Portal (Industrial IoT & Automation APIs)',
        portalUrl: 'https://developer.siemens.com',
        licensing: 'partner_agreement',
        deploymentTier: 'downloadable_integration_package',
        notes: 'REST/Industrial Edge APIs & OPC-UA/PROFINET integration packages; never bundled in core APK.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'OPC UA Binary (opc.tcp://)', upfProtocolId: 'opc_ua_binary', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'PROFINET DCP & Real-Time (0x8892)', upfProtocolId: 'profinet_dcp_rt', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'PROFIBUS DP Fieldbus', upfProtocolId: 'profibus_dp', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'Modbus TCP (MBAP)', upfProtocolId: 'modbus_tcp', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'Modbus-RTU / Industrial Serial', upfProtocolId: 'serial_modbus_rtu', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'MQTT Industrial Telemetry', upfProtocolId: 'mqtt_v311', osiLayer: 7, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'Standard Ethernet / USB-Serial RS-485 Interface', platform: 'cross_platform', requiresNativeInstall: false },
    ],
    capabilityCatalogue: ['plc_telemetry_read', 'industrial_iot_bridge', 'modbus_register_poll', 'edge_diagnostics'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'abb',
    name: 'ABB Ltd',
    sector: 'industrial_automation',
    usbVendorIds: [],
    accessRoutes: ['public_sdk', 'open_protocol', 'partner_program'],
    sdkCatalogue: [
      {
        name: 'ABB Robot Web Services (RWS) & Robotics SDK',
        portalUrl: 'https://developercenter.robotstudio.com',
        licensing: 'public_free_sdk',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Robot Web Services exposes HTTP/REST & WebSocket interfaces usable without native SDK bundling.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'OPC UA Binary (IEC 62541)', upfProtocolId: 'opc_ua_binary', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'PROFINET (0x8892)', upfProtocolId: 'profinet_dcp_rt', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'Robot Web Services (HTTP/XML/JSON)', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'Modbus TCP / RTU', upfProtocolId: 'modbus_tcp', osiLayer: 7, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'Ethernet IP / RWS Client', platform: 'cross_platform', requiresNativeInstall: false },
    ],
    capabilityCatalogue: ['robot_state_monitor', 'io_signal_read', 'industrial_drive_telemetry'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'bosch',
    name: 'Robert Bosch GmbH',
    sector: 'industrial_automation',
    usbVendorIds: ['0x108c'],
    accessRoutes: ['public_sdk', 'open_protocol', 'hal_driver', 'diagnostic_service'],
    sdkCatalogue: [
      {
        name: 'Bosch Rexroth ctrlX AUTOMATION SDK & Bosch IoT Suite',
        portalUrl: 'https://developer.bosch.com',
        licensing: 'public_free_sdk',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Supports standard REST, MQTT, OPC-UA, and automotive CAN/OBD-II pathways.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'EtherCAT Real-Time Motion (0x88A4)', upfProtocolId: 'ethercat_ecat', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'CANopen CiA 301', upfProtocolId: 'canopen_cia301', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'OPC UA Binary', upfProtocolId: 'opc_ua_binary', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'CAN 2.0 / CAN-FD Bus', upfProtocolId: 'can_frame', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'MQTT / CoAP Sensor Telemetry', upfProtocolId: 'mqtt_v311', osiLayer: 7, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'SocketCAN (Linux) / USB-CAN Adapter', platform: 'linux', requiresNativeInstall: true },
    ],
    capabilityCatalogue: ['can_bus_diagnostics', 'industrial_motion_telemetry', 'iot_sensor_ingest'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'schneider_electric',
    name: 'Schneider Electric',
    sector: 'industrial_automation',
    usbVendorIds: ['0x16de'],
    accessRoutes: ['public_sdk', 'open_protocol', 'diagnostic_service'],
    sdkCatalogue: [
      {
        name: 'Schneider Electric Exchange & EcoStruxure APIs',
        portalUrl: 'https://exchange.se.com',
        licensing: 'partner_agreement',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Modbus protocol originator; native Modbus-RTU/TCP communication requires zero proprietary SDK.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'Modbus TCP (MBAP Ethernet)', upfProtocolId: 'modbus_tcp', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'Modbus-RTU (CRC-16)', upfProtocolId: 'serial_modbus_rtu', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'CANopen CiA 301', upfProtocolId: 'canopen_cia301', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'HTTP/REST EcoStruxure Gateway', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'USB-RS485 / Serial UART', platform: 'cross_platform', requiresNativeInstall: false },
    ],
    capabilityCatalogue: ['power_meter_read', 'ups_status_monitor', 'modbus_actuator_control'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'rockwell_emerson',
    name: 'Rockwell Automation & Emerson',
    sector: 'industrial_automation',
    usbVendorIds: [],
    accessRoutes: ['open_protocol', 'partner_program', 'diagnostic_service'],
    sdkCatalogue: [
      {
        name: 'EtherNet/IP CIP & OPC-UA Open Industrial Interfaces',
        portalUrl: 'https://www.rockwellautomation.com',
        licensing: 'partner_agreement',
        deploymentTier: 'reference_only',
        notes: 'Interoperable via OPC-UA gateways, Modbus bridges, and REST diagnostics without proprietary binaries.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'HART Smart Field Instrumentation', upfProtocolId: 'hart_fieldcomm', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'OPC UA Binary', upfProtocolId: 'opc_ua_binary', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'Modbus TCP / Serial Bridge', upfProtocolId: 'modbus_tcp', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'HTTP/JSON Gateway', upfProtocolId: 'json_utf8', osiLayer: 6, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'Industrial Ethernet / Gateway Driver', platform: 'cross_platform', requiresNativeInstall: false }],
    capabilityCatalogue: ['process_telemetry', 'controller_health_audit'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },

  // 2. Robotics
  {
    manufacturerId: 'yaskawa',
    name: 'Yaskawa Electric (Motoman)',
    sector: 'robotics',
    usbVendorIds: [],
    accessRoutes: ['public_sdk', 'open_protocol', 'open_source_linux_driver'],
    sdkCatalogue: [
      {
        name: 'Yaskawa Motoman Developer Portal & MotoROS2',
        portalUrl: 'https://developer.motoman.com',
        licensing: 'open_source',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Open-source MotoROS2 / UDP High-Speed Ethernet Server protocol enables direct robotic integration.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'UDP High-Speed Ethernet / ROS2 DDS', upfProtocolId: 'ipv4_header', osiLayer: 3, requiresProprietarySdk: false },
      { protocolName: 'JSON / Protobuf Telemetry', upfProtocolId: 'protobuf_wire', osiLayer: 6, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'ROS2 / UDP Ethernet Transport', platform: 'linux', requiresNativeInstall: false }],
    capabilityCatalogue: ['robot_joint_telemetry', 'motion_trajectory_status', 'controller_io'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'fanuc_kuka_kawasaki',
    name: 'FANUC, KUKA & Kawasaki Robotics',
    sector: 'robotics',
    usbVendorIds: [],
    accessRoutes: ['open_protocol', 'open_source_linux_driver', 'partner_program'],
    sdkCatalogue: [
      {
        name: 'ROS-Industrial / OPC-UA / FRI Reference Interfaces',
        portalUrl: 'https://rosindustrial.org',
        licensing: 'partner_agreement',
        deploymentTier: 'reference_only',
        notes: 'Uses vendor option packages or ROS-Industrial Ethernet bridges; tracked as reference + optional adapter.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'XML/UDP Robot Sensor Interface', upfProtocolId: 'xml_text', osiLayer: 6, requiresProprietarySdk: false },
      { protocolName: 'Modbus / Fieldbus Bridge', upfProtocolId: 'serial_modbus_rtu', osiLayer: 2, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'Dedicated Ethernet Controller Interface', platform: 'linux', requiresNativeInstall: true }],
    capabilityCatalogue: ['cell_state_monitoring', 'robot_kinematics_read'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'dji',
    name: 'DJI Technology',
    sector: 'robotics',
    usbVendorIds: ['0x2ca3'],
    accessRoutes: ['public_sdk', 'open_protocol', 'firmware_bsp'],
    sdkCatalogue: [
      {
        name: 'DJI Mobile SDK (MSDK v5) / Cloud API / Payload SDK',
        portalUrl: 'https://developer.dji.com',
        licensing: 'public_free_sdk',
        deploymentTier: 'native_hardware_component',
        notes: 'DJI Cloud API uses standard MQTT + HTTPS (SDK-free!); MSDK v5 requires native Android binary integration.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'DJI Cloud API (MQTT v3.1.1)', upfProtocolId: 'mqtt_v311', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'HTTP/JSON Mission Telemetry', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'DJI USB CDC / Native MSDK Library', platform: 'android', requiresNativeInstall: true },
    ],
    capabilityCatalogue: ['uav_telemetry_mqtt', 'fleet_dock_status', 'payload_command'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },

  // 3. Semiconductors & Embedded Systems
  {
    manufacturerId: 'qualcomm',
    name: 'Qualcomm Technologies',
    sector: 'semiconductors_embedded',
    usbVendorIds: ['0x05c6'],
    accessRoutes: ['public_sdk', 'hal_driver', 'firmware_bsp', 'diagnostic_service', 'open_source_linux_driver'],
    sdkCatalogue: [
      {
        name: 'Qualcomm Snapdragon Ride SDK / AI Hub / Linux BSP',
        portalUrl: 'https://developer.qualcomm.com',
        licensing: 'partner_agreement',
        deploymentTier: 'native_hardware_component',
        notes: 'Hardware-specific HAL/BSP drivers require native OS provisioning; USB 9008 EDL/Diagnostics identified via VID 0x05C6.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'USB Serial / Diagnostics Frame', upfProtocolId: 'serial_modbus_rtu', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'ISO 7816-4 UICC / eSE APDU', upfProtocolId: 'iso7816_apdu_nfc', osiLayer: 2, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'Linux qcserial / Snapdragon HAL', platform: 'linux', requiresNativeInstall: true },
    ],
    capabilityCatalogue: ['edl_device_identification', 'npu_accelerator_discovery', 'uicc_secure_element_host'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'nvidia_intel_amd',
    name: 'NVIDIA, Intel & AMD',
    sector: 'semiconductors_embedded',
    usbVendorIds: ['0x0955', '0x8086', '0x1022'],
    accessRoutes: ['public_sdk', 'open_source_linux_driver', 'hal_driver', 'firmware_bsp'],
    sdkCatalogue: [
      {
        name: 'NVIDIA Jetson/CUDA, Intel oneAPI/OpenVINO, AMD ROCm',
        portalUrl: 'https://developer.nvidia.com',
        licensing: 'public_free_sdk',
        deploymentTier: 'native_hardware_component',
        notes: 'Detected locally via Linux /sys, USB VIDs, and host runtime telemetry; native GPU runtimes stay outside APK.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'HTTP/REST Inference & Metrics', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'Protobuf gRPC / Wire', upfProtocolId: 'protobuf_wire', osiLayer: 6, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'Native GPU / NPU Kernel Driver (CUDA/ROCm/OpenVINO)', platform: 'linux', requiresNativeInstall: true },
    ],
    capabilityCatalogue: ['edge_compute_offload', 'accelerator_telemetry', 'usb_recovery_detection'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'nxp_renesas_ti',
    name: 'NXP, Renesas & Texas Instruments',
    sector: 'semiconductors_embedded',
    usbVendorIds: ['0x1fc9', '0x045b', '0x0451'],
    accessRoutes: ['public_sdk', 'open_protocol', 'firmware_bsp', 'open_source_linux_driver'],
    sdkCatalogue: [
      {
        name: 'NXP MCUXpresso / SE050, Renesas FSP, TI SimpleLink SDKs',
        portalUrl: 'https://www.nxp.com/design/software',
        licensing: 'public_free_sdk',
        deploymentTier: 'reference_only',
        notes: 'Standard BLE GATT, NFC ISO 7816-4 APDU, CAN-FD, CoAP, and USB-HID protocols allow direct SoSC communication.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'ISO 7816-4 APDU / NFC / SE050', upfProtocolId: 'iso7816_apdu_nfc', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'BLE GATT Advertising & Services', upfProtocolId: 'ble_gatt_adv', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'CoAP RFC 7252', upfProtocolId: 'coap_rfc7252', osiLayer: 7, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'Standard USB-CDC / HID / NFC HAL', platform: 'cross_platform', requiresNativeInstall: false }],
    capabilityCatalogue: ['embedded_nfc_apdu', 'ble_sensor_telemetry', 'can_controller_bridge'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },

  // 4. Diversified Electronics & Appliances
  {
    manufacturerId: 'panasonic_lg_appliances',
    name: 'Panasonic, LG, Haier, Midea, Hisense & TCL',
    sector: 'appliances_connected',
    usbVendorIds: ['0x04da', '0x1004'],
    accessRoutes: ['public_sdk', 'open_protocol', 'partner_program'],
    sdkCatalogue: [
      {
        name: 'LG ThinQ / webOS SDK, Panasonic IoT & Matter/ECHONET Lite Standards',
        portalUrl: 'https://webostv.developer.lge.com',
        licensing: 'public_free_sdk',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Open LAN/Matter/SSDP/UPnP/MQTT/HTTP control protocols allow interoperable discovery without heavy proprietary SDKs.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'HTTP / SSDP / REST Control', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'MQTT / Matter Telemetry', upfProtocolId: 'mqtt_v311', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'mDNS / DNS-SD Service Discovery', upfProtocolId: 'dns_rfc1035', osiLayer: 7, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'Standard Wi-Fi / LAN / BLE Transport', platform: 'cross_platform', requiresNativeInstall: false }],
    capabilityCatalogue: ['connected_appliance_status', 'display_signage_control', 'energy_telemetry'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'hitachi_mitsubishi_fujitsu_nec_philips',
    name: 'Hitachi, Mitsubishi Electric, Toshiba, Fujitsu, NEC, Philips & Sharp',
    sector: 'diversified_electronics',
    usbVendorIds: ['0x0471', '0x04dd', '0x04c5', '0x0409'],
    accessRoutes: ['open_protocol', 'public_sdk', 'open_source_linux_driver', 'partner_program'],
    sdkCatalogue: [
      {
        name: 'Philips Hue Local API, Mitsubishi MELSEC/Modbus & Open Industrial Bridges',
        portalUrl: 'https://developers.meethue.com',
        licensing: 'public_free_sdk',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Broadly accessible through open REST/JSON, Modbus-RTU, BACnet/MQTT, and Linux kernel USB/HID drivers.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'Local REST/JSON API', upfProtocolId: 'json_utf8', osiLayer: 6, requiresProprietarySdk: false },
      { protocolName: 'Modbus-RTU / Industrial Serial', upfProtocolId: 'serial_modbus_rtu', osiLayer: 2, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'Standard LAN / USB-HID / Serial', platform: 'cross_platform', requiresNativeInstall: false }],
    capabilityCatalogue: ['smart_lighting_control', 'hvac_building_telemetry', 'enterprise_peripheral_discovery'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },

  // 5. Telecommunications & Computing Infrastructure
  {
    manufacturerId: 'cisco_nokia_ericsson_huawei',
    name: 'Cisco, Nokia, Ericsson, Huawei & ZTE',
    sector: 'telecommunications',
    usbVendorIds: ['0x12d1', '0x19d2', '0x0421'],
    accessRoutes: ['public_sdk', 'open_protocol', 'diagnostic_service'],
    sdkCatalogue: [
      {
        name: 'Cisco DevNet (RESTCONF/NETCONF), Nokia SR Linux & Open RAN APIs',
        portalUrl: 'https://developer.cisco.com',
        licensing: 'public_free_sdk',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Standard NETCONF/RESTCONF/ASN.1 SNMP/HTTP APIs eliminate proprietary binary dependencies.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'RESTCONF / HTTP/JSON', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'ASN.1 BER/DER (SNMP / Telecom)', upfProtocolId: 'asn1_der_tlv', osiLayer: 6, requiresProprietarySdk: false },
      { protocolName: 'DNS / IPv4 Routing Inspection', upfProtocolId: 'ipv4_header', osiLayer: 3, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'Standard IP / USB Modem CDC-ECM', platform: 'cross_platform', requiresNativeInstall: false }],
    capabilityCatalogue: ['network_router_telemetry', 'snmp_mib_decode', 'cellular_modem_discovery'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
  {
    manufacturerId: 'dell_hp_lenovo_supermicro_hpe',
    name: 'Dell, HP, HPE, Lenovo & Supermicro',
    sector: 'computing_infrastructure',
    usbVendorIds: ['0x413c', '0x03f0', '0x17ef'],
    accessRoutes: ['open_protocol', 'public_sdk', 'diagnostic_service', 'open_source_linux_driver'],
    sdkCatalogue: [
      {
        name: 'DMTF Redfish Out-of-Band Management Standard (iDRAC / iLO / XCC / BMC)',
        portalUrl: 'https://www.dmtf.org/standards/redfish',
        licensing: 'open_source',
        deploymentTier: 'downloadable_integration_package',
        notes: 'All five server/infrastructure vendors support open DMTF Redfish HTTPS/JSON without proprietary SDKs.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'DMTF Redfish (HTTPS/JSON)', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'JSON System Telemetry', upfProtocolId: 'json_utf8', osiLayer: 6, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'Standard HTTPS / LAN BMC Network', platform: 'cross_platform', requiresNativeInstall: false }],
    capabilityCatalogue: ['bmc_health_inspection', 'server_power_telemetry', 'firmware_inventory'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },

  // 6. Imaging & Optical Technology
  {
    manufacturerId: 'canon_nikon_fujifilm_epson_ricoh',
    name: 'Canon, Nikon, Fujifilm, Epson & Ricoh',
    sector: 'imaging_optical',
    usbVendorIds: ['0x04a9', '0x04b0', '0x04cb', '0x04b8', '0x05ca'],
    accessRoutes: ['public_sdk', 'open_protocol', 'open_source_linux_driver'],
    sdkCatalogue: [
      {
        name: 'Canon CCAPI / EDSDK, Nikon SDK, Epson ePOS & Open PTP/IP + IPP Standards',
        portalUrl: 'https://developers.canon.com',
        licensing: 'partner_agreement',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Standard PTP/USB, IPP/HTTP printing, and Canon CCAPI HTTP/JSON operate without bundling desktop SDKs.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'CCAPI / IPP over HTTP', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'USB HID / Still Image Class', upfProtocolId: 'usb_hid_report', osiLayer: 2, requiresProprietarySdk: false },
    ],
    driverCatalogue: [{ driverName: 'Standard USB Still Image (PTP) / IPP Network', platform: 'cross_platform', requiresNativeInstall: false }],
    capabilityCatalogue: ['camera_remote_status', 'optical_sensor_capture', 'network_printer_ipp'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },

  // 7. Automotive & Mobility
  {
    manufacturerId: 'automotive_oem_ecosystem',
    name: 'Toyota, BMW, Mercedes-Benz, Volkswagen & Hyundai',
    sector: 'automotive_mobility',
    usbVendorIds: [],
    accessRoutes: ['open_protocol', 'diagnostic_service', 'partner_program'],
    sdkCatalogue: [
      {
        name: 'ISO 11898 CAN / OBD-II / UDS Diagnostics & COVESA Vehicle Signal Specification',
        portalUrl: 'https://covesa.global',
        licensing: 'open_source',
        deploymentTier: 'downloadable_integration_package',
        notes: 'Standard CAN 2.0/FD and OBD-II/ELM327 adapters provide open diagnostic access; OEM cloud APIs require partner agreements.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'CAN 2.0 / CAN-FD Frame', upfProtocolId: 'can_frame', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'BLE OBD-II Adapter GATT', upfProtocolId: 'ble_gatt_adv', osiLayer: 2, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'Linux SocketCAN / BLE-OBD2 / USB-CAN Bridge', platform: 'linux', requiresNativeInstall: true },
    ],
    capabilityCatalogue: ['vehicle_can_telemetry', 'obd2_dtc_read', 'mobility_fleet_bridge'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },

  // 8. Mobile & Enterprise Hardware
  {
    manufacturerId: 'mobile_enterprise_oems',
    name: 'Samsung, Google, Apple, Zebra & Honeywell',
    sector: 'mobile_enterprise',
    usbVendorIds: ['0x04e8', '0x18d1', '0x05ac', '0x05e0', '0x0c2e'],
    accessRoutes: ['public_sdk', 'open_protocol', 'hal_driver', 'partner_program'],
    sdkCatalogue: [
      {
        name: 'Android DevicePolicyManager / OMAPI, Knox Cloud, AMAPI, Apple ABM, Zebra EMDK, Honeywell AIDC',
        portalUrl: 'https://developer.android.com/work/dpc/build-dpc',
        licensing: 'commercial_enterprise',
        deploymentTier: 'native_hardware_component',
        notes: 'USB VID/PID detection & Android Device Owner/Profile Owner/OMAPI are native; proprietary enterprise SDKs stay external/optional.',
      },
    ],
    protocolCatalogue: [
      { protocolName: 'HTTP/REST UDCA Federation', upfProtocolId: 'http_text', osiLayer: 7, requiresProprietarySdk: false },
      { protocolName: 'ISO 7816-4 OMAPI UICC APDU', upfProtocolId: 'iso7816_apdu_nfc', osiLayer: 2, requiresProprietarySdk: false },
      { protocolName: 'USB HID Barcode / Peripheral', upfProtocolId: 'usb_hid_report', osiLayer: 2, requiresProprietarySdk: false },
    ],
    driverCatalogue: [
      { driverName: 'Android DevicePolicyManager & OMAPI / WebUSB / WebHID', platform: 'android', requiresNativeInstall: false },
    ],
    capabilityCatalogue: ['managed_android_ownership', 'uicc_secure_element_auth', 'enterprise_scanner_hid'],
    supportsSdkFreeCommunication: true,
    lastUpdatedAt: BUILTIN_UPDATED_AT,
    source: 'builtin_reference',
  },
];

function canonicalPackageSigningPayload(manifest: Omit<IntegrationPackageManifest, 'signatureBase64' | 'approvalStatus' | 'approvedByOperator' | 'approvedAt' | 'rejectionReason'>): string {
  return JSON.stringify({
    packageId: manifest.packageId,
    manufacturerId: manifest.manufacturerId,
    displayName: manifest.displayName,
    version: manifest.version,
    deploymentTier: manifest.deploymentTier,
    targetProtocolIds: [...manifest.targetProtocolIds].sort(),
    requiredPermissions: [...manifest.requiredPermissions].sort(),
    minSoscVersion: manifest.minSoscVersion,
    artifactUrl: manifest.artifactUrl,
    sha256Digest: manifest.sha256Digest,
    signerId: manifest.signerId,
  });
}

export function signIntegrationPackageManifest(
  manifest: Omit<IntegrationPackageManifest, 'signatureBase64' | 'approvalStatus' | 'approvedByOperator' | 'approvedAt' | 'rejectionReason'>,
  privateKeyPem: string
): string {
  const payload = Buffer.from(canonicalPackageSigningPayload(manifest), 'utf8');
  return crypto.sign(null, payload, privateKeyPem).toString('base64');
}

/**
 * Manufacturer & Hardware Capability Registry (MHCR) + Integration Resolver.
 *
 * Hybrid architecture:
 *  1. Lightweight, remotely-updatable reference catalogue (cached locally, no APK rebuild needed).
 *  2. Cryptographically signed, SHA-256 verified, version-checked, permission-restricted integration packages.
 *  3. Explicit native hardware component boundary (never blindly sideloaded).
 */
export class ManufacturerCapabilityRegistry {
  private readonly customRefs = new Map<string, ManufacturerReferenceEntry>();
  private readonly packages = new Map<string, IntegrationPackageManifest>();
  private readonly storage: StorageAdapter;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const savedRefs = await this.storage.list<ManufacturerReferenceEntry>(MHCR_CUSTOM_REFS_NS);
    for (const r of savedRefs) this.customRefs.set(r.manufacturerId, r);

    const savedPkgs = await this.storage.list<IntegrationPackageManifest>(MHCR_PACKAGES_NS);
    for (const p of savedPkgs) this.packages.set(p.packageId, p);
  }

  listReferences(sector?: TechnologySector): ManufacturerReferenceEntry[] {
    const merged = new Map<string, ManufacturerReferenceEntry>();
    for (const entry of GLOBAL_MANUFACTURER_REFERENCE_CATALOG) {
      merged.set(entry.manufacturerId, entry);
    }
    for (const entry of this.customRefs.values()) {
      merged.set(entry.manufacturerId, entry);
    }
    const all = Array.from(merged.values());
    return sector ? all.filter((e) => e.sector === sector) : all;
  }

  listPackages(): IntegrationPackageManifest[] {
    return Array.from(this.packages.values());
  }

  /**
   * Registers or updates a lightweight manufacturer reference dynamically at runtime
   * (e.g., synced from a remote registry without rebuilding the SoSC application/APK).
   */
  async registerReference(entry: Omit<ManufacturerReferenceEntry, 'lastUpdatedAt' | 'source'>): Promise<ManufacturerReferenceEntry> {
    if (!entry.manufacturerId?.trim() || !entry.name?.trim()) {
      throw new Error('manufacturerId and name are required.');
    }
    const record: ManufacturerReferenceEntry = {
      ...entry,
      manufacturerId: entry.manufacturerId.trim().toLowerCase(),
      name: entry.name.trim(),
      lastUpdatedAt: new Date().toISOString(),
      source: 'remote_registry_sync',
    };
    this.customRefs.set(record.manufacturerId, record);
    await this.storage.set(MHCR_CUSTOM_REFS_NS, record.manufacturerId, record);
    return record;
  }

  /**
   * Verifies and registers an optional Integration Package manifest.
   * FAIL-CLOSED security enforcement:
   *  - Requires valid semver `version` and 64-hex `sha256Digest`
   *  - Rejects non-HTTPS artifact URLs
   *  - Cryptographically verifies Ed25519 signature over canonical manifest fields
   *  - Enforces explicit operator approval before status becomes `verified_approved`
   */
  async verifyAndRegisterPackage(
    manifest: Omit<IntegrationPackageManifest, 'approvalStatus' | 'approvedAt' | 'rejectionReason'>,
    options: { approveImmediately?: boolean; operatorId?: string } = {}
  ): Promise<{ accepted: boolean; record: IntegrationPackageManifest; reason: string }> {
    const reject = async (reason: string) => {
      const rejected: IntegrationPackageManifest = {
        ...manifest,
        approvalStatus: 'rejected_untrusted',
        rejectionReason: reason,
      };
      return { accepted: false, record: rejected, reason };
    };

    if (!manifest.packageId?.trim() || !manifest.manufacturerId?.trim()) {
      return reject('packageId and manufacturerId are required.');
    }
    if (!/^\d+\.\d+\.\d+/.test(manifest.version)) {
      return reject('Integration package version must follow semantic versioning (e.g. 1.0.0).');
    }
    if (!/^[0-9a-f]{64}$/i.test(manifest.sha256Digest)) {
      return reject('Integration package must specify a valid 64-character SHA-256 hex digest.');
    }
    if (!manifest.artifactUrl.startsWith('https://')) {
      return reject('Integration package artifactUrl must use HTTPS.');
    }
    if (!manifest.signerPublicKeyPem?.includes('BEGIN PUBLIC KEY') || !manifest.signatureBase64) {
      return reject('Missing Ed25519 signerPublicKeyPem or signatureBase64.');
    }

    let sigValid = false;
    try {
      const payload = Buffer.from(canonicalPackageSigningPayload(manifest), 'utf8');
      sigValid = crypto.verify(
        null,
        payload,
        manifest.signerPublicKeyPem,
        Buffer.from(manifest.signatureBase64, 'base64')
      );
    } catch {
      sigValid = false;
    }

    if (!sigValid) {
      return reject('Ed25519 cryptographic signature verification failed; package rejected fail-closed.');
    }

    const record: IntegrationPackageManifest = {
      ...manifest,
      approvedByOperator: options.approveImmediately ? options.operatorId ?? 'operator.admin' : undefined,
      approvedAt: options.approveImmediately ? new Date().toISOString() : undefined,
      approvalStatus: options.approveImmediately ? 'verified_approved' : 'pending_approval',
    };

    this.packages.set(record.packageId, record);
    await this.storage.set(MHCR_PACKAGES_NS, record.packageId, record);
    return {
      accepted: true,
      record,
      reason:
        record.approvalStatus === 'verified_approved'
          ? `Cryptographically verified and operator-approved integration package ${record.packageId}@${record.version}.`
          : `Cryptographically verified integration package ${record.packageId}@${record.version}; awaiting explicit operator approval.`,
    };
  }

  /**
   * Integration Resolver:
   * Given a discovered hardware device (or manual manufacturer/VID/protocol query),
   * resolves the optimal communication pathway, open-protocol routes in UPF,
   * verified integration packages, native OS driver requirements, and required permissions.
   */
  resolveIntegration(
    query: {
      device?: UniversalDeviceRecord;
      usbVendorId?: string;
      manufacturerQuery?: string;
      protocolHint?: string;
      sector?: TechnologySector;
    },
    availableUpfProtocolIds: string[] = []
  ): IntegrationResolutionResult {
    const refs = this.listReferences(query.sector);
    const upfSet = new Set(availableUpfProtocolIds);

    const vidNorm = (query.usbVendorId ?? query.device?.hardwareIdentifiers.usbVendorIdHex ?? '')
      .trim()
      .toLowerCase();
    const vidWithPrefix = vidNorm ? (vidNorm.startsWith('0x') ? vidNorm : `0x${vidNorm}`) : '';
    const textHint = (
      query.manufacturerQuery ??
      `${query.device?.manufacturer ?? ''} ${query.device?.model ?? ''} ${query.device?.oemFamily ?? ''}`
    )
      .trim()
      .toLowerCase();
    const protoHint = (query.protocolHint ?? '').trim().toLowerCase();

    const matched = refs.filter((ref) => {
      if (vidWithPrefix && ref.usbVendorIds.map((v) => v.toLowerCase()).includes(vidWithPrefix)) {
        return true;
      }
      if (textHint) {
        const tokens = textHint.split(/[\s,/()-]+/).filter((t) => t.length >= 2);
        const hay = `${ref.manufacturerId} ${ref.name} ${ref.capabilityCatalogue.join(' ')}`.toLowerCase();
        if (tokens.some((tok) => hay.includes(tok))) return true;
      }
      if (protoHint) {
        if (
          ref.protocolCatalogue.some(
            (p) =>
              p.protocolName.toLowerCase().includes(protoHint) ||
              (p.upfProtocolId && p.upfProtocolId.toLowerCase().includes(protoHint))
          )
        ) {
          return true;
        }
      }
      return false;
    });

    const openProtocolRoutes: IntegrationResolutionResult['openProtocolRoutes'] = [];
    const nativeRequirements: IntegrationResolutionResult['nativeRequirements'] = [];
    const requiredPermissions = new Set<string>();

    for (const ref of matched) {
      for (const proto of ref.protocolCatalogue) {
        if (!proto.requiresProprietarySdk) {
          openProtocolRoutes.push({
            manufacturerId: ref.manufacturerId,
            protocolName: proto.protocolName,
            upfProtocolId: proto.upfProtocolId,
            osiLayer: proto.osiLayer,
            readyInUpf: Boolean(proto.upfProtocolId && upfSet.has(proto.upfProtocolId)),
          });
        }
      }
      for (const drv of ref.driverCatalogue) {
        if (drv.requiresNativeInstall) {
          nativeRequirements.push({
            manufacturerId: ref.manufacturerId,
            driverName: drv.driverName,
            platform: drv.platform,
            reason: 'Requires native OS driver or authorized hardware provisioning; cannot be silently executed from unverified downloads.',
          });
        }
      }
    }

    const matchedIds = new Set(matched.map((m) => m.manufacturerId));
    const approvedPackages = this.listPackages().filter(
      (p) => p.approvalStatus === 'verified_approved' && matchedIds.has(p.manufacturerId)
    );
    for (const pkg of approvedPackages) {
      for (const perm of pkg.requiredPermissions) requiredPermissions.add(perm);
    }
    if (query.device) {
      for (const perm of query.device.permissionsAndOwnership.missingPermissions) {
        requiredPermissions.add(perm);
      }
    }

    const hasReadyOpenProto = openProtocolRoutes.some((r) => r.readyInUpf);
    const recommendedPathway: IntegrationResolutionResult['recommendedPathway'] = hasReadyOpenProto
      ? 'open_protocol_direct'
      : approvedPackages.length > 0
        ? 'approved_integration_package'
        : nativeRequirements.length > 0
          ? 'native_provision_required'
          : 'reference_lookup_only';

    const querySummary = [
      query.device ? `device=${query.device.displayName}` : '',
      vidWithPrefix ? `VID=${vidWithPrefix}` : '',
      query.manufacturerQuery ? `query="${query.manufacturerQuery}"` : '',
      protoHint ? `protocol="${protoHint}"` : '',
    ]
      .filter(Boolean)
      .join(' · ') || 'global_ecosystem_lookup';

    const honestSummary =
      matched.length === 0
        ? `No matching manufacturer reference found for (${querySummary}). Register a new reference entry dynamically without rebuilding SoSC.`
        : recommendedPathway === 'open_protocol_direct'
          ? `Matched ${matched.length} manufacturer ecosystem(s). Direct SDK-free communication is available via ${openProtocolRoutes.filter((r) => r.readyInUpf).length} UPF-ready open protocol route(s).`
          : recommendedPathway === 'approved_integration_package'
            ? `Matched ${matched.length} manufacturer ecosystem(s) with ${approvedPackages.length} cryptographically verified integration package(s).`
            : `Matched ${matched.length} manufacturer ecosystem(s); native OS driver or vendor provisioning is required before operational communication.`;

    return {
      resolvedAt: new Date().toISOString(),
      querySummary,
      matchedManufacturers: matched,
      recommendedPathway,
      openProtocolRoutes,
      approvedPackages,
      nativeRequirements,
      requiredPermissions: Array.from(requiredPermissions),
      honestSummary,
    };
  }

  getOverviewSnapshot() {
    const refs = this.listReferences();
    const bySector: Record<string, number> = {};
    for (const r of refs) {
      bySector[r.sector] = (bySector[r.sector] ?? 0) + 1;
    }
    return {
      specification: 'SoSC Manufacturer & Hardware Capability Registry (MHCR v1.0)',
      architectureModel: 'hybrid_reference_plus_verified_packages',
      totalManufacturers: refs.length,
      sdkFreeCapableCount: refs.filter((r) => r.supportsSdkFreeCommunication).length,
      sectorCounts: bySector,
      registeredPackages: this.listPackages(),
      references: refs,
    };
  }
}
