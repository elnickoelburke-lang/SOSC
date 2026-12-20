/**
 * Universal Device Capability Registry (UDCR) Types.
 *
 * Strictly separates discovery from operational capability via a 5-stage verified
 * lifecycle state machine:
 *   detected -> identified -> permitted -> connected -> operational
 *
 * Sighting a device on USB, BLE, LAN, or Serial NEVER automatically implies SoSC
 * has permission, an active connection, or verified operational capability.
 */

export const DEVICE_VERIFICATION_STAGES = [
  'detected',
  'identified',
  'permitted',
  'connected',
  'operational',
] as const;

export type DeviceVerificationStage = (typeof DEVICE_VERIFICATION_STAGES)[number];

export interface DeviceStageEvidence {
  stage: DeviceVerificationStage;
  verified: boolean;
  verifiedAt?: string;
  method?: string;
  detail?: string;
}

export type DeviceInterfaceKind =
  | 'usb'
  | 'ble'
  | 'bluetooth_classic'
  | 'nfc'
  | 'hid'
  | 'serial'
  | 'lan_ip'
  | 'wifi'
  | 'mdns'
  | 'arp'
  | 'wireless_adb'
  | 'omapi_uicc'
  | 'usb_tether'
  | 'wan_https';

export type DeviceOwnershipScope =
  | 'device_owner'
  | 'profile_owner'
  | 'org_owned_work_profile'
  | 'adb_authorized'
  | 'omapi_authorized'
  | 'oem_privileged'
  | 'standard_app'
  | 'unverified';

export interface DeviceHardwareIdentifiers {
  usbVendorIdHex?: string;
  usbProductIdHex?: string;
  serialNumber?: string;
  macAddress?: string;
  usbMode?: 'adb' | 'fastboot' | 'mtp' | 'lockdown' | 'dfu' | 'recovery' | 'edl_9008' | 'mtk_preloader' | 'hid' | 'serial_uart' | 'unknown';
  bluetoothAddress?: string;
  secureElementId?: string;
  ipAddress?: string;
}

export interface DevicePermissionsAndOwnership {
  scope: DeviceOwnershipScope;
  deviceOwnerVerified: boolean;
  profileOwnerVerified: boolean;
  orgOwnedWorkProfileVerified: boolean;
  grantedPermissions: string[];
  missingPermissions: string[];
  checkedAt?: string;
  notes: string;
}

export interface DeviceCommunicationPathway {
  pathwayId: string;
  interfaceType: DeviceInterfaceKind;
  endpointUri: string;
  protocolId: string;
  active: boolean;
  latencyMs?: number;
  lastVerifiedAt?: string;
}

export type DeviceCompatibilityStatus =
  | 'fully_compatible'
  | 'partial_driver_or_permission_required'
  | 'recognition_only'
  | 'incompatible'
  | 'unknown';

export interface UniversalDeviceRecord {
  deviceId: string;
  systemId?: string;
  displayName: string;
  manufacturer: string;
  model: string;
  oemFamily: 'samsung' | 'google' | 'apple' | 'zebra' | 'honeywell' | 'qualcomm' | 'mediatek' | 'generic';
  hardwareIdentifiers: DeviceHardwareIdentifiers;
  availableInterfaces: DeviceInterfaceKind[];
  supportedProtocols: string[];
  driverRequirements: string[];
  permissionsAndOwnership: DevicePermissionsAndOwnership;
  availableCapabilities: string[];
  activeCommunicationPathways: DeviceCommunicationPathway[];
  compatibilityStatus: DeviceCompatibilityStatus;
  confidenceScore: number;
  highestVerifiedStage: DeviceVerificationStage;
  stageMatrix: Record<DeviceVerificationStage, DeviceStageEvidence>;
  discoverySource: string;
  firstSeenAt: string;
  lastSeenAt: string;
}

export type ManufacturerIntegrationLevel =
  | 'native_android_dpm_ready'
  | 'api_gateway_unconfigured'
  | 'usb_recognition_only'
  | 'sdk_not_integrated';

export interface ManufacturerAdapterDescriptor {
  vendor: 'samsung' | 'google' | 'apple' | 'zebra' | 'honeywell';
  displayName: string;
  usbVendorIds: string[];
  integrationLevel: ManufacturerIntegrationLevel;
  credentialsConfigured: boolean;
  liveVerified: boolean;
  capabilities: string[];
  honestBoundaryNote: string;
}
