import {
  DeviceHardwareIdentifiers,
  DeviceInterfaceKind,
  ManufacturerAdapterDescriptor,
  UniversalDeviceRecord,
} from './types.js';

export interface OemUsbProfile {
  vendorIdHex: string;
  manufacturer: string;
  oemFamily: UniversalDeviceRecord['oemFamily'];
  productMap: Record<
    string,
    {
      model: string;
      usbMode: DeviceHardwareIdentifiers['usbMode'];
      protocols: string[];
      drivers: string[];
    }
  >;
  defaultProtocols: string[];
  defaultDrivers: string[];
}

export const OEM_USB_PROFILE_REGISTRY: Record<string, OemUsbProfile> = {
  '04e8': {
    vendorIdHex: '04e8',
    manufacturer: 'Samsung Electronics',
    oemFamily: 'samsung',
    productMap: {
      '6860': {
        model: 'Samsung Galaxy (MTP / ADB Composite)',
        usbMode: 'adb',
        protocols: ['http_text', 'json_utf8', 'ble_gatt_adv'],
        drivers: ['ADB USB interface (libusb/WebUSB)', 'Android Device Owner / Knox Cloud policy (optional)'],
      },
      '685d': {
        model: 'Samsung Download / Odin Mode',
        usbMode: 'fastboot',
        protocols: ['usb_hid_report'],
        drivers: ['Samsung Download USB Bulk driver'],
      },
    },
    defaultProtocols: ['http_text', 'json_utf8'],
    defaultDrivers: ['Standard USB ADB/MTP interface'],
  },
  '18d1': {
    vendorIdHex: '18d1',
    manufacturer: 'Google LLC',
    oemFamily: 'google',
    productMap: {
      '4ee7': {
        model: 'Google Pixel / Android ADB Interface',
        usbMode: 'adb',
        protocols: ['http_text', 'json_utf8', 'iso7816_apdu_nfc'],
        drivers: ['ADB USB interface', 'Android DevicePolicyManager / OMAPI'],
      },
      '4ee0': {
        model: 'Google Android Fastboot Bootloader',
        usbMode: 'fastboot',
        protocols: ['usb_hid_report'],
        drivers: ['Android Fastboot USB interface'],
      },
    },
    defaultProtocols: ['http_text', 'json_utf8'],
    defaultDrivers: ['Google Android USB / ADB interface'],
  },
  '05ac': {
    vendorIdHex: '05ac',
    manufacturer: 'Apple Inc.',
    oemFamily: 'apple',
    productMap: {
      '12a8': {
        model: 'Apple iPhone / iPad (USB Mux / Lockdown)',
        usbMode: 'lockdown',
        protocols: ['http_text', 'xml_text', 'asn1_der_tlv'],
        drivers: ['usbmuxd / Apple Lockdown pairing certificate'],
      },
      '1227': {
        model: 'Apple Mobile Device (DFU Mode)',
        usbMode: 'dfu',
        protocols: ['usb_hid_report'],
        drivers: ['Apple DFU USB interface'],
      },
      '1281': {
        model: 'Apple Mobile Device (Recovery Mode)',
        usbMode: 'recovery',
        protocols: ['usb_hid_report'],
        drivers: ['Apple Recovery USB interface'],
      },
    },
    defaultProtocols: ['xml_text', 'asn1_der_tlv'],
    defaultDrivers: ['usbmuxd / Apple Mobile Device support'],
  },
  '05e0': {
    vendorIdHex: '05e0',
    manufacturer: 'Zebra Technologies',
    oemFamily: 'zebra',
    productMap: {
      '1200': {
        model: 'Zebra Symbol HID Barcode Scanner',
        usbMode: 'hid',
        protocols: ['usb_hid_report'],
        drivers: ['USB HID class driver (EMDK/DataWedge required for managed Zebra Android devices)'],
      },
      '1701': {
        model: 'Zebra Rugged Android Terminal (ADB/SNAPI)',
        usbMode: 'adb',
        protocols: ['http_text', 'json_utf8', 'usb_hid_report'],
        drivers: ['ADB USB interface', 'Zebra EMDK / DataWedge SDK (not yet integrated)'],
      },
    },
    defaultProtocols: ['usb_hid_report', 'http_text'],
    defaultDrivers: ['USB HID / Zebra EMDK or DataWedge adapter'],
  },
  '0c2e': {
    vendorIdHex: '0c2e',
    manufacturer: 'Honeywell Safety & Productivity Solutions',
    oemFamily: 'honeywell',
    productMap: {
      '0b61': {
        model: 'Honeywell Voyager / Xenon Scanner',
        usbMode: 'hid',
        protocols: ['usb_hid_report', 'serial_modbus_rtu'],
        drivers: ['USB HID / Serial COM driver (Honeywell AIDC SDK not yet integrated)'],
      },
    },
    defaultProtocols: ['usb_hid_report'],
    defaultDrivers: ['USB HID / Honeywell AIDC SDK (unintegrated)'],
  },
  '05c6': {
    vendorIdHex: '05c6',
    manufacturer: 'Qualcomm Technologies',
    oemFamily: 'qualcomm',
    productMap: {
      '9008': {
        model: 'Qualcomm HS-USB QDLoader 9008 (EDL)',
        usbMode: 'edl_9008',
        protocols: ['serial_modbus_rtu'],
        drivers: ['Qualcomm EDL Serial / Sahara-Firehose host driver'],
      },
    },
    defaultProtocols: ['serial_modbus_rtu'],
    defaultDrivers: ['Qualcomm USB Serial / Diagnostics driver'],
  },
  '0e8d': {
    vendorIdHex: '0e8d',
    manufacturer: 'MediaTek Inc.',
    oemFamily: 'mediatek',
    productMap: {
      '0003': {
        model: 'MediaTek BootROM / Preloader',
        usbMode: 'mtk_preloader',
        protocols: ['serial_modbus_rtu'],
        drivers: ['MediaTek CDC ACM / Preloader USB Serial driver'],
      },
      '2000': {
        model: 'MediaTek Preloader VCOM',
        usbMode: 'mtk_preloader',
        protocols: ['serial_modbus_rtu'],
        drivers: ['MediaTek VCOM Serial driver'],
      },
    },
    defaultProtocols: ['serial_modbus_rtu'],
    defaultDrivers: ['MediaTek CDC/VCOM USB driver'],
  },
  '0403': {
    vendorIdHex: '0403',
    manufacturer: 'FTDI (Future Technology Devices)',
    oemFamily: 'generic',
    productMap: {
      '6001': {
        model: 'FT232R USB-UART Bridge',
        usbMode: 'serial_uart',
        protocols: ['serial_modbus_rtu', 'json_utf8'],
        drivers: ['Standard USB-Serial UART / WebSerial'],
      },
    },
    defaultProtocols: ['serial_modbus_rtu'],
    defaultDrivers: ['USB-Serial UART driver'],
  },
  '10c4': {
    vendorIdHex: '10c4',
    manufacturer: 'Silicon Labs',
    oemFamily: 'generic',
    productMap: {
      'ea60': {
        model: 'CP210x USB-to-UART Bridge',
        usbMode: 'serial_uart',
        protocols: ['serial_modbus_rtu', 'json_utf8'],
        drivers: ['CP210x USB-Serial / WebSerial'],
      },
    },
    defaultProtocols: ['serial_modbus_rtu'],
    defaultDrivers: ['CP210x Serial driver'],
  },
};

export function normalizeHexId(raw?: string | number): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw.toString(16).toLowerCase().padStart(4, '0');
  }
  const clean = String(raw).trim().toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{1,8}$/.test(clean)) return undefined;
  return clean.padStart(4, '0');
}

export function identifyOemFromHardware(hints: {
  usbVendorId?: string | number;
  usbProductId?: string | number;
  manufacturerHint?: string;
  modelHint?: string;
  interfaces?: DeviceInterfaceKind[];
}): {
  matched: boolean;
  manufacturer: string;
  model: string;
  oemFamily: UniversalDeviceRecord['oemFamily'];
  usbVendorIdHex?: string;
  usbProductIdHex?: string;
  usbMode?: DeviceHardwareIdentifiers['usbMode'];
  supportedProtocols: string[];
  driverRequirements: string[];
  confidenceScore: number;
} {
  const vid = normalizeHexId(hints.usbVendorId);
  const pid = normalizeHexId(hints.usbProductId);

  if (vid && OEM_USB_PROFILE_REGISTRY[vid]) {
    const profile = OEM_USB_PROFILE_REGISTRY[vid]!;
    const product = pid ? profile.productMap[pid] : undefined;
    if (product) {
      return {
        matched: true,
        manufacturer: profile.manufacturer,
        model: hints.modelHint?.trim() || product.model,
        oemFamily: profile.oemFamily,
        usbVendorIdHex: `0x${vid}`,
        usbProductIdHex: `0x${pid}`,
        usbMode: product.usbMode,
        supportedProtocols: product.protocols,
        driverRequirements: product.drivers,
        confidenceScore: 0.94,
      };
    }
    return {
      matched: true,
      manufacturer: profile.manufacturer,
      model: hints.modelHint?.trim() || `${profile.manufacturer} USB Device (PID 0x${pid ?? '????'})`,
      oemFamily: profile.oemFamily,
      usbVendorIdHex: `0x${vid}`,
      usbProductIdHex: pid ? `0x${pid}` : undefined,
      usbMode: 'unknown',
      supportedProtocols: profile.defaultProtocols,
      driverRequirements: profile.defaultDrivers,
      confidenceScore: 0.78,
    };
  }

  const mHint = (hints.manufacturerHint ?? '').toLowerCase();
  const family: UniversalDeviceRecord['oemFamily'] = mHint.includes('samsung')
    ? 'samsung'
    : mHint.includes('google') || mHint.includes('pixel')
      ? 'google'
      : mHint.includes('apple') || mHint.includes('iphone') || mHint.includes('ipad')
        ? 'apple'
        : mHint.includes('zebra')
          ? 'zebra'
          : mHint.includes('honeywell')
            ? 'honeywell'
            : mHint.includes('qualcomm')
              ? 'qualcomm'
              : mHint.includes('mediatek')
                ? 'mediatek'
                : 'generic';

  const ifaces = new Set(hints.interfaces ?? []);
  const protocols = new Set<string>();
  const drivers: string[] = [];

  if (ifaces.has('ble') || ifaces.has('bluetooth_classic')) protocols.add('ble_gatt_adv');
  if (ifaces.has('nfc') || ifaces.has('omapi_uicc')) protocols.add('iso7816_apdu_nfc');
  if (ifaces.has('hid')) protocols.add('usb_hid_report');
  if (ifaces.has('serial')) protocols.add('serial_modbus_rtu');
  if (ifaces.has('lan_ip') || ifaces.has('wifi') || ifaces.has('wan_https') || ifaces.has('usb_tether')) {
    protocols.add('http_text');
    protocols.add('json_utf8');
  }
  if (ifaces.has('mdns')) protocols.add('dns_rfc1035');
  if (ifaces.has('usb')) drivers.push('OS USB / WebUSB authorization required');
  if (ifaces.has('serial')) drivers.push('USB-Serial / WebSerial port permission required');
  if (ifaces.has('omapi_uicc')) drivers.push('Android 11+ OMAPI UICC + ARA-M access rule required');

  const identified = Boolean(hints.manufacturerHint?.trim() || hints.modelHint?.trim());
  return {
    matched: identified,
    manufacturer: hints.manufacturerHint?.trim() || 'Unknown Manufacturer',
    model: hints.modelHint?.trim() || 'Unidentified Hardware Endpoint',
    oemFamily: family,
    usbVendorIdHex: vid ? `0x${vid}` : undefined,
    usbProductIdHex: pid ? `0x${pid}` : undefined,
    usbMode: ifaces.has('hid') ? 'hid' : ifaces.has('serial') ? 'serial_uart' : 'unknown',
    supportedProtocols: Array.from(protocols),
    driverRequirements: drivers.length > 0 ? drivers : ['Standard OS transport access'],
    confidenceScore: identified ? 0.65 : 0.35,
  };
}

/**
 * Honest Manufacturer & Enterprise SDK Adapter Registry.
 * Never claims live verification or configured credentials unless actual environment
 * configuration exists and has been externally verified.
 */
export function inspectManufacturerAdapters(): ManufacturerAdapterDescriptor[] {
  const knoxConfigured = Boolean(process.env.SOSC_KNOX_CLIENT_ID && process.env.SOSC_KNOX_PRIVATE_KEY);
  const amapiConfigured = Boolean(process.env.SOSC_GOOGLE_AMAPI_PROJECT_ID && process.env.SOSC_GOOGLE_AMAPI_KEY_FILE);
  const appleConfigured = Boolean(process.env.SOSC_APPLE_ABM_ORG_ID && process.env.SOSC_APPLE_MDM_CERT);

  return [
    {
      vendor: 'google',
      displayName: 'Google Android Enterprise & DevicePolicyManager',
      usbVendorIds: ['0x18d1'],
      integrationLevel: amapiConfigured ? 'native_android_dpm_ready' : 'native_android_dpm_ready',
      credentialsConfigured: amapiConfigured,
      liveVerified: false,
      capabilities: [
        'Native Kotlin DevicePolicyManager Device Owner & Profile Owner verification',
        'Android ADB / Fastboot USB VID/PID recognition',
        'Android Management API (AMAPI) & Zero-Touch adapter slot',
      ],
      honestBoundaryNote: amapiConfigured
        ? 'AMAPI credentials detected in server environment; live external API call not yet verified.'
        : 'Native Android Device Owner / Profile Owner inspection is implemented in android-agent; cloud AMAPI credentials are not configured.',
    },
    {
      vendor: 'samsung',
      displayName: 'Samsung Knox Cloud & Galaxy USB Recognition',
      usbVendorIds: ['0x04e8'],
      integrationLevel: 'api_gateway_unconfigured',
      credentialsConfigured: knoxConfigured,
      liveVerified: false,
      capabilities: [
        'Samsung USB VID/PID (MTP/ADB/Download) identification',
        'Knox Cloud gateway slot (KME / Knox Guard / E-FOTA — distinct from on-device Knox SDK)',
      ],
      honestBoundaryNote: knoxConfigured
        ? 'Knox Cloud environment variables present; live Knox Cloud token exchange not yet verified. On-device Knox SDK is NOT integrated.'
        : 'USB recognition active. Knox Cloud credentials not configured and on-device Knox SDK is NOT integrated.',
    },
    {
      vendor: 'apple',
      displayName: 'Apple USB Mux / Lockdown & ABM/ASM Enterprise',
      usbVendorIds: ['0x05ac'],
      integrationLevel: 'api_gateway_unconfigured',
      credentialsConfigured: appleConfigured,
      liveVerified: false,
      capabilities: [
        'Apple USB VID/PID recognition (Lockdown 0x12a8, DFU 0x1227, Recovery 0x1281)',
        'ABM / ASM / Declarative Management adapter slot',
      ],
      honestBoundaryNote: appleConfigured
        ? 'Apple Business Manager config present; live ABM/APNs response not yet verified.'
        : 'USB VID/PID & mode recognition active. Live usbmuxd pairing and ABM/ASM credentials are not configured.',
    },
    {
      vendor: 'zebra',
      displayName: 'Zebra Technologies (USB / EMDK / DataWedge)',
      usbVendorIds: ['0x05e0'],
      integrationLevel: 'usb_recognition_only',
      credentialsConfigured: false,
      liveVerified: false,
      capabilities: [
        'Zebra USB VID 0x05E0 scanner & rugged terminal recognition',
        'Reserved EMDK & DataWedge intent bridge adapter slot',
      ],
      honestBoundaryNote:
        'USB hardware identification is implemented; native Zebra EMDK and DataWedge SDK libraries are not yet integrated.',
    },
    {
      vendor: 'honeywell',
      displayName: 'Honeywell AIDC & Rugged Scanners',
      usbVendorIds: ['0x0c2e'],
      integrationLevel: 'sdk_not_integrated',
      credentialsConfigured: false,
      liveVerified: false,
      capabilities: ['Honeywell USB VID 0x0C2E identification', 'Reserved Honeywell AIDC SDK adapter slot'],
      honestBoundaryNote:
        'USB VID identification only; Honeywell AIDC SDK is not integrated and has not been verified on physical hardware.',
    },
  ];
}
