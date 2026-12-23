export type DevicePermissionCategory =
  | 'bluetooth'
  | 'usb'
  | 'serial'
  | 'hid'
  | 'camera'
  | 'audio'
  | 'camera_audio'
  | 'location_wifi'
  | 'phone_register'
  | 'all';

export type PermissionStateValue =
  | 'granted'
  | 'prompt'
  | 'denied'
  | 'no_device_attached'
  | 'blocked_by_iframe'
  | 'requires_android_apk_or_desktop'
  | 'unsupported';

export interface PermissionEntryStatus {
  category: Exclude<DevicePermissionCategory, 'camera_audio' | 'all'>;
  label: string;
  status: PermissionStateValue;
  detail: string;
  canPrompt: boolean;
}

export interface NativeAndroidBridge {
  getNodeId?: () => string;
  getLocalAgentPort?: () => number;
  getPermissionStatusJson?: () => string;
  requestPermissionsForCategory?: (category: string) => string;
  openSystemPermissionSettings?: () => boolean;
  scanNativeBluetoothJson?: () => string;
  scanNativeUsbDevicesJson?: (filterMode: string) => string;
  scanNativeMediaDevicesJson?: () => string;
  getLiveHardwareReportJson?: () => string;
}

export interface DevicePermissionEnvironment {
  mode: 'native_android_apk' | 'mobile_browser_iframe' | 'mobile_browser' | 'desktop_iframe' | 'desktop_browser';
  hasNativeAndroidBridge: boolean;
  isEmbeddedIframe: boolean;
  isMobileBrowser: boolean;
  isSecureContext: boolean;
  canOpenNativeSettings: boolean;
  entries: PermissionEntryStatus[];
}

export function getNativeAndroidBridge(): NativeAndroidBridge | null {
  if (typeof window === 'undefined') return null;
  const bridge = (window as unknown as { SoSCNativeAndroid?: NativeAndroidBridge }).SoSCNativeAndroid;
  return bridge && typeof bridge === 'object' ? bridge : null;
}

export function isEmbeddedInIframe(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    return window.self !== window.top;
  } catch {
    return true;
  }
}

export function isMobileUserAgent(): boolean {
  if (typeof navigator === 'undefined') return false;
  return /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent || '');
}

async function queryBrowserPermission(name: string): Promise<'granted' | 'prompt' | 'denied' | null> {
  if (typeof navigator === 'undefined' || !navigator.permissions?.query) return null;
  try {
    const res = await navigator.permissions.query({ name: name as PermissionName });
    if (res.state === 'granted' || res.state === 'prompt' || res.state === 'denied') {
      return res.state;
    }
    return null;
  } catch {
    return null;
  }
}

function safeParseJson<T>(raw: string | undefined | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

const sessionAuthorizedDevices: Partial<Record<'bluetooth' | 'usb' | 'serial' | 'hid', number>> = {};

async function safeCountBrowserDevices(getter: (() => Promise<unknown[]>) | undefined): Promise<number> {
  if (typeof getter !== 'function') return 0;
  try {
    const list = await getter();
    return Array.isArray(list) ? list.length : 0;
  } catch {
    return 0;
  }
}

export async function inspectDevicePermissionEnvironment(): Promise<DevicePermissionEnvironment> {
  const bridge = getNativeAndroidBridge();
  const isIframe = isEmbeddedInIframe();
  const isMobile = isMobileUserAgent();
  const secure = typeof window !== 'undefined' ? Boolean(window.isSecureContext) : false;

  if (bridge && typeof bridge.getPermissionStatusJson === 'function') {
    const nativeSnap = safeParseJson<{
      canOpenAppSettings?: boolean;
      categories?: Record<
        string,
        {
          status?: string;
          granted?: boolean;
          attachedDeviceCount?: number;
          grantedDeviceCount?: number;
          missingPermissions?: string[];
        }
      >;
    }>(bridge.getPermissionStatusJson());

    const cats = nativeSnap?.categories ?? {};
    const mapNativeStatus = (key: string): PermissionStateValue => {
      const entry = cats[key];
      if (!entry) return 'prompt';
      if (entry.granted || entry.status === 'granted') return 'granted';
      if (entry.status === 'no_device_attached') return 'no_device_attached';
      return 'prompt';
    };

    const usbAttached = cats.usb?.attachedDeviceCount ?? 0;
    const usbGranted = cats.usb?.grantedDeviceCount ?? 0;
    const usbStatus: PermissionStateValue =
      usbAttached === 0 ? 'no_device_attached' : usbGranted >= usbAttached ? 'granted' : 'prompt';

    return {
      mode: 'native_android_apk',
      hasNativeAndroidBridge: true,
      isEmbeddedIframe: isIframe,
      isMobileBrowser: true,
      isSecureContext: secure,
      canOpenNativeSettings: Boolean(nativeSnap?.canOpenAppSettings && bridge.openSystemPermissionSettings),
      entries: [
        {
          category: 'bluetooth',
          label: 'Bluetooth & BLE',
          status: mapNativeStatus('bluetooth'),
          detail:
            mapNativeStatus('bluetooth') === 'granted'
              ? 'Native Android Bluetooth permissions granted.'
              : 'Tap Ask Permission to open Android Bluetooth Scan/Connect dialog.',
          canPrompt: true,
        },
        {
          category: 'usb',
          label: 'USB-OTG Host',
          status: usbStatus,
          detail:
            usbAttached === 0
              ? 'Plug in a USB-OTG device, then tap Ask Permission to prompt Android UsbManager.'
              : `${usbGranted}/${usbAttached} attached USB device(s) authorized by Android.`,
          canPrompt: true,
        },
        {
          category: 'serial',
          label: 'USB Serial (UART)',
          status: usbStatus,
          detail: 'Uses native Android USB-OTG CDC/FTDI/CP210x/CH340 permission prompt.',
          canPrompt: true,
        },
        {
          category: 'hid',
          label: 'USB HID Peripherals',
          status: usbStatus,
          detail: 'Uses native Android USB-OTG HID interface permission prompt.',
          canPrompt: true,
        },
        {
          category: 'camera',
          label: 'Camera',
          status: mapNativeStatus('camera'),
          detail:
            mapNativeStatus('camera') === 'granted'
              ? 'Android Camera permission granted.'
              : 'Tap Ask Permission to open Android Camera dialog.',
          canPrompt: true,
        },
        {
          category: 'audio',
          label: 'Microphone & Audio',
          status: mapNativeStatus('audio'),
          detail:
            mapNativeStatus('audio') === 'granted'
              ? 'Android Microphone permission granted.'
              : 'Tap Ask Permission to open Android Audio dialog.',
          canPrompt: true,
        },
        {
          category: 'location_wifi',
          label: 'Location & Nearby Wi-Fi',
          status: mapNativeStatus('location_wifi'),
          detail:
            mapNativeStatus('location_wifi') === 'granted'
              ? 'Location & Nearby Wi-Fi permissions granted.'
              : 'Needed on Android for Wi-Fi / LAN / Bluetooth discovery.',
          canPrompt: true,
        },
        {
          category: 'phone_register',
          label: 'Phone Identity & State',
          status: mapNativeStatus('phone_register'),
          detail:
            mapNativeStatus('phone_register') === 'granted'
              ? 'Phone telemetry & notification permissions granted.'
              : 'Tap Ask Permission to authorize phone registration telemetry.',
          canPrompt: true,
        },
      ],
    };
  }

  const nav = typeof navigator !== 'undefined' ? (navigator as any) : {};
  const hasBt = Boolean(nav.bluetooth?.requestDevice);
  const hasUsb = Boolean(nav.usb?.requestDevice);
  const hasSerial = Boolean(nav.serial?.requestPort);
  const hasHid = Boolean(nav.hid?.requestDevice);
  const hasMedia = Boolean(nav.mediaDevices?.getUserMedia || nav.mediaDevices?.enumerateDevices);
  const hasGeo = Boolean(nav.geolocation?.getCurrentPosition);

  const [camPerm, micPerm, geoPerm, btCount, usbCount, serialCount, hidCount] = await Promise.all([
    queryBrowserPermission('camera'),
    queryBrowserPermission('microphone'),
    queryBrowserPermission('geolocation'),
    safeCountBrowserDevices(nav.bluetooth?.getDevices ? () => nav.bluetooth.getDevices() : undefined),
    safeCountBrowserDevices(nav.usb?.getDevices ? () => nav.usb.getDevices() : undefined),
    safeCountBrowserDevices(nav.serial?.getPorts ? () => nav.serial.getPorts() : undefined),
    safeCountBrowserDevices(nav.hid?.getDevices ? () => nav.hid.getDevices() : undefined),
  ]);

  const authorizedBt = Math.max(btCount, sessionAuthorizedDevices.bluetooth ?? 0);
  const authorizedUsb = Math.max(usbCount, sessionAuthorizedDevices.usb ?? 0);
  const authorizedSerial = Math.max(serialCount, sessionAuthorizedDevices.serial ?? 0);
  const authorizedHid = Math.max(hidCount, sessionAuthorizedDevices.hid ?? 0);

  const mode: DevicePermissionEnvironment['mode'] = isMobile
    ? isIframe
      ? 'mobile_browser_iframe'
      : 'mobile_browser'
    : isIframe
      ? 'desktop_iframe'
      : 'desktop_browser';

  const entries: PermissionEntryStatus[] = [
    {
      category: 'bluetooth',
      label: 'Bluetooth LE',
      status: authorizedBt > 0 ? 'granted' : hasBt ? 'prompt' : isIframe ? 'blocked_by_iframe' : 'unsupported',
      detail:
        authorizedBt > 0
          ? `${authorizedBt} Bluetooth device(s) authorized in this browser. Tap Ask Permission to add another.`
          : hasBt
            ? 'Tap Ask Permission to pick a nearby Bluetooth LE device (requires Bluetooth + Android Nearby Devices enabled for Chrome).'
            : isIframe
              ? 'Blocked inside embedded preview frame — open app directly in Chrome tab or Android APK.'
              : 'Web Bluetooth requires Chrome/Edge on Android or Desktop over HTTPS.',
      canPrompt: hasBt,
    },
    {
      category: 'usb',
      label: 'WebUSB / USB-OTG',
      status: authorizedUsb > 0 ? 'granted' : hasUsb ? 'prompt' : isIframe ? 'blocked_by_iframe' : 'unsupported',
      detail:
        authorizedUsb > 0
          ? `${authorizedUsb} USB device(s) authorized in this browser. Tap Ask Permission to add another.`
          : hasUsb
            ? 'Plug in a USB-OTG device, then tap Ask Permission to authorize it in the USB chooser.'
            : isIframe
              ? 'Blocked inside embedded preview frame — open app directly in Chrome tab or Android APK.'
              : 'WebUSB requires Chrome/Edge over HTTPS or the Native Android Agent APK.',
      canPrompt: hasUsb,
    },
    {
      category: 'serial',
      label: 'Web Serial (UART)',
      status:
        authorizedSerial > 0
          ? 'granted'
          : hasSerial
            ? 'prompt'
            : isMobile
              ? 'requires_android_apk_or_desktop'
              : isIframe
                ? 'blocked_by_iframe'
                : 'unsupported',
      detail:
        authorizedSerial > 0
          ? `${authorizedSerial} Serial/UART port(s) authorized. Tap Ask Permission to add another.`
          : hasSerial
            ? 'Connect a Serial/UART or Bluetooth SPP device, then tap Ask Permission to choose a port.'
            : isMobile
              ? 'Chrome on Android does not ship Web Serial; install the SoSC Android APK for native USB-OTG Serial.'
              : 'Web Serial requires Chrome/Edge in a top-level HTTPS tab.',
      canPrompt: hasSerial,
    },
    {
      category: 'hid',
      label: 'WebHID',
      status:
        authorizedHid > 0
          ? 'granted'
          : hasHid
            ? 'prompt'
            : isMobile
              ? 'requires_android_apk_or_desktop'
              : isIframe
                ? 'blocked_by_iframe'
                : 'unsupported',
      detail:
        authorizedHid > 0
          ? `${authorizedHid} HID peripheral(s) authorized. Tap Ask Permission to add another.`
          : hasHid
            ? 'Connect a HID controller/peripheral, then tap Ask Permission to select it in the chooser.'
            : isMobile
              ? 'Chrome on Android does not ship WebHID; install the SoSC Android APK for native USB-OTG HID.'
              : 'WebHID requires Chrome/Edge in a top-level HTTPS tab.',
      canPrompt: hasHid,
    },
    {
      category: 'camera',
      label: 'Camera',
      status: hasMedia ? (camPerm ?? 'prompt') : isIframe ? 'blocked_by_iframe' : 'unsupported',
      detail:
        camPerm === 'granted'
          ? 'Browser camera permission granted.'
          : camPerm === 'denied'
            ? 'Camera permission denied in browser site settings — tap the lock icon in Chrome to re-enable.'
            : hasMedia
              ? 'Tap Ask Permission to trigger the phone/browser Camera prompt.'
              : 'Camera API unavailable in this embedded context.',
      canPrompt: hasMedia,
    },
    {
      category: 'audio',
      label: 'Microphone & Audio',
      status: hasMedia ? (micPerm ?? 'prompt') : isIframe ? 'blocked_by_iframe' : 'unsupported',
      detail:
        micPerm === 'granted'
          ? 'Browser microphone permission granted.'
          : micPerm === 'denied'
            ? 'Microphone permission denied in browser site settings — tap the lock icon in Chrome to re-enable.'
            : hasMedia
              ? 'Tap Ask Permission to trigger the phone/browser Microphone prompt.'
              : 'Microphone API unavailable in this embedded context.',
      canPrompt: hasMedia,
    },
    {
      category: 'location_wifi',
      label: 'Location (Phone/Wi-Fi)',
      status: hasGeo ? (geoPerm ?? 'prompt') : 'unsupported',
      detail:
        geoPerm === 'granted'
          ? 'Browser location permission granted.'
          : geoPerm === 'denied'
            ? 'Location denied in browser site settings.'
            : 'Tap Ask Permission to trigger the OS/browser Location prompt.',
      canPrompt: hasGeo,
    },
    {
      category: 'phone_register',
      label: 'Phone / PC Telemetry',
      status: 'granted',
      detail: 'Ready to inspect and register this device (sign in as operator to persist to registry).',
      canPrompt: true,
    },
  ];

  return {
    mode,
    hasNativeAndroidBridge: false,
    isEmbeddedIframe: isIframe,
    isMobileBrowser: isMobile,
    isSecureContext: secure,
    canOpenNativeSettings: false,
    entries,
  };
}

export async function requestPermissionPrompt(
  category: DevicePermissionCategory
): Promise<{ ok: boolean; message: string; nativePayload?: any }> {
  const bridge = getNativeAndroidBridge();
  if (bridge && typeof bridge.requestPermissionsForCategory === 'function') {
    const raw = bridge.requestPermissionsForCategory(category);
    const parsed = safeParseJson<any>(raw);
    if (category === 'usb' || category === 'serial' || category === 'hid') {
      const usb = parsed?.usb;
      const attached = usb?.attachedCount ?? 0;
      const prompted = usb?.promptedCount ?? 0;
      const already = usb?.alreadyGrantedCount ?? 0;
      if (attached === 0) {
        return {
          ok: false,
          message: 'No USB-OTG device is plugged into the phone right now. Plug in a USB/Serial/HID device and tap again to show Android’s USB permission dialog.',
          nativePayload: parsed,
        };
      }
      return {
        ok: true,
        message:
          prompted > 0
            ? `Opened Android USB permission prompt for ${prompted} device(s) (${already} already allowed).`
            : `All ${already} attached USB device(s) are already permitted by Android.`,
        nativePayload: parsed,
      };
    }
    return {
      ok: true,
      message: parsed?.prompted
        ? `Opened Android system permission dialog for ${category}. Tap Allow to grant access.`
        : `Android permissions for ${category} are already granted.`,
      nativePayload: parsed,
    };
  }

  const nav = typeof navigator !== 'undefined' ? (navigator as any) : {};

  if (category === 'camera' || category === 'audio' || category === 'camera_audio') {
    if (!nav.mediaDevices?.getUserMedia) {
      return {
        ok: false,
        message: 'Camera/Microphone permission prompt is unavailable in this browser context. Open the app directly in Chrome over HTTPS or in the Android APK.',
      };
    }
    const wantVideo = category === 'camera' || category === 'camera_audio';
    const wantAudio = category === 'audio' || category === 'camera_audio';
    try {
      const stream: MediaStream = await nav.mediaDevices.getUserMedia({
        video: wantVideo,
        audio: wantAudio,
      });
      stream.getTracks().forEach((t) => t.stop());
      return {
        ok: true,
        message: `Permission granted for ${wantVideo && wantAudio ? 'Camera & Microphone' : wantVideo ? 'Camera' : 'Microphone'}.`,
      };
    } catch (err) {
      // If both were requested and one hardware device is absent, try each individually
      if (wantVideo && wantAudio) {
        let grantedAny = false;
        const grantedParts: string[] = [];
        for (const [label, constraints] of [
          ['Camera', { video: true, audio: false }],
          ['Microphone', { video: false, audio: true }],
        ] as const) {
          try {
            const s: MediaStream = await nav.mediaDevices.getUserMedia(constraints);
            s.getTracks().forEach((t) => t.stop());
            grantedAny = true;
            grantedParts.push(label);
          } catch {
            // Continue to check the other device
          }
        }
        if (grantedAny) {
          return {
            ok: true,
            message: `Permission granted for ${grantedParts.join(' & ')}.`,
          };
        }
      }
      const msg = (err as Error)?.message || 'Permission request was blocked or denied.';
      return {
        ok: false,
        message: isEmbeddedInIframe()
          ? `Camera/Audio prompt blocked (${msg}). Open the app directly in a full Chrome tab (outside the embedded frame) or install the Android APK.`
          : `Camera/Audio permission: ${msg}`,
      };
    }
  }

  if (category === 'location_wifi') {
    if (!nav.geolocation?.getCurrentPosition) {
      return { ok: false, message: 'Geolocation API is unavailable in this browser.' };
    }
    return new Promise((resolve) => {
      let settled = false;
      const done = (result: { ok: boolean; message: string }) => {
        if (settled) return;
        settled = true;
        clearTimeout(safetyTimer);
        resolve(result);
      };
      const safetyTimer = setTimeout(() => {
        done({
          ok: false,
          message: 'Location prompt timed out (check if phone Location/GPS is turned on).',
        });
      }, 4500);

      nav.geolocation.getCurrentPosition(
        () => done({ ok: true, message: 'Location permission granted by device.' }),
        (err: GeolocationPositionError) =>
          done({
            ok: false,
            message: `Location permission: ${err.message || 'denied or unavailable'}.`,
          }),
        { timeout: 4000, maximumAge: 60000, enableHighAccuracy: false }
      );
    });
  }

  if (category === 'bluetooth') {
    if (!nav.bluetooth?.requestDevice) {
      return {
        ok: false,
        message: isEmbeddedInIframe()
          ? 'Bluetooth chooser is blocked inside an embedded preview iframe. Open the app directly in Chrome on Android or install the SoSC Android APK.'
          : 'Web Bluetooth is not supported in this browser. Use Chrome on Android/Desktop or the SoSC Android APK.',
      };
    }
    try {
      if (typeof nav.bluetooth.getAvailability === 'function') {
        const available = await nav.bluetooth.getAvailability();
        if (available === false) {
          return {
            ok: false,
            message: 'Bluetooth radio is off or unavailable on this device. Turn on Bluetooth and try again.',
          };
        }
      }
      const dev = await nav.bluetooth.requestDevice({ acceptAllDevices: true });
      sessionAuthorizedDevices.bluetooth = (sessionAuthorizedDevices.bluetooth ?? 0) + 1;
      return { ok: true, message: `Bluetooth permission granted for "${dev.name || dev.id}".` };
    } catch (err) {
      const msg = (err as Error)?.message || '';
      if (/cancel|notfound|no device/i.test(msg)) {
        return {
          ok: false,
          message:
            'No Bluetooth device selected. Make sure Bluetooth is ON and Chrome has Android "Nearby devices" permission (Settings → Apps → Chrome → Permissions), then pick a nearby BLE device from the chooser.',
        };
      }
      return { ok: false, message: `Bluetooth permission: ${msg}` };
    }
  }

  if (category === 'usb') {
    if (!nav.usb?.requestDevice) {
      return {
        ok: false,
        message: isEmbeddedInIframe()
          ? 'WebUSB chooser is blocked inside an embedded iframe. Open the app directly in Chrome or install the SoSC Android APK.'
          : 'WebUSB is unavailable in this browser. Use Chrome over HTTPS or the SoSC Android APK.',
      };
    }
    try {
      const dev = await nav.usb.requestDevice({ filters: [] });
      if (!dev) {
        return {
          ok: false,
          message: 'No USB device selected. Plug a USB-OTG peripheral into your phone first, then tap Ask Permission.',
        };
      }
      sessionAuthorizedDevices.usb = (sessionAuthorizedDevices.usb ?? 0) + 1;
      return { ok: true, message: `USB permission granted for "${dev.productName || 'USB Device'}".` };
    } catch (err) {
      const msg = (err as Error)?.message || '';
      if (/no device selected|notfound|cancel/i.test(msg)) {
        return {
          ok: false,
          message:
            'No USB device was selected. Plug a USB-OTG peripheral into your phone first, then tap Ask Permission and select it in the chooser.',
        };
      }
      return { ok: false, message: `USB permission: ${msg}` };
    }
  }

  if (category === 'serial') {
    if (!nav.serial?.requestPort) {
      return {
        ok: false,
        message: isMobileUserAgent()
          ? 'Chrome on Android does not support Web Serial. Install the SoSC Android APK (from GitHub Releases) to use Android’s native USB-OTG Serial permission manager.'
          : 'Web Serial requires Chrome or Edge in a top-level HTTPS tab.',
      };
    }
    try {
      const port = await nav.serial.requestPort();
      if (!port) {
        return {
          ok: false,
          message: 'No Serial/UART port was selected. Connect a USB-Serial or Bluetooth Serial device and try again.',
        };
      }
      const info = typeof port.getInfo === 'function' ? port.getInfo() : {};
      sessionAuthorizedDevices.serial = (sessionAuthorizedDevices.serial ?? 0) + 1;
      const vidPid =
        info?.usbVendorId && info?.usbProductId
          ? ` (USB ${Number(info.usbVendorId).toString(16)}:${Number(info.usbProductId).toString(16)})`
          : '';
      return { ok: true, message: `Serial/UART port permission granted${vidPid}.` };
    } catch (err) {
      const msg = (err as Error)?.message || '';
      if (/no port selected|notfound|cancel/i.test(msg)) {
        return {
          ok: false,
          message: 'No Serial/UART port selected. Connect a USB-Serial or Bluetooth SPP device first, then pick it in the chooser.',
        };
      }
      return { ok: false, message: `Serial permission: ${msg}` };
    }
  }

  if (category === 'hid') {
    if (!nav.hid?.requestDevice) {
      return {
        ok: false,
        message: isMobileUserAgent()
          ? 'Chrome on Android does not support WebHID. Install the SoSC Android APK (from GitHub Releases) to use Android’s native USB-OTG HID permission manager.'
          : 'WebHID requires Chrome or Edge in a top-level HTTPS tab.',
      };
    }
    try {
      const devs = await nav.hid.requestDevice({ filters: [] });
      const count = Array.isArray(devs) ? devs.length : 0;
      if (count === 0) {
        return {
          ok: false,
          message:
            'No HID device was selected or connected. Connect a USB/Bluetooth HID controller or peripheral first, then select it in the chooser.',
        };
      }
      sessionAuthorizedDevices.hid = (sessionAuthorizedDevices.hid ?? 0) + count;
      return { ok: true, message: `HID permission granted for ${count} device(s).` };
    } catch (err) {
      const msg = (err as Error)?.message || '';
      if (/no device selected|notfound|cancel/i.test(msg)) {
        return {
          ok: false,
          message: 'No HID device selected. Connect a HID peripheral first, then pick it in the chooser.',
        };
      }
      return { ok: false, message: `HID permission: ${msg}` };
    }
  }

  if (category === 'all') {
    const mediaRes = await requestPermissionPrompt('camera_audio');
    const geoRes = await requestPermissionPrompt('location_wifi');
    const ok = mediaRes.ok || geoRes.ok;
    return {
      ok,
      message: `${mediaRes.message} ${geoRes.message} (Bluetooth, USB, Serial, and HID must be tapped individually in a browser.)`.trim(),
    };
  }

  return {
    ok: true,
    message: 'Device telemetry inspection is ready. Tap Register This Phone / PC to inspect and register.',
  };
}
