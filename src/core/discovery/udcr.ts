import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { identifyOemFromHardware, inspectManufacturerAdapters, OEM_USB_PROFILE_REGISTRY } from './oem-registry.js';
import {
  DEVICE_VERIFICATION_STAGES,
  DeviceCommunicationPathway,
  DeviceCompatibilityStatus,
  DeviceInterfaceKind,
  DeviceOwnershipScope,
  DeviceStageEvidence,
  DeviceVerificationStage,
  ManufacturerAdapterDescriptor,
  UniversalDeviceRecord,
} from './types.js';

const UDCR_DEVICES_NS = 'udcr_devices';

function createInitialStageMatrix(detectedAt: string, method: string, detail: string): Record<DeviceVerificationStage, DeviceStageEvidence> {
  return {
    detected: {
      stage: 'detected',
      verified: true,
      verifiedAt: detectedAt,
      method,
      detail,
    },
    identified: { stage: 'identified', verified: false },
    permitted: { stage: 'permitted', verified: false },
    connected: { stage: 'connected', verified: false },
    operational: { stage: 'operational', verified: false },
  };
}

function computeHighestStage(matrix: Record<DeviceVerificationStage, DeviceStageEvidence>): DeviceVerificationStage {
  let highest: DeviceVerificationStage = 'detected';
  for (const stage of DEVICE_VERIFICATION_STAGES) {
    if (matrix[stage].verified) {
      highest = stage;
    } else {
      break;
    }
  }
  return highest;
}

/**
 * Universal Device Capability Registry (UDCR).
 *
 * Maintains a standardized capability & hardware record for every discovered device
 * across USB, BLE, Bluetooth, NFC, HID, Serial, LAN/mDNS/ARP, Reverse Hotspot, and Android Agent,
 * while strictly separating discovery from permission, connection, and operational capability.
 */
export class UniversalDeviceCapabilityRegistry {
  private readonly devices = new Map<string, UniversalDeviceRecord>();
  private readonly storage: StorageAdapter;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<UniversalDeviceRecord>(UDCR_DEVICES_NS);
    for (const rec of saved) {
      this.devices.set(rec.deviceId, rec);
    }
  }

  listDevices(): UniversalDeviceRecord[] {
    return Array.from(this.devices.values()).sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt));
  }

  getDevice(deviceId: string): UniversalDeviceRecord | undefined {
    return this.devices.get(deviceId);
  }

  getManufacturerAdapters(): ManufacturerAdapterDescriptor[] {
    return inspectManufacturerAdapters();
  }

  /**
   * Ingests a genuinely discovered device sighting.
   * NEVER auto-marks a newly discovered device as `permitted`, `connected`, or `operational`
   * unless explicit verified evidence is separately provided via `advanceVerificationStage`.
   */
  async ingestDiscoveredDevice(params: {
    deviceId: string;
    systemId?: string;
    displayName: string;
    discoverySource: string;
    usbVendorId?: string | number;
    usbProductId?: string | number;
    serialNumber?: string;
    macAddress?: string;
    ipAddress?: string;
    bluetoothAddress?: string;
    secureElementId?: string;
    manufacturerHint?: string;
    modelHint?: string;
    interfaces: DeviceInterfaceKind[];
    supportedProtocols?: string[];
    endpointUri?: string;
    capabilities?: string[];
    method?: string;
    detail?: string;
  }): Promise<UniversalDeviceRecord> {
    const nowIso = new Date().toISOString();
    const existing = this.devices.get(params.deviceId);
    const oem = identifyOemFromHardware({
      usbVendorId: params.usbVendorId,
      usbProductId: params.usbProductId,
      manufacturerHint: params.manufacturerHint,
      modelHint: params.modelHint,
      interfaces: params.interfaces,
    });

    const stageMatrix: Record<DeviceVerificationStage, DeviceStageEvidence> = existing
      ? { ...existing.stageMatrix }
      : createInitialStageMatrix(
          nowIso,
          params.method ?? params.discoverySource,
          params.detail ?? `Sighted via ${params.discoverySource}. Communication not yet verified.`
        );

    stageMatrix.detected = {
      stage: 'detected',
      verified: true,
      verifiedAt: existing?.stageMatrix.detected.verifiedAt ?? nowIso,
      method: params.method ?? params.discoverySource,
      detail: params.detail ?? `Sighted via ${params.discoverySource}.`,
    };

    if (oem.matched) {
      stageMatrix.identified = {
        stage: 'identified',
        verified: true,
        verifiedAt: existing?.stageMatrix.identified.verifiedAt ?? nowIso,
        method: oem.usbVendorIdHex ? 'oem_usb_vid_pid_registry' : 'discovery_metadata_fingerprint',
        detail: `Identified as ${oem.manufacturer} ${oem.model}${oem.usbVendorIdHex ? ` (VID=${oem.usbVendorIdHex}${oem.usbProductIdHex ? ` PID=${oem.usbProductIdHex}` : ''})` : ''}.`,
      };
    }

    const mergedInterfaces = Array.from(
      new Set<DeviceInterfaceKind>([...(existing?.availableInterfaces ?? []), ...params.interfaces])
    );
    const mergedProtocols = Array.from(
      new Set<string>([
        ...(existing?.supportedProtocols ?? []),
        ...oem.supportedProtocols,
        ...(params.supportedProtocols ?? []),
      ])
    );
    const mergedCapabilities = Array.from(
      new Set<string>([...(existing?.availableCapabilities ?? []), ...(params.capabilities ?? [])])
    );

    const pathways: DeviceCommunicationPathway[] = [...(existing?.activeCommunicationPathways ?? [])];
    if (params.endpointUri) {
      const primaryIface = params.interfaces[0] ?? 'lan_ip';
      const pathwayId = `path_${primaryIface}_${params.deviceId.slice(-8)}`;
      const idx = pathways.findIndex((p) => p.endpointUri === params.endpointUri);
      const entry: DeviceCommunicationPathway = {
        pathwayId,
        interfaceType: primaryIface,
        endpointUri: params.endpointUri,
        protocolId: mergedProtocols[0] ?? 'http_text',
        active: existing?.stageMatrix.connected.verified ?? false,
        lastVerifiedAt: existing?.stageMatrix.connected.verifiedAt,
      };
      if (idx >= 0) pathways[idx] = entry;
      else pathways.push(entry);
    }

    const highestVerifiedStage = computeHighestStage(stageMatrix);
    const compatibilityStatus: DeviceCompatibilityStatus =
      highestVerifiedStage === 'operational'
        ? 'fully_compatible'
        : oem.oemFamily === 'honeywell' || oem.oemFamily === 'zebra'
          ? 'recognition_only'
          : oem.matched
            ? 'partial_driver_or_permission_required'
            : 'unknown';

    const record: UniversalDeviceRecord = {
      deviceId: params.deviceId,
      systemId: params.systemId ?? existing?.systemId,
      displayName: params.displayName,
      manufacturer: oem.manufacturer,
      model: oem.model,
      oemFamily: oem.oemFamily,
      hardwareIdentifiers: {
        ...(existing?.hardwareIdentifiers ?? {}),
        ...(oem.usbVendorIdHex ? { usbVendorIdHex: oem.usbVendorIdHex } : {}),
        ...(oem.usbProductIdHex ? { usbProductIdHex: oem.usbProductIdHex } : {}),
        ...(oem.usbMode ? { usbMode: oem.usbMode } : {}),
        ...(params.serialNumber ? { serialNumber: params.serialNumber } : {}),
        ...(params.macAddress ? { macAddress: params.macAddress } : {}),
        ...(params.ipAddress ? { ipAddress: params.ipAddress } : {}),
        ...(params.bluetoothAddress ? { bluetoothAddress: params.bluetoothAddress } : {}),
        ...(params.secureElementId ? { secureElementId: params.secureElementId } : {}),
      },
      availableInterfaces: mergedInterfaces,
      supportedProtocols: mergedProtocols,
      driverRequirements: oem.driverRequirements,
      permissionsAndOwnership: existing?.permissionsAndOwnership ?? {
        scope: 'unverified',
        deviceOwnerVerified: false,
        profileOwnerVerified: false,
        orgOwnedWorkProfileVerified: false,
        grantedPermissions: [],
        missingPermissions: oem.driverRequirements,
        notes: 'Discovered only — permissions and ownership have not been verified yet.',
      },
      availableCapabilities: mergedCapabilities,
      activeCommunicationPathways: pathways,
      compatibilityStatus,
      confidenceScore: Math.max(existing?.confidenceScore ?? 0, oem.confidenceScore),
      highestVerifiedStage,
      stageMatrix,
      discoverySource: params.discoverySource,
      firstSeenAt: existing?.firstSeenAt ?? nowIso,
      lastSeenAt: nowIso,
    };

    this.devices.set(record.deviceId, record);
    await this.storage.set(UDCR_DEVICES_NS, record.deviceId, record);
    return record;
  }

  /**
   * Advances (or resets) a specific verification stage with strict sequential enforcement.
   * Prevents claiming `connected` without `permitted`, or `operational` without `connected`.
   */
  async advanceVerificationStage(params: {
    deviceId: string;
    stage: DeviceVerificationStage;
    method: string;
    detail: string;
    ownershipScope?: DeviceOwnershipScope;
    grantedPermissions?: string[];
    missingPermissions?: string[];
    endpointUri?: string;
    latencyMs?: number;
    capabilities?: string[];
  }): Promise<UniversalDeviceRecord> {
    const existing = this.devices.get(params.deviceId);
    if (!existing) {
      throw new Error(`Device "${params.deviceId}" is not registered in UDCR.`);
    }

    const stageIdx = DEVICE_VERIFICATION_STAGES.indexOf(params.stage);
    for (let i = 0; i < stageIdx; i++) {
      const prereq = DEVICE_VERIFICATION_STAGES[i]!;
      if (!existing.stageMatrix[prereq].verified) {
        throw new Error(
          `Cannot mark device "${params.deviceId}" as "${params.stage}" before prerequisite stage "${prereq}" is verified.`
        );
      }
    }

    const nowIso = new Date().toISOString();
    const updated: UniversalDeviceRecord = {
      ...existing,
      stageMatrix: {
        ...existing.stageMatrix,
        [params.stage]: {
          stage: params.stage,
          verified: true,
          verifiedAt: nowIso,
          method: params.method,
          detail: params.detail,
        },
      },
      lastSeenAt: nowIso,
    };

    if (params.stage === 'permitted') {
      updated.permissionsAndOwnership = {
        ...existing.permissionsAndOwnership,
        scope: params.ownershipScope ?? existing.permissionsAndOwnership.scope,
        grantedPermissions: params.grantedPermissions ?? existing.permissionsAndOwnership.grantedPermissions,
        missingPermissions: params.missingPermissions ?? [],
        checkedAt: nowIso,
        notes: params.detail,
      };
    }

    if (params.stage === 'connected' || params.stage === 'operational') {
      updated.activeCommunicationPathways = existing.activeCommunicationPathways.map((p) =>
        !params.endpointUri || p.endpointUri === params.endpointUri
          ? { ...p, active: true, latencyMs: params.latencyMs ?? p.latencyMs, lastVerifiedAt: nowIso }
          : p
      );
    }

    if (params.capabilities && params.capabilities.length > 0) {
      updated.availableCapabilities = Array.from(
        new Set([...existing.availableCapabilities, ...params.capabilities])
      );
    }

    updated.highestVerifiedStage = computeHighestStage(updated.stageMatrix);
    if (updated.highestVerifiedStage === 'operational') {
      updated.compatibilityStatus = 'fully_compatible';
      updated.confidenceScore = Math.max(updated.confidenceScore, 0.98);
    }

    this.devices.set(updated.deviceId, updated);
    await this.storage.set(UDCR_DEVICES_NS, updated.deviceId, updated);
    return updated;
  }

  /**
   * Ingests a native Android DevicePolicyManager ownership & permission report.
   * Explicitly records both Device Owner AND Profile Owner status separately, and never
   * assumes Device Owner automatically grants every protected Android runtime permission.
   */
  async ingestAndroidAdminReport(params: {
    deviceId: string;
    displayName: string;
    manufacturer: string;
    model: string;
    deviceOwnerVerified: boolean;
    profileOwnerVerified: boolean;
    orgOwnedWorkProfileVerified: boolean;
    grantedPermissions: string[];
    missingPermissions: string[];
    endpointUri?: string;
    omapiSupported?: boolean;
  }): Promise<UniversalDeviceRecord> {
    const interfaces: DeviceInterfaceKind[] = ['lan_ip', 'wifi'];
    if (params.omapiSupported) interfaces.push('omapi_uicc');

    const base = await this.ingestDiscoveredDevice({
      deviceId: params.deviceId,
      displayName: params.displayName,
      discoverySource: 'android_native_dpm_report',
      manufacturerHint: params.manufacturer,
      modelHint: params.model,
      interfaces,
      endpointUri: params.endpointUri,
      method: 'android_device_policy_manager_report',
      detail: `Android agent reported DO=${params.deviceOwnerVerified}, PO=${params.profileOwnerVerified}, OrgOwnedWP=${params.orgOwnedWorkProfileVerified}.`,
    });

    const scope: DeviceOwnershipScope = params.deviceOwnerVerified
      ? 'device_owner'
      : params.orgOwnedWorkProfileVerified
        ? 'org_owned_work_profile'
        : params.profileOwnerVerified
          ? 'profile_owner'
          : 'standard_app';

    const nowIso = new Date().toISOString();
    const updated: UniversalDeviceRecord = {
      ...base,
      permissionsAndOwnership: {
        scope,
        deviceOwnerVerified: params.deviceOwnerVerified,
        profileOwnerVerified: params.profileOwnerVerified,
        orgOwnedWorkProfileVerified: params.orgOwnedWorkProfileVerified,
        grantedPermissions: params.grantedPermissions,
        missingPermissions: params.missingPermissions,
        checkedAt: nowIso,
        notes:
          params.missingPermissions.length > 0
            ? `Verified ${scope} via Android DevicePolicyManager (${params.missingPermissions.length} protected permission(s) still require explicit grant).`
            : `Verified ${scope} via Android DevicePolicyManager with all reported permissions granted.`,
      },
      lastSeenAt: nowIso,
    };

    if (params.grantedPermissions.length > 0 || params.deviceOwnerVerified || params.profileOwnerVerified) {
      updated.stageMatrix = {
        ...updated.stageMatrix,
        permitted: {
          stage: 'permitted',
          verified: true,
          verifiedAt: nowIso,
          method: 'android_device_policy_manager',
          detail: updated.permissionsAndOwnership.notes,
        },
      };
      updated.highestVerifiedStage = computeHighestStage(updated.stageMatrix);
    }

    this.devices.set(updated.deviceId, updated);
    await this.storage.set(UDCR_DEVICES_NS, updated.deviceId, updated);
    return updated;
  }

  /**
   * Marks a previously discovered/connected device as disconnected, honestly reverting
   * `connected` and `operational` stages to unverified and marking pathways inactive so
   * CAB intelligence never displays stale connected hardware state.
   */
  async markDeviceDisconnected(deviceId: string, reason = 'Device disconnected'): Promise<UniversalDeviceRecord | null> {
    const existing = this.devices.get(deviceId.trim());
    if (!existing) return null;
    const nowIso = new Date().toISOString();
    const updatedMatrix: Record<DeviceVerificationStage, DeviceStageEvidence> = {
      ...existing.stageMatrix,
      connected: {
        stage: 'connected',
        verified: false,
        verifiedAt: nowIso,
        method: 'device_disconnect_event',
        detail: reason,
      },
      operational: {
        stage: 'operational',
        verified: false,
        verifiedAt: nowIso,
        method: 'device_disconnect_event',
        detail: reason,
      },
    };
    const updated: UniversalDeviceRecord = {
      ...existing,
      activeCommunicationPathways: existing.activeCommunicationPathways.map((p) => ({
        ...p,
        active: false,
      })),
      stageMatrix: updatedMatrix,
      highestVerifiedStage: computeHighestStage(updatedMatrix),
      lastSeenAt: nowIso,
    };
    this.devices.set(updated.deviceId, updated);
    await this.storage.set(UDCR_DEVICES_NS, updated.deviceId, updated);
    return updated;
  }

  getOverviewSnapshot() {
    const devices = this.listDevices();
    const stageCounts: Record<DeviceVerificationStage, number> = {
      detected: 0,
      identified: 0,
      permitted: 0,
      connected: 0,
      operational: 0,
    };
    for (const d of devices) {
      stageCounts[d.highestVerifiedStage] += 1;
    }

    return {
      specification: 'SoSC Universal Device Capability Registry (UDCR v1.0)',
      totalDevices: devices.length,
      stageCounts,
      oemProfileCount: Object.keys(OEM_USB_PROFILE_REGISTRY).length,
      manufacturerAdapters: this.getManufacturerAdapters(),
      devices,
      lifecyclePolicy:
        'Strict 5-stage verification enforced: detected -> identified -> permitted -> connected -> operational. Discovery never implies communication.',
    };
  }
}
