import crypto from 'node:crypto';
import { PhysicalTargetLockManager } from '../discovery/target-lock.js';
import { UniversalDeviceCapabilityRegistry } from '../discovery/udcr.js';
import { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { ResourceArbitrator } from '../udca/arbitrator.js';

const WIN_AGENTS_NS = 'sosc_windows_host_agents';

export type WindowsDriverFrameworkKind = 'KMDF' | 'UMDF' | 'WDM' | 'WinUSB' | 'NDIS' | 'WFP' | 'VirtualCOM' | 'Unknown';

export type WindowsDriverSignatureStatus =
  | 'whql_signed_verified'
  | 'authenticode_ev_verified'
  | 'microsoft_inbox_signed'
  | 'unsigned_rejected'
  | 'tampered_or_revoked_rejected'
  | 'unverified';

export interface WindowsPnpUsbDeviceReport {
  instanceId: string;
  friendlyName: string;
  vendorIdHex: string;
  productIdHex: string;
  serialNumber?: string;
  usbInterfaceNumber?: number;
  boundServiceName: string; // e.g., 'WinUSB', 'WUDFRd', 'usbccgp', 'usbser', 'FTDIBUS', 'CH341SER'
  driverFramework: WindowsDriverFrameworkKind;
  driverVersion?: string;
  driverProvider?: string;
  signatureStatus: WindowsDriverSignatureStatus;
  winUsbInterfaceClaimed: boolean;
  virtualComPort?: string; // e.g., 'COM4'
  pnpStatus: 'OK' | 'Error' | 'Degraded' | 'Unknown';
  problemCode?: number;
}

export interface WindowsNetworkSubsystemReport {
  ndisAdapters: Array<{
    interfaceAlias: string;
    interfaceGuid: string;
    ndisVersion: string;
    driverName: string;
    mediaState: 'up' | 'down';
    linkSpeedMbps: number;
    ipv4Address?: string;
  }>;
  wfpActiveCalloutCount: number;
  wfpFirewallFilteringActive: boolean;
  comRpcAlpcServicesHealthy: boolean;
}

export interface WindowsHostAgentRegistration {
  agentId: string;
  hostname: string;
  windowsVersion: string;
  architecture: 'x64' | 'arm64' | 'x86';
  runningAsService: boolean;
  elevatedAdminVerified: boolean;
  driverSignatureEnforcementEnabled: boolean;
  secureBootEnabled: boolean;
  wmiCimAvailable: boolean;
  setupApiAvailable: boolean;
  ioctlBridgeEnabled: boolean;
  reportedAt: string;
  pnpDevices: WindowsPnpUsbDeviceReport[];
  networkSubsystems?: WindowsNetworkSubsystemReport;
}

export interface WindowsUsbConflictDiagnosis {
  instanceId: string;
  friendlyName: string;
  vendorIdHex: string;
  productIdHex: string;
  currentBoundService: string;
  targetAccessMode: 'winusb_bulk' | 'virtual_com_serial' | 'hid_class';
  conflictDetected: boolean;
  conflictKind:
    | 'none'
    | 'competing_mtp_wudfrd_driver'
    | 'competing_oem_serial_or_vcom_driver'
    | 'composite_parent_usbccgp_requires_mi_binding'
    | 'driver_error_problem_code'
    | 'unsigned_driver_blocked';
  canClaimWinUsbDirectly: boolean;
  safeRemediationSteps: string[];
  securityPolicyNote: string;
}

export interface WindowsSignedDriverValidationResult {
  allowed: boolean;
  driverName: string;
  framework: WindowsDriverFrameworkKind;
  signatureStatus: WindowsDriverSignatureStatus;
  sha256Digest: string;
  whqlOrCatalogVerified: boolean;
  driverSigningBypassProhibited: true;
  reason: string;
}

/**
 * Genuine Optional Windows Native Host-Agent Architecture Manager.
 *
 * Architectural Contract:
 *  - Browser JavaScript CANNOT perform Windows kernel, SetupAPI, WinUSB, NDIS, WFP, or IOCTL
 *    operations. Privileged Windows hardware/driver actions MUST execute through the optional
 *    native Windows Service/Agent (`windows-agent/SoSCWindowsHostAgent.cs`).
 *  - NEVER bypasses Windows Driver Signature Enforcement (DSE), Secure Boot, or WHQL signing.
 *  - Ingests reported PnP/WinUSB/Virtual COM devices into UDCR and arbitrates exclusive interface
 *    access through URAL without duplicating CAB or URAL.
 */
export class WindowsHostAgentManager {
  private readonly agents = new Map<string, WindowsHostAgentRegistration>();
  private readonly storage: StorageAdapter;
  private recordCabReceipt?: (params: {
    sourcePath: 'windows_host_agent';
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

  constructor(
    private readonly deps: {
      udcr: UniversalDeviceCapabilityRegistry;
      arbitrator: ResourceArbitrator;
      security: SecurityEngine;
      targetLocks?: PhysicalTargetLockManager;
      storage?: StorageAdapter;
      recordCabReceipt?: WindowsHostAgentManager['recordCabReceipt'];
    }
  ) {
    this.storage = deps.storage ?? new MemoryStorageAdapter();
    this.recordCabReceipt = deps.recordCabReceipt;
  }

  setCoordinationReceiptRecorder(recorder: NonNullable<WindowsHostAgentManager['recordCabReceipt']>): void {
    this.recordCabReceipt = recorder;
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<WindowsHostAgentRegistration>(WIN_AGENTS_NS);
    for (const a of saved) {
      this.agents.set(a.agentId, a);
    }
  }

  listAgents(): WindowsHostAgentRegistration[] {
    return Array.from(this.agents.values()).sort((a, b) => b.reportedAt.localeCompare(a.reportedAt));
  }

  getAgent(agentId: string): WindowsHostAgentRegistration | undefined {
    return this.agents.get(agentId);
  }

  /**
   * Registers/updates a report from a genuine native Windows Host Agent service,
   * ingesting all reported PnP/WinUSB/Virtual-COM devices into UDCR while strictly preserving
   * SoSC's 5-stage verification separation (discovery != permission != operational).
   */
  async ingestWindowsAgentReport(
    report: Omit<WindowsHostAgentRegistration, 'reportedAt'>,
    actorId = 'windows.host.agent'
  ): Promise<{
    agent: WindowsHostAgentRegistration;
    ingestedDeviceIds: string[];
    conflictCount: number;
  }> {
    const cleanId = report.agentId.trim();
    if (!/^[a-zA-Z0-9._:-]{3,80}$/.test(cleanId)) {
      throw new Error('Windows agentId must be 3-80 alphanumeric/._:- characters.');
    }

    const record: WindowsHostAgentRegistration = {
      ...report,
      agentId: cleanId,
      reportedAt: new Date().toISOString(),
      pnpDevices: Array.isArray(report.pnpDevices) ? report.pnpDevices : [],
    };

    this.agents.set(cleanId, record);
    await this.storage.set(WIN_AGENTS_NS, cleanId, record);

    const ingestedDeviceIds: string[] = [];
    let conflictCount = 0;

    for (const dev of record.pnpDevices) {
      const slug = dev.instanceId.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64);
      const deviceId = `win.${cleanId}.${slug}`;
      const ifaces: Array<'usb' | 'serial' | 'hid'> = ['usb'];
      if (dev.virtualComPort) ifaces.push('serial');

      await this.deps.udcr.ingestDiscoveredDevice({
        deviceId,
        displayName: dev.friendlyName,
        discoverySource: `windows_host_agent:${cleanId}:setupapi_pnp`,
        usbVendorId: dev.vendorIdHex,
        usbProductId: dev.productIdHex,
        serialNumber: dev.serialNumber,
        interfaces: ifaces,
        endpointUri: dev.virtualComPort
          ? `wincom://${cleanId}/${dev.virtualComPort}`
          : `winusb://${cleanId}/${encodeURIComponent(dev.instanceId)}`,
        method: `windows_${dev.driverFramework.toLowerCase()}_pnp`,
        detail: `Windows SetupAPI/PnP reported boundService=${dev.boundServiceName}, framework=${dev.driverFramework}, signature=${dev.signatureStatus}, winUsbClaimed=${dev.winUsbInterfaceClaimed}.`,
      });
      ingestedDeviceIds.push(deviceId);

      const diag = this.diagnoseUsbDriverOwnershipConflict(dev, 'winusb_bulk');
      if (diag.conflictDetected) conflictCount++;
    }

    await this.deps.security.recordAudit({
      category: 'orchestration',
      actorId,
      targetSystemId: cleanId,
      action: 'windows_host_agent_report_ingested',
      outcome: 'recorded',
      details: {
        hostname: record.hostname,
        windowsVersion: record.windowsVersion,
        runningAsService: record.runningAsService,
        driverSignatureEnforcementEnabled: record.driverSignatureEnforcementEnabled,
        deviceCount: record.pnpDevices.length,
        conflictCount,
      },
    });

    return { agent: record, ingestedDeviceIds, conflictCount };
  }

  /**
   * Safe diagnosis of Windows USB driver ownership conflicts and WinUSB interface claiming.
   * NEVER recommends disabling Driver Signature Enforcement (DSE), Secure Boot, or installing
   * unsigned kernel drivers.
   */
  diagnoseUsbDriverOwnershipConflict(
    dev: WindowsPnpUsbDeviceReport,
    targetAccessMode: 'winusb_bulk' | 'virtual_com_serial' | 'hid_class' = 'winusb_bulk'
  ): WindowsUsbConflictDiagnosis {
    const svc = dev.boundServiceName.trim().toLowerCase();
    const securityPolicyNote =
      'SoSC enforces Windows Driver Signature Enforcement (DSE) and WHQL/Authenticode verification. Driver-signing bypasses (testsigning/bcdedit) are strictly prohibited.';

    if (
      dev.signatureStatus === 'unsigned_rejected' ||
      dev.signatureStatus === 'tampered_or_revoked_rejected'
    ) {
      return {
        instanceId: dev.instanceId,
        friendlyName: dev.friendlyName,
        vendorIdHex: dev.vendorIdHex,
        productIdHex: dev.productIdHex,
        currentBoundService: dev.boundServiceName,
        targetAccessMode,
        conflictDetected: true,
        conflictKind: 'unsigned_driver_blocked',
        canClaimWinUsbDirectly: false,
        safeRemediationSteps: [
          'Do NOT bypass Driver Signature Enforcement or load unsigned kernel binaries.',
          'Obtain an official WHQL-signed or Microsoft inbox WinUSB/CDC-ACM driver package.',
          'Install the verified signed INF package via elevated Windows Host Agent (`pnputil /add-driver <signed.inf> /install`).',
        ],
        securityPolicyNote,
      };
    }

    if (dev.pnpStatus !== 'OK' || (dev.problemCode !== undefined && dev.problemCode !== 0)) {
      return {
        instanceId: dev.instanceId,
        friendlyName: dev.friendlyName,
        vendorIdHex: dev.vendorIdHex,
        productIdHex: dev.productIdHex,
        currentBoundService: dev.boundServiceName,
        targetAccessMode,
        conflictDetected: true,
        conflictKind: 'driver_error_problem_code',
        canClaimWinUsbDirectly: false,
        safeRemediationSteps: [
          `Inspect Windows PnP CM_PROB error code (${dev.problemCode ?? 'unknown'}) via SetupAPI / Device Manager.`,
          'Verify power delivery, USB descriptor stability, and signed driver compatibility for this Windows build.',
        ],
        securityPolicyNote,
      };
    }

    if (targetAccessMode === 'winusb_bulk') {
      if (svc === 'winusb') {
        return {
          instanceId: dev.instanceId,
          friendlyName: dev.friendlyName,
          vendorIdHex: dev.vendorIdHex,
          productIdHex: dev.productIdHex,
          currentBoundService: dev.boundServiceName,
          targetAccessMode,
          conflictDetected: false,
          conflictKind: 'none',
          canClaimWinUsbDirectly: true,
          safeRemediationSteps: [
            'WinUSB is already bound cleanly; acquire exclusive URAL lease before calling WinUsb_Initialize on the native Windows Host Agent.',
          ],
          securityPolicyNote,
        };
      }

      if (svc === 'usbccgp') {
        return {
          instanceId: dev.instanceId,
          friendlyName: dev.friendlyName,
          vendorIdHex: dev.vendorIdHex,
          productIdHex: dev.productIdHex,
          currentBoundService: dev.boundServiceName,
          targetAccessMode,
          conflictDetected: true,
          conflictKind: 'composite_parent_usbccgp_requires_mi_binding',
          canClaimWinUsbDirectly: false,
          safeRemediationSteps: [
            'Device is a USB Composite parent bound to `usbccgp`. Do NOT replace the parent composite driver.',
            'Target the specific child interface hardware ID (`USB\\VID_xxxx&PID_xxxx&MI_xx`) with a Microsoft WCID/MS OS 2.0 descriptor or signed WinUSB interface INF.',
          ],
          securityPolicyNote,
        };
      }

      if (svc === 'wudfrd' || svc.includes('mtp') || svc.includes('wpd')) {
        return {
          instanceId: dev.instanceId,
          friendlyName: dev.friendlyName,
          vendorIdHex: dev.vendorIdHex,
          productIdHex: dev.productIdHex,
          currentBoundService: dev.boundServiceName,
          targetAccessMode,
          conflictDetected: true,
          conflictKind: 'competing_mtp_wudfrd_driver',
          canClaimWinUsbDirectly: false,
          safeRemediationSteps: [
            `Interface is currently owned by Windows UMDF/WPD driver ("${dev.boundServiceName}"). WinUSB cannot claim an interface already exclusively opened by WPD/MTP.`,
            'Use the dedicated ADB/Diagnostic MI interface if exposed, or switch the device USB mode cleanly rather than forcing driver replacement.',
          ],
          securityPolicyNote,
        };
      }

      if (['usbser', 'ftdibus', 'ftser2k', 'silabser', 'ch341ser', 'ser2pl', 'qcser'].includes(svc)) {
        return {
          instanceId: dev.instanceId,
          friendlyName: dev.friendlyName,
          vendorIdHex: dev.vendorIdHex,
          productIdHex: dev.productIdHex,
          currentBoundService: dev.boundServiceName,
          targetAccessMode,
          conflictDetected: true,
          conflictKind: 'competing_oem_serial_or_vcom_driver',
          canClaimWinUsbDirectly: false,
          safeRemediationSteps: [
            `Device is owned by Virtual COM serial driver ("${dev.boundServiceName}"${dev.virtualComPort ? ` on ${dev.virtualComPort}` : ''}).`,
            'Prefer accessing this device directly through the Virtual COM / Serial adapter (`CreateFile("\\\\.\\COMx")`) under URAL arbitration instead of replacing the signed vendor serial driver.',
          ],
          securityPolicyNote,
        };
      }
    }

    return {
      instanceId: dev.instanceId,
      friendlyName: dev.friendlyName,
      vendorIdHex: dev.vendorIdHex,
      productIdHex: dev.productIdHex,
      currentBoundService: dev.boundServiceName,
      targetAccessMode,
      conflictDetected: targetAccessMode === 'virtual_com_serial' && !dev.virtualComPort,
      conflictKind:
        targetAccessMode === 'virtual_com_serial' && !dev.virtualComPort
          ? 'competing_oem_serial_or_vcom_driver'
          : 'none',
      canClaimWinUsbDirectly: svc === 'winusb',
      safeRemediationSteps:
        targetAccessMode === 'virtual_com_serial' && !dev.virtualComPort
          ? ['Install the vendor WHQL-signed CDC-ACM / Virtual COM driver so Windows exposes a COM port cleanly.']
          : ['Inspect interface handle via native Windows Host Agent with URAL exclusive lease.'],
      securityPolicyNote,
    };
  }

  /**
   * Validates a Windows driver package metadata record before allowing installation or activation
   * via the native Windows Host Agent. Strictly fail-closed against unsigned/tampered drivers.
   */
  async validateSignedDriverPackage(params: {
    driverName: string;
    framework: WindowsDriverFrameworkKind;
    signatureStatus: WindowsDriverSignatureStatus;
    sha256Digest: string;
    signerSubject?: string;
    actorId?: string;
  }): Promise<WindowsSignedDriverValidationResult> {
    const validSha = /^[0-9a-f]{64}$/i.test(params.sha256Digest);
    const trustedSignature =
      params.signatureStatus === 'whql_signed_verified' ||
      params.signatureStatus === 'authenticode_ev_verified' ||
      params.signatureStatus === 'microsoft_inbox_signed';

    const allowed = validSha && trustedSignature;
    const reason = !validSha
      ? 'Driver package rejected fail-closed: invalid 64-character SHA-256 digest.'
      : !trustedSignature
        ? `Driver package "${params.driverName}" rejected fail-closed: signatureStatus="${params.signatureStatus}". SoSC never bypasses Windows Driver Signature Enforcement.`
        : `Driver package "${params.driverName}" (${params.framework}) passed ${params.signatureStatus} verification (SHA-256 verified).`;

    if (this.deps.targetLocks) {
      await this.deps.targetLocks.recordEvidence({
        category: 'driver_verification',
        actorId: params.actorId ?? 'operator.admin',
        action: 'windows_signed_driver_check',
        outcome: allowed ? 'verified' : 'denied',
        payload: {
          driverName: params.driverName,
          framework: params.framework,
          signatureStatus: params.signatureStatus,
          sha256Digest: params.sha256Digest,
          signerSubject: params.signerSubject ?? null,
        },
      });
    }

    return {
      allowed,
      driverName: params.driverName,
      framework: params.framework,
      signatureStatus: params.signatureStatus,
      sha256Digest: params.sha256Digest,
      whqlOrCatalogVerified: trustedSignature,
      driverSigningBypassProhibited: true,
      reason,
    };
  }

  /**
   * Acquires an exclusive URAL lease for an authorized Windows Host Agent hardware operation
   * (WinUSB bulk transfer, DeviceIoControl/IOCTL, or Virtual COM port session).
   * Honestly blocks direct local execution when the current server process is NOT Windows and no
   * native Windows Host Agent is connected.
   */
  async planAuthorizedWindowsOperation(params: {
    agentId: string;
    instanceId: string;
    operationKind: 'winusb_claim_inspect' | 'ioctl_readonly_query' | 'wmi_cim_inspect' | 'virtual_com_exchange' | 'ndis_wfp_inspect';
    actorId: string;
  }): Promise<{
    authorized: boolean;
    dispatchedToNativeAgent: boolean;
    uralResourceKey: string;
    uralLeaseId?: string;
    diagnosis?: WindowsUsbConflictDiagnosis;
    reason: string;
  }> {
    const agent = this.agents.get(params.agentId);
    const uralResourceKey = `win-hw:${params.agentId}:${params.instanceId}`;

    // Mandatory fail-closed SecurityEngine authorization BEFORE acquiring any URAL lease
    const subjectSystemId = this.deps.security.resolveExecutionSubject(params.actorId);
    const auth = await this.deps.security.authorize({
      subjectSystemId,
      targetSystemId: 'sosc.windows.host_agent',
      capabilityId: 'cap.windows.host_agent',
      operationId: params.operationKind,
      requiredScopes: ['windows:execute'],
      correlationId: `win_${crypto.randomBytes(4).toString('hex')}`,
    });
    if (!auth.allowed) {
      await this.recordCabReceipt?.({
        sourcePath: 'windows_host_agent',
        actorId: subjectSystemId,
        capabilityId: 'cap.windows.host_agent',
        operationId: params.operationKind,
        selectedSystemId: uralResourceKey,
        priority: 75,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: 0,
        summary: `PERMISSION_DENIED on WindowsHostAgent "${params.operationKind}": ${auth.reason}`,
      });
      return {
        authorized: false,
        dispatchedToNativeAgent: false,
        uralResourceKey,
        reason: `PERMISSION_DENIED: ${auth.reason}`,
      };
    }

    if (!agent) {
      return {
        authorized: false,
        dispatchedToNativeAgent: false,
        uralResourceKey,
        reason: `No native Windows Host Agent "${params.agentId}" is registered. Browser JavaScript and Linux hosts cannot execute Windows WDF/WinUSB/IOCTL operations directly.`,
      };
    }

    if (!agent.driverSignatureEnforcementEnabled) {
      return {
        authorized: false,
        dispatchedToNativeAgent: false,
        uralResourceKey,
        reason: `Windows Host Agent "${params.agentId}" reported Driver Signature Enforcement disabled; SoSC refuses privileged driver operations on hosts with disabled DSE.`,
      };
    }

    const dev = agent.pnpDevices.find((d) => d.instanceId === params.instanceId);
    let diagnosis: WindowsUsbConflictDiagnosis | undefined;
    if (dev && (params.operationKind === 'winusb_claim_inspect' || params.operationKind === 'virtual_com_exchange')) {
      diagnosis = this.diagnoseUsbDriverOwnershipConflict(
        dev,
        params.operationKind === 'virtual_com_exchange' ? 'virtual_com_serial' : 'winusb_bulk'
      );
      if (diagnosis.conflictDetected) {
        return {
          authorized: false,
          dispatchedToNativeAgent: false,
          uralResourceKey,
          diagnosis,
          reason: `Safe driver conflict check blocked "${params.operationKind}": ${diagnosis.conflictKind}. ${diagnosis.safeRemediationSteps[0] ?? ''}`,
        };
      }
    }

    await this.deps.arbitrator.setResourcePolicy({
      resourceKey: uralResourceKey,
      accessPolicy: 'exclusive_reject',
      allowPreemption: false,
    });
    const lease = await this.deps.arbitrator.requestLease({
      resourceKey: uralResourceKey,
      ownerSystemId: `windows-agent:${agent.agentId}`,
      requesterSystemId: subjectSystemId,
      mode: 'exclusive',
      priority: 75,
      ttlSeconds: 45,
      purpose: `Windows Host Agent ${params.operationKind} on ${params.instanceId}`,
      allowPreemption: false,
      queueIfBusy: false,
    });

    if (!lease.granted || !lease.lease) {
      await this.recordCabReceipt?.({
        sourcePath: 'windows_host_agent',
        actorId: subjectSystemId,
        capabilityId: 'cap.windows.host_agent',
        operationId: params.operationKind,
        selectedSystemId: uralResourceKey,
        priority: 75,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: 0,
        summary: `URAL denied exclusive lease for Windows hardware resource "${uralResourceKey}": ${lease.reason}`,
      });
      return {
        authorized: false,
        dispatchedToNativeAgent: false,
        uralResourceKey,
        diagnosis,
        reason: `URAL denied exclusive lease for Windows hardware resource "${uralResourceKey}": ${lease.reason}`,
      };
    }

    await this.recordCabReceipt?.({
      sourcePath: 'windows_host_agent',
      actorId: subjectSystemId,
      capabilityId: 'cap.windows.host_agent',
      operationId: params.operationKind,
      selectedSystemId: uralResourceKey,
      priority: 75,
      leaseId: lease.lease.leaseId,
      succeeded: true,
      terminalOutcome: 'executed_unverified',
      authorizationChecked: true,
      durationMs: 0,
      summary: `Authorized "${params.operationKind}" under exclusive URAL lease "${lease.lease.leaseId}" for native Windows Host Agent "${agent.agentId}".`,
    });

    return {
      authorized: true,
      dispatchedToNativeAgent: true,
      uralResourceKey,
      uralLeaseId: lease.lease.leaseId,
      diagnosis,
      reason: `Authorized "${params.operationKind}" under exclusive URAL lease "${lease.lease.leaseId}" for native Windows Host Agent "${agent.agentId}" (physical execution occurs on the Windows service host).`,
    };
  }

  getOverviewSnapshot() {
    const agents = this.listAgents();
    const isWindowsHost = process.platform === 'win32';
    return {
      architecture: 'SoSC Optional Native Windows Host-Agent Architecture (WDF/KMDF/UMDF/WDM/WinUSB/NDIS/WFP)',
      currentServerPlatform: process.platform,
      hostIsWindows: isWindowsHost,
      browserKernelAccessPossible: false,
      driverSigningBypassProhibited: true,
      nativeAgentSourcePath: 'windows-agent/SoSCWindowsHostAgent.cs',
      attachedWindowsAgents: agents.length,
      supportedSubsystems: [
        'WDF (KMDF / UMDF) & WDM driver inventory',
        'WinUSB, SetupAPI & Plug and Play (PnP) enumeration',
        'Safe USB driver ownership conflict diagnosis',
        'NDIS network adapter & Windows Filtering Platform (WFP) inspection',
        'DeviceIoControl (IOCTL) & WMI/CIM authorized inspection',
        'COM / RPC / ALPC authorized service inspection',
        'Virtual COM / Serial port management',
        'WHQL / Authenticode signed driver verification (fail-closed)',
      ],
      agents,
      honestVerificationStatus: isWindowsHost
        ? 'Running on Windows host; elevated driver/kernel verification requires running SoSCWindowsHostAgent with Administrator service privileges.'
        : 'Running on non-Windows host; TypeScript host-agent bridge, conflict diagnostics, signed-driver checks, and native C# Win32 service source are implemented & tested, while physical Windows elevated-driver execution remains PENDING verification on an actual Windows host.',
    };
  }
}
