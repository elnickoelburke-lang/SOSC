/**
 * Plain-language presentation helpers for SoSC Everyday Mode.
 * Translates real backend device, security, and operational records into
 * clear consumer terminology without hiding real errors or fabricating status.
 */

export type EverydayDeviceKind = 'phone' | 'computer' | 'tablet' | 'network' | 'device';

export type EverydayDeviceStatus =
  | 'Connected'
  | 'Connecting'
  | 'Disconnected'
  | 'Needs permission'
  | 'Unavailable';

export type EverydayBrainStatus =
  | 'ready'
  | 'working'
  | 'needs_attention'
  | 'unavailable';

export function getGreetingByHour(date: Date = new Date()): string {
  const h = date.getHours();
  if (h < 12) return 'Good morning.';
  if (h < 18) return 'Good afternoon.';
  return 'Good evening.';
}

export function classifyEverydayDeviceKind(sys: any): EverydayDeviceKind {
  const name = String(sys?.contract?.name ?? sys?.name ?? '').toLowerCase();
  const cls = String(sys?.contract?.classification ?? sys?.classification ?? '').toLowerCase();
  const origin = String(sys?.contract?.origin ?? sys?.origin ?? '').toLowerCase();

  if (name.includes('tablet') || name.includes('ipad') || cls.includes('tablet')) return 'tablet';
  if (
    origin === 'android_native' ||
    name.includes('phone') ||
    name.includes('galaxy') ||
    name.includes('pixel') ||
    name.includes('android') ||
    cls.includes('mobile')
  ) {
    return 'phone';
  }
  if (
    origin === 'local_host' ||
    name.includes('laptop') ||
    name.includes('desktop') ||
    name.includes('computer') ||
    name.includes('workstation') ||
    name.includes('host') ||
    name.includes('mac') ||
    name.includes('windows') ||
    name.includes('linux') ||
    cls.includes('host') ||
    cls.includes('workstation')
  ) {
    return 'computer';
  }
  if (cls.includes('network') || cls.includes('router') || cls.includes('iot') || cls.includes('storage')) {
    return 'network';
  }
  return 'device';
}

export function getFriendlyDeviceName(sys: any): string {
  const rawName = String(sys?.contract?.name ?? sys?.name ?? '').trim();
  if (rawName) {
    if (/^SoSC Local Host Runtime/i.test(rawName)) {
      return 'This computer';
    }
    if (/^Workspace Inbox/i.test(rawName)) {
      return 'Shared Workspace Folder';
    }
    return rawName;
  }
  const kind = classifyEverydayDeviceKind(sys);
  if (kind === 'phone') return 'Your phone';
  if (kind === 'computer') return 'Your computer';
  if (kind === 'tablet') return 'Your tablet';
  return 'Connected device';
}

export function getFriendlyDeviceTypeLabel(kind: EverydayDeviceKind): string {
  switch (kind) {
    case 'phone':
      return 'Phone';
    case 'computer':
      return 'Computer';
    case 'tablet':
      return 'Tablet';
    case 'network':
      return 'Home or Network Device';
    default:
      return 'Connected Device';
  }
}

export function getEverydayDeviceStatus(
  sys: any,
  pendingPermissionTargetIds?: Set<string>
): EverydayDeviceStatus {
  const sysId = String(sys?.systemId ?? '');
  if (sysId && pendingPermissionTargetIds?.has(sysId)) {
    return 'Needs permission';
  }
  const opState = String(sys?.contract?.operationalState ?? sys?.status ?? '').toLowerCase();
  const health = String(sys?.contract?.healthStatus ?? sys?.health ?? '').toLowerCase();

  if (opState === 'connecting' || opState === 'initializing' || opState === 'handshaking') {
    return 'Connecting';
  }
  if (health === 'unhealthy' || opState === 'error' || opState === 'unreachable') {
    return 'Unavailable';
  }
  if (sys?.connected === false || opState === 'disconnected' || opState === 'offline') {
    return 'Disconnected';
  }
  return 'Connected';
}

export function getEverydayCapabilitySummary(sys: any): string[] {
  const caps: any[] = sys?.contract?.capabilities ?? [];
  if (caps.length === 0) return ['Basic device connection'];
  const friendly: string[] = [];
  for (const cap of caps) {
    const raw = String(cap?.name ?? cap?.capabilityId ?? cap ?? '').toLowerCase();
    if (raw.includes('telemetry') || raw.includes('health') || raw.includes('status')) {
      friendly.push('Check device health');
    } else if (raw.includes('file') || raw.includes('storage') || raw.includes('inbox') || raw.includes('share')) {
      friendly.push('Share files and information');
    } else if (raw.includes('camera') || raw.includes('media') || raw.includes('audio')) {
      friendly.push('Camera and audio features');
    } else if (raw.includes('bluetooth') || raw.includes('wifi') || raw.includes('network') || raw.includes('discovery')) {
      friendly.push('Find nearby devices');
    } else if (raw.includes('command') || raw.includes('execute') || raw.includes('action')) {
      friendly.push('Run coordinated tasks');
    } else if (cap?.name) {
      friendly.push(String(cap.name));
    }
  }
  return Array.from(new Set(friendly)).slice(0, 4);
}

export function formatRelativeEverydayTime(iso?: string): string {
  if (!iso) return 'Recently';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Recently';
  const diffMs = Date.now() - d.getTime();
  if (diffMs < 60_000) return 'Just now';
  if (diffMs < 15 * 60_000) return 'Recently';
  if (diffMs < 60 * 60_000) return `${Math.round(diffMs / 60_000)}m ago`;
  if (diffMs < 24 * 60 * 60_000) return 'Earlier today';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export interface PlainActivityItem {
  id: string;
  title: string;
  description: string;
  timeLabel: string;
  status: 'success' | 'pending' | 'failed';
  technicalDetail?: string;
}

export function humanizeAuditEvent(audit: any, systemNameMap?: Map<string, string>): PlainActivityItem {
  const action = String(audit?.action ?? '').toLowerCase();
  const outcome = String(audit?.outcome ?? 'info').toLowerCase();
  const targetId = String(audit?.targetSystemId ?? '');
  const friendlyTarget = (targetId && systemNameMap?.get(targetId)) || '';
  const timeLabel = formatRelativeEverydayTime(audit?.timestamp);

  const status: 'success' | 'pending' | 'failed' =
    outcome === 'denied' || outcome === 'failure' || outcome === 'failed' || outcome === 'rejected'
      ? 'failed'
      : outcome === 'pending' || outcome === 'awaiting_approval'
      ? 'pending'
      : 'success';

  let title = 'Activity updated';
  let description = 'SoSC completed a routine coordination check.';

  if (action.includes('register') || action.includes('connect') || action.includes('discover')) {
    title = action.includes('discover') ? 'Device check completed' : 'Device connected';
    description = friendlyTarget
      ? `${friendlyTarget} connected successfully.`
      : 'SoSC checked for available devices.';
  } else if (action.includes('revoke')) {
    title = 'Permission removed';
    description = friendlyTarget
      ? `Access for ${friendlyTarget} was revoked.`
      : 'An access permission was revoked.';
  } else if (action.includes('permission') || action.includes('grant') || action.includes('approve')) {
    title = status === 'failed' ? 'Access denied' : 'Security check completed';
    description =
      status === 'failed'
        ? 'An access request was blocked to keep your devices protected.'
        : friendlyTarget
        ? `Access for ${friendlyTarget} was verified.`
        : 'Your connection was verified.';
  } else if (action.includes('message') || action.includes('send') || action.includes('file') || action.includes('share')) {
    title = status === 'failed' ? 'Sharing paused' : 'Information shared';
    description =
      status === 'failed'
        ? 'Information could not be delivered. Check device connection and permissions.'
        : friendlyTarget
        ? `Information was sent to ${friendlyTarget}.`
        : 'Information was shared securely between your devices.';
  } else if (action.includes('deploy') || action.includes('execute') || action.includes('delegate') || action.includes('plan')) {
    title = status === 'failed' ? 'Operation did not finish' : 'Operation completed';
    description =
      status === 'failed'
        ? 'SoSC stopped an operation because a safety or compatibility check did not pass.'
        : 'Your requested task finished safely.';
  } else if (action.includes('auth') || action.includes('login') || action.includes('claim')) {
    title = 'Account verified';
    description = 'Your operator session was confirmed.';
  }

  return {
    id: String(audit?.auditId ?? `${action}-${audit?.timestamp ?? Math.random()}`),
    title,
    description,
    timeLabel,
    status,
    technicalDetail: `${audit?.action || 'event'} (${audit?.outcome || 'ok'})${targetId ? ` · ${targetId}` : ''}`,
  };
}

export function deriveEverydayBrainState(params: {
  loadError: string | null;
  operationalStatus?: string;
  pendingCount: number;
  activeOpsCount: number;
}): {
  state: EverydayBrainStatus;
  headline: string;
  badgeText: string;
  summary: string;
} {
  if (params.loadError || params.operationalStatus === 'error') {
    return {
      state: 'unavailable',
      headline: 'SoSC is temporarily unavailable',
      badgeText: 'Offline',
      summary: 'SoSC could not reach its coordination service. Check your connection and try again.',
    };
  }
  if (params.pendingCount > 0) {
    return {
      state: 'needs_attention',
      headline: 'SoSC needs your attention',
      badgeText: `${params.pendingCount} waiting`,
      summary: `There ${params.pendingCount === 1 ? 'is 1 item' : `are ${params.pendingCount} items`} waiting for your approval before continuing.`,
    };
  }
  if (params.activeOpsCount > 0) {
    return {
      state: 'working',
      headline: 'SoSC is working',
      badgeText: 'Active',
      summary: 'Your devices are connected. SoSC is automatically coordinating your active tasks.',
    };
  }
  return {
    state: 'ready',
    headline: 'SoSC is running',
    badgeText: 'Online',
    summary: 'Your system is ready to coordinate connected devices.',
  };
}
