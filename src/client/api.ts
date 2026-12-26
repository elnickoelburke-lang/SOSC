/**
 * Typed HTTP client for SoSC UIF v1.0 Backend (/api/v1/*).
 * Holds the server-issued operator Bearer token strictly in JavaScript memory
 * (never in localStorage or sessionStorage). Never auto-mints sessions without credentials.
 */

export type NavSectionId =
  | 'overview'
  | 'devices'
  | 'share'
  | 'topology'
  | 'operations'
  | 'subsystems'
  | 'about'
  | 'intelligence'
  | 'eac'
  | 'discovery'
  | 'registry'
  | 'capabilities'
  | 'connectors'
  | 'communication'
  | 'upf'
  | 'security'
  | 'audit'
  | 'orchestration'
  | 'udca'
  | 'sdim'
  | 'saie'
  | 'developer'
  | 'ubde'
  | 'settings';

export type OperatorAuthMode = 'env_passcode' | 'claimed_password' | 'unclaimed';

export interface OperatorAuthStatus {
  mode: OperatorAuthMode;
  authenticated: boolean;
  operatorId?: string;
  claimedOperatorId?: string;
  sessionExpiresAt?: string;
}

let operatorToken: string | null = null;
let currentOperatorId: string | null = null;
const authRequiredListeners = new Set<() => void>();

export function onOperatorAuthRequired(listener: () => void): () => void {
  authRequiredListeners.add(listener);
  return () => {
    authRequiredListeners.delete(listener);
  };
}

function notifyAuthRequired(): void {
  for (const listener of authRequiredListeners) {
    listener();
  }
}

export function getInMemoryOperator(): { authenticated: boolean; operatorId: string | null } {
  return {
    authenticated: Boolean(operatorToken),
    operatorId: currentOperatorId,
  };
}

async function apiRequest<T>(path: string, init: RequestInit = {}, options?: { skipAuthTrigger?: boolean }): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(init.body ? { 'Content-Type': 'application/json' } : {}),
    ...(init.headers as Record<string, string> | undefined),
  };

  if (operatorToken) {
    headers.Authorization = `Bearer ${operatorToken}`;
  }

  const maxAttempts = method === 'GET' ? 3 : 1;
  let lastError: Error | null = null;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetch(`/api/v1${path}`, {
        credentials: 'same-origin',
        ...init,
        headers,
      });

      if (method === 'GET' && (res.status === 502 || res.status === 503 || res.status === 504) && attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, attempt * 300));
        continue;
      }

      const text = await res.text();
      let parsed: any = {};
      if (text) {
        try {
          parsed = JSON.parse(text);
        } catch {
          if (!res.ok) {
            throw new Error(`API error ${res.status}`);
          }
          throw new Error('Unexpected non-JSON response from backend (session may need refresh).');
        }
      }

      if (!res.ok) {
        if (res.status === 401 && !options?.skipAuthTrigger && method !== 'GET') {
          operatorToken = null;
          currentOperatorId = null;
          notifyAuthRequired();
        }
        throw new Error(parsed?.error?.message || `API error ${res.status}`);
      }
      return parsed as T;
    } catch (err) {
      const e = err instanceof Error ? err : new Error(String(err));
      lastError = e;
      const isTransientNetwork =
        method === 'GET' &&
        (e.name === 'TypeError' || /failed to fetch|networkerror|load failed|aborted/i.test(e.message));
      if (isTransientNetwork && attempt < maxAttempts) {
        await new Promise((r) => setTimeout(r, attempt * 350));
        continue;
      }
      throw e;
    }
  }

  throw lastError ?? new Error('Failed to reach backend.');
}

export const soscApi = {
  getAuthStatus: () => apiRequest<OperatorAuthStatus>('/auth/status', {}, { skipAuthTrigger: true }),
  claimOperator: async (operatorId: string, password: string) => {
    const res = await apiRequest<{
      sessionId: string;
      operatorId: string;
      token: string;
      expiresAt: string;
      mode: OperatorAuthMode;
    }>(
      '/auth/claim',
      {
        method: 'POST',
        body: JSON.stringify({ operatorId, password }),
      },
      { skipAuthTrigger: true }
    );
    operatorToken = res.token;
    currentOperatorId = res.operatorId;
    return res;
  },
  loginOperator: async (operatorId: string | undefined, password: string) => {
    const res = await apiRequest<{
      sessionId: string;
      operatorId: string;
      token: string;
      expiresAt: string;
      mode: OperatorAuthMode;
    }>(
      '/auth/login',
      {
        method: 'POST',
        body: JSON.stringify({ operatorId, password }),
      },
      { skipAuthTrigger: true }
    );
    operatorToken = res.token;
    currentOperatorId = res.operatorId;
    return res;
  },
  logoutOperator: async () => {
    try {
      if (operatorToken) {
        await apiRequest<{ loggedOut: boolean }>('/auth/logout', { method: 'POST', body: '{}' }, { skipAuthTrigger: true });
      }
    } finally {
      operatorToken = null;
      currentOperatorId = null;
    }
  },

  getOverview: () => apiRequest<any>('/overview'),

  getDiscoveryHistory: () => apiRequest<{ history: any[] }>('/discovery/history'),
  discoverLocalHost: () =>
    apiRequest<any>('/discovery/local-host', {
      method: 'POST',
      body: '{}',
    }),
  discoverRemoteHttp: (targetUrl: string) =>
    apiRequest<any>('/discovery/remote-http', {
      method: 'POST',
      body: JSON.stringify({ targetUrl }),
    }),
  discoverLanMdns: (timeoutMs = 1200) =>
    apiRequest<any>('/discovery/lan-mdns', {
      method: 'POST',
      body: JSON.stringify({ timeoutMs }),
    }),
  discoverReverseHotspot: () =>
    apiRequest<any>('/discovery/reverse-hotspot', {
      method: 'POST',
      body: '{}',
    }),
  discoverSocketEndpoint: (body: {
    host: string;
    port: number;
    protocol: 'tcp' | 'udp' | 'websocket' | 'mqtt' | 'coap' | 'http';
    path?: string;
  }) =>
    apiRequest<any>('/discovery/socket-probe', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  recordBrowserHardwareDiscovery: (body: {
    channel: 'web_bluetooth' | 'web_usb' | 'web_serial' | 'web_hid' | 'media_devices' | 'browser_client';
    source: string;
    notes: string;
    devices: Array<{
      systemId: string;
      name: string;
      classification: 'hardware_device' | 'iot_device' | 'edge_node' | 'software_application';
      connectorCategory: string;
      endpointUri: string;
      liveDetails?: Record<string, unknown>;
    }>;
  }) =>
    apiRequest<any>('/discovery/browser-hardware', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  registerConnector: (type: 'host_runtime' | 'workspace_inbox' | 'remote_rest' | 'external_sdk', endpointUri?: string) =>
    apiRequest<any>('/discovery/register', {
      method: 'POST',
      body: JSON.stringify({ type, endpointUri }),
    }),
  writeWorkspaceFile: (fileName: string, content: string) =>
    apiRequest<any>('/workspace/files', {
      method: 'POST',
      body: JSON.stringify({ fileName, content }),
    }),

  getSystems: (params?: Record<string, string>) => {
    const qs = params ? `?${new URLSearchParams(params).toString()}` : '';
    return apiRequest<{ systems: any[] }>(`/registry/systems${qs}`);
  },
  registerCustomContract: (contract: unknown, allowUpdate = true) =>
    apiRequest<any>('/registry/systems', {
      method: 'POST',
      body: JSON.stringify({ contract, allowUpdate }),
    }),
  unregisterSystem: (systemId: string) =>
    apiRequest<any>(`/registry/systems/${encodeURIComponent(systemId)}`, { method: 'DELETE' }),

  getCapabilities: (params?: Record<string, string>) => {
    const qs = params ? `?${new URLSearchParams(params).toString()}` : '';
    return apiRequest<{ capabilities: any[] }>(`/capabilities${qs}`);
  },
  verifyCapability: (systemId: string, capabilityId: string) =>
    apiRequest<any>('/capabilities/verify', {
      method: 'POST',
      body: JSON.stringify({ systemId, capabilityId }),
    }),

  getConnectors: () => apiRequest<{ connectors: any[]; categories: any[]; logs: any[] }>('/connectors'),
  connectorAction: (connectorId: string, action: 'connect' | 'disconnect' | 'recover' | 'test' | 'health' | 'config', body?: unknown) =>
    apiRequest<any>(`/connectors/${encodeURIComponent(connectorId)}/${action}`, {
      method: 'POST',
      body: body ? JSON.stringify(body) : '{}',
    }),

  getCommunication: () => apiRequest<any>('/communication'),
  getOsiStack: () => apiRequest<any>('/communication/osi-stack'),
  sendMessage: (payload: {
    plane: 'control' | 'data';
    sourceSystemId: string;
    targetSystemId: string;
    messageType?: string;
    payloadType?: string;
    payload: Record<string, unknown>;
    idempotencyKey?: string;
    transport?: 'in_process_bus' | 'tcp' | 'udp' | 'http' | 'rest' | 'websocket';
    presentationEncoding?: 'json' | 'gzip+json';
  }) =>
    apiRequest<any>('/communication/send', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getSecurity: () => apiRequest<any>('/security'),
  updateTrust: (systemId: string, trustLevel: string, reason: string) =>
    apiRequest<any>(`/security/identities/${encodeURIComponent(systemId)}/trust`, {
      method: 'POST',
      body: JSON.stringify({ trustLevel, reason }),
    }),
  createPermissionRequest: (body: {
    subjectSystemId: string;
    targetSystemId: string;
    capabilityId: string;
    requestedScopes: string[];
    justification: string;
  }) =>
    apiRequest<any>('/security/requests', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  decidePermissionRequest: (requestId: string, decision: 'approve' | 'reject', reason?: string) =>
    apiRequest<any>(`/security/requests/${encodeURIComponent(requestId)}/${decision}`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  revokeGrant: (grantId: string, reason?: string) =>
    apiRequest<any>(`/security/grants/${encodeURIComponent(grantId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),

  getOrchestration: () => apiRequest<any>('/orchestration'),
  createPlan: (body: {
    title: string;
    description: string;
    preferredPlanner: 'deterministic' | 'gemini';
    parameters?: Record<string, unknown>;
  }) =>
    apiRequest<any>('/orchestration/plans', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  approvePlan: (planId: string, reason?: string) =>
    apiRequest<any>(`/orchestration/plans/${encodeURIComponent(planId)}/approve`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  rejectPlan: (planId: string, reason?: string) =>
    apiRequest<any>(`/orchestration/plans/${encodeURIComponent(planId)}/reject`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  executePlan: (planId: string) =>
    apiRequest<any>(`/orchestration/plans/${encodeURIComponent(planId)}/execute`, {
      method: 'POST',
      body: '{}',
    }),

  getDeveloperDocs: () => apiRequest<any>('/developer/docs'),
  validateContract: (contract: unknown) =>
    apiRequest<any>('/developer/validate-contract', {
      method: 'POST',
      body: JSON.stringify({ contract }),
    }),

  getSettings: () => apiRequest<any>('/settings'),
  updateSettings: (patch: Record<string, unknown>) =>
    apiRequest<any>('/settings', {
      method: 'POST',
      body: JSON.stringify(patch),
    }),
  setHybridMode: (localOnly: boolean) =>
    apiRequest<any>('/hybrid/mode', {
      method: 'POST',
      body: JSON.stringify({ localOnly }),
    }),
  reconcileHybridMutations: () =>
    apiRequest<any>('/hybrid/reconcile', {
      method: 'POST',
      body: '{}',
    }),

  getCabOverview: () => apiRequest<any>('/cab/overview'),
  getCabUnifiedIntelligence: (deviceId?: string) =>
    apiRequest<any>(
      deviceId
        ? `/cab/unified-intelligence?deviceId=${encodeURIComponent(deviceId)}`
        : '/cab/unified-intelligence'
    ),
  getStage2Validation: (deviceId?: string) =>
    apiRequest<any>(
      deviceId
        ? `/cab/stage2-validation?deviceId=${encodeURIComponent(deviceId)}`
        : '/cab/stage2-validation'
    ),
  executeCabOperation: (body: {
    capabilityId: string;
    operationId: string;
    input?: Record<string, unknown>;
    plane?: 'control' | 'data';
    priority?: number;
    preferredSystemId?: string;
    preferredNodeId?: string;
    resourceKey?: string;
    allowRemote?: boolean;
    allowFailover?: boolean;
    requireVerified?: boolean;
  }) =>
    apiRequest<any>('/cab/execute', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  getUdcaOverview: () => apiRequest<any>('/udca/overview'),
  getUdcaNodeManifest: () => apiRequest<any>('/udca/node-manifest'),
  getUdcaNodeState: () => apiRequest<any>('/udca/state'),
  probeUdcaPeer: (endpointUrl: string) =>
    apiRequest<any>('/udca/peers/probe', {
      method: 'POST',
      body: JSON.stringify({ endpointUrl }),
    }),
  registerUdcaPeer: (body: {
    manifest: unknown;
    endpointUrl?: string;
    rttMs?: number | null;
    discoveryMethod?: string;
  }) =>
    apiRequest<any>('/udca/peers/register', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  removeUdcaPeer: (nodeId: string) =>
    apiRequest<any>(`/udca/peers/${encodeURIComponent(nodeId)}`, { method: 'DELETE' }),
  syncUdcaPeers: (peerNodeId?: string) =>
    apiRequest<any>('/udca/coordination/sync', {
      method: 'POST',
      body: JSON.stringify(peerNodeId ? { peerNodeId } : {}),
    }),
  evaluateUdcaFailover: (capabilityId: string, unavailableNodeId?: string) =>
    apiRequest<any>('/udca/coordination/evaluate-failover', {
      method: 'POST',
      body: JSON.stringify({ capabilityId, unavailableNodeId }),
    }),
  executeUdcaFailover: (body: {
    capabilityId: string;
    operationId: string;
    unavailableNodeId?: string;
    input?: Record<string, unknown>;
    requireVerified?: boolean;
  }) =>
    apiRequest<any>('/udca/coordination/execute-failover', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  registerUdcaResource: (body: {
    resourceKey: string;
    displayName?: string;
    category?: 'hardware' | 'sensor' | 'storage' | 'network' | 'compute' | 'software_lock';
    ownerSystemId?: string;
    exclusiveByDefault?: boolean;
    tags?: string[];
  }) =>
    apiRequest<any>('/udca/resources/register', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  renewUdcaLease: (leaseId: string, ttlSeconds?: number) =>
    apiRequest<any>(`/udca/leases/${encodeURIComponent(leaseId)}/renew`, {
      method: 'POST',
      body: JSON.stringify({ ttlSeconds }),
    }),
  acknowledgeUdcaFence: (resourceKey: string) =>
    apiRequest<any>('/udca/leases/fence-ack', {
      method: 'POST',
      body: JSON.stringify({ resourceKey }),
    }),
  scheduleUdcaReservation: (body: {
    resourceKey: string;
    ownerSystemId: string;
    requesterSystemId: string;
    mode: 'exclusive' | 'shared';
    priority?: number;
    startAt: string;
    endAt: string;
    purpose?: string;
  }) =>
    apiRequest<any>('/udca/reservations', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cancelUdcaReservation: (reservationId: string) =>
    apiRequest<any>(`/udca/reservations/${encodeURIComponent(reservationId)}/cancel`, {
      method: 'POST',
      body: '{}',
    }),
  initiateUdcaHandoff: (leaseId: string, toSystemId: string, toNodeId?: string) =>
    apiRequest<any>(`/udca/leases/${encodeURIComponent(leaseId)}/handoff`, {
      method: 'POST',
      body: JSON.stringify({ toSystemId, toNodeId }),
    }),
  completeUdcaHandoff: (handoffId: string, drainConfirmed = true) =>
    apiRequest<any>(`/udca/leases/handoffs/${encodeURIComponent(handoffId)}/complete`, {
      method: 'POST',
      body: JSON.stringify({ drainConfirmed }),
    }),
  migrateUdcaLease: (leaseId: string, targetNodeId: string, targetSystemId?: string, reason?: string) =>
    apiRequest<any>(`/udca/leases/${encodeURIComponent(leaseId)}/migrate`, {
      method: 'POST',
      body: JSON.stringify({ targetNodeId, targetSystemId, reason }),
    }),
  negotiateUdcaCapabilities: (body: {
    initiatorSystemId: string;
    targetSystemId: string;
    requiredCapabilities: string[];
    optionalCapabilities?: string[];
    requireVerifiedCapabilities?: boolean;
  }) =>
    apiRequest<any>('/udca/negotiate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  setUdcaResourcePolicy: (body: {
    resourceKey: string;
    accessPolicy: 'shared' | 'serialized' | 'exclusive_reject';
    maxSharedHolders?: number;
    defaultTtlSeconds?: number;
    waitTimeoutSeconds?: number;
    allowPreemption?: boolean;
    description?: string;
  }) =>
    apiRequest<any>('/udca/resources/policy', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  requestUdcaLease: (body: {
    resourceKey: string;
    ownerSystemId: string;
    requesterSystemId: string;
    mode: 'exclusive' | 'shared';
    priority?: number;
    ttlSeconds?: number;
    purpose: string;
    allowPreemption?: boolean;
    queueIfBusy?: boolean;
    waitTimeoutSeconds?: number;
  }) =>
    apiRequest<any>('/udca/leases', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  releaseUdcaLease: (leaseId: string) =>
    apiRequest<any>(`/udca/leases/${encodeURIComponent(leaseId)}/release`, {
      method: 'POST',
      body: '{}',
    }),
  cancelUdcaQueueEntry: (queueId: string) =>
    apiRequest<any>(`/udca/leases/queue/${encodeURIComponent(queueId)}/cancel`, {
      method: 'POST',
      body: '{}',
    }),
  runUdcaConformance: () =>
    apiRequest<any>('/udca/conformance/run', {
      method: 'POST',
      body: '{}',
    }),
  runUdcaFederationConformance: () =>
    apiRequest<any>('/udca/conformance/federation', {
      method: 'POST',
      body: '{}',
    }),
  getAndroidStatus: () => apiRequest<any>('/android/status'),

  // SDIM — SoSC Device Identity Module
  getSdimOverview: () => apiRequest<any>('/sdim/overview'),
  issueSdimChallenge: (expectedResponderNodeId?: string, ttlSeconds = 60) =>
    apiRequest<any>('/sdim/auth/challenge', {
      method: 'POST',
      body: JSON.stringify({ expectedResponderNodeId, ttlSeconds }),
    }),
  respondSdimChallenge: (challenge: unknown) =>
    apiRequest<any>('/sdim/auth/respond', {
      method: 'POST',
      body: JSON.stringify({ challenge }),
    }),
  verifySdimChallengeResponse: (response: unknown) =>
    apiRequest<any>('/sdim/auth/verify', {
      method: 'POST',
      body: JSON.stringify({ response }),
    }),
  rotateSdimKey: (reason: string, graceWindowSeconds = 300) =>
    apiRequest<any>('/sdim/keys/rotate', {
      method: 'POST',
      body: JSON.stringify({ reason, graceWindowSeconds }),
    }),
  revokeSdimPeer: (targetNodeId: string, reason: string) =>
    apiRequest<any>('/sdim/revocations', {
      method: 'POST',
      body: JSON.stringify({ targetNodeId, reason }),
    }),
  issueSdimEnrollmentTicket: (body: {
    label?: string;
    requiredMinTier?: string;
    ttlSeconds?: number;
    maxUses?: number;
  }) =>
    apiRequest<any>('/sdim/tickets', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateSdimLocators: (locators: Array<{ transport: string; uri: string; priority: number; interfaceClass: string }>) =>
    apiRequest<any>('/sdim/locators', {
      method: 'POST',
      body: JSON.stringify({ locators }),
    }),

  // SAIE — SoSC Adaptive Intelligence Engine
  getSaieOverview: () => apiRequest<any>('/saie/overview'),
  rankSaieCandidates: (body: { capabilityId?: string; candidates?: unknown[] }) =>
    apiRequest<any>('/saie/rank', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  recordSaieFeedback: (body: {
    sourceNodeId: string;
    systemId: string;
    capabilityId: string;
    actionType?: string;
    succeeded: boolean;
    latencyMs?: number;
    contentionOccurred?: boolean;
    note?: string;
  }) =>
    apiRequest<any>('/saie/feedback', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  createSaieModelSnapshot: (reason: string) =>
    apiRequest<any>('/saie/governance/snapshot', {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  rollbackSaieModel: (versionId: string) =>
    apiRequest<any>('/saie/governance/rollback', {
      method: 'POST',
      body: JSON.stringify({ versionId }),
    }),
  runSaieBenchmark: (episodes = 120) =>
    apiRequest<any>('/saie/benchmark', {
      method: 'POST',
      body: JSON.stringify({ episodes }),
    }),

  // EAC — Executable Actions Console
  getEacOverview: () => apiRequest<any>('/eac/overview'),
  submitEacCommand: (body: {
    title?: string;
    intentSummary?: string;
    steps: Array<{
      actionId: string;
      targetSystemId?: string;
      targetNodeId?: string;
      parameters?: Record<string, unknown>;
    }>;
    priority?: number;
    stopOnFailure?: boolean;
    elevationGrantId?: string;
    source?: 'operator_console' | 'device_operations' | 'recovery_action';
  }) =>
    apiRequest<any>('/eac/commands', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  approveEacExecution: (executionId: string, reason?: string) =>
    apiRequest<any>(`/eac/approvals/${encodeURIComponent(executionId)}/approve`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  rejectEacExecution: (executionId: string, reason?: string) =>
    apiRequest<any>(`/eac/approvals/${encodeURIComponent(executionId)}/reject`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  grantEacElevation: (body: {
    operatorId?: string;
    level: 'elevated' | 'critical';
    ttlSeconds?: number;
    justification: string;
    allowedCategories?: string[];
  }) =>
    apiRequest<any>('/eac/elevations', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  revokeEacElevation: (elevationId: string, reason?: string) =>
    apiRequest<any>(`/eac/elevations/${encodeURIComponent(elevationId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  createEacAutomation: (body: {
    name: string;
    description?: string;
    triggerType: 'manual_sequence' | 'scheduled_interval' | 'conditional_trigger';
    intervalSeconds?: number;
    condition?: { metric: string; threshold?: number };
    steps: Array<{ actionId: string; parameters?: Record<string, unknown> }>;
    enabled?: boolean;
  }) =>
    apiRequest<any>('/eac/automations', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  toggleEacAutomation: (ruleId: string, enabled: boolean) =>
    apiRequest<any>(`/eac/automations/${encodeURIComponent(ruleId)}/toggle`, {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    }),
  runEacAutomation: (ruleId: string, force = false) =>
    apiRequest<any>(`/eac/automations/${encodeURIComponent(ruleId)}/run`, {
      method: 'POST',
      body: JSON.stringify({ force }),
    }),
  deleteEacAutomation: (ruleId: string) =>
    apiRequest<any>(`/eac/automations/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    }),
  recoverEacExecution: (executionId: string, recoveryAction: string, targetId?: string) =>
    apiRequest<any>(`/eac/executions/${encodeURIComponent(executionId)}/recover`, {
      method: 'POST',
      body: JSON.stringify({ recoveryAction, targetId }),
    }),

  // SIM / UICC Secure Element
  getSecureElementOverview: () => apiRequest<any>('/secure-element/overview'),
  discoverSecureElementReaders: () =>
    apiRequest<any>('/secure-element/discover', { method: 'POST', body: '{}' }),

  // 7-Layer Universal Protocol Fabric (UPF / UPIE) + Native Industrial Protocol Support Layer
  getUpfOverview: () => apiRequest<any>('/upf/overview'),
  receiveUpfFrame: (body: { frameHex?: string; frameUtf8?: string; sourceDeviceId?: string; expectedProtocolId?: string }) =>
    apiRequest<any>('/upf/receive', { method: 'POST', body: JSON.stringify(body) }),
  translateUpfFrame: (body: { frameHex?: string; frameUtf8?: string; targetProtocolId: string; sourceDeviceId?: string }) =>
    apiRequest<any>('/upf/translate', { method: 'POST', body: JSON.stringify(body) }),
  registerCustomUpfProtocol: (spec: Record<string, unknown>) =>
    apiRequest<any>('/upf/protocols/custom', { method: 'POST', body: JSON.stringify(spec) }),
  getIndustrialProtocols: () => apiRequest<any>('/upf/industrial'),
  buildIndustrialCommand: (body: { protocolId: string; operation: string; parameters?: Record<string, unknown> }) =>
    apiRequest<any>('/upf/industrial/build', { method: 'POST', body: JSON.stringify(body) }),
  executeIndustrialExchange: (body: {
    protocolId: string;
    host: string;
    port: number;
    requestHex?: string;
    operation?: string;
    parameters?: Record<string, unknown>;
  }) => apiRequest<any>('/upf/industrial/exchange', { method: 'POST', body: JSON.stringify(body) }),

  // Unified Linux & Android Privilege Execution Environments (EAC)
  getPrivilegeEnvironments: (deviceId?: string) =>
    apiRequest<any>(deviceId ? `/eac/privilege-environments?deviceId=${encodeURIComponent(deviceId)}` : '/eac/privilege-environments'),
  getHardwarePrivilegeAssessment: (deviceId?: string) =>
    apiRequest<any>(
      deviceId
        ? `/eac/hardware-privilege-assessment?deviceId=${encodeURIComponent(deviceId)}`
        : '/eac/hardware-privilege-assessment'
    ),
  resolvePrivilegePathway: (body: {
    actionId?: string;
    requiredPrivilege: string;
    targetPlatform: 'linux' | 'android';
    targetDeviceId?: string;
    androidContext?: Record<string, unknown>;
  }) => apiRequest<any>('/eac/privilege-environments/resolve', { method: 'POST', body: JSON.stringify(body) }),
  executePrivilegePathway: (body: { operationKey: string; targetDeviceId?: string; androidContext?: Record<string, unknown> }) =>
    apiRequest<any>('/eac/privilege-environments/execute', { method: 'POST', body: JSON.stringify(body) }),

  // Universal Device Capability Registry (UDCR) & Global Manufacturer Ecosystem
  getUdcrOverview: () => apiRequest<any>('/discovery/udcr'),
  ingestUdcrDevice: (body: Record<string, unknown>) =>
    apiRequest<any>('/discovery/udcr/ingest', { method: 'POST', body: JSON.stringify(body) }),
  advanceUdcrStage: (deviceId: string, body: Record<string, unknown>) =>
    apiRequest<any>(`/discovery/udcr/${encodeURIComponent(deviceId)}/stage`, { method: 'POST', body: JSON.stringify(body) }),
  getEcosystemOverview: () => apiRequest<any>('/discovery/ecosystem'),
  resolveEcosystemIntegration: (body: { deviceId?: string; usbVendorId?: string; manufacturerQuery?: string; protocolHint?: string }) =>
    apiRequest<any>('/discovery/ecosystem/resolve', { method: 'POST', body: JSON.stringify(body) }),

  // Universal Operational Intelligence Architecture (Catalogue + UOIC + UECL + ARE)
  getOperationsOverview: () => apiRequest<any>('/operations/overview'),
  getOperationsAudit: () => apiRequest<any>('/operations/audit'),
  getOperationsEnvironment: (params?: { deviceId?: string; systemId?: string }) => {
    const qs = new URLSearchParams();
    if (params?.deviceId) qs.set('deviceId', params.deviceId);
    if (params?.systemId) qs.set('systemId', params.systemId);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<any>(`/operations/environment${suffix}`);
  },
  compileOperationIntent: (body: Record<string, unknown>) =>
    apiRequest<any>('/operations/compile', { method: 'POST', body: JSON.stringify(body) }),
  validateOperationIR: (ir: unknown) =>
    apiRequest<any>('/operations/validate-ir', { method: 'POST', body: JSON.stringify({ ir }) }),
  executeSingleOperation: (body: Record<string, unknown>) =>
    apiRequest<any>('/operations/execute-single', { method: 'POST', body: JSON.stringify(body) }),
  createAutonomousRoutine: (body: Record<string, unknown>) =>
    apiRequest<any>('/operations/routines', { method: 'POST', body: JSON.stringify(body) }),
  approveAutonomousRoutine: (routineId: string, note?: string) =>
    apiRequest<any>(`/operations/routines/${encodeURIComponent(routineId)}/approve`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  runAutonomousRoutine: (routineId: string, triggerReason?: string) =>
    apiRequest<any>(`/operations/routines/${encodeURIComponent(routineId)}/run`, {
      method: 'POST',
      body: JSON.stringify({ triggerReason }),
    }),
  suspendAutonomousRoutine: (routineId: string, reason?: string) =>
    apiRequest<any>(`/operations/routines/${encodeURIComponent(routineId)}/suspend`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  resumeAutonomousRoutine: (routineId: string) =>
    apiRequest<any>(`/operations/routines/${encodeURIComponent(routineId)}/resume`, {
      method: 'POST',
      body: '{}',
    }),
  revokeAutonomousRoutine: (routineId: string, reason?: string) =>
    apiRequest<any>(`/operations/routines/${encodeURIComponent(routineId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  emitOperationalEvent: (topic: string, payload?: Record<string, unknown>) =>
    apiRequest<any>('/operations/events/emit', {
      method: 'POST',
      body: JSON.stringify({ topic, payload }),
    }),
  getOperationsBackends: () => apiRequest<any>('/operations/backends'),
  getOperationsCache: () => apiRequest<any>('/operations/cache'),
  invalidateOperationsCache: (reason?: string) =>
    apiRequest<any>('/operations/cache/invalidate', {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  getOperationsBridges: () => apiRequest<any>('/operations/bridges'),
  getOperationsProfiles: () => apiRequest<any>('/operations/profiles'),
  saveOperationsProfile: (body: Record<string, unknown>) =>
    apiRequest<any>('/operations/profiles', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  deleteOperationsProfile: (profileId: string) =>
    apiRequest<any>(`/operations/profiles/${encodeURIComponent(profileId)}/delete`, {
      method: 'POST',
      body: '{}',
    }),
  runOperationsBenchmarks: (iterations = 10) =>
    apiRequest<any>('/operations/benchmarks/run', {
      method: 'POST',
      body: JSON.stringify({ iterations }),
    }),

  // UDIDE — Universal Device Intelligence, Discovery Engine & Persistent Operational Memory
  getUdideOverview: () => apiRequest<any>('/udide/overview'),
  getUdideProviders: () => apiRequest<any>('/udide/providers'),
  udideSearch: (body: {
    query: string;
    manufacturer?: string;
    model?: string;
    productId?: string;
    usbVendorId?: string;
    usbProductId?: string;
    chipset?: string;
    protocolHint?: string;
    dimensions?: string[];
    providerIds?: string[];
    maxResultsPerProvider?: number;
  }) =>
    apiRequest<any>('/udide/search', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideResearchDevice: (body: {
    query?: string;
    udcrDeviceId?: string;
    manufacturer?: string;
    model?: string;
    productId?: string;
    hardwareRevision?: string;
    usbVendorId?: string;
    usbProductId?: string;
    chipset?: string;
    osName?: string;
    firmwareVersion?: string;
    protocolHint?: string;
    dimensions?: string[];
    providerIds?: string[];
  }) =>
    apiRequest<any>('/udide/research', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideUpsertEntity: (body: Record<string, unknown>) =>
    apiRequest<any>('/udide/entities', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideDeleteEntity: (entityId: string) =>
    apiRequest<any>(`/udide/entities/${encodeURIComponent(entityId)}`, {
      method: 'DELETE',
    }),
  udideGetCompatibility: (entityId: string) =>
    apiRequest<any>(`/udide/entities/${encodeURIComponent(entityId)}/compatibility`),
  udideGetKnowledgeGraph: (entityId: string, depth = 2) =>
    apiRequest<any>(`/udide/entities/${encodeURIComponent(entityId)}/graph?depth=${depth}`),
  udideFillKnowledgeGaps: (entityId: string, providerIds?: string[]) =>
    apiRequest<any>(`/udide/entities/${encodeURIComponent(entityId)}/fill-gaps`, {
      method: 'POST',
      body: JSON.stringify({ providerIds }),
    }),
  udideSaveBinarySpec: (body: Record<string, unknown>) =>
    apiRequest<any>('/udide/binary-specs', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideVerifyClaim: (
    claimId: string,
    body: {
      outcome: 'passed' | 'failed' | 'inconclusive';
      method: 'physical_hardware_test' | 'protocol_capture_validation' | 'isolated_decoder_test' | 'driver_conformance';
      hardwareRevision?: string;
      firmwareVersion?: string;
      testConditions: string;
      notes?: string;
    }
  ) =>
    apiRequest<any>(`/udide/claims/${encodeURIComponent(claimId)}/verify`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideAdaptiveAnalyze: (body: {
    deviceLabel: string;
    usbVendorId?: string;
    usbProductId?: string;
    chipsetHint?: string;
    interfaceHint?: string;
    sampleFrameHex?: string;
    sampleFrameUtf8?: string;
    providerIds?: string[];
  }) =>
    apiRequest<any>('/udide/adaptive-analyze', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideConsultDevice: (body: {
    deviceRef: string;
    manufacturer?: string;
    model?: string;
    usbVendorId?: string;
    chipset?: string;
    hardwareRevision?: string;
    firmwareVersion?: string;
    subjectSystemId?: string;
  }) =>
    apiRequest<any>('/udide/consult', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideRecordConnection: (body: {
    deviceIdentityRef: string;
    entityId?: string;
    connectionMethod: string;
    transport: string;
    config?: Record<string, unknown>;
    prerequisites?: string[];
    compatibleSoftwareVersions?: string[];
    hardwareRevision?: string;
    firmwareVersion?: string;
    establishmentResult: 'succeeded' | 'failed' | 'degraded';
    knownLimitations?: string[];
    approvedFallbackMethods?: string[];
  }) =>
    apiRequest<any>('/udide/memory/connections', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideMarkConnectionOutdated: (recordId: string, reason: string) =>
    apiRequest<any>(`/udide/memory/connections/${encodeURIComponent(recordId)}/outdated`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  udideRecordOperation: (body: {
    requestedOperation: string;
    deviceOrSubsystemRef: string;
    entityId?: string;
    approvedExecutionPath: string;
    outcome: 'succeeded' | 'failed' | 'partially_succeeded' | 'aborted';
    failureCategory?: string;
    errorSummary?: string;
    recoveryOutcome?: string;
    evidenceSummary: string;
    hardwareRevision?: string;
    firmwareVersion?: string;
  }) =>
    apiRequest<any>('/udide/memory/operations', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  udideExportSnapshot: () => apiRequest<any>('/udide/export'),

  // Collaborative Multi-Model AI Intelligence Engine
  getIntelligenceOverview: () => apiRequest<any>('/intelligence/overview'),
  runIntelligenceSession: (body: {
    prompt: string;
    mode?: string;
    providerIds?: string[];
    deviceRef?: string;
    entityId?: string;
    includeUdideResearch?: boolean;
    maxDiscussionRounds?: number;
    budgetLimitUsd?: number;
    timeoutMs?: number;
    stopOnConsensus?: boolean;
    dataSharingOverride?: 'local_only' | 'redacted_technical' | 'full_non_secret';
  }) =>
    apiRequest<any>('/intelligence/sessions', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  cancelIntelligenceSession: (sessionId: string) =>
    apiRequest<any>(`/intelligence/sessions/${encodeURIComponent(sessionId)}/cancel`, {
      method: 'POST',
      body: '{}',
    }),
  deleteIntelligenceSession: (sessionId: string) =>
    apiRequest<any>(`/intelligence/sessions/${encodeURIComponent(sessionId)}`, {
      method: 'DELETE',
    }),
  arbitrateIntelligenceSession: (
    sessionId: string,
    body: {
      capabilityId?: string;
      operationId?: string;
      preferredSystemId?: string;
      deviceIdentityRef?: string;
    } = {}
  ) =>
    apiRequest<any>(`/intelligence/sessions/${encodeURIComponent(sessionId)}/arbitrate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateAiProviderConfig: (
    providerId: string,
    patch: {
      enabled?: boolean;
      modelId?: string;
      maxCostUsdPerSession?: number;
      maxContextChars?: number;
      timeoutMs?: number;
      dataSharingPolicy?: 'local_only' | 'redacted_technical' | 'full_non_secret';
    }
  ) =>
    apiRequest<any>(`/intelligence/providers/${encodeURIComponent(providerId)}/config`, {
      method: 'POST',
      body: JSON.stringify(patch),
    }),
  updateIntelligenceGovernance: (patch: {
    defaultMaxDiscussionRounds?: number;
    hardCapDiscussionRounds?: number;
    defaultSessionBudgetUsd?: number;
    defaultTimeoutMs?: number;
    defaultExternalDataSharing?: 'local_only' | 'redacted_technical' | 'full_non_secret';
    allowBackgroundContinuousKnowledge?: boolean;
    backgroundResearchRateLimitPerHour?: number;
    retentionDays?: number;
  }) =>
    apiRequest<any>('/intelligence/governance', {
      method: 'POST',
      body: JSON.stringify(patch),
    }),

  // General Intelligence Layer (GIL)
  getGilOverview: () => apiRequest<any>('/intelligence/gil/overview'),
  gilObserve: (body: {
    captureEnvironment?: boolean;
    adapterIds?: string[];
    domain?: string;
    subjectRef?: string;
    attributeKey?: string;
    statement?: string;
    epistemicOrigin?: 'physically_observed' | 'directly_observed' | 'verified' | 'inferred' | 'simulated';
    sourceKind?: string;
    sourceRef?: string;
    confidence?: number;
    scope?: string;
    validUntilIso?: string;
    cycleId?: string;
  }) =>
    apiRequest<any>('/intelligence/gil/observe', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilFormulateHypothesis: (body: {
    domain: string;
    subjectRef: string;
    unknownCondition: string;
    explanations: Array<{ statement: string; initialConfidence?: number }>;
    distinguishingEvidenceNeeded: string[];
    scope?: string;
    validUntilIso?: string;
    cycleId?: string;
  }) =>
    apiRequest<any>('/intelligence/gil/hypotheses', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilRequestHypothesisVerification: (
    hypothesisId: string,
    body: {
      method: string;
      description: string;
      requiredPermissions?: string[];
      targetSystemId?: string;
      safetyConstraints?: string[];
    }
  ) =>
    apiRequest<any>(`/intelligence/gil/hypotheses/${encodeURIComponent(hypothesisId)}/request-verification`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilEvaluateHypothesis: (
    hypothesisId: string,
    body: {
      outcome: 'supported' | 'refuted' | 'inconclusive' | 'revalidation_required';
      evidenceSummary: string;
      epistemicOrigin: 'physically_observed' | 'directly_observed' | 'verified' | 'inferred' | 'simulated';
      selectedExplanationId?: string;
      supportingObservationIds?: string[];
      confidenceOverride?: number;
    }
  ) =>
    apiRequest<any>(`/intelligence/gil/hypotheses/${encodeURIComponent(hypothesisId)}/evaluate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilGenerateRecommendation: (body: {
    domain: string;
    subjectRef: string;
    objective: string;
    proposedCapabilityId?: string;
    proposedOperationId?: string;
    preferredSystemId?: string;
    requiredScopes?: string[];
    collaborativeSessionId?: string;
    cycleId?: string;
  }) =>
    apiRequest<any>('/intelligence/gil/recommend', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilCoordinateRecommendation: (
    recommendationId: string,
    body: {
      explicitOperatorApproval: boolean;
      executeNow?: boolean;
      operationInput?: Record<string, unknown>;
    }
  ) =>
    apiRequest<any>(`/intelligence/gil/recommendations/${encodeURIComponent(recommendationId)}/coordinate`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilReflect: (body: {
    domain: string;
    subjectRef: string;
    operationRef: string;
    expectedOutcome: string;
    actualOutcome: string;
    succeeded: boolean;
    epistemicOrigin?: 'physically_observed' | 'directly_observed' | 'verified' | 'inferred' | 'simulated';
    lessonLearned: string;
    recommendationId?: string;
    hypothesisId?: string;
    validUntilIso?: string;
    cycleId?: string;
  }) =>
    apiRequest<any>('/intelligence/gil/reflect', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilReevaluate: () =>
    apiRequest<any>('/intelligence/gil/reevaluate', {
      method: 'POST',
      body: '{}',
    }),
  gilStartCycle: (body: { domain: string; subjectRef: string; objective: string; readOnlyMode?: boolean }) =>
    apiRequest<any>('/intelligence/gil/cycles', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilAdvanceCycle: (
    cycleId: string,
    body: { nextStage: string; note: string; pauseForHuman?: boolean }
  ) =>
    apiRequest<any>(`/intelligence/gil/cycles/${encodeURIComponent(cycleId)}/advance`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  gilTerminateCycle: (cycleId: string, reason: string) =>
    apiRequest<any>(`/intelligence/gil/cycles/${encodeURIComponent(cycleId)}/terminate`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  getUmadeOverview: () => apiRequest<any>('/umade/overview'),
  selectUmadeBinary: (body: { componentId: string; version?: string; preferredTranslationEngine?: string }) =>
    apiRequest<any>('/umade/select', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  deployUmadeBinary: (body: {
    componentId: string;
    version?: string;
    targetNodeId?: string;
    allowTranslation?: boolean;
    executeAfterVerify?: boolean;
  }) =>
    apiRequest<any>('/umade/deploy', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  rollbackUmadeComponent: (body: { componentId: string; targetNodeId: string; reason?: string }) =>
    apiRequest<any>('/umade/rollback', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  revokeUmadeTarget: (body: { targetType: 'publisher' | 'entry' | 'sha256'; targetId: string; reason: string }) =>
    apiRequest<any>('/umade/revoke', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  registerUmadePublisher: (body: { publisherId: string; displayName: string; keyId: string; publicKeyPem: string }) =>
    apiRequest<any>('/umade/publishers', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getUecteHardware: () => apiRequest<any>('/umade/hardware'),
  planUecteExecution: (body: {
    componentId: string;
    requiredAccelerator?: string;
    allowRemotePeers?: boolean;
    version?: string;
  }) =>
    apiRequest<any>('/umade/plan', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  delegateUecteRemote: (body: {
    componentId: string;
    targetPeerNodeId: string;
    entryId?: string;
    requiredAccelerator?: string;
    timeoutMs?: number;
  }) =>
    apiRequest<any>('/umade/delegate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getUecteDelegations: () => apiRequest<{ delegations: any[] }>('/umade/delegations'),

  // Central Intelligence Supervisor
  getSupervisorStatus: () => apiRequest<any>('/brain/supervisor/status'),
  runSupervisorCycle: () =>
    apiRequest<any>('/brain/supervisor/cycle', {
      method: 'POST',
      body: '{}',
    }),
  resolveSupervisorProposal: (proposalId: string, decision: 'approve' | 'reject', note?: string) =>
    apiRequest<any>(`/brain/supervisor/proposals/${encodeURIComponent(proposalId)}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ decision, note }),
    }),
  updateSupervisorPolicy: (
    actionKind: string,
    patch: { autonomousAllowed?: boolean; requireOperatorApproval?: boolean; maxPriorityAutoExecute?: number }
  ) =>
    apiRequest<any>(`/brain/supervisor/policies/${encodeURIComponent(actionKind)}`, {
      method: 'POST',
      body: JSON.stringify(patch),
    }),
  ingestSupervisorTelemetry: (body: {
    sourceNodeId?: string;
    batteryPct?: number;
    isCharging?: boolean;
    thermalStatus?: 'nominal' | 'moderate' | 'severe' | 'critical' | 'unknown';
  }) =>
    apiRequest<any>('/brain/supervisor/telemetry', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  // Operational Device Sessions — Live Connect, Operations & Execution
  connectDiscoveredDevice: (body: {
    systemId: string;
    name: string;
    classification?: string;
    transportKind?: 'udca_peer_http' | 'http_endpoint' | 'tcp_socket' | 'adb_android' | 'detected_only';
    connectorCategory?: string;
    endpointUri: string;
    manufacturerName?: string;
    adbSerial?: string;
    authBearerToken?: string;
    discoveredVia?: string;
    liveDetails?: Record<string, unknown>;
  }) =>
    apiRequest<any>('/devices/connect', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getDeviceOperations: (systemId: string) =>
    apiRequest<any>(`/devices/${encodeURIComponent(systemId)}/operations`),
  executeDeviceOperation: (
    systemId: string,
    body: { operationId: string; parameters?: Record<string, unknown>; title?: string }
  ) =>
    apiRequest<any>(`/devices/${encodeURIComponent(systemId)}/execute`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getCoordinationOverview: () => apiRequest<any>('/coordination/overview'),
  getMultipathCapabilities: () => apiRequest<any>('/network/multipath/capabilities'),
  publishSharedTuple: (space: string, fields: unknown[], ttlSeconds?: number) =>
    apiRequest<any>('/distributed-extensions/tuples', {
      method: 'POST',
      body: JSON.stringify({ operation: 'out', space, fields, ttlSeconds }),
    }),

  // UBDE — Universal Binary Decoding & Encoding Engine
  getUbdeOverview: () => apiRequest<any>('/ubde/overview'),
  ubdeInspect: (body: {
    hex?: string;
    base64?: string;
    utf8?: string;
    endianness?: 'BE' | 'LE';
    checksumAlgorithm?: string;
    expectedChecksumHex?: string;
  }) =>
    apiRequest<any>('/ubde/inspect', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeDecode: (body: {
    hex?: string;
    base64?: string;
    utf8?: string;
    format?: string;
    schemaId?: string;
    endianness?: 'BE' | 'LE';
    tlvBerMode?: boolean;
    checksumAlgorithm?: string;
  }) =>
    apiRequest<any>('/ubde/decode', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeEncode: (body: {
    data: unknown;
    format: string;
    schemaId?: string;
    endianness?: 'BE' | 'LE';
    tlvBerMode?: boolean;
    canonical?: boolean;
    appendChecksum?: string;
  }) =>
    apiRequest<any>('/ubde/encode', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeTranslate: (body: {
    hex?: string;
    base64?: string;
    sourceFormat?: string;
    targetFormat: string;
    sourceSchemaId?: string;
    targetSchemaId?: string;
    appendChecksum?: string;
    transmit?: boolean;
    targetSystemId?: string;
    targetOperationId?: string;
  }) =>
    apiRequest<any>('/ubde/translate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeRegisterSchema: (body: Record<string, unknown>) =>
    apiRequest<any>('/ubde/schemas', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeCreateStream: (body: { framingMode: string; format?: string; schemaId?: string; delimiterHex?: string }) =>
    apiRequest<any>('/ubde/streams', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeIngestStream: (streamId: string, body: { hex?: string; base64?: string }) =>
    apiRequest<any>(`/ubde/streams/${encodeURIComponent(streamId)}/ingest`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeCloseStream: (streamId: string) =>
    apiRequest<any>(`/ubde/streams/${encodeURIComponent(streamId)}`, {
      method: 'DELETE',
    }),
  ubdeSemanticCompress: (body: Record<string, unknown>) =>
    apiRequest<any>('/ubde/semantic/compress', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeSemanticDecompress: (body: { hex?: string; base64?: string }) =>
    apiRequest<any>('/ubde/semantic/decompress', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeVerifyProvisional: (candidateId: string, testVectors?: unknown[]) =>
    apiRequest<any>(`/ubde/provisional/${encodeURIComponent(candidateId)}/verify`, {
      method: 'POST',
      body: JSON.stringify({ testVectors }),
    }),
  ubdeMathAnalyze: (body: { hex?: string; base64?: string; sourceLabel?: string; budget?: Record<string, unknown> }) =>
    apiRequest<any>('/ubde/math/analyze', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeMathDifferential: (samples: Array<{ hex: string; variables?: Record<string, number | string | boolean> }>) =>
    apiRequest<any>('/ubde/math/differential', {
      method: 'POST',
      body: JSON.stringify({ samples }),
    }),
  ubdeResearchRevisit: (researchId: string, samples?: Array<{ hex: string; variables?: Record<string, unknown> }>) =>
    apiRequest<any>(`/ubde/math/research/${encodeURIComponent(researchId)}/revisit`, {
      method: 'POST',
      body: JSON.stringify({ samples }),
    }),
  ubdeLabInvestigate: (body: {
    samples?: Array<{ sampleId?: string; hex?: string; base64?: string; utf8?: string; variables?: Record<string, unknown> }>;
    hex?: string;
    sourceLabel?: string;
    maxTimeMs?: number;
  }) =>
    apiRequest<any>('/ubde/lab/investigate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeLabReports: () => apiRequest<any>('/ubde/lab/reports'),
  ubdeModbusParse: (body: { hex?: string; base64?: string }) =>
    apiRequest<any>('/ubde/modbus/parse', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeSrceOverview: () => apiRequest<any>('/ubde/srce/overview'),
  ubdeSrceBenchmark: () => apiRequest<any>('/ubde/srce/benchmark'),
  ubdeSrceRetrieve: (entryId: string, level: 1 | 2 | 3 | 4) =>
    apiRequest<any>(`/ubde/srce/retrieve/${encodeURIComponent(entryId)}?level=${level}`),
  ubdeSrceRegister: (body: Record<string, unknown>) =>
    apiRequest<any>('/ubde/srce/register', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  ubdeSrceCompare: (body: { hex?: string; conceptIds?: string[]; domainFilter?: string }) =>
    apiRequest<any>('/ubde/srce/compare', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  // Stage 2: Unified Experiential Knowledge Graph
  getKnowledgeGraphOverview: () => apiRequest<any>('/knowledge-graph/overview'),
  queryKnowledgeGraphNodes: (params?: { q?: string; kind?: string; provenance?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.q) qs.set('q', params.q);
    if (params?.kind) qs.set('kind', params.kind);
    if (params?.provenance) qs.set('provenance', params.provenance);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<any>(`/knowledge-graph/nodes${suffix}`);
  },
  getKnowledgeGraphContradictions: () => apiRequest<any>('/knowledge-graph/contradictions'),
  queryKnowledgeGraphPath: (from: string, to: string, maxHops = 4) =>
    apiRequest<any>(
      `/knowledge-graph/path?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&maxHops=${maxHops}`
    ),
  syncKnowledgeGraph: () =>
    apiRequest<any>('/knowledge-graph/sync', { method: 'POST', body: JSON.stringify({}) }),
  runKnowledgeGraphInference: () =>
    apiRequest<any>('/knowledge-graph/infer', { method: 'POST', body: JSON.stringify({}) }),
  reconstructKnowledgeGraphSrce: (entryId: string) =>
    apiRequest<any>(`/knowledge-graph/reconstruct/${encodeURIComponent(entryId)}`),
  // Stage 2: Automated Connection Intelligence
  getConnectionIntelligenceOverview: () => apiRequest<any>('/connections/intelligence/overview'),
  getVerifiedTransportsForDestination: (systemId: string) =>
    apiRequest<any>(`/connections/intelligence/verified/${encodeURIComponent(systemId)}`),
  discoverConnectionTransports: (targetSystemId?: string) =>
    apiRequest<any>('/connections/intelligence/discover', {
      method: 'POST',
      body: JSON.stringify({ targetSystemId }),
    }),
  probeConnectionTransport: (transportId: string, subjectSystemId?: string) =>
    apiRequest<any>('/connections/intelligence/probe', {
      method: 'POST',
      body: JSON.stringify({ transportId, subjectSystemId }),
    }),
  establishOptimalConnection: (body: {
    targetSystemId: string;
    subjectSystemId?: string;
    leaseMode?: 'exclusive' | 'shared';
    preferredTransportId?: string;
  }) =>
    apiRequest<any>('/connections/intelligence/establish', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  verifyConnectionSession: (sessionId: string) =>
    apiRequest<any>(`/connections/intelligence/sessions/${encodeURIComponent(sessionId)}/verify`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
  closeConnectionSession: (sessionId: string, reason?: string) =>
    apiRequest<any>(`/connections/intelligence/sessions/${encodeURIComponent(sessionId)}/close`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  // Capability Discovery & Specialist Prompt Catalogue
  getCapabilityDiscoveryOverview: () => apiRequest<any>('/capability-discovery/overview'),
  listCapabilityDiscoveryEntries: (q?: string) =>
    apiRequest<any>(`/capability-discovery/entries${q ? `?q=${encodeURIComponent(q)}` : ''}`),
  getCapabilityDiscoveryReport: () => apiRequest<any>('/capability-discovery/report'),
  updateCapabilityDiscoveryStatus: (entryId: string, lifecycleStatus: string, reviewerNote?: string) =>
    apiRequest<any>(`/capability-discovery/entries/${encodeURIComponent(entryId)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ lifecycleStatus, reviewerNote }),
    }),
  // Verified Wave-1 Engines: Red-Team Gate, MDL Grammar, L* Mealy, CRDT+HLC, CSP Scheduler
  getAdvancedIntelligenceOverview: () => apiRequest<any>('/advanced-intelligence/overview'),
  getRedTeamOverview: () => apiRequest<any>('/redteam/overview'),
  runRedTeamVerificationGate: (body?: { categories?: string[] }) =>
    apiRequest<any>('/redteam/run', {
      method: 'POST',
      body: JSON.stringify(body ?? {}),
    }),
  getMdlGrammarOverview: () => apiRequest<any>('/ubde/mdl/overview'),
  runMdlGrammarInference: (body: { samplesHex: string[]; corpusLabel?: string }) =>
    apiRequest<any>('/ubde/mdl/infer', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getLStarOverview: () => apiRequest<any>('/protocol/lstar/overview'),
  runLStarMealyLearning: (body: {
    preset?: 'auth_handshake_5state' | 'modbus_session_6state' | 'protocol_12state';
    customModel?: any;
    budget?: { maxQueries?: number; maxStates?: number; maxWallClockMs?: number };
  }) =>
    apiRequest<any>('/protocol/lstar/learn', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getCrdtHlcOverview: () => apiRequest<any>('/hybrid/crdt-hlc/overview'),
  setCrdtHlcRegister: (body: { key: string; value: unknown; preserveConflicts?: boolean }) =>
    apiRequest<any>('/hybrid/crdt-hlc/register', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  simulateCrdtHlcPartition: (body?: { nodeCount?: number; maxClockSkewMs?: number }) =>
    apiRequest<any>('/hybrid/crdt-hlc/simulate-partition', {
      method: 'POST',
      body: JSON.stringify(body ?? {}),
    }),
  getCspSchedulerOverview: () => apiRequest<any>('/coordination/csp-scheduler/overview'),
  solveCspSchedule: (body: { tasks: any[]; softClauses?: any[]; options?: any }) =>
    apiRequest<any>('/coordination/csp-scheduler/solve', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  // Brain Communication Interface (BCI) & Graduated Autonomy (Levels 0-5)
  getBciOverview: () => apiRequest<any>('/brain/bci/overview'),
  listBciThreads: (limit = 20) => apiRequest<{ threads: any[] }>(`/brain/bci/threads?limit=${limit}`),
  getBciThread: (threadId: string) =>
    apiRequest<{ thread: any; messages: any[] }>(`/brain/bci/threads/${encodeURIComponent(threadId)}`),
  sendBciMessage: (body: {
    text: string;
    threadId?: string;
    inputMode?: 'text' | 'voice';
    targetSystemId?: string;
  }) =>
    apiRequest<any>('/brain/bci/message', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  interruptBci: (body: {
    threadId?: string;
    taskId?: string;
    action?: 'stop_speaking' | 'pause_task' | 'cancel_task' | 'redirect';
    newInstruction?: string;
  }) =>
    apiRequest<any>('/brain/bci/interrupt', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  listBciTasks: (limit = 30) => apiRequest<{ tasks: any[] }>(`/brain/bci/tasks?limit=${limit}`),
  controlBciTask: (taskId: string, action: 'pause' | 'resume' | 'cancel', reason?: string) =>
    apiRequest<any>(`/brain/bci/tasks/${encodeURIComponent(taskId)}/control`, {
      method: 'POST',
      body: JSON.stringify({ action, reason }),
    }),
  listBciEscalations: (pendingOnly = false) =>
    apiRequest<{ escalations: any[] }>(`/brain/bci/escalations${pendingOnly ? '?pending=true' : ''}`),
  resolveBciEscalation: (
    escalationId: string,
    decision: 'approve_once' | 'approve_envelope' | 'reject',
    note?: string
  ) =>
    apiRequest<any>(`/brain/bci/escalations/${encodeURIComponent(escalationId)}/resolve`, {
      method: 'POST',
      body: JSON.stringify({ decision, note }),
    }),
  getAutonomyEnvelopes: () => apiRequest<any>('/brain/autonomy/envelopes'),
  setGlobalAutonomyLevel: (level: 0 | 1 | 2 | 3 | 4) =>
    apiRequest<{ globalAutonomyLevel: number }>('/brain/autonomy/level', {
      method: 'PUT',
      body: JSON.stringify({ level }),
    }),
  upsertAutonomyEnvelope: (envelopeId: string, body: Record<string, unknown>) =>
    apiRequest<any>(`/brain/autonomy/envelopes/${encodeURIComponent(envelopeId)}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  revokeAutonomyEnvelope: (envelopeId: string, reason?: string) =>
    apiRequest<any>(`/brain/autonomy/envelopes/${encodeURIComponent(envelopeId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  // Global Connectivity Atlas (Transport, Protocol, Relay & Corridor Configuration)
  getAtlasOverview: () => apiRequest<any>('/atlas/overview'),
  listAtlasRelays: (includeRevoked = false) =>
    apiRequest<{ relays: any[] }>(`/atlas/relays?includeRevoked=${includeRevoked ? 'true' : 'false'}`),
  syncAtlasPlatform: () =>
    apiRequest<any>('/atlas/sync/platform', {
      method: 'POST',
      body: '{}',
    }),
  pruneAtlasExpired: () =>
    apiRequest<any>('/atlas/prune', {
      method: 'POST',
      body: '{}',
    }),
  revokeAtlasRelay: (nodeId: string, reason?: string) =>
    apiRequest<any>(`/atlas/relays/${encodeURIComponent(nodeId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason: reason ?? 'Revoked from Atlas configuration' }),
    }),
};

/**
 * Subscribes to live Server-Sent Events from `/api/v1/stream/events`.
 * Safely no-ops in non-browser environments or when EventSource is unavailable.
 */
export function subscribeOperationalEvents(
  listener: (evt: { eventType: 'init' | 'operational_event'; payload: any }) => void
): () => void {
  if (typeof window === 'undefined' || typeof EventSource === 'undefined') {
    return () => {};
  }
  const source = new EventSource('/api/v1/stream/events');
  const handleInit = (e: MessageEvent) => {
    try {
      listener({ eventType: 'init', payload: JSON.parse(e.data) });
    } catch {
      // Ignore malformed frame
    }
  };
  const handleOp = (e: MessageEvent) => {
    try {
      listener({ eventType: 'operational_event', payload: JSON.parse(e.data) });
    } catch {
      // Ignore malformed frame
    }
  };
  source.addEventListener('init', handleInit as EventListener);
  source.addEventListener('operational_event', handleOp as EventListener);
  return () => {
    source.removeEventListener('init', handleInit as EventListener);
    source.removeEventListener('operational_event', handleOp as EventListener);
    source.close();
  };
}

