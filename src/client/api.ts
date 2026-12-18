/**
 * Typed HTTP client for SoSC UIF v1.0 Backend (/api/v1/*).
 * Holds the server-issued operator Bearer token strictly in JavaScript memory
 * (never in localStorage or sessionStorage). Never auto-mints sessions without credentials.
 */

export type NavSectionId =
  | 'overview'
  | 'discovery'
  | 'registry'
  | 'capabilities'
  | 'connectors'
  | 'communication'
  | 'security'
  | 'orchestration'
  | 'udca'
  | 'developer'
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

  const res = await fetch(`/api/v1${path}`, { ...init, headers });
  const text = await res.text();
  const parsed = text ? JSON.parse(text) : {};

  if (!res.ok) {
    if (res.status === 401 && !options?.skipAuthTrigger && method !== 'GET') {
      operatorToken = null;
      currentOperatorId = null;
      notifyAuthRequired();
    }
    throw new Error(parsed?.error?.message || `API error ${res.status}`);
  }
  return parsed as T;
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
};
