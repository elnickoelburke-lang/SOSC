import express, { Request, Response, Router } from 'express';
import os from 'node:os';
import {
  CONNECTOR_CATEGORY_CATALOG,
  EXAMPLE_CONTRACTS,
  PresentationEncoding,
  SoSCPlatform,
  TransportProtocol,
  USICContract,
  validateUSICContract,
} from '../core/index.js';
import { createAndroidProjectZipBundle, inspectAndroidPackagingStatus } from './android-packager.js';
import { OperatorSessionGuard } from './auth-middleware.js';

const ACTIVE_BUS_TRANSPORTS = new Set<TransportProtocol>([
  'in_process_bus',
  'tcp',
  'udp',
  'http',
  'rest',
  'websocket',
]);

function getOperatorId(req: Request): string {
  const sess = (req as Request & { operatorSession?: { operatorId: string } }).operatorSession;
  return sess?.operatorId ?? 'operator.console';
}

function sendError(res: Response, status: number, code: string, message: string): void {
  res.status(status).json({ error: { code, message } });
}

export interface ApiRouterOptions {
  passcodeOverride?: string;
  sessionGuard?: OperatorSessionGuard;
}

/**
 * Versioned Backend REST API (/api/v1/*) backed strictly by SoSCPlatform.
 * Zero simulated endpoints, zero fabricated telemetry, and verified operator auth.
 */
export function createApiRouter(
  platform: SoSCPlatform,
  options: ApiRouterOptions = {}
): { router: Router; sessionGuard: OperatorSessionGuard } {
  const router = express.Router();
  const sessionGuard =
    options.sessionGuard ??
    new OperatorSessionGuard({
      storage: platform.storage,
      passcodeOverride: options.passcodeOverride,
    });

  // 0. VERIFIED OPERATOR AUTHENTICATION (Never mints tokens without credential verification)
  router.get('/auth/status', (req: Request, res: Response) => {
    res.json(sessionGuard.getAuthStatus(req.header('Authorization')));
  });

  router.post('/auth/claim', async (req: Request, res: Response) => {
    try {
      const rawOp = typeof req.body?.operatorId === 'string' ? req.body.operatorId.trim() : 'operator.admin';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const session = await sessionGuard.claimFirstRunOperator(rawOp, password);
      await platform.security.recordAudit({
        category: 'authentication',
        actorId: session.operatorId,
        action: 'operator_first_run_claim',
        outcome: 'allowed',
        details: { mode: session.mode, sessionId: session.sessionId },
      });
      res.status(201).json(session);
    } catch (err) {
      const typed = err as Error & { statusCode?: number; code?: string };
      await platform.security.recordAudit({
        category: 'authentication',
        actorId: typeof req.body?.operatorId === 'string' ? req.body.operatorId.slice(0, 64) : 'unknown',
        action: 'operator_first_run_claim',
        outcome: 'denied',
        details: { reason: typed.code ?? 'CLAIM_FAILED' },
      });
      sendError(res, typed.statusCode ?? 400, typed.code ?? 'CLAIM_ERROR', typed.message);
    }
  });

  router.post('/auth/login', async (req: Request, res: Response) => {
    const rawOp = typeof req.body?.operatorId === 'string' ? req.body.operatorId.trim() : undefined;
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const clientKey = req.ip || 'local';
    try {
      const session = await sessionGuard.authenticateOperator(rawOp, password, clientKey);
      await platform.security.recordAudit({
        category: 'authentication',
        actorId: session.operatorId,
        action: 'operator_login',
        outcome: 'allowed',
        details: { mode: session.mode, sessionId: session.sessionId },
      });
      res.status(200).json(session);
    } catch (err) {
      const typed = err as Error & { statusCode?: number; code?: string };
      const isRateLimited = typed.message.toLowerCase().includes('too many');
      await platform.security.recordAudit({
        category: 'authentication',
        actorId: rawOp?.slice(0, 64) || 'unknown',
        action: 'operator_login',
        outcome: 'denied',
        details: { reason: isRateLimited ? 'RATE_LIMITED' : typed.code ?? 'INVALID_CREDENTIALS' },
      });
      sendError(
        res,
        isRateLimited ? 429 : typed.statusCode ?? 401,
        isRateLimited ? 'RATE_LIMITED' : typed.code ?? 'INVALID_CREDENTIALS',
        typed.message
      );
    }
  });

  router.post('/auth/logout', sessionGuard.requireOperatorSession, async (req: Request, res: Response) => {
    const operatorId = getOperatorId(req);
    const revoked = sessionGuard.revokeSessionByHeader(req.header('Authorization'));
    await platform.security.recordAudit({
      category: 'authentication',
      actorId: operatorId,
      action: 'operator_logout',
      outcome: 'recorded',
      details: { revoked },
    });
    res.json({ loggedOut: revoked });
  });

  // 1. SYSTEM OVERVIEW
  router.get('/overview', async (_req, res) => {
    try {
      res.json(await platform.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'OVERVIEW_ERROR', (err as Error).message);
    }
  });

  // 2. SYSTEM DISCOVERY (Genuine local host inspection & live remote HTTP probes only)
  router.get('/discovery/history', (_req, res) => {
    res.json({ history: platform.registry.getDiscoveryHistory(50) });
  });

  router.post('/discovery/local-host', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      res.json(await platform.discoverLocalHost());
    } catch (err) {
      sendError(res, 400, 'DISCOVERY_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/remote-http', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const targetUrl = typeof req.body?.targetUrl === 'string' ? req.body.targetUrl.trim() : '';
      if (!targetUrl) {
        sendError(res, 400, 'INVALID_URL', 'targetUrl is required.');
        return;
      }
      res.json(await platform.discoverRemoteHttpEndpoint(targetUrl));
    } catch (err) {
      sendError(res, 400, 'DISCOVERY_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/register', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const type = req.body?.type;
      if (!['host_runtime', 'workspace_inbox', 'remote_rest', 'external_sdk'].includes(type)) {
        sendError(res, 400, 'INVALID_TYPE', 'type must be one of: host_runtime, workspace_inbox, remote_rest, external_sdk.');
        return;
      }
      const endpointUri = typeof req.body?.endpointUri === 'string' ? req.body.endpointUri : undefined;
      const result = await platform.registerConnectorByType(type, { endpointUri });
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'REGISTRATION_ERROR', (err as Error).message);
    }
  });

  // Real disk file staging for host workspace exports (explicit user file creation)
  router.post('/workspace/files', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const fileName = typeof req.body?.fileName === 'string' ? req.body.fileName.trim() : '';
      const content = typeof req.body?.content === 'string' ? req.body.content : '';
      if (!fileName) {
        sendError(res, 400, 'INVALID_FILENAME', 'fileName is required.');
        return;
      }
      const created = await platform.writeHostExportFile(fileName, content);
      res.status(201).json(created);
    } catch (err) {
      sendError(res, 400, 'WORKSPACE_FILE_ERROR', (err as Error).message);
    }
  });

  // 3. SYSTEM REGISTRY
  router.get('/registry/systems', (req, res) => {
    const query = {
      capabilityId: typeof req.query.capabilityId === 'string' ? req.query.capabilityId : undefined,
      category: typeof req.query.category === 'string' ? req.query.category : undefined,
      classification: typeof req.query.classification === 'string' ? (req.query.classification as USICContract['classification']) : undefined,
      origin: typeof req.query.origin === 'string' ? (req.query.origin as USICContract['origin']) : undefined,
      operationalState: typeof req.query.operationalState === 'string' ? (req.query.operationalState as USICContract['operationalState']) : undefined,
      searchText: typeof req.query.q === 'string' ? req.query.q : undefined,
      includeExpired: req.query.includeExpired === 'true',
    };
    res.json({ systems: platform.registry.searchSystems(query) });
  });

  router.post('/registry/systems', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const contract = req.body?.contract as USICContract;
      const allowUpdate = Boolean(req.body?.allowUpdate);
      const validation = validateUSICContract(contract);
      if (!validation.valid) {
        res.status(422).json({ error: { code: 'INVALID_USIC_CONTRACT', message: 'USIC validation failed' }, validation });
        return;
      }
      await platform.security.registerIdentity(contract.systemId, contract.name, contract.origin, 'provisional');
      const result = await platform.registry.registerSystem(contract, { allowUpdate });
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'REGISTRY_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.delete('/registry/systems/:systemId', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const systemId = String(req.params.systemId);
      const connector = platform.connectors.getConnectorBySystemId(systemId);
      if (connector) {
        await platform.connectors.unregisterConnector(connector.connectorId);
      }
      await platform.bus.unregisterEndpoint(systemId);
      platform.hybrid.unregisterLocalSubsystem(systemId);
      await platform.hybrid.flush();
      const removed = await platform.registry.unregisterSystem(systemId);
      if (!removed) {
        sendError(res, 404, 'SYSTEM_NOT_FOUND', `System "${systemId}" not found.`);
        return;
      }
      res.json({ removed: true, systemId });
    } catch (err) {
      sendError(res, 400, 'UNREGISTER_ERROR', (err as Error).message);
    }
  });

  // 4. CAPABILITY EXPLORER
  router.get('/capabilities', (req, res) => {
    const query = {
      searchText: typeof req.query.q === 'string' ? req.query.q : undefined,
      category: typeof req.query.category === 'string' ? req.query.category : undefined,
      origin: typeof req.query.origin === 'string' ? (req.query.origin as USICContract['origin']) : undefined,
      verificationStatus:
        typeof req.query.status === 'string'
          ? (req.query.status as 'DECLARED' | 'AVAILABLE' | 'VERIFIED' | 'UNAVAILABLE')
          : undefined,
    };
    res.json({ capabilities: platform.registry.searchCapabilities(query) });
  });

  router.post('/capabilities/verify', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const { systemId, capabilityId } = req.body ?? {};
      if (typeof systemId !== 'string' || typeof capabilityId !== 'string') {
        sendError(res, 400, 'INVALID_INPUT', 'systemId and capabilityId are required.');
        return;
      }
      const updated = await platform.verifyCapability(systemId, capabilityId);
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'VERIFY_CAPABILITY_ERROR', (err as Error).message);
    }
  });

  // 5. CONNECTOR MANAGEMENT
  router.get('/connectors', async (_req, res) => {
    try {
      res.json({
        connectors: await platform.connectors.listConnectors(),
        categories: CONNECTOR_CATEGORY_CATALOG,
        logs: platform.connectors.getLogs(undefined, 80),
      });
    } catch (err) {
      sendError(res, 500, 'CONNECTORS_LIST_ERROR', (err as Error).message);
    }
  });

  router.post('/connectors/:connectorId/:action', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const connectorId = String(req.params.connectorId);
      const action = String(req.params.action);
      if (action === 'connect') {
        res.json(await platform.connectors.connectConnector(connectorId));
      } else if (action === 'disconnect') {
        res.json(await platform.connectors.disconnectConnector(connectorId));
      } else if (action === 'recover') {
        res.json(await platform.connectors.recoverConnector(connectorId));
      } else if (action === 'test') {
        res.json(await platform.connectors.testConnector(connectorId));
      } else if (action === 'health') {
        res.json(await platform.connectors.checkHealth(connectorId));
      } else if (action === 'config') {
        res.json(await platform.connectors.updateConfig(connectorId, req.body ?? {}));
      } else {
        sendError(res, 400, 'UNKNOWN_ACTION', `Unsupported connector action "${action}".`);
      }
    } catch (err) {
      sendError(res, 400, 'CONNECTOR_ACTION_ERROR', (err as Error).message);
    }
  });

  // 6. COMMUNICATION CENTRE & FULL 7-LAYER OSI STACK
  router.get('/communication', (_req, res) => {
    res.json({
      stats: platform.bus.getStats(),
      transports: platform.bus.getLiveTransportCatalog(),
      osiLayers: platform.getOsiStackSnapshot(),
      controlMessages: platform.bus.getMessages('control', 50),
      dataMessages: platform.bus.getMessages('data', 50),
      receipts: platform.bus.getReceipts(60),
      errors: platform.bus.getErrors(30),
    });
  });

  router.get('/communication/osi-stack', (_req, res) => {
    res.json({
      layers: platform.getOsiStackSnapshot(),
      transports: platform.bus.getLiveTransportCatalog(),
      stats: platform.bus.getStats(),
    });
  });

  router.post('/communication/send', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const {
        plane,
        sourceSystemId,
        targetSystemId,
        messageType,
        payloadType,
        payload,
        idempotencyKey,
        transport,
        presentationEncoding,
      } = req.body ?? {};
      if (typeof sourceSystemId !== 'string' || typeof targetSystemId !== 'string') {
        sendError(res, 400, 'INVALID_MESSAGE', 'sourceSystemId and targetSystemId are required.');
        return;
      }

      let selectedTransport: TransportProtocol | undefined;
      if (typeof transport === 'string' && transport.trim()) {
        if (!ACTIVE_BUS_TRANSPORTS.has(transport as TransportProtocol)) {
          sendError(
            res,
            400,
            'UNSUPPORTED_TRANSPORT',
            `Unsupported active bus transport "${transport}". Supported: ${[...ACTIVE_BUS_TRANSPORTS].join(', ')}.`
          );
          return;
        }
        selectedTransport = transport as TransportProtocol;
      }

      const encoding: PresentationEncoding | undefined =
        presentationEncoding === 'gzip+json'
          ? 'gzip+json'
          : presentationEncoding === 'json'
            ? 'json'
            : undefined;

      if (plane === 'data') {
        const result = await platform.bus.sendDataMessage({
          sourceSystemId,
          targetSystemId,
          payloadType: payloadType || 'structured_information',
          contentType: 'application/json',
          payload: typeof payload === 'object' && payload ? payload : {},
          idempotencyKey: typeof idempotencyKey === 'string' && idempotencyKey ? idempotencyKey : undefined,
          transport: selectedTransport,
          presentationEncoding: encoding,
        });
        res.status(201).json(result);
      } else {
        const result = await platform.bus.sendControlMessage({
          sourceSystemId,
          targetSystemId,
          messageType: messageType || 'capability_exchange',
          payload: typeof payload === 'object' && payload ? payload : {},
          idempotencyKey: typeof idempotencyKey === 'string' && idempotencyKey ? idempotencyKey : undefined,
          transport: selectedTransport,
          presentationEncoding: encoding,
        });
        res.status(201).json(result);
      }
    } catch (err) {
      sendError(res, 400, 'SEND_MESSAGE_ERROR', (err as Error).message);
    }
  });

  // 7. SECURITY AND TRUST
  router.get('/security', (_req, res) => {
    res.json({
      summary: platform.security.getSecuritySummary(),
      identities: platform.security.listIdentities(),
      requests: platform.security.listPermissionRequests(),
      grants: platform.security.listGrants(),
      audits: platform.security.listAuditRecords(120),
    });
  });

  router.post('/security/identities/:systemId/trust', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const systemId = String(req.params.systemId);
      const { trustLevel, reason } = req.body ?? {};
      if (!['untrusted', 'provisional', 'verified', 'privileged', 'revoked'].includes(trustLevel)) {
        sendError(res, 400, 'INVALID_TRUST_LEVEL', 'Unsupported trust classification.');
        return;
      }
      const updated = await platform.security.setTrustClassification(
        systemId,
        trustLevel,
        getOperatorId(req),
        typeof reason === 'string' && reason ? reason : 'Updated from Security and Trust console'
      );
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'TRUST_UPDATE_ERROR', (err as Error).message);
    }
  });

  router.post('/security/requests', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const { subjectSystemId, targetSystemId, capabilityId, requestedScopes, justification } = req.body ?? {};
      if (!subjectSystemId || !targetSystemId || !capabilityId || !Array.isArray(requestedScopes)) {
        sendError(res, 400, 'INVALID_PERMISSION_REQUEST', 'Missing required permission request fields.');
        return;
      }
      const created = await platform.security.requestPermission({
        subjectSystemId,
        targetSystemId,
        capabilityId,
        requestedScopes,
        justification: typeof justification === 'string' ? justification : 'Requested via console',
        requestedBy: getOperatorId(req),
      });
      res.status(201).json(created);
    } catch (err) {
      sendError(res, 400, 'PERMISSION_REQUEST_ERROR', (err as Error).message);
    }
  });

  router.post('/security/requests/:requestId/:decision', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const requestId = String(req.params.requestId);
      const decision = String(req.params.decision);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
      if (decision === 'approve') {
        res.json(await platform.security.approvePermissionRequest(requestId, getOperatorId(req), reason));
      } else if (decision === 'reject') {
        res.json(await platform.security.rejectPermissionRequest(requestId, getOperatorId(req), reason));
      } else {
        sendError(res, 400, 'INVALID_DECISION', 'Decision must be approve or reject.');
      }
    } catch (err) {
      sendError(res, 400, 'PERMISSION_DECISION_ERROR', (err as Error).message);
    }
  });

  router.post('/security/grants/:grantId/revoke', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const grantId = String(req.params.grantId);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason : 'Revoked from Security console';
      res.json(await platform.security.revokeGrant(grantId, getOperatorId(req), reason));
    } catch (err) {
      sendError(res, 400, 'REVOKE_ERROR', (err as Error).message);
    }
  });

  // 8. ORCHESTRATION CENTRE
  router.get('/orchestration', (_req, res) => {
    res.json({
      plans: platform.orchestration.listPlans(),
      aiProviders: platform.orchestration.listAIProviders(),
    });
  });

  router.post('/orchestration/plans', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const { title, description, preferredPlanner, parameters } = req.body ?? {};
      if (typeof title !== 'string' || !title.trim()) {
        sendError(res, 400, 'INVALID_OBJECTIVE', 'Objective title is required.');
        return;
      }
      const plan = await platform.orchestration.createExecutionPlan({
        title: title.trim(),
        description: typeof description === 'string' && description.trim() ? description.trim() : title.trim(),
        requestedBy: getOperatorId(req),
        preferredPlanner: preferredPlanner === 'gemini' ? 'gemini' : 'deterministic',
        parameters: typeof parameters === 'object' && parameters ? parameters : undefined,
      });
      res.status(201).json(plan);
    } catch (err) {
      sendError(res, 400, 'PLAN_CREATION_ERROR', (err as Error).message);
    }
  });

  router.post('/orchestration/plans/:planId/approve', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const plan = await platform.orchestration.approvePlan(
        String(req.params.planId),
        getOperatorId(req),
        typeof req.body?.reason === 'string' ? req.body.reason : undefined
      );
      res.json(plan);
    } catch (err) {
      sendError(res, 400, 'PLAN_APPROVE_ERROR', (err as Error).message);
    }
  });

  router.post('/orchestration/plans/:planId/reject', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const plan = await platform.orchestration.rejectPlan(
        String(req.params.planId),
        getOperatorId(req),
        typeof req.body?.reason === 'string' ? req.body.reason : undefined
      );
      res.json(plan);
    } catch (err) {
      sendError(res, 400, 'PLAN_REJECT_ERROR', (err as Error).message);
    }
  });

  router.post('/orchestration/plans/:planId/execute', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const plan = await platform.orchestration.executePlan(
        String(req.params.planId),
        platform.getOrchestratorSessionToken()
      );
      res.json(plan);
    } catch (err) {
      sendError(res, 400, 'PLAN_EXECUTION_ERROR', (err as Error).message);
    }
  });

  // 9. DEVELOPER ENVIRONMENT
  router.get('/developer/docs', (_req, res) => {
    res.json({
      docs: platform.getDeveloperDocs(),
      examples: Object.fromEntries(Object.entries(EXAMPLE_CONTRACTS).map(([k, fn]) => [k, fn()])),
    });
  });

  router.post('/developer/validate-contract', (req, res) => {
    const result = validateUSICContract(req.body?.contract);
    res.json(result);
  });

  // 10. SETTINGS & HYBRID COORDINATION
  router.get('/settings', (_req, res) => {
    res.json({
      settings: platform.getSettings(),
      hybrid: platform.hybrid.getState(),
      storage: {
        driver: platform.storage.driver,
        location: platform.storage.location,
        workspaceRoot: platform.workspaceRoot,
      },
      aiProviders: platform.orchestration.listAIProviders(),
      environment: {
        nodeVersion: process.version,
        platform: process.platform,
        arch: os.arch(),
        hostname: os.hostname(),
        pid: process.pid,
        geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'),
        operatorAuthMode: sessionGuard.getAuthMode(),
      },
    });
  });

  router.post('/settings', sessionGuard.requireOperatorSession, (req, res) => {
    const updated = platform.updateSettings(req.body ?? {});
    res.json({ settings: updated });
  });

  router.post('/hybrid/mode', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const localOnly = Boolean(req.body?.localOnly);
      const state = platform.hybrid.reportCentralServiceAvailability(!localOnly);
      if (localOnly) {
        platform.hybrid.enqueueOfflineMutation('registry', 'local-subsystem-state', 'upsert');
      } else {
        platform.hybrid.reconcilePendingMutations();
      }
      await platform.hybrid.flush();
      await platform.security.recordAudit({
        category: 'hybrid_event',
        actorId: getOperatorId(req),
        action: localOnly ? 'switch_to_local_fallback_mode' : 'switch_to_hybrid_mode',
        outcome: 'recorded',
        details: { mode: state.mode, localSubsystems: state.localSubsystems.length },
      });
      res.json({ hybrid: platform.hybrid.getState() });
    } catch (err) {
      sendError(res, 500, 'HYBRID_MODE_ERROR', (err as Error).message);
    }
  });

  // 11. UDCA — UNIVERSAL DISTRIBUTED COORDINATION ARCHITECTURE (v1.0 Baseline + v1.1 Distributed Intelligence)
  router.get('/udca/node-manifest', (_req, res) => {
    try {
      res.json(platform.getSignedNodeManifest());
    } catch (err) {
      sendError(res, 500, 'UDCA_MANIFEST_ERROR', (err as Error).message);
    }
  });

  router.get('/udca/state', (_req, res) => {
    try {
      res.json(platform.getSignedNodeState());
    } catch (err) {
      sendError(res, 500, 'UDCA_STATE_ERROR', (err as Error).message);
    }
  });

  router.get('/udca/overview', (_req, res) => {
    try {
      res.json(platform.getUdcaSnapshot());
    } catch (err) {
      sendError(res, 500, 'UDCA_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/peers/probe', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const endpointUrl = typeof req.body?.endpointUrl === 'string' ? req.body.endpointUrl.trim() : '';
      if (!endpointUrl) {
        sendError(res, 400, 'INVALID_ENDPOINT', 'endpointUrl is required.');
        return;
      }
      const activeTransports = platform.bus
        .getLiveTransportCatalog()
        .filter((t) => t.status === 'active_bus_transport')
        .map((t) => t.protocol);
      const probe = await platform.federation.probeRemotePeer(
        endpointUrl,
        platform.nodeIdentity.getNodeId(),
        activeTransports
      );
      res.json(probe);
    } catch (err) {
      sendError(res, 400, 'UDCA_PEER_PROBE_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/peers/register', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const { manifest, endpointUrl, rttMs, discoveryMethod } = req.body ?? {};
      const activeTransports = platform.bus
        .getLiveTransportCatalog()
        .filter((t) => t.status === 'active_bus_transport')
        .map((t) => t.protocol);
      const registered = await platform.federation.registerVerifiedPeer({
        manifest,
        localNodeId: platform.nodeIdentity.getNodeId(),
        localTransports: activeTransports,
        endpointUrl: typeof endpointUrl === 'string' && endpointUrl.trim() ? endpointUrl.trim() : undefined,
        rttMs: typeof rttMs === 'number' ? rttMs : null,
        discoveryMethod:
          discoveryMethod === 'http_manifest_probe' || discoveryMethod === 'udp_lan_beacon'
            ? discoveryMethod
            : 'direct_signed_manifest',
      });
      await platform.security.recordAudit({
        category: 'hybrid_event',
        actorId: getOperatorId(req),
        action: 'udca_peer_registered',
        targetSystemId: registered.nodeId,
        outcome: 'allowed',
        details: {
          negotiatedProtocolVersion: registered.negotiatedProtocolVersion,
          compatibleTransports: registered.compatibleTransports,
        },
      });
      res.status(201).json(registered);
    } catch (err) {
      sendError(res, 400, 'UDCA_PEER_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.delete('/udca/peers/:nodeId', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const nodeId = String(req.params.nodeId);
      const removed = await platform.federation.removePeer(nodeId);
      if (!removed) {
        sendError(res, 404, 'PEER_NOT_FOUND', `Peer "${nodeId}" not found.`);
        return;
      }
      await platform.security.recordAudit({
        category: 'hybrid_event',
        actorId: getOperatorId(req),
        action: 'udca_peer_removed',
        targetSystemId: nodeId,
        outcome: 'recorded',
        details: { verifiedPeerCount: platform.federation.getVerifiedPeerCount() },
      });
      res.json({ removed: true, nodeId });
    } catch (err) {
      sendError(res, 400, 'UDCA_PEER_REMOVE_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/negotiate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const {
        initiatorSystemId,
        targetSystemId,
        requiredCapabilities,
        optionalCapabilities,
        preferredTransports,
        preferredEncodings,
        supportedContractVersions,
        requireVerifiedCapabilities,
      } = req.body ?? {};
      if (typeof initiatorSystemId !== 'string' || typeof targetSystemId !== 'string' || !Array.isArray(requiredCapabilities)) {
        sendError(res, 400, 'INVALID_NEGOTIATION_REQUEST', 'initiatorSystemId, targetSystemId, and requiredCapabilities[] are required.');
        return;
      }
      const result = await platform.negotiator.negotiate({
        initiatorSystemId,
        targetSystemId,
        requiredCapabilities: requiredCapabilities.map(String),
        optionalCapabilities: Array.isArray(optionalCapabilities) ? optionalCapabilities.map(String) : [],
        preferredTransports: Array.isArray(preferredTransports) ? preferredTransports : undefined,
        preferredEncodings: Array.isArray(preferredEncodings) ? preferredEncodings : undefined,
        supportedContractVersions: Array.isArray(supportedContractVersions) ? supportedContractVersions.map(String) : undefined,
        requireVerifiedCapabilities: Boolean(requireVerifiedCapabilities),
      });
      await platform.security.recordAudit({
        category: 'orchestration',
        actorId: getOperatorId(req),
        action: 'udca_capability_negotiation',
        targetSystemId,
        outcome: result.status === 'incompatible' ? 'denied' : 'allowed',
        details: {
          negotiationId: result.negotiationId,
          status: result.status,
          selectedTransport: result.selectedTransport,
          degradedCount: result.degradedOptional.length,
        },
      });
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'UDCA_NEGOTIATION_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/resources/policy', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const {
        resourceKey,
        accessPolicy,
        maxSharedHolders,
        defaultTtlSeconds,
        waitTimeoutSeconds,
        allowPreemption,
        description,
      } = req.body ?? {};
      if (
        typeof resourceKey !== 'string' ||
        !resourceKey.trim() ||
        !['shared', 'serialized', 'exclusive_reject'].includes(accessPolicy)
      ) {
        sendError(
          res,
          400,
          'INVALID_RESOURCE_POLICY',
          'resourceKey and accessPolicy (shared | serialized | exclusive_reject) are required.'
        );
        return;
      }
      const saved = await platform.arbitrator.setResourcePolicy({
        resourceKey,
        accessPolicy,
        maxSharedHolders: typeof maxSharedHolders === 'number' ? maxSharedHolders : undefined,
        defaultTtlSeconds: typeof defaultTtlSeconds === 'number' ? defaultTtlSeconds : undefined,
        waitTimeoutSeconds: typeof waitTimeoutSeconds === 'number' ? waitTimeoutSeconds : undefined,
        allowPreemption: typeof allowPreemption === 'boolean' ? allowPreemption : undefined,
        description: typeof description === 'string' ? description : undefined,
      });
      await platform.security.recordAudit({
        category: 'orchestration',
        actorId: getOperatorId(req),
        action: 'udca_resource_policy_updated',
        outcome: 'allowed',
        details: { resourceKey: saved.resourceKey, accessPolicy: saved.accessPolicy },
      });
      res.status(200).json(saved);
    } catch (err) {
      sendError(res, 400, 'UDCA_POLICY_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const {
        resourceKey,
        ownerSystemId,
        requesterSystemId,
        holderNodeId,
        mode,
        priority,
        ttlSeconds,
        purpose,
        allowPreemption,
        queueIfBusy,
        waitTimeoutSeconds,
      } = req.body ?? {};
      if (typeof resourceKey !== 'string' || typeof ownerSystemId !== 'string' || typeof requesterSystemId !== 'string') {
        sendError(res, 400, 'INVALID_LEASE_REQUEST', 'resourceKey, ownerSystemId, and requesterSystemId are required.');
        return;
      }
      const decision = await platform.arbitrator.requestLease({
        resourceKey,
        ownerSystemId,
        requesterSystemId,
        holderNodeId:
          typeof holderNodeId === 'string' && holderNodeId.trim()
            ? holderNodeId.trim()
            : platform.nodeIdentity.getNodeId(),
        mode: mode === 'shared' ? 'shared' : 'exclusive',
        priority: typeof priority === 'number' ? priority : 50,
        ttlSeconds: typeof ttlSeconds === 'number' ? ttlSeconds : 300,
        purpose: typeof purpose === 'string' ? purpose : 'Operator arbitration request',
        allowPreemption: Boolean(allowPreemption),
        queueIfBusy: Boolean(queueIfBusy),
        waitTimeoutSeconds: typeof waitTimeoutSeconds === 'number' ? waitTimeoutSeconds : undefined,
      });
      await platform.security.recordAudit({
        category: 'orchestration',
        actorId: getOperatorId(req),
        action: 'udca_resource_lease_request',
        targetSystemId: ownerSystemId,
        outcome: decision.granted ? 'allowed' : decision.outcome === 'queued' ? 'recorded' : 'denied',
        details: {
          resourceKey,
          mode: mode === 'shared' ? 'shared' : 'exclusive',
          outcome: decision.outcome,
          effectivePolicy: decision.effectivePolicy,
          leaseId: decision.lease?.leaseId,
          queueId: decision.queueEntry?.queueId,
          preempted: decision.preemptedLeaseIds.length,
        },
      });
      const httpStatus = decision.granted ? 201 : decision.outcome === 'queued' ? 202 : 409;
      res.status(httpStatus).json(decision);
    } catch (err) {
      sendError(res, 400, 'UDCA_LEASE_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases/:leaseId/release', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const leaseId = String(req.params.leaseId);
      const { released, promotedLeases } = await platform.arbitrator.releaseLeaseWithPromotion(leaseId);
      if (!released) {
        sendError(res, 404, 'LEASE_NOT_FOUND', `Lease "${leaseId}" not found.`);
        return;
      }
      res.json({ ...released, promotedLeases });
    } catch (err) {
      sendError(res, 400, 'UDCA_LEASE_RELEASE_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases/queue/:queueId/cancel', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const queueId = String(req.params.queueId);
      const cancelled = await platform.arbitrator.cancelQueueEntry(queueId);
      if (!cancelled) {
        sendError(res, 404, 'QUEUE_ENTRY_NOT_FOUND', `Wait queue entry "${queueId}" not found.`);
        return;
      }
      res.json(cancelled);
    } catch (err) {
      sendError(res, 400, 'UDCA_QUEUE_CANCEL_ERROR', (err as Error).message);
    }
  });

  // UDCA v1.1 Node-to-Node Cryptographically Authenticated Signed State Exchange.
  // Authenticates strictly via Ed25519 signature pinned to an already-enrolled verified peer's public key.
  router.post('/udca/federation/sync-state', async (req, res) => {
    try {
      const snapshot = req.body?.snapshot;
      if (!snapshot || typeof snapshot !== 'object') {
        sendError(res, 400, 'INVALID_STATE_SNAPSHOT', 'Signed node state snapshot is required.');
        return;
      }
      const ingested = await platform.coordinator.ingestPeerStateSnapshot(snapshot);
      const peerStateSnapshot = platform.getSignedNodeState();
      await platform.security.recordAudit({
        category: 'hybrid_event',
        actorId: ingested.peerNodeId,
        action: 'udca_peer_state_sync',
        outcome: 'allowed',
        details: {
          eventsTriggered: ingested.eventsTriggered.length,
          localLeasesYielded: ingested.localLeasesYielded.length,
          failoverPlans: ingested.failoverPlans.length,
        },
      });
      res.json({
        ...ingested,
        peerStateSnapshot,
      });
    } catch (err) {
      const message = (err as Error).message;
      const status =
        message.includes('not registered') || message.includes('verification failed') ? 403 : 400;
      sendError(res, status, 'UDCA_STATE_SYNC_REJECTED', message);
    }
  });

  // UDCA v1.1 Operator-triggered live federation sync across registered HTTP peers
  router.post('/udca/coordination/sync', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const peerNodeId = typeof req.body?.peerNodeId === 'string' ? req.body.peerNodeId.trim() : '';
      if (peerNodeId) {
        const outcome = await platform.coordinator.syncWithPeer(peerNodeId);
        res.json({ outcomes: [outcome], localSnapshot: platform.getSignedNodeState() });
        return;
      }
      const result = await platform.coordinator.syncAllPeers();
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'UDCA_SYNC_ERROR', (err as Error).message);
    }
  });

  // UDCA v1.1 Operator-submitted offline signed peer state snapshot ingestion
  router.post('/udca/coordination/ingest-state', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const snapshot = req.body?.snapshot;
      if (!snapshot || typeof snapshot !== 'object') {
        sendError(res, 400, 'INVALID_STATE_SNAPSHOT', 'snapshot object is required.');
        return;
      }
      const ingested = await platform.coordinator.ingestPeerStateSnapshot(snapshot);
      res.json(ingested);
    } catch (err) {
      sendError(res, 400, 'UDCA_INGEST_STATE_ERROR', (err as Error).message);
    }
  });

  // UDCA v1.1 Operator-triggered capability failover evaluation across live verified peers
  router.post('/udca/coordination/evaluate-failover', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const capabilityId = typeof req.body?.capabilityId === 'string' ? req.body.capabilityId.trim() : '';
      const unavailableNodeId =
        typeof req.body?.unavailableNodeId === 'string' && req.body.unavailableNodeId.trim()
          ? req.body.unavailableNodeId.trim()
          : platform.nodeIdentity.getNodeId();
      if (!capabilityId) {
        sendError(res, 400, 'INVALID_FAILOVER_REQUEST', 'capabilityId is required.');
        return;
      }
      const plan = await platform.coordinator.evaluateCapabilityFailover(capabilityId, unavailableNodeId);
      res.json(plan);
    } catch (err) {
      sendError(res, 400, 'UDCA_FAILOVER_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/conformance/run', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const report = await platform.runUdcaConformance();
      await platform.security.recordAudit({
        category: 'orchestration',
        actorId: getOperatorId(req),
        action: 'udca_conformance_run',
        outcome: report.summary.failed === 0 ? 'success' : 'failure',
        details: report.summary,
      });
      res.json(report);
    } catch (err) {
      sendError(res, 500, 'UDCA_CONFORMANCE_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/conformance/federation', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const report = await platform.runFederationConformance();
      await platform.security.recordAudit({
        category: 'orchestration',
        actorId: getOperatorId(req),
        action: 'udca_federation_conformance_run',
        outcome: report.summary.failed === 0 ? 'success' : 'failure',
        details: { ...report.summary, evaluatedPeerCount: report.evaluatedPeerCount },
      });
      res.json(report);
    } catch (err) {
      sendError(res, 500, 'UDCA_FEDERATION_CONFORMANCE_ERROR', (err as Error).message);
    }
  });

  // 12. ANDROID NATIVE APK AGENT STATUS & SOURCE PROJECT BUNDLE (Honest binary check — zero fake APKs)
  router.get('/android/status', (_req, res) => {
    try {
      res.json(inspectAndroidPackagingStatus());
    } catch (err) {
      sendError(res, 500, 'ANDROID_STATUS_ERROR', (err as Error).message);
    }
  });

  router.get('/android/project-bundle.zip', (_req, res) => {
    try {
      const bundle = createAndroidProjectZipBundle();
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="sosc-udca-android-agent-project.zip"');
      res.setHeader('X-Bundle-SHA256', bundle.sha256);
      res.setHeader('Content-Length', String(bundle.buffer.byteLength));
      res.send(bundle.buffer);
    } catch (err) {
      sendError(res, 500, 'ANDROID_BUNDLE_ERROR', (err as Error).message);
    }
  });

  router.get('/android/sosc-udca-agent.apk', (_req, res) => {
    const status = inspectAndroidPackagingStatus();
    if (!status.compiledApkAvailable || !status.compiledApkPath) {
      sendError(
        res,
        503,
        'APK_BINARY_NOT_AVAILABLE',
        status.honestStatusMessage
      );
      return;
    }
    res.download(status.compiledApkPath, 'sosc-udca-agent.apk');
  });

  router.get('/android/sosc-udca-agent.aab', (_req, res) => {
    const status = inspectAndroidPackagingStatus();
    if (!status.compiledAabAvailable || !status.compiledAabPath) {
      sendError(
        res,
        503,
        'AAB_BINARY_NOT_AVAILABLE',
        status.honestStatusMessage
      );
      return;
    }
    res.download(status.compiledAabPath, 'sosc-udca-agent.aab');
  });

  return { router, sessionGuard };
}
