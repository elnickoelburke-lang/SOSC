import express, { Request, Response, Router } from 'express';
import os from 'node:os';
import {
  CONNECTOR_CATEGORY_CATALOG,
  EXAMPLE_CONTRACTS,
  ORCHESTRATOR_SYSTEM_ID,
  PresentationEncoding,
  SaieCandidateInput,
  SdimAssuranceTier,
  SoSCPlatform,
  TransportProtocol,
  USICContract,
  buildReferenceMealyMachine,
  checkMealyIsomorphism,
  createMealyModelSul,
  inspectHostArpTable,
  sendWakeOnLanPacket,
  validateUSICContract,
  verifyDomainSignedEnvelope,
  verifyKeyRotationRecord,
  type MealyMachineModel,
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

  router.post('/discovery/lan-mdns', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const timeoutMs = typeof req.body?.timeoutMs === 'number' ? req.body.timeoutMs : 1200;
      const event = await platform.discoverLanMdnsServices(timeoutMs);
      res.json(event);
    } catch (err) {
      sendError(res, 400, 'LAN_DISCOVERY_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/reverse-hotspot', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      const event = await platform.discoverReverseHotspotAndGateways();
      res.json(event);
    } catch (err) {
      sendError(res, 400, 'REVERSE_HOTSPOT_DISCOVERY_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/socket-probe', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const host = typeof req.body?.host === 'string' ? req.body.host.trim() : '';
      const port = Number(req.body?.port);
      const allowedProtos = ['tcp', 'udp', 'websocket', 'mqtt', 'coap', 'http'] as const;
      const protocol = allowedProtos.includes(req.body?.protocol) ? req.body.protocol : 'tcp';
      const path = typeof req.body?.path === 'string' ? req.body.path.trim() : undefined;
      if (!host || !Number.isInteger(port)) {
        sendError(res, 400, 'INVALID_SOCKET_PROBE', 'host and integer port are required.');
        return;
      }
      const event = await platform.discoverSocketEndpoint({ host, port, protocol, path });
      res.json(event);
    } catch (err) {
      sendError(res, 400, 'SOCKET_PROBE_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/browser-hardware', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const { channel, source, notes, devices } = req.body ?? {};
      const allowedChannels = [
        'web_bluetooth',
        'web_usb',
        'web_serial',
        'web_hid',
        'media_devices',
        'browser_client',
      ] as const;
      if (!allowedChannels.includes(channel) || !Array.isArray(devices)) {
        sendError(res, 400, 'INVALID_BROWSER_HARDWARE', 'Valid channel and devices[] array are required.');
        return;
      }
      const sanitizedDevices = devices.slice(0, 32).map((d: any) => ({
        systemId: String(d.systemId || '').trim().slice(0, 140),
        name: String(d.name || 'Browser Device').trim().slice(0, 140),
        classification: (['hardware_device', 'network_interface', 'software_application'].includes(
          d.classification
        )
          ? d.classification
          : 'hardware_device') as 'hardware_device' | 'network_interface' | 'software_application',
        connectorCategory: String(d.connectorCategory || channel).slice(0, 60),
        endpointUri: String(d.endpointUri || `browser://${channel}`).slice(0, 240),
        liveDetails: d.liveDetails && typeof d.liveDetails === 'object' ? d.liveDetails : undefined,
      })).filter((d: { systemId: string }) => d.systemId.length > 0);

      const event = await platform.recordBrowserHardwareDiscovery({
        channel,
        source: typeof source === 'string' && source.trim() ? source.trim().slice(0, 160) : `Browser ${channel}`,
        notes: typeof notes === 'string' ? notes.slice(0, 400) : `Discovered ${sanitizedDevices.length} browser-attached device(s).`,
        devices: sanitizedDevices,
      });
      res.status(201).json(event);
    } catch (err) {
      sendError(res, 400, 'BROWSER_HARDWARE_ERROR', (err as Error).message);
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
      const actorId = getOperatorId(req);
      const connector = platform.connectors.getConnectorBySystemId(systemId);
      if (connector) {
        await platform.connectors.unregisterConnector(connector.connectorId);
      }
      await platform.bus.unregisterEndpoint(systemId);
      platform.hybrid.unregisterLocalSubsystem(systemId);
      await platform.hybrid.flush();

      // Reclaim URAL leases, cancel queued waiters, and pause ARE routines targeting this system
      const reclaimedByRes = await platform.arbitrator.reclaimLeasesForResource(
        `cap:${systemId}:`,
        `System "${systemId}" unregistered by ${actorId}`,
        { prefixMatch: true, cancelQueued: true }
      );
      const reclaimedByActor = await platform.arbitrator.revokeActorAccess(
        systemId,
        `System "${systemId}" unregistered by ${actorId}`
      );
      const pausedRoutines = await platform.operations.are.handleDeviceDisconnect(
        systemId,
        `System "${systemId}" unregistered by ${actorId}`
      );

      const removed = await platform.registry.unregisterSystem(systemId);
      if (!removed) {
        sendError(res, 404, 'SYSTEM_NOT_FOUND', `System "${systemId}" not found.`);
        return;
      }

      await platform.security.recordAudit({
        category: 'identity',
        actorId,
        targetSystemId: systemId,
        action: 'unregister_system_cleanup',
        outcome: 'allowed',
        details: {
          reclaimedLeases:
            reclaimedByRes.reclaimedLeases.length + reclaimedByActor.reclaimedLeases.length,
          cancelledWaiters:
            reclaimedByRes.cancelledQueueEntries.length + reclaimedByActor.cancelledQueueEntries.length,
          pausedRoutines: pausedRoutines.pausedRoutineIds.length,
        },
      });
      platform.uecte.invalidateCache();
      res.json({
        removed: true,
        systemId,
        reclaimedLeasesCount:
          reclaimedByRes.reclaimedLeases.length + reclaimedByActor.reclaimedLeases.length,
        cancelledWaitersCount:
          reclaimedByRes.cancelledQueueEntries.length + reclaimedByActor.cancelledQueueEntries.length,
        pausedRoutineIds: pausedRoutines.pausedRoutineIds,
      });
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

  // 7. SECURITY AND TRUST (redacts detailed audit payloads for unauthenticated callers)
  router.get('/security', (req, res) => {
    const isAuthenticated = Boolean(sessionGuard.verifyBearer(req.header('Authorization')));
    const audits = platform.security.listAuditRecords(120);
    res.json({
      summary: platform.security.getSecuritySummary(),
      identities: platform.security.listIdentities(),
      requests: platform.security.listPermissionRequests(),
      grants: platform.security.listGrants(),
      audits: isAuthenticated
        ? audits
        : audits.map((a) => ({
            auditId: a.auditId,
            timestamp: a.timestamp,
            category: a.category,
            action: a.action,
            outcome: a.outcome,
            targetSystemId: a.targetSystemId,
            redacted: true,
          })),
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
      let reconciliation: unknown = undefined;
      if (localOnly) {
        platform.hybrid.enqueueOfflineMutation('registry', 'local-subsystem-state', 'upsert');
      } else {
        reconciliation = await platform.reconcileHybridMutations();
      }
      await platform.hybrid.flush();
      await platform.security.recordAudit({
        category: 'hybrid_event',
        actorId: getOperatorId(req),
        action: localOnly ? 'switch_to_local_fallback_mode' : 'switch_to_hybrid_mode',
        outcome: 'recorded',
        details: { mode: state.mode, localSubsystems: state.localSubsystems.length },
      });
      res.json({ hybrid: platform.hybrid.getState(), reconciliation });
    } catch (err) {
      sendError(res, 500, 'HYBRID_MODE_ERROR', (err as Error).message);
    }
  });

  router.post('/hybrid/reconcile', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const reconciliation = await platform.reconcileHybridMutations();
      await platform.security.recordAudit({
        category: 'hybrid_event',
        actorId: getOperatorId(req),
        action: 'hybrid_mutations_reconcile',
        outcome: reconciliation.remaining === 0 ? 'success' : 'recorded',
        details: reconciliation,
      });
      res.json({ hybrid: platform.hybrid.getState(), reconciliation });
    } catch (err) {
      sendError(res, 500, 'HYBRID_RECONCILE_ERROR', (err as Error).message);
    }
  });

  // 10b. CAB — CENTRAL APPLICATION BRAIN (Unified Decision, Target Selection & Execution Core)
  router.get('/cab/overview', (_req, res) => {
    try {
      res.json(platform.getCabSnapshot());
    } catch (err) {
      sendError(res, 500, 'CAB_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.get('/cab/unified-intelligence', async (req, res) => {
    try {
      const deviceId = typeof req.query.deviceId === 'string' ? req.query.deviceId : undefined;
      const androidCtx = deviceId
        ? platform.eac.privilegeRouter.deriveAndroidContextFromUdcr(platform.udcr.getDevice(deviceId))
        : undefined;
      res.json(await platform.brain.getUnifiedOperationalIntelligence(androidCtx));
    } catch (err) {
      sendError(res, 500, 'CAB_UNIFIED_INTELLIGENCE_ERROR', (err as Error).message);
    }
  });

  router.get('/cab/stage2-validation', async (req, res) => {
    try {
      const deviceId = typeof req.query.deviceId === 'string' ? req.query.deviceId : undefined;
      const androidCtx = deviceId
        ? platform.eac.privilegeRouter.deriveAndroidContextFromUdcr(platform.udcr.getDevice(deviceId))
        : undefined;
      res.json(await platform.brain.runStage2ValidationReport(androidCtx));
    } catch (err) {
      sendError(res, 500, 'CAB_STAGE2_VALIDATION_ERROR', (err as Error).message);
    }
  });

  router.post('/cab/execute', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const {
        capabilityId,
        operationId,
        input,
        plane,
        priority,
        preferredSystemId,
        preferredNodeId,
        resourceKey,
        allowRemote,
        allowFailover,
        requireVerified,
      } = req.body ?? {};
      if (typeof capabilityId !== 'string' || !capabilityId.trim() || typeof operationId !== 'string' || !operationId.trim()) {
        sendError(res, 400, 'INVALID_CAB_REQUEST', 'capabilityId and operationId are required.');
        return;
      }
      const result = await platform.brain.executeCoordinatedOperation({
        actorId: getOperatorId(req),
        sourcePath: 'direct_cab',
        capabilityId: capabilityId.trim(),
        operationId: operationId.trim(),
        input: input && typeof input === 'object' ? (input as Record<string, unknown>) : {},
        plane: plane === 'data' ? 'data' : 'control',
        priority: typeof priority === 'number' ? priority : 50,
        preferredSystemId: typeof preferredSystemId === 'string' && preferredSystemId.trim() ? preferredSystemId.trim() : undefined,
        preferredNodeId: typeof preferredNodeId === 'string' && preferredNodeId.trim() ? preferredNodeId.trim() : undefined,
        resourceKey: typeof resourceKey === 'string' && resourceKey.trim() ? resourceKey.trim() : undefined,
        allowRemote: allowRemote !== false,
        allowFailover: allowFailover !== false,
        requireVerified: Boolean(requireVerified),
      });
      res.status(result.succeeded ? 200 : 422).json(result);
    } catch (err) {
      sendError(res, 400, 'CAB_EXECUTION_ERROR', (err as Error).message);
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

  router.get('/udca/resources', (_req, res) => {
    try {
      res.json({
        resources: platform.arbitrator.listResources(),
        reservations: platform.arbitrator.listReservations(true),
        handoffs: platform.arbitrator.listHandoffs(),
        federationOwnership: platform.arbitrator.listFederationOwnership(),
      });
    } catch (err) {
      sendError(res, 500, 'UDCA_RESOURCES_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/resources/register', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const {
        resourceKey,
        displayName,
        category,
        resourceClass,
        ownerNodeId,
        ownerSystemId,
        exclusiveByDefault,
        accessPolicy,
        capacity,
        tags,
        metadata,
      } = req.body ?? {};
      if (typeof resourceKey !== 'string' || !resourceKey.trim()) {
        sendError(res, 400, 'INVALID_RESOURCE_REGISTRATION', 'resourceKey is required.');
        return;
      }
      const allowedClasses = [
        'local_cpu',
        'local_memory',
        'local_storage',
        'network_interface',
        'hardware_peripheral',
        'connector_endpoint',
        'remote_peer_capability',
        'custom_lock',
      ] as const;
      const categoryToClass: Record<string, (typeof allowedClasses)[number]> = {
        hardware: 'hardware_peripheral',
        sensor: 'hardware_peripheral',
        storage: 'local_storage',
        network: 'network_interface',
        compute: 'local_cpu',
        software_lock: 'custom_lock',
      };
      const resolvedClass = allowedClasses.includes(resourceClass)
        ? resourceClass
        : categoryToClass[String(category ?? '')] ?? 'custom_lock';
      const resolvedPolicy =
        accessPolicy === 'shared' || accessPolicy === 'serialized' || accessPolicy === 'exclusive_reject'
          ? accessPolicy
          : exclusiveByDefault === false
            ? 'shared'
            : 'serialized';

      const registered = await platform.arbitrator.registerResource({
        resourceKey: resourceKey.trim(),
        displayName: typeof displayName === 'string' && displayName.trim() ? displayName.trim() : resourceKey.trim(),
        resourceClass: resolvedClass,
        ownerNodeId:
          typeof ownerNodeId === 'string' && ownerNodeId.trim()
            ? ownerNodeId.trim()
            : platform.nodeIdentity.getNodeId(),
        ownerSystemId:
          typeof ownerSystemId === 'string' && ownerSystemId.trim()
            ? ownerSystemId.trim()
            : 'sosc.operator',
        accessPolicy: resolvedPolicy,
        capacity: typeof capacity === 'number' && capacity >= 1 ? capacity : undefined,
        metadata: {
          ...(metadata && typeof metadata === 'object' ? (metadata as Record<string, unknown>) : {}),
          ...(Array.isArray(tags) ? { tags: tags.map(String) } : {}),
        },
      });
      res.status(201).json(registered);
    } catch (err) {
      sendError(res, 400, 'UDCA_RESOURCE_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases/:leaseId/renew', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const leaseId = String(req.params.leaseId);
      const { actorSystemId, ttlSeconds, operatorOverride } = req.body ?? {};
      const result = await platform.arbitrator.renewLease(leaseId, {
        actorSystemId: typeof actorSystemId === 'string' ? actorSystemId : undefined,
        ttlSeconds: typeof ttlSeconds === 'number' ? ttlSeconds : undefined,
        operatorOverride: typeof actorSystemId === 'string' ? Boolean(operatorOverride) : true,
      });
      if (!result.allowed) {
        const status =
          result.errorCode === 'LEASE_NOT_FOUND'
            ? 404
            : result.errorCode === 'UNAUTHORIZED_LEASE_RENEWAL'
              ? 403
              : 409;
        sendError(res, status, result.errorCode ?? 'UDCA_LEASE_RENEW_DENIED', result.message);
        return;
      }
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'UDCA_LEASE_RENEW_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases/:leaseId/release', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const leaseId = String(req.params.leaseId);
      const actorSystemId = typeof req.body?.actorSystemId === 'string' ? req.body.actorSystemId : undefined;
      const operatorOverride =
        typeof req.body?.operatorOverride === 'boolean' ? req.body.operatorOverride : !actorSystemId;
      const { released, promotedLeases, unauthorized, errorMessage } = await platform.arbitrator.releaseLeaseWithPromotion(leaseId, {
        actorSystemId,
        operatorOverride,
      });
      if (unauthorized) {
        sendError(res, 403, 'LEASE_OWNERSHIP_DENIED', errorMessage ?? 'Actor is not the lease holder.');
        return;
      }
      if (!released) {
        sendError(res, 404, 'LEASE_NOT_FOUND', `Lease "${leaseId}" not found.`);
        return;
      }
      res.json({ ...released, promotedLeases });
    } catch (err) {
      sendError(res, 400, 'UDCA_LEASE_RELEASE_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases/fence-ack', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const resourceKey = typeof req.body?.resourceKey === 'string' ? req.body.resourceKey.trim() : '';
      if (!resourceKey) {
        sendError(res, 400, 'INVALID_FENCE_ACK', 'resourceKey is required.');
        return;
      }
      const existing = platform.arbitrator
        .listFederationOwnership()
        .find((r) => r.resourceKey === resourceKey);
      const leaseId =
        typeof req.body?.leaseId === 'string' && req.body.leaseId.trim()
          ? req.body.leaseId.trim()
          : existing?.fencedLocalLeaseId ?? '';
      const physicalHandleReleased = req.body?.physicalHandleReleased !== false;
      const cleared = leaseId
        ? await platform.arbitrator.acknowledgeHardwareFence(resourceKey, leaseId, physicalHandleReleased)
        : false;
      if (!cleared) {
        sendError(res, 404, 'FENCE_NOT_FOUND', `No split-brain ownership fence found for "${resourceKey}".`);
        return;
      }
      res.json({
        cleared: true,
        resourceKey,
        leaseId,
        acknowledgedBy: getOperatorId(req),
      });
    } catch (err) {
      sendError(res, 400, 'UDCA_FENCE_ACK_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases/:leaseId/handoff', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const leaseId = String(req.params.leaseId);
      const { toSystemId, toNodeId, purpose, reason } = req.body ?? {};
      if (typeof toSystemId !== 'string' || !toSystemId.trim()) {
        sendError(res, 400, 'INVALID_HANDOFF_REQUEST', 'toSystemId is required.');
        return;
      }
      const handoff = await platform.arbitrator.initiateHandoff({
        leaseId,
        toSystemId: toSystemId.trim(),
        toNodeId:
          typeof toNodeId === 'string' && toNodeId.trim() ? toNodeId.trim() : platform.nodeIdentity.getNodeId(),
        reason:
          typeof reason === 'string' && reason.trim()
            ? reason.trim()
            : typeof purpose === 'string' && purpose.trim()
              ? purpose.trim()
              : 'Cooperative lease handoff',
      });
      res.status(201).json({ initiated: true, handoff });
    } catch (err) {
      sendError(res, 409, 'UDCA_HANDOFF_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases/handoffs/:handoffId/complete', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const handoffId = String(req.params.handoffId);
      const drainConfirmed = req.body?.drainConfirmed !== false;
      const result = await platform.arbitrator.completeHandoff(handoffId, drainConfirmed);
      res.json({ completed: result.handoff.status === 'completed', ...result });
    } catch (err) {
      sendError(res, 409, 'UDCA_HANDOFF_COMPLETE_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/leases/:leaseId/migrate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const leaseId = String(req.params.leaseId);
      const { targetNodeId, targetSystemId, reason } = req.body ?? {};
      if (typeof targetNodeId !== 'string' || !targetNodeId.trim()) {
        sendError(res, 400, 'INVALID_MIGRATE_REQUEST', 'targetNodeId is required.');
        return;
      }
      const existingLease = platform.arbitrator.listLeases(true).find((l) => l.leaseId === leaseId);
      const result = await platform.arbitrator.migrateLease({
        leaseId,
        targetNodeId: targetNodeId.trim(),
        targetSystemId:
          typeof targetSystemId === 'string' && targetSystemId.trim()
            ? targetSystemId.trim()
            : existingLease?.holderSystemId ?? 'sosc.operator',
        reason: typeof reason === 'string' && reason.trim() ? reason.trim() : 'Operator lease migration',
      });
      res.json({ migrated: true, ...result });
    } catch (err) {
      sendError(res, 409, 'UDCA_MIGRATE_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/reservations', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const {
        resourceKey,
        ownerSystemId,
        requesterSystemId,
        holderNodeId,
        mode,
        priority,
        startAt,
        startsAt,
        endAt,
        endsAt,
        purpose,
      } = req.body ?? {};
      const resolvedStartsAt = typeof startsAt === 'string' ? startsAt : startAt;
      const resolvedEndsAt = typeof endsAt === 'string' ? endsAt : endAt;
      if (
        typeof resourceKey !== 'string' ||
        typeof ownerSystemId !== 'string' ||
        typeof requesterSystemId !== 'string' ||
        typeof resolvedStartsAt !== 'string' ||
        typeof resolvedEndsAt !== 'string'
      ) {
        sendError(
          res,
          400,
          'INVALID_RESERVATION_REQUEST',
          'resourceKey, ownerSystemId, requesterSystemId, startsAt, and endsAt are required.'
        );
        return;
      }
      const result = await platform.arbitrator.scheduleReservation({
        resourceKey,
        ownerSystemId,
        requesterSystemId,
        holderNodeId:
          typeof holderNodeId === 'string' && holderNodeId.trim()
            ? holderNodeId.trim()
            : platform.nodeIdentity.getNodeId(),
        mode: mode === 'shared' ? 'shared' : 'exclusive',
        priority: typeof priority === 'number' ? priority : 50,
        startsAt: resolvedStartsAt,
        endsAt: resolvedEndsAt,
        purpose: typeof purpose === 'string' ? purpose : 'Scheduled reservation',
      });
      res.status(result.accepted ? 201 : 409).json({ ...result, scheduled: result.accepted });
    } catch (err) {
      sendError(res, 400, 'UDCA_RESERVATION_ERROR', (err as Error).message);
    }
  });

  router.post('/udca/reservations/:reservationId/cancel', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const reservationId = String(req.params.reservationId);
      const cancelled = await platform.arbitrator.cancelReservation(reservationId);
      if (!cancelled) {
        sendError(res, 404, 'RESERVATION_NOT_FOUND', `Reservation "${reservationId}" not found.`);
        return;
      }
      res.json(cancelled);
    } catch (err) {
      sendError(res, 400, 'UDCA_RESERVATION_CANCEL_ERROR', (err as Error).message);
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
        message.includes('not registered') ||
        message.includes('verification failed') ||
        message.includes('revoked')
          ? 403
          : 400;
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

  // UDCA Peer-to-Peer Cryptographically Authenticated Remote Step Execution.
  // Fail-closed: verifies enrolled peer, SDIM revocation status, Ed25519 signature, targetNodeId,
  // expiry, and single-use nonce anti-replay, then executes through local CentralApplicationBrain.
  router.post('/udca/federation/execute-step', async (req, res) => {
    try {
      const envelope = req.body?.envelope ?? req.body;
      if (!envelope || typeof envelope !== 'object' || !envelope.payload) {
        sendError(res, 400, 'INVALID_REMOTE_EXECUTION', 'Signed remote execution envelope is required.');
        return;
      }
      const execResult = await platform.coordinator.handleIncomingRemoteExecution(envelope, async (payload) => {
        const cabRes = await platform.brain.executeCoordinatedOperation({
          actorId: `peer:${payload.initiatorNodeId}`,
          sourcePath: 'remote_federation',
          capabilityId: payload.capabilityId,
          operationId: payload.operationId,
          input: payload.input,
          plane: payload.plane,
          priority: payload.priority,
          correlationId: payload.correlationId,
          preferredSystemId: payload.targetSystemId,
          preferredNodeId: platform.nodeIdentity.getNodeId(),
          resourceKey: payload.resourceKey,
          allowRemote: false,
          allowFailover: false,
        });
        return {
          requestId: payload.requestId,
          executedOnNodeId: platform.nodeIdentity.getNodeId(),
          targetSystemId: cabRes.targetSystemId,
          capabilityId: payload.capabilityId,
          operationId: payload.operationId,
          succeeded: cabRes.succeeded,
          durationMs: cabRes.durationMs,
          output: cabRes.output,
          error: cabRes.error,
          deliveryReceiptId: cabRes.deliveryReceiptId,
          leaseId: cabRes.leaseId,
        };
      });
      await platform.security.recordAudit({
        category: 'operation_execution',
        actorId: String(envelope.payload.initiatorNodeId ?? 'unknown_peer'),
        targetSystemId: execResult.targetSystemId,
        action: `federated_execute:${String(envelope.payload.operationId ?? 'unknown')}`,
        outcome: execResult.succeeded ? 'success' : 'failure',
        details: {
          requestId: execResult.requestId,
          durationMs: execResult.durationMs,
          leaseId: execResult.leaseId,
          errorCode: execResult.error?.code,
        },
      });
      const statusCode = execResult.succeeded
        ? 200
        : execResult.error?.code === 'PERMISSION_DENIED'
        ? 403
        : 422;
      res.status(statusCode).json(execResult);
    } catch (err) {
      const message = (err as Error).message;
      const lower = message.toLowerCase();
      const status =
        lower.includes('not enrolled') ||
        lower.includes('revoked') ||
        lower.includes('signature') ||
        lower.includes('replay') ||
        lower.includes('expired') ||
        lower.includes('target mismatch') ||
        lower.includes('intended for')
          ? 403
          : 400;
      sendError(res, status, 'UDCA_REMOTE_EXECUTION_REJECTED', message);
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

  // Executable capability failover: evaluates AND genuinely dispatches operation to verified alternate peer
  router.post('/udca/coordination/execute-failover', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const capabilityId = typeof req.body?.capabilityId === 'string' ? req.body.capabilityId.trim() : '';
      const operationId = typeof req.body?.operationId === 'string' ? req.body.operationId.trim() : '';
      const unavailableNodeId =
        typeof req.body?.unavailableNodeId === 'string' && req.body.unavailableNodeId.trim()
          ? req.body.unavailableNodeId.trim()
          : platform.nodeIdentity.getNodeId();
      if (!capabilityId || !operationId) {
        sendError(res, 400, 'INVALID_FAILOVER_EXECUTION', 'capabilityId and operationId are required.');
        return;
      }
      const result = await platform.brain.executeCapabilityFailover({
        actorId: getOperatorId(req),
        capabilityId,
        operationId,
        unavailableNodeId,
        input: req.body?.input && typeof req.body.input === 'object' ? (req.body.input as Record<string, unknown>) : {},
        plane: req.body?.plane === 'data' ? 'data' : 'control',
        priority: typeof req.body?.priority === 'number' ? req.body.priority : 80,
        requireVerified: Boolean(req.body?.requireVerified),
      });
      await platform.security.recordAudit({
        category: 'orchestration',
        actorId: getOperatorId(req),
        action: 'udca_executable_failover',
        outcome: result.execution?.succeeded ? 'success' : 'failure',
        details: {
          capabilityId,
          operationId,
          unavailableNodeId,
          planStatus: result.plan.status,
          executedOnNodeId: result.execution?.executedOnNodeId,
        },
      });
      res.status(result.execution?.succeeded ? 200 : 409).json(result);
    } catch (err) {
      sendError(res, 400, 'UDCA_FAILOVER_EXECUTE_ERROR', (err as Error).message);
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

  // 13. SDIM — SoSC DEVICE IDENTITY MODULE (Hardware-Backed Identity, Challenge-Response, Rotation, Revocation, Roaming)
  router.get('/sdim/overview', (_req, res) => {
    try {
      res.json(platform.getSdimSnapshot());
    } catch (err) {
      sendError(res, 500, 'SDIM_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  const sdimChallengeRates = new Map<string, { count: number; resetAt: number }>();

  router.post('/sdim/auth/challenge', (req, res) => {
    try {
      const clientKey = req.ip || 'unknown';
      const now = Date.now();
      const bucket = sdimChallengeRates.get(clientKey);
      if (bucket && bucket.resetAt > now && bucket.count >= 30) {
        sendError(res, 429, 'SDIM_CHALLENGE_RATE_LIMITED', 'Too many challenge requests. Try again shortly.');
        return;
      }
      if (!bucket || bucket.resetAt <= now) {
        sdimChallengeRates.set(clientKey, { count: 1, resetAt: now + 60_000 });
      } else {
        bucket.count += 1;
      }
      const expectedResponderNodeId =
        typeof req.body?.expectedResponderNodeId === 'string'
          ? req.body.expectedResponderNodeId.trim()
          : undefined;
      const ttlSeconds = typeof req.body?.ttlSeconds === 'number' ? req.body.ttlSeconds : 60;
      const challenge = platform.sdim.issueChallenge({ expectedResponderNodeId, ttlSeconds });
      res.status(201).json(challenge);
    } catch (err) {
      sendError(res, 400, 'SDIM_CHALLENGE_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/auth/respond', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const challenge = req.body?.challenge;
      if (!challenge || typeof challenge !== 'object') {
        sendError(res, 400, 'INVALID_CHALLENGE', 'challenge object is required.');
        return;
      }
      const signedResponse = platform.sdim.respondToChallenge(challenge);
      res.status(200).json(signedResponse);
    } catch (err) {
      sendError(res, 400, 'SDIM_RESPOND_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/auth/verify', async (req, res) => {
    try {
      const response = req.body?.response;
      if (!response || typeof response !== 'object' || !response.payload?.responderNodeId) {
        sendError(res, 400, 'INVALID_RESPONSE', 'Signed challenge response is required.');
        return;
      }
      const responderNodeId = String(response.payload.responderNodeId);
      let pinnedKeyPem: string | null = null;
      let expectedKeyVersion: number | undefined;
      if (responderNodeId === platform.sdim.getLogicalNodeId()) {
        pinnedKeyPem = platform.sdim.getActivePublicKeyPem();
        expectedKeyVersion = platform.sdim.getKeyVersion();
      } else {
        const peer = platform.federation.getPeer(responderNodeId);
        if (!peer) {
          sendError(res, 403, 'PEER_NOT_ENROLLED', `Peer "${responderNodeId}" is not enrolled.`);
          return;
        }
        if (peer.revoked || peer.status === 'revoked') {
          sendError(res, 403, 'PEER_REVOKED', `Peer "${responderNodeId}" is revoked.`);
          return;
        }
        pinnedKeyPem = peer.manifest.payload.publicKeyPem;
        expectedKeyVersion = peer.keyVersion ?? 1;
      }

      const result = platform.sdim.verifyChallengeResponse(response, pinnedKeyPem, {
        expectedKeyVersion,
      });
      if (!result.verified) {
        sendError(res, 403, 'SDIM_CHALLENGE_REJECTED', result.reason ?? 'Challenge verification failed.');
        return;
      }
      if (responderNodeId !== platform.sdim.getLogicalNodeId()) {
        await platform.federation.recordPeerChallengeLiveness(
          responderNodeId,
          result.assuranceTier ?? 'tier0_software',
          Boolean(response.payload.hardwareBacked)
        );
      }
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'SDIM_VERIFY_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/keys/rotate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const reason =
        typeof req.body?.reason === 'string' && req.body.reason.trim()
          ? req.body.reason.trim()
          : 'Operator-initiated SDIM operational key rotation';
      const graceWindowSeconds =
        typeof req.body?.graceWindowSeconds === 'number' ? req.body.graceWindowSeconds : 300;
      const record = await platform.sdim.rotateOperationalKey(reason, graceWindowSeconds);
      await platform.security.recordAudit({
        category: 'identity',
        actorId: getOperatorId(req),
        action: 'sdim_local_key_rotated',
        outcome: 'allowed',
        details: {
          logicalNodeId: record.payload.logicalNodeId,
          fromKeyVersion: record.payload.fromKeyVersion,
          toKeyVersion: record.payload.toKeyVersion,
          reason,
        },
      });
      res.status(201).json(record);
    } catch (err) {
      sendError(res, 400, 'SDIM_ROTATE_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/peers/rotate', async (req, res) => {
    try {
      const record = req.body?.rotationRecord;
      const peerNodeId = record?.payload?.logicalNodeId;
      if (!record || typeof peerNodeId !== 'string') {
        sendError(res, 400, 'INVALID_ROTATION_RECORD', 'Signed rotationRecord is required.');
        return;
      }
      const peer = platform.federation.getPeer(peerNodeId);
      if (!peer) {
        sendError(res, 403, 'PEER_NOT_ENROLLED', `Peer "${peerNodeId}" is not enrolled.`);
        return;
      }
      if (peer.revoked || peer.status === 'revoked' || platform.sdim.isNodeRevoked(peerNodeId)) {
        sendError(res, 403, 'PEER_REVOKED', `Peer "${peerNodeId}" is revoked.`);
        return;
      }
      const check = verifyKeyRotationRecord(
        record,
        peer.manifest.payload.publicKeyPem,
        peer.keyVersion ?? 1,
        peer.manifest.payload.sdim?.attestation?.hwRootPublicKeyPem
      );
      if (!check.valid) {
        sendError(res, 403, 'SDIM_ROTATION_REJECTED', check.reason ?? 'Key rotation signature invalid.');
        return;
      }
      const updated = await platform.federation.applyPeerKeyRotation(record);
      await platform.security.recordAudit({
        category: 'identity',
        actorId: peerNodeId,
        action: 'sdim_peer_key_rotated',
        outcome: 'allowed',
        details: {
          fromKeyVersion: record.payload.fromKeyVersion,
          toKeyVersion: record.payload.toKeyVersion,
        },
      });
      res.json({ accepted: true, peer: updated });
    } catch (err) {
      sendError(res, 400, 'SDIM_PEER_ROTATE_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/revocations', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const targetNodeId = typeof req.body?.targetNodeId === 'string' ? req.body.targetNodeId.trim() : '';
      const reason =
        typeof req.body?.reason === 'string' && req.body.reason.trim()
          ? req.body.reason.trim()
          : 'Operator credential revocation';
      const scope = req.body?.scope === 'single_key_version' ? 'single_key_version' : 'all_keys';
      const revokedKeyVersion =
        typeof req.body?.revokedKeyVersion === 'number' ? req.body.revokedKeyVersion : undefined;
      if (!targetNodeId) {
        sendError(res, 400, 'INVALID_REVOCATION', 'targetNodeId is required.');
        return;
      }
      const result = await platform.revokePeerAndReclaimLeases(
        targetNodeId,
        reason,
        getOperatorId(req),
        scope,
        revokedKeyVersion
      );
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'SDIM_REVOKE_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/tickets', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const label = typeof req.body?.label === 'string' ? req.body.label : undefined;
      const tier = req.body?.requiredMinTier as SdimAssuranceTier | undefined;
      const ttlSeconds = typeof req.body?.ttlSeconds === 'number' ? req.body.ttlSeconds : 600;
      const maxUses = typeof req.body?.maxUses === 'number' ? req.body.maxUses : 1;
      const ticket = platform.sdim.issueEnrollmentTicket({
        label,
        requiredMinTier: tier,
        ttlSeconds,
        maxUses,
      });
      res.status(201).json(ticket);
    } catch (err) {
      sendError(res, 400, 'SDIM_TICKET_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/locators', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const locators = Array.isArray(req.body?.locators) ? req.body.locators : [];
      const signedUpdate = await platform.sdim.updateLocalLocators(locators);
      res.status(200).json(signedUpdate);
    } catch (err) {
      sendError(res, 400, 'SDIM_LOCATORS_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/peers/locators', async (req, res) => {
    try {
      const update = req.body?.roamingUpdate;
      const peerNodeId = update?.payload?.nodeId;
      if (!update || typeof peerNodeId !== 'string') {
        sendError(res, 400, 'INVALID_ROAMING_UPDATE', 'Signed roamingUpdate is required.');
        return;
      }
      const peer = platform.federation.getPeer(peerNodeId);
      if (!peer) {
        sendError(res, 403, 'PEER_NOT_ENROLLED', `Peer "${peerNodeId}" is not enrolled.`);
        return;
      }
      if (peer.revoked || peer.status === 'revoked') {
        sendError(res, 403, 'PEER_REVOKED', `Peer "${peerNodeId}" is revoked.`);
        return;
      }
      const check = verifyDomainSignedEnvelope(update, 'sdim.fed.v1', peer.manifest.payload.publicKeyPem);
      if (!check.valid) {
        sendError(res, 403, 'SDIM_ROAMING_REJECTED', check.reason ?? 'Roaming update signature invalid.');
        return;
      }
      const updated = await platform.federation.applyPeerRoamingUpdate(update);
      res.json({ accepted: true, peer: updated });
    } catch (err) {
      sendError(res, 400, 'SDIM_PEER_LOCATORS_ERROR', (err as Error).message);
    }
  });

  router.post('/sdim/provisioning/apply', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const pkg = req.body?.provisioningPackage;
      const localConsentGranted = Boolean(req.body?.localConsentGranted);
      const expectedAuthorityPublicKeyPem =
        typeof req.body?.authorityPublicKeyPem === 'string' && req.body.authorityPublicKeyPem.trim()
          ? req.body.authorityPublicKeyPem.trim()
          : platform.sdim.getActivePublicKeyPem();
      if (!pkg || typeof pkg !== 'object') {
        sendError(res, 400, 'INVALID_PROVISIONING_PACKAGE', 'provisioningPackage is required.');
        return;
      }
      const result = await platform.sdim.applyProvisioningPackage(pkg, expectedAuthorityPublicKeyPem, {
        localConsentGranted,
      });
      res.status(result.applied ? 200 : 403).json(result);
    } catch (err) {
      sendError(res, 400, 'SDIM_PROVISIONING_ERROR', (err as Error).message);
    }
  });

  // 14. SAIE — SoSC ADAPTIVE INTELLIGENCE ENGINE (Advisory ML, Rank Assigner, Predictions, Governance & Benchmark)
  router.get('/saie/overview', (_req, res) => {
    try {
      res.json(platform.getSaieSnapshot());
    } catch (err) {
      sendError(res, 500, 'SAIE_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/saie/rank', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const capabilityId = typeof req.body?.capabilityId === 'string' ? req.body.capabilityId.trim() : '';
      let candidates: SaieCandidateInput[] = Array.isArray(req.body?.candidates)
        ? (req.body.candidates as SaieCandidateInput[])
        : [];

      if (candidates.length === 0) {
        // Build live candidates strictly from real local registry + real enrolled federation peers
        const localNodeId = platform.nodeIdentity.getNodeId();
        const localAtt = platform.sdim.getAttestation();
        const localMemPct =
          os.totalmem() > 0 ? Math.round(((os.totalmem() - os.freemem()) / os.totalmem()) * 1000) / 10 : 0;

        for (const cap of platform.registry.listCapabilities()) {
          if (capabilityId && cap.capability.capabilityId !== capabilityId) continue;
          candidates.push({
            nodeId: localNodeId,
            systemId: cap.systemId,
            capabilityId: cap.capability.capabilityId,
            verificationStatus: cap.verificationStatus,
            authorized: true,
            revoked: platform.sdim.getLifecycleState() === 'REVOKED',
            suspended: platform.sdim.getLifecycleState() === 'SUSPENDED',
            memoryUtilizationPct: localMemPct,
            cpuLoadNorm: (os.loadavg()[0] ?? 0) / Math.max(1, os.cpus().length),
            rttMs: 1,
            consecutiveFailures: 0,
            activeLeaseCount: platform.arbitrator.listLeases(false).length,
            contendedResourceCount: platform.arbitrator.getContendedResourceKeys().length,
            assuranceTier: localAtt.assuranceTier,
            hardwareBacked: localAtt.hardwareBacked,
            challengeLivenessVerified: true,
          });
        }

        for (const peer of platform.federation.listPeers()) {
          const snap = peer.lastStateSnapshot;
          const peerCaps = snap?.payload.capabilities ?? [];
          for (const cap of peerCaps) {
            if (capabilityId && cap.capabilityId !== capabilityId) continue;
            candidates.push({
              nodeId: peer.nodeId,
              systemId: cap.systemId,
              capabilityId: cap.capabilityId,
              verificationStatus: cap.verificationStatus,
              authorized: peer.signatureVerified,
              revoked: Boolean(peer.revoked || peer.status === 'revoked' || platform.sdim.isNodeRevoked(peer.nodeId)),
              suspended: false,
              memoryUtilizationPct: snap?.payload.workload.memoryUtilizationPct ?? 50,
              cpuLoadNorm:
                (snap?.payload.workload.cpuLoad1m ?? 0) / Math.max(1, snap?.payload.workload.cpuCount ?? 1),
              rttMs: peer.rttMs,
              consecutiveFailures: peer.consecutiveFailures ?? 0,
              activeLeaseCount: snap?.payload.activeLeases.length ?? 0,
              contendedResourceCount: snap?.payload.contendedResources.length ?? 0,
              assuranceTier: peer.assuranceTier ?? peer.manifest.payload.sdim?.assuranceTier,
              hardwareBacked: peer.hardwareBacked ?? peer.manifest.payload.sdim?.hardwareBacked,
              challengeLivenessVerified: Boolean(peer.lastChallengeVerifiedAt),
            });
          }
        }
      }

      const result = platform.saie.rankCandidates(candidates);
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'SAIE_RANK_ERROR', (err as Error).message);
    }
  });

  router.post('/saie/feedback', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const { sourceNodeId, systemId, capabilityId, actionType, succeeded, latencyMs, contentionOccurred, resourceKey, note } =
        req.body ?? {};
      if (typeof sourceNodeId !== 'string' || typeof systemId !== 'string' || typeof capabilityId !== 'string') {
        sendError(res, 400, 'INVALID_FEEDBACK', 'sourceNodeId, systemId, and capabilityId are required.');
        return;
      }
      if (platform.sdim.isNodeRevoked(sourceNodeId)) {
        sendError(res, 403, 'SOURCE_REVOKED', `Cannot accept feedback from revoked node "${sourceNodeId}".`);
        return;
      }
      const result = await platform.saie.recordOutcomeFeedback({
        actorId: getOperatorId(req),
        sourceNodeId,
        systemId,
        capabilityId,
        actionType: actionType || 'orchestration_step',
        succeeded: Boolean(succeeded),
        latencyMs: typeof latencyMs === 'number' && Number.isFinite(latencyMs) ? Math.max(0, latencyMs) : 25,
        contentionOccurred: typeof contentionOccurred === 'boolean' ? contentionOccurred : undefined,
        resourceKey: typeof resourceKey === 'string' ? resourceKey : undefined,
        note: typeof note === 'string' ? note : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'SAIE_FEEDBACK_ERROR', (err as Error).message);
    }
  });

  router.post('/saie/governance/snapshot', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const reason =
        typeof req.body?.reason === 'string' && req.body.reason.trim()
          ? req.body.reason.trim()
          : 'Operator validated model checkpoint';
      const snap = await platform.saie.createModelSnapshot(reason);
      await platform.security.recordAudit({
        category: 'orchestration',
        actorId: getOperatorId(req),
        action: 'saie_model_snapshot_created',
        outcome: 'allowed',
        details: { versionId: snap.versionId, reason },
      });
      res.status(201).json(snap);
    } catch (err) {
      sendError(res, 400, 'SAIE_SNAPSHOT_ERROR', (err as Error).message);
    }
  });

  router.post('/saie/governance/rollback', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const versionId = typeof req.body?.versionId === 'string' ? req.body.versionId.trim() : '';
      if (!versionId) {
        sendError(res, 400, 'INVALID_VERSION_ID', 'versionId is required.');
        return;
      }
      const restored = await platform.saie.rollbackToVersion(versionId);
      await platform.security.recordAudit({
        category: 'orchestration',
        actorId: getOperatorId(req),
        action: 'saie_model_rollback',
        outcome: 'allowed',
        details: { versionId: restored.versionId },
      });
      res.json(restored);
    } catch (err) {
      sendError(res, 400, 'SAIE_ROLLBACK_ERROR', (err as Error).message);
    }
  });

  router.post('/saie/federation/aggregate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const updates = Array.isArray(req.body?.updates) ? req.body.updates : [];
      const result = await platform.saie.aggregateFederatedUpdates(updates, (nodeId) => {
        const peer = platform.federation.getPeer(nodeId);
        if (!peer) {
          return { allowed: false, reason: `Peer "${nodeId}" is not enrolled in federation.` };
        }
        if (peer.revoked || peer.status === 'revoked' || platform.sdim.isNodeRevoked(nodeId)) {
          return { allowed: false, reason: `Peer "${nodeId}" is revoked under SDIM policy.` };
        }
        return { allowed: true };
      });
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'SAIE_FEDERATION_ERROR', (err as Error).message);
    }
  });

  router.post('/saie/benchmark', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const episodes = typeof req.body?.episodes === 'number' ? req.body.episodes : 120;
      const metrics = await platform.saie.runBaselineComparisonBenchmark(episodes);
      res.json(metrics);
    } catch (err) {
      sendError(res, 500, 'SAIE_BENCHMARK_ERROR', (err as Error).message);
    }
  });

  // 15. EAC — EXECUTABLE ACTIONS CONSOLE (Command Centre, Action Library, Device Ops, Automation, Approval & History)
  router.get('/eac/overview', (_req, res) => {
    try {
      res.json(platform.getEacSnapshot());
    } catch (err) {
      sendError(res, 500, 'EAC_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.get('/eac/actions', (_req, res) => {
    try {
      res.json({ actions: platform.eac.listActionLibrary() });
    } catch (err) {
      sendError(res, 500, 'EAC_ACTIONS_ERROR', (err as Error).message);
    }
  });

  router.get('/eac/devices', (_req, res) => {
    try {
      res.json({ targets: platform.eac.listDeviceOperationTargets() });
    } catch (err) {
      sendError(res, 500, 'EAC_DEVICES_ERROR', (err as Error).message);
    }
  });

  router.get('/eac/executions', (req, res) => {
    try {
      const limit = Math.max(1, Math.min(200, Number(req.query.limit ?? 60)));
      res.json({ executions: platform.eac.listExecutions(limit) });
    } catch (err) {
      sendError(res, 500, 'EAC_EXECUTIONS_ERROR', (err as Error).message);
    }
  });

  router.get('/eac/executions/:executionId', (req, res) => {
    const record = platform.eac.getExecution(String(req.params.executionId));
    if (!record) {
      sendError(res, 404, 'EAC_EXECUTION_NOT_FOUND', `Execution "${req.params.executionId}" not found.`);
      return;
    }
    res.json(record);
  });

  router.post('/eac/commands', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const steps = Array.isArray(body.steps)
        ? body.steps
        : typeof body.actionId === 'string'
          ? [
              {
                actionId: body.actionId,
                targetSystemId: typeof body.targetSystemId === 'string' ? body.targetSystemId : undefined,
                targetNodeId: typeof body.targetNodeId === 'string' ? body.targetNodeId : undefined,
                parameters: typeof body.parameters === 'object' && body.parameters ? body.parameters : {},
              },
            ]
          : [];
      if (steps.length === 0) {
        sendError(res, 400, 'INVALID_COMMAND', 'steps[] or actionId is required.');
        return;
      }

      const record = await platform.eac.submitCommand({
        title: typeof body.title === 'string' ? body.title : undefined,
        intentSummary: typeof body.intentSummary === 'string' ? body.intentSummary : undefined,
        steps,
        requestedBy: getOperatorId(req),
        priority: typeof body.priority === 'number' ? body.priority : 50,
        stopOnFailure: typeof body.stopOnFailure === 'boolean' ? body.stopOnFailure : true,
        elevationGrantId: typeof body.elevationGrantId === 'string' ? body.elevationGrantId : undefined,
        source:
          body.source === 'device_operations' || body.source === 'recovery_action'
            ? body.source
            : 'operator_console',
      });

      const httpStatus =
        record.status === 'denied' ? 403 : record.status === 'awaiting_approval' ? 202 : 201;
      res.status(httpStatus).json(record);
    } catch (err) {
      sendError(res, 400, 'EAC_COMMAND_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/approvals/:executionId/approve', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const executionId = String(req.params.executionId);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
      const result = await platform.eac.approveExecution(executionId, getOperatorId(req), reason);
      res.status(result.status === 'denied' ? 403 : 200).json(result);
    } catch (err) {
      sendError(res, 400, 'EAC_APPROVE_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/approvals/:executionId/reject', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const executionId = String(req.params.executionId);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
      const result = await platform.eac.rejectExecution(executionId, getOperatorId(req), reason);
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'EAC_REJECT_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/elevations', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const operatorId =
        typeof body.operatorId === 'string' && body.operatorId.trim()
          ? body.operatorId.trim()
          : getOperatorId(req);
      const level = body.level === 'critical' ? 'critical' : 'elevated';
      const ttlSeconds = typeof body.ttlSeconds === 'number' ? body.ttlSeconds : 600;
      const justification = typeof body.justification === 'string' ? body.justification : '';
      const allowedCategories = Array.isArray(body.allowedCategories) ? body.allowedCategories : undefined;
      const grant = await platform.eac.grantPrivilegeElevation({
        operatorId,
        grantedBy: getOperatorId(req),
        level,
        allowedCategories,
        ttlSeconds,
        justification,
      });
      res.status(201).json(grant);
    } catch (err) {
      sendError(res, 400, 'EAC_ELEVATION_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/elevations/:elevationId/revoke', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const elevationId = String(req.params.elevationId);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
      const revoked = await platform.eac.revokePrivilegeElevation(elevationId, getOperatorId(req), reason);
      res.json(revoked);
    } catch (err) {
      sendError(res, 400, 'EAC_ELEVATION_REVOKE_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/automations', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const triggerType =
        body.triggerType === 'scheduled_interval' || body.triggerType === 'conditional_trigger'
          ? body.triggerType
          : 'manual_sequence';
      const rule = await platform.eac.createAutomation({
        name: typeof body.name === 'string' ? body.name : '',
        description: typeof body.description === 'string' ? body.description : undefined,
        triggerType,
        intervalSeconds: typeof body.intervalSeconds === 'number' ? body.intervalSeconds : undefined,
        condition: typeof body.condition === 'object' && body.condition ? body.condition : undefined,
        steps: Array.isArray(body.steps) ? body.steps : [],
        enabled: typeof body.enabled === 'boolean' ? body.enabled : true,
        createdBy: getOperatorId(req),
      });
      res.status(201).json(rule);
    } catch (err) {
      sendError(res, 400, 'EAC_AUTOMATION_CREATE_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/automations/:ruleId/toggle', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const ruleId = String(req.params.ruleId);
      const enabled = Boolean(req.body?.enabled);
      const updated = await platform.eac.toggleAutomation(ruleId, enabled, getOperatorId(req));
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'EAC_AUTOMATION_TOGGLE_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/automations/:ruleId/run', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const ruleId = String(req.params.ruleId);
      const force = Boolean(req.body?.force);
      const result = await platform.eac.evaluateAndRunAutomation(ruleId, getOperatorId(req), force);
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'EAC_AUTOMATION_RUN_ERROR', (err as Error).message);
    }
  });

  router.delete('/eac/automations/:ruleId', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const ruleId = String(req.params.ruleId);
      const deleted = await platform.eac.deleteAutomation(ruleId, getOperatorId(req));
      if (!deleted) {
        sendError(res, 404, 'EAC_AUTOMATION_NOT_FOUND', `Automation "${ruleId}" not found.`);
        return;
      }
      res.json({ deleted: true, ruleId });
    } catch (err) {
      sendError(res, 400, 'EAC_AUTOMATION_DELETE_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/executions/:executionId/recover', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const executionId = String(req.params.executionId);
      const recoveryAction = req.body?.recoveryAction;
      const targetId = typeof req.body?.targetId === 'string' ? req.body.targetId : undefined;
      if (typeof recoveryAction !== 'string') {
        sendError(res, 400, 'INVALID_RECOVERY_ACTION', 'recoveryAction is required.');
        return;
      }
      const outcome = await platform.eac.recoverExecution(
        executionId,
        recoveryAction as any,
        getOperatorId(req),
        targetId
      );
      res.json(outcome);
    } catch (err) {
      sendError(res, 400, 'EAC_RECOVER_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // SIM / UICC Secure Element Integration (OMAPI / Java Card / URAL)
  // =========================================================================

  router.get('/secure-element/overview', (_req, res) => {
    try {
      res.json(platform.secureElement.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'SECURE_ELEMENT_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/secure-element/discover', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      const result = await platform.secureElement.discoverReaders();
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'SECURE_ELEMENT_DISCOVER_ERROR', (err as Error).message);
    }
  });

  router.post('/secure-element/android-report', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const readers = Array.isArray(body.readers) ? body.readers : [];
      const deviceNodeId =
        typeof body.deviceNodeId === 'string' && body.deviceNodeId.trim()
          ? body.deviceNodeId.trim()
          : platform.nodeIdentity.getNodeId();
      const ingested = await platform.secureElement.ingestRemoteAndroidReaderReport(deviceNodeId, readers);
      res.status(201).json({ deviceNodeId, readers: ingested });
    } catch (err) {
      sendError(res, 400, 'SECURE_ELEMENT_REPORT_ERROR', (err as Error).message);
    }
  });

  router.post('/secure-element/enroll', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const readerId = typeof body.readerId === 'string' ? body.readerId.trim() : '';
      if (!readerId) {
        sendError(res, 400, 'INVALID_SE_ENROLL', 'readerId is required.');
        return;
      }
      const record = await platform.secureElement.enrollReaderIdentity({
        readerId,
        operatorId: getOperatorId(req),
        deviceNodeId: typeof body.deviceNodeId === 'string' ? body.deviceNodeId.trim() : undefined,
      });
      res.status(201).json(record);
    } catch (err) {
      sendError(res, 400, 'SECURE_ELEMENT_ENROLL_ERROR', (err as Error).message);
    }
  });

  router.post('/secure-element/authenticate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const secureElementId = typeof body.secureElementId === 'string' ? body.secureElementId.trim() : '';
      const operationId = typeof body.operationId === 'string' ? body.operationId.trim() : '';
      if (!secureElementId || !operationId) {
        sendError(res, 400, 'INVALID_SE_AUTH', 'secureElementId and operationId are required.');
        return;
      }
      const outcome = await platform.secureElement.authenticateOperation({
        secureElementId,
        operationId,
        operatorId: getOperatorId(req),
        sessionId:
          typeof body.sessionId === 'string' && body.sessionId.trim()
            ? body.sessionId.trim()
            : `se_sess_${Date.now()}`,
        deviceNodeId: typeof body.deviceNodeId === 'string' ? body.deviceNodeId : undefined,
      });
      res.status(outcome.verified ? 200 : 403).json(outcome);
    } catch (err) {
      sendError(res, 400, 'SECURE_ELEMENT_AUTH_ERROR', (err as Error).message);
    }
  });

  router.post('/secure-element/identities/:seId/revoke', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const secureElementId = String(req.params.seId);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason : 'Operator security revocation';
      const revoked = await platform.secureElement.revokeIdentity({
        secureElementId,
        actorId: getOperatorId(req),
        reason,
      });
      res.json(revoked);
    } catch (err) {
      sendError(res, 400, 'SECURE_ELEMENT_REVOKE_ERROR', (err as Error).message);
    }
  });

  router.post('/secure-element/policies', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.operationPattern !== 'string' || !body.operationPattern.trim()) {
        sendError(res, 400, 'INVALID_SE_POLICY', 'operationPattern is required.');
        return;
      }
      const saved = platform.secureElement.upsertPolicy({
        policyId:
          typeof body.policyId === 'string' && body.policyId.trim()
            ? body.policyId.trim()
            : `sepol_${Date.now()}`,
        operationPattern: body.operationPattern.trim(),
        requireHardwareBackedAuth: Boolean(body.requireHardwareBackedAuth ?? body.requireSecureElement ?? true),
        allowSimulatedInTests: Boolean(body.allowSimulatedInTests ?? false),
        maxChallengeAgeSeconds:
          typeof body.maxChallengeAgeSeconds === 'number'
            ? body.maxChallengeAgeSeconds
            : typeof body.maxFreshnessSeconds === 'number'
              ? body.maxFreshnessSeconds
              : 120,
        requireDeviceBindingMatch: body.requireDeviceBindingMatch !== false,
        description: typeof body.description === 'string' ? body.description : 'Operator-configured SE policy',
      });
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'SECURE_ELEMENT_POLICY_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Universal Protocol Fabric (UPF) & 7-Layer OSI Binary Intelligence Engine
  // =========================================================================

  router.get('/upf/overview', (_req, res) => {
    try {
      res.json(platform.upf.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'UPF_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/upf/receive', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      let rawBytes: Buffer;
      if (typeof body.frameHex === 'string' && body.frameHex.trim()) {
        const cleanHex = body.frameHex.replace(/[\s:-]+/g, '');
        if (!/^[0-9a-fA-F]+$/.test(cleanHex) || cleanHex.length % 2 !== 0 || cleanHex.length > 65536) {
          sendError(res, 400, 'INVALID_FRAME_HEX', 'frameHex must be an even-length hex string (max 32KB).');
          return;
        }
        rawBytes = Buffer.from(cleanHex, 'hex');
      } else if (typeof body.frameUtf8 === 'string' && body.frameUtf8.length > 0) {
        if (body.frameUtf8.length > 32768) {
          sendError(res, 400, 'FRAME_TOO_LARGE', 'frameUtf8 exceeds 32KB limit.');
          return;
        }
        rawBytes = Buffer.from(body.frameUtf8, 'utf8');
      } else {
        sendError(res, 400, 'INVALID_UPF_FRAME', 'Either frameHex or frameUtf8 is required.');
        return;
      }

      const outcome = await platform.upf.receiveAndDecode({
        rawBytes,
        sourceDeviceId: typeof body.sourceDeviceId === 'string' ? body.sourceDeviceId : undefined,
        expectedProtocolId: typeof body.expectedProtocolId === 'string' ? body.expectedProtocolId : undefined,
      });
      res.status(200).json(outcome);
    } catch (err) {
      sendError(res, 400, 'UPF_RECEIVE_ERROR', (err as Error).message);
    }
  });

  router.post('/upf/translate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const targetProtocolId = typeof body.targetProtocolId === 'string' ? body.targetProtocolId.trim() : '';
      if (!targetProtocolId) {
        sendError(res, 400, 'INVALID_UPF_TRANSLATE', 'targetProtocolId is required.');
        return;
      }
      let rawInboundBytes: Buffer | undefined;
      if (typeof body.frameHex === 'string' && body.frameHex.trim()) {
        const cleanHex = body.frameHex.replace(/[\s:-]+/g, '');
        if (!/^[0-9a-fA-F]+$/.test(cleanHex) || cleanHex.length % 2 !== 0 || cleanHex.length > 65536) {
          sendError(res, 400, 'INVALID_FRAME_HEX', 'frameHex must be a valid even-length hex string.');
          return;
        }
        rawInboundBytes = Buffer.from(cleanHex, 'hex');
      } else if (typeof body.frameUtf8 === 'string' && body.frameUtf8.length > 0) {
        rawInboundBytes = Buffer.from(body.frameUtf8, 'utf8');
      }

      const result = await platform.upf.translateAndBridge({
        rawInboundBytes,
        normalizedMessage: body.normalizedMessage,
        sourceDeviceId: typeof body.sourceDeviceId === 'string' ? body.sourceDeviceId : undefined,
        expectedSourceProtocolId: typeof body.expectedSourceProtocolId === 'string' ? body.expectedSourceProtocolId : undefined,
        targetProtocolId,
        actorId: getOperatorId(req),
        dispatchOverBus: body.dispatchOverBus,
      });
      res.status(result.succeeded ? 200 : 422).json(result);
    } catch (err) {
      sendError(res, 400, 'UPF_TRANSLATE_ERROR', (err as Error).message);
    }
  });

  router.post('/upf/protocols/custom', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const spec = req.body ?? {};
      const saved = await platform.upf.registerCustomProtocolSpec(spec, getOperatorId(req));
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'UPF_CUSTOM_SPEC_ERROR', (err as Error).message);
    }
  });

  // Native Industrial Protocol Support Layer (Modbus RTU/TCP, PROFINET, EtherCAT, CANopen, PROFIBUS DP, OPC UA, HART)
  router.get('/upf/industrial', (_req, res) => {
    try {
      res.json(platform.upf.getIndustrialProtocolSnapshot());
    } catch (err) {
      sendError(res, 500, 'UPF_INDUSTRIAL_ERROR', (err as Error).message);
    }
  });

  // Expandable 10-Domain Universal Protocol & Hardware Interface Catalogue (UPHIC)
  router.get('/upf/catalogue', (_req, res) => {
    try {
      res.json(platform.upf.getUniversalCatalogueSnapshot());
    } catch (err) {
      sendError(res, 500, 'UPF_CATALOGUE_ERROR', (err as Error).message);
    }
  });

  router.post('/upf/catalogue', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const saved = await platform.upf.registerCatalogueEntry(req.body ?? {});
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'UPF_CATALOGUE_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.post('/upf/industrial/build', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.protocolId !== 'string' || typeof body.operation !== 'string') {
        sendError(res, 400, 'INVALID_INDUSTRIAL_COMMAND', 'protocolId and operation are required.');
        return;
      }
      const built = platform.upf.buildIndustrialCommand({
        protocolId: body.protocolId as any,
        operation: body.operation,
        parameters: body.parameters && typeof body.parameters === 'object' ? body.parameters : {},
      });
      res.status(200).json(built);
    } catch (err) {
      sendError(res, 400, 'UPF_INDUSTRIAL_BUILD_ERROR', (err as Error).message);
    }
  });

  router.post('/upf/industrial/exchange', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const protocolId = typeof body.protocolId === 'string' ? body.protocolId.trim() : '';
      const host = typeof body.host === 'string' ? body.host.trim() : '';
      const port = Number(body.port);
      if (
        !['modbus_tcp', 'opc_ua_binary', 'ethercat_ecat', 'hart_fieldcomm'].includes(protocolId) ||
        !host ||
        !Number.isInteger(port) ||
        port < 1 ||
        port > 65535
      ) {
        sendError(
          res,
          400,
          'INVALID_INDUSTRIAL_EXCHANGE',
          'Valid protocolId (modbus_tcp|opc_ua_binary|ethercat_ecat|hart_fieldcomm), host, and port (1-65535) are required.'
        );
        return;
      }
      const result = await platform.upf.executeIndustrialTransport({
        protocolId: protocolId as 'modbus_tcp' | 'opc_ua_binary' | 'ethercat_ecat' | 'hart_fieldcomm',
        host,
        port,
        requestHex: typeof body.requestHex === 'string' ? body.requestHex : undefined,
        operation: typeof body.operation === 'string' ? body.operation : undefined,
        parameters: body.parameters && typeof body.parameters === 'object' ? body.parameters : undefined,
        timeoutMs: typeof body.timeoutMs === 'number' ? body.timeoutMs : 1500,
        actorId: getOperatorId(req),
        resourceKey: typeof body.resourceKey === 'string' ? body.resourceKey : undefined,
        priority: typeof body.priority === 'number' ? body.priority : undefined,
        queueIfBusy: typeof body.queueIfBusy === 'boolean' ? body.queueIfBusy : true,
        maxWaitMs: typeof body.maxWaitMs === 'number' ? body.maxWaitMs : undefined,
      });
      if (result.succeeded && result.decodedResponse) {
        await platform.udcr.ingestDiscoveredDevice({
          deviceId: `ind.${protocolId}.${host.replace(/[^a-zA-Z0-9]/g, '_')}_${port}`,
          displayName: `${result.decodedResponse.protocolName} @ ${host}:${port}`,
          discoverySource: `industrial_${result.transport}_exchange`,
          ipAddress: host,
          interfaces: ['lan_ip'],
          supportedProtocols: [protocolId],
          endpointUri: `${protocolId}://${host}:${port}`,
          capabilities: result.decodedResponse.inferredCapabilities,
        });
      }
      res.status(result.succeeded ? 200 : 502).json(result);
    } catch (err) {
      sendError(res, 400, 'UPF_INDUSTRIAL_EXCHANGE_ERROR', (err as Error).message);
    }
  });

  // Unified Linux & Android Privilege Execution Environments (Executable Actions Engine)
  router.get('/eac/privilege-environments', async (req, res) => {
    try {
      const deviceId = typeof req.query.deviceId === 'string' ? req.query.deviceId : undefined;
      const androidCtx = deviceId
        ? platform.eac.privilegeRouter.deriveAndroidContextFromUdcr(platform.udcr.getDevice(deviceId))
        : undefined;
      res.json(await platform.eac.inspectPrivilegeEnvironments(androidCtx));
    } catch (err) {
      sendError(res, 500, 'EAC_PRIVILEGE_ENV_ERROR', (err as Error).message);
    }
  });

  router.get('/eac/hardware-privilege-assessment', async (req, res) => {
    try {
      const deviceId = typeof req.query.deviceId === 'string' ? req.query.deviceId : undefined;
      const androidCtx = deviceId
        ? platform.eac.privilegeRouter.deriveAndroidContextFromUdcr(platform.udcr.getDevice(deviceId))
        : undefined;
      res.json(await platform.eac.privilegeRouter.runHardwarePrivilegeAssessment({ androidContext: androidCtx }));
    } catch (err) {
      sendError(res, 500, 'EAC_HARDWARE_ASSESSMENT_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/privilege-environments/resolve', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.requiredPrivilege !== 'string' || !['linux', 'android'].includes(body.targetPlatform)) {
        sendError(res, 400, 'INVALID_PRIVILEGE_RESOLVE', 'requiredPrivilege and targetPlatform (linux|android) are required.');
        return;
      }
      const androidContext =
        body.androidContext ??
        (typeof body.targetDeviceId === 'string'
          ? platform.eac.privilegeRouter.deriveAndroidContextFromUdcr(platform.udcr.getDevice(body.targetDeviceId))
          : undefined);
      const decision = await platform.eac.resolvePrivilegePathway({
        actionId: typeof body.actionId === 'string' && body.actionId.trim() ? body.actionId.trim() : 'operator.action',
        requiredPrivilege: body.requiredPrivilege,
        targetPlatform: body.targetPlatform,
        targetDeviceId: typeof body.targetDeviceId === 'string' ? body.targetDeviceId : undefined,
        androidContext,
      });
      res.json(decision);
    } catch (err) {
      sendError(res, 400, 'EAC_PRIVILEGE_RESOLVE_ERROR', (err as Error).message);
    }
  });

  router.post('/eac/privilege-environments/execute', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.operationKey !== 'string' || !body.operationKey.trim()) {
        sendError(res, 400, 'INVALID_PRIVILEGE_EXEC', 'operationKey is required.');
        return;
      }
      const androidContext =
        body.androidContext ??
        (typeof body.targetDeviceId === 'string'
          ? platform.eac.privilegeRouter.deriveAndroidContextFromUdcr(platform.udcr.getDevice(body.targetDeviceId))
          : undefined);
      const result = await platform.eac.executePrivilegePathwayOperation({
        operationKey: body.operationKey.trim(),
        targetDeviceId: typeof body.targetDeviceId === 'string' ? body.targetDeviceId : undefined,
        androidContext,
        actorId: getOperatorId(req),
      });
      res.status(result.succeeded ? 200 : 403).json(result);
    } catch (err) {
      sendError(res, 400, 'EAC_PRIVILEGE_EXEC_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Universal Device Capability Registry (UDCR) & Global Manufacturer Ecosystem
  // =========================================================================

  router.get('/discovery/udcr', (_req, res) => {
    try {
      res.json(platform.udcr.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'UDCR_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/udcr/ingest', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.deviceId !== 'string' || !body.deviceId.trim() || typeof body.displayName !== 'string' || !body.displayName.trim()) {
        sendError(res, 400, 'INVALID_UDCR_DEVICE', 'deviceId and displayName are required.');
        return;
      }
      const record = await platform.udcr.ingestDiscoveredDevice({
        deviceId: body.deviceId.trim(),
        systemId: typeof body.systemId === 'string' ? body.systemId : undefined,
        displayName: body.displayName.trim(),
        discoverySource: typeof body.discoverySource === 'string' ? body.discoverySource : 'operator_hardware_report',
        usbVendorId: body.usbVendorId,
        usbProductId: body.usbProductId,
        serialNumber: typeof body.serialNumber === 'string' ? body.serialNumber : undefined,
        macAddress: typeof body.macAddress === 'string' ? body.macAddress : undefined,
        ipAddress: typeof body.ipAddress === 'string' ? body.ipAddress : undefined,
        bluetoothAddress: typeof body.bluetoothAddress === 'string' ? body.bluetoothAddress : undefined,
        manufacturerHint: typeof body.manufacturerHint === 'string' ? body.manufacturerHint : undefined,
        modelHint: typeof body.modelHint === 'string' ? body.modelHint : undefined,
        interfaces: Array.isArray(body.interfaces) && body.interfaces.length > 0 ? body.interfaces : ['usb'],
        supportedProtocols: Array.isArray(body.supportedProtocols) ? body.supportedProtocols : undefined,
        endpointUri: typeof body.endpointUri === 'string' ? body.endpointUri : undefined,
        capabilities: Array.isArray(body.capabilities) ? body.capabilities : undefined,
      });
      res.status(201).json(record);
    } catch (err) {
      sendError(res, 400, 'UDCR_INGEST_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/udcr/:deviceId/stage', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const deviceId = String(req.params.deviceId);
      const body = req.body ?? {};
      const stage = body.stage;
      if (!['detected', 'identified', 'permitted', 'connected', 'operational'].includes(stage)) {
        sendError(res, 400, 'INVALID_LIFECYCLE_STAGE', 'Valid stage (detected|identified|permitted|connected|operational) is required.');
        return;
      }
      const updated = await platform.udcr.advanceVerificationStage({
        deviceId,
        stage,
        method: typeof body.method === 'string' && body.method.trim() ? body.method.trim() : 'operator_verification',
        detail: typeof body.detail === 'string' && body.detail.trim() ? body.detail.trim() : `Verified stage ${stage}.`,
        ownershipScope: typeof body.ownershipScope === 'string' ? body.ownershipScope : undefined,
        grantedPermissions: Array.isArray(body.grantedPermissions) ? body.grantedPermissions : undefined,
        missingPermissions: Array.isArray(body.missingPermissions) ? body.missingPermissions : undefined,
        endpointUri: typeof body.endpointUri === 'string' ? body.endpointUri : undefined,
        latencyMs: typeof body.latencyMs === 'number' ? body.latencyMs : undefined,
        capabilities: Array.isArray(body.capabilities) ? body.capabilities : undefined,
      });
      res.json(updated);
    } catch (err) {
      sendError(res, 409, 'UDCR_STAGE_TRANSITION_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/udcr/:deviceId/disconnect', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const deviceId = String(req.params.deviceId);
      const reason =
        typeof req.body?.reason === 'string' && req.body.reason.trim()
          ? req.body.reason.trim()
          : 'Operator or transport reported device disconnect';
      const outcome = await platform.handleDeviceDisconnect(deviceId, reason, getOperatorId(req));
      res.json(outcome);
    } catch (err) {
      sendError(res, 500, 'UDCR_DISCONNECT_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/udcr/android-admin-report', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.deviceId !== 'string' || !body.deviceId.trim()) {
        sendError(res, 400, 'INVALID_ANDROID_ADMIN_REPORT', 'deviceId is required.');
        return;
      }
      const updated = await platform.udcr.ingestAndroidAdminReport({
        deviceId: body.deviceId.trim(),
        displayName: typeof body.displayName === 'string' ? body.displayName : body.deviceId.trim(),
        manufacturer: typeof body.manufacturer === 'string' ? body.manufacturer : 'Android Device',
        model: typeof body.model === 'string' ? body.model : 'Managed Endpoint',
        deviceOwnerVerified: Boolean(body.deviceOwnerVerified),
        profileOwnerVerified: Boolean(body.profileOwnerVerified),
        orgOwnedWorkProfileVerified: Boolean(body.orgOwnedWorkProfileVerified),
        grantedPermissions: Array.isArray(body.grantedPermissions) ? body.grantedPermissions.map(String) : [],
        missingPermissions: Array.isArray(body.missingPermissions) ? body.missingPermissions.map(String) : [],
        endpointUri: typeof body.endpointUri === 'string' ? body.endpointUri : undefined,
        omapiSupported: Boolean(body.omapiSupported ?? body.nativeOmapiServiceSupported),
      });
      platform.eac.privilegeRouter.registerAndroidPrivilegeContext({
        deviceId: body.deviceId.trim(),
        displayName: typeof body.displayName === 'string' ? body.displayName : body.deviceId.trim(),
        deviceOwnerVerified: Boolean(body.deviceOwnerVerified),
        profileOwnerVerified: Boolean(body.profileOwnerVerified),
        knoxSdkVerified: Boolean(body.knoxSdkAvailable ?? body.knoxSdkVerified),
        adbShellAuthorized: Boolean(body.adbShellAuthorized ?? body.adbDebuggingEnabled),
        systemAppVerified: Boolean(body.systemAppVerified),
        nativeServiceVerified: Boolean(body.nativeOmapiServiceSupported ?? body.omapiSupported ?? body.nativeServiceVerified),
        rootSuperuserVerified: Boolean(body.rootSuperuserVerified ?? body.suBinaryDetected),
        grantedPermissions: Array.isArray(body.grantedPermissions) ? body.grantedPermissions.map(String) : [],
      });
      res.status(201).json(updated);
    } catch (err) {
      sendError(res, 400, 'ANDROID_ADMIN_REPORT_ERROR', (err as Error).message);
    }
  });

  router.get('/discovery/ecosystem', (_req, res) => {
    try {
      res.json(platform.ecosystemRegistry.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'ECOSYSTEM_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/ecosystem/resolve', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const device = typeof body.deviceId === 'string' ? platform.udcr.getDevice(body.deviceId) : undefined;
      const upfIds = platform.upf.listAdapters().map((a) => a.protocolId);
      const resolution = platform.ecosystemRegistry.resolveIntegration(
        {
          device,
          usbVendorId: typeof body.usbVendorId === 'string' ? body.usbVendorId : undefined,
          manufacturerQuery: typeof body.manufacturerQuery === 'string' ? body.manufacturerQuery : undefined,
          protocolHint: typeof body.protocolHint === 'string' ? body.protocolHint : undefined,
          sector: typeof body.sector === 'string' ? body.sector : undefined,
        },
        upfIds
      );
      res.json(resolution);
    } catch (err) {
      sendError(res, 400, 'ECOSYSTEM_RESOLVE_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/ecosystem/references', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const saved = await platform.ecosystemRegistry.registerReference(req.body ?? {});
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'ECOSYSTEM_REFERENCE_ERROR', (err as Error).message);
    }
  });

  router.post('/discovery/ecosystem/packages', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const result = await platform.ecosystemRegistry.verifyAndRegisterPackage(body.manifest ?? body, {
        approveImmediately: Boolean(body.approveImmediately),
        operatorId: getOperatorId(req),
      });
      res.status(result.accepted ? 201 : 403).json(result);
    } catch (err) {
      sendError(res, 400, 'ECOSYSTEM_PACKAGE_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Physical Target Lock, Destructive Operation Gating, Evidence & Lifecycle
  // =========================================================================

  router.get('/target-locks', (_req, res) => {
    try {
      res.json(platform.targetLocks.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'TARGET_LOCK_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/target-locks/acquire', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.deviceId !== 'string' || !body.deviceId.trim()) {
        sendError(res, 400, 'INVALID_TARGET_LOCK', 'deviceId is required.');
        return;
      }
      const lock = await platform.targetLocks.acquireTargetLock({
        deviceId: body.deviceId.trim(),
        actorId: getOperatorId(req),
        expectedSerialNumber: typeof body.expectedSerialNumber === 'string' ? body.expectedSerialNumber : undefined,
        boundTransport: typeof body.boundTransport === 'string' ? (body.boundTransport as any) : undefined,
        boundEndpointUri: typeof body.boundEndpointUri === 'string' ? body.boundEndpointUri : undefined,
        ttlSeconds: typeof body.ttlSeconds === 'number' ? body.ttlSeconds : undefined,
        priority: typeof body.priority === 'number' ? body.priority : undefined,
      });
      res.status(201).json(lock);
    } catch (err) {
      sendError(res, 409, 'TARGET_LOCK_ACQUIRE_ERROR', (err as Error).message);
    }
  });

  router.post('/target-locks/:lockId/verify', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const result = await platform.targetLocks.verifyActiveLock({
        lockId: String(req.params.lockId),
        observedPresentSerials: Array.isArray(body.observedPresentSerials)
          ? body.observedPresentSerials.map(String)
          : undefined,
        observedTargetIdentity:
          body.observedTargetIdentity && typeof body.observedTargetIdentity === 'object'
            ? body.observedTargetIdentity
            : undefined,
        requireConnectedStage: Boolean(body.requireConnectedStage),
      });
      res.status(result.valid ? 200 : 409).json(result);
    } catch (err) {
      sendError(res, 400, 'TARGET_LOCK_VERIFY_ERROR', (err as Error).message);
    }
  });

  router.post('/target-locks/:lockId/failover', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.newTransport !== 'string' || !body.newTransport.trim()) {
        sendError(res, 400, 'INVALID_FAILOVER', 'newTransport is required.');
        return;
      }
      const result = await platform.targetLocks.failoverTransportForLockedTarget({
        lockId: String(req.params.lockId),
        newTransport: body.newTransport as any,
        newEndpointUri:
          typeof body.newEndpointUri === 'string' && body.newEndpointUri.trim()
            ? body.newEndpointUri.trim()
            : `${String(body.newTransport).trim()}://verified-failover`,
        proofMethod:
          typeof body.proofMethod === 'string' && body.proofMethod.trim()
            ? body.proofMethod.trim()
            : 'identity_fingerprint_probe',
        probedIdentity:
          body.probedIdentity && typeof body.probedIdentity === 'object'
            ? body.probedIdentity
            : { deviceId: '' },
      });
      res.status(result.switched ? 200 : 409).json(result);
    } catch (err) {
      sendError(res, 400, 'TARGET_LOCK_FAILOVER_ERROR', (err as Error).message);
    }
  });

  router.post('/target-locks/:lockId/release', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const released = await platform.targetLocks.releaseLock(String(req.params.lockId), getOperatorId(req));
      if (!released) {
        sendError(res, 404, 'TARGET_LOCK_NOT_FOUND', `Target lock "${req.params.lockId}" not found.`);
        return;
      }
      res.json(released);
    } catch (err) {
      sendError(res, 400, 'TARGET_LOCK_RELEASE_ERROR', (err as Error).message);
    }
  });

  router.post('/target-locks/approvals', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.deviceId !== 'string' || typeof body.operationKind !== 'string' || typeof body.justification !== 'string') {
        sendError(res, 400, 'INVALID_APPROVAL_REQUEST', 'deviceId, operationKind, and justification are required.');
        return;
      }
      const approval = await platform.targetLocks.issueDestructiveApproval({
        deviceId: body.deviceId.trim(),
        operationKind: body.operationKind as any,
        operatorId: getOperatorId(req),
        justification: body.justification,
        ttlSeconds: typeof body.ttlSeconds === 'number' ? body.ttlSeconds : undefined,
      });
      res.status(201).json(approval);
    } catch (err) {
      sendError(res, 400, 'APPROVAL_ISSUE_ERROR', (err as Error).message);
    }
  });

  router.post('/target-locks/destructive/authorize', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.lockId !== 'string' || typeof body.approvalId !== 'string' || typeof body.operationKind !== 'string') {
        sendError(res, 400, 'INVALID_DESTRUCTIVE_AUTH', 'lockId, approvalId, and operationKind are required.');
        return;
      }
      const result = await platform.targetLocks.authorizeDestructiveOperation({
        lockId: body.lockId.trim(),
        approvalId: body.approvalId.trim(),
        operationKind: body.operationKind as any,
        actorId: getOperatorId(req),
        observedPresentSerials: Array.isArray(body.observedPresentSerials)
          ? body.observedPresentSerials.map(String)
          : undefined,
        artifactSha256: typeof body.artifactSha256 === 'string' ? body.artifactSha256 : undefined,
      });
      res.status(result.authorized ? 200 : 403).json(result);
    } catch (err) {
      sendError(res, 400, 'DESTRUCTIVE_AUTH_ERROR', (err as Error).message);
    }
  });

  router.post('/target-locks/lifecycle', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.deviceId !== 'string' || typeof body.workflow !== 'string') {
        sendError(res, 400, 'INVALID_LIFECYCLE_REQUEST', 'deviceId and workflow are required.');
        return;
      }
      const assessment = await platform.targetLocks.runLifecycleWorkflow({
        deviceId: body.deviceId.trim(),
        workflow: body.workflow as any,
        actorId: getOperatorId(req),
        telemetrySnapshot:
          body.telemetrySnapshot && typeof body.telemetrySnapshot === 'object' ? body.telemetrySnapshot : undefined,
      });
      res.status(201).json(assessment);
    } catch (err) {
      sendError(res, 400, 'LIFECYCLE_WORKFLOW_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Windows Native Host-Agent Architecture (WDF/WinUSB/PnP/NDIS/WFP/WHQL)
  // =========================================================================

  router.get('/windows-agent', (_req, res) => {
    try {
      res.json(platform.windowsAgent.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'WINDOWS_AGENT_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/windows-agent/report', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const agentId =
        typeof body.agentId === 'string' && body.agentId.trim()
          ? body.agentId.trim()
          : typeof body.hostId === 'string' && body.hostId.trim()
            ? body.hostId.trim()
            : '';
      if (!agentId || typeof body.hostname !== 'string' || !body.hostname.trim()) {
        sendError(res, 400, 'INVALID_WINDOWS_REPORT', 'agentId (or hostId) and hostname are required.');
        return;
      }
      const result = await platform.windowsAgent.ingestWindowsAgentReport(
        {
          agentId,
          hostname: body.hostname.trim(),
          windowsVersion:
            typeof body.windowsVersion === 'string'
              ? body.windowsVersion
              : typeof body.osVersion === 'string'
                ? body.osVersion
                : 'Windows',
          architecture: body.architecture === 'arm64' || body.architecture === 'x86' ? body.architecture : 'x64',
          runningAsService: Boolean(body.runningAsService ?? true),
          elevatedAdminVerified: Boolean(body.elevatedAdminVerified ?? body.runningElevated),
          driverSignatureEnforcementEnabled: body.driverSignatureEnforcementEnabled !== false,
          secureBootEnabled: Boolean(body.secureBootEnabled),
          wmiCimAvailable: Boolean(body.wmiCimAvailable ?? true),
          setupApiAvailable: Boolean(body.setupApiAvailable ?? true),
          ioctlBridgeEnabled: Boolean(body.ioctlBridgeEnabled ?? false),
          pnpDevices: Array.isArray(body.pnpDevices) ? body.pnpDevices : [],
          networkSubsystems:
            body.networkSubsystems && typeof body.networkSubsystems === 'object' ? body.networkSubsystems : undefined,
        },
        getOperatorId(req)
      );
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'WINDOWS_AGENT_REPORT_ERROR', (err as Error).message);
    }
  });

  router.post('/windows-agent/diagnose-conflict', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      if (!body.device || typeof body.device !== 'object') {
        sendError(res, 400, 'INVALID_PNP_DEVICE', 'device PnP record is required.');
        return;
      }
      const targetAccessMode =
        body.targetAccessMode === 'virtual_com_serial' || body.targetAccessMode === 'hid_class'
          ? body.targetAccessMode
          : 'winusb_bulk';
      res.json(platform.windowsAgent.diagnoseUsbDriverOwnershipConflict(body.device, targetAccessMode));
    } catch (err) {
      sendError(res, 400, 'WINDOWS_CONFLICT_DIAG_ERROR', (err as Error).message);
    }
  });

  router.post('/windows-agent/validate-driver', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.driverName !== 'string' || typeof body.sha256Digest !== 'string') {
        sendError(res, 400, 'INVALID_DRIVER_PACKAGE', 'driverName and sha256Digest are required.');
        return;
      }
      const result = await platform.windowsAgent.validateSignedDriverPackage({
        driverName: body.driverName.trim(),
        framework: body.framework ?? 'WinUSB',
        signatureStatus: body.signatureStatus ?? 'unverified',
        sha256Digest: body.sha256Digest.trim(),
        signerSubject: typeof body.signerSubject === 'string' ? body.signerSubject : undefined,
        actorId: getOperatorId(req),
      });
      res.status(result.allowed ? 200 : 403).json(result);
    } catch (err) {
      sendError(res, 400, 'WINDOWS_DRIVER_VALIDATE_ERROR', (err as Error).message);
    }
  });

  router.post('/windows-agent/plan-operation', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const agentId =
        typeof body.agentId === 'string' && body.agentId.trim()
          ? body.agentId.trim()
          : typeof body.hostId === 'string'
            ? body.hostId.trim()
            : '';
      const instanceId =
        typeof body.instanceId === 'string' && body.instanceId.trim()
          ? body.instanceId.trim()
          : typeof body.targetInstanceId === 'string'
            ? body.targetInstanceId.trim()
            : '';
      const operationKind =
        typeof body.operationKind === 'string' && body.operationKind.trim()
          ? body.operationKind.trim()
          : typeof body.operation === 'string'
            ? body.operation.trim()
            : '';
      if (!agentId || !instanceId || !operationKind) {
        sendError(res, 400, 'INVALID_WINDOWS_OP', 'agentId, instanceId, and operationKind are required.');
        return;
      }
      const plan = await platform.windowsAgent.planAuthorizedWindowsOperation({
        agentId,
        instanceId,
        operationKind: operationKind as any,
        actorId: getOperatorId(req),
      });
      res.status(plan.authorized ? 200 : 403).json(plan);
    } catch (err) {
      sendError(res, 400, 'WINDOWS_OP_PLAN_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Multipath Bonding Capabilities, Live ARP Neighbor Table & Wake-on-LAN
  // =========================================================================

  router.get('/network/multipath/capabilities', (_req, res) => {
    try {
      res.json(platform.getMultipathCapabilitiesSnapshot());
    } catch (err) {
      sendError(res, 500, 'MULTIPATH_CAP_ERROR', (err as Error).message);
    }
  });

  router.get('/network/arp', async (_req, res) => {
    try {
      const table = await inspectHostArpTable();
      res.json(table);
    } catch (err) {
      sendError(res, 500, 'ARP_INSPECT_ERROR', (err as Error).message);
    }
  });

  router.post('/network/wake-on-lan', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.macAddress !== 'string' || !body.macAddress.trim()) {
        sendError(res, 400, 'INVALID_WOL_MAC', 'macAddress is required.');
        return;
      }
      const result = await sendWakeOnLanPacket({
        macAddress: body.macAddress.trim(),
        targetAddress:
          typeof body.targetAddress === 'string'
            ? body.targetAddress.trim()
            : typeof body.broadcastAddress === 'string'
              ? body.broadcastAddress.trim()
              : undefined,
        port: typeof body.port === 'number' ? body.port : undefined,
      });
      await platform.security.recordAudit({
        category: 'operation_execution',
        actorId: getOperatorId(req),
        action: 'wake_on_lan_magic_packet',
        outcome: 'allowed',
        details: {
          mac: result.mac,
          targetAddress: result.targetAddress,
          port: result.port,
          bytesSent: result.bytesSent,
        },
      });
      res.status(200).json(result);
    } catch (err) {
      sendError(res, 400, 'WOL_SEND_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Distributed Extensions (CRDT, Linda Tuple Space, DTN Queue, OTP, OTLP, MCP)
  // =========================================================================

  router.get('/distributed-extensions', (_req, res) => {
    try {
      res.json(platform.distributedExtensions.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'DIST_EXT_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/distributed-extensions/crdt', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.key !== 'string' || !body.key.trim()) {
        sendError(res, 400, 'INVALID_CRDT_KEY', 'key is required.');
        return;
      }
      const entry = await platform.distributedExtensions.crdt.setRegister(body.key.trim(), body.value);
      res.status(201).json({ entry, snapshot: platform.distributedExtensions.crdt.exportSnapshot() });
    } catch (err) {
      sendError(res, 400, 'CRDT_WRITE_ERROR', (err as Error).message);
    }
  });

  router.post('/distributed-extensions/tuples', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const op = body.operation === 'rd' || body.operation === 'take' ? body.operation : 'out';
      const space = typeof body.space === 'string' && body.space.trim() ? body.space.trim() : 'default';
      if (op === 'out') {
        if (!body.fields || typeof body.fields !== 'object' || Array.isArray(body.fields)) {
          sendError(res, 400, 'INVALID_TUPLE', 'fields object is required for Linda out().');
          return;
        }
        const tuple = await platform.distributedExtensions.tupleSpace.out(
          space,
          body.fields as Record<string, unknown>,
          getOperatorId(req),
          typeof body.ttlSeconds === 'number' ? body.ttlSeconds : undefined
        );
        res.status(201).json({ operation: 'out', tuple });
        return;
      }
      const template =
        body.template && typeof body.template === 'object' && !Array.isArray(body.template)
          ? (body.template as Record<string, unknown>)
          : {};
      const matched =
        op === 'take'
          ? await platform.distributedExtensions.tupleSpace.take(space, template)
          : platform.distributedExtensions.tupleSpace.rd(space, template);
      res.status(200).json({ operation: op, matched });
    } catch (err) {
      sendError(res, 400, 'TUPLE_SPACE_ERROR', (err as Error).message);
    }
  });

  router.get('/distributed-extensions/mcp/tools', (_req, res) => {
    try {
      const mcpExport = platform.distributedExtensions.exportMcpToolDescriptors(
        platform.registry.listCapabilities().map((c) => {
          const sys = platform.registry.getSystem(c.systemId);
          const ops = (sys?.contract.operations ?? [])
            .filter((o) => o.capabilityId === c.capability.capabilityId)
            .map((o) => ({ operationId: o.operationId, description: o.description }));
          return {
            systemId: c.systemId,
            capabilityId: c.capability.capabilityId,
            description: c.capability.description,
            verificationStatus: c.verificationStatus,
            operations: ops,
          };
        })
      );
      res.json(mcpExport);
    } catch (err) {
      sendError(res, 500, 'MCP_EXPORT_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // DACP-TARR-1.0 (Trust, Authority, Push/Pull Revocation Ledger & Recovery)
  // =========================================================================

  router.get('/dacp/overview', (_req, res) => {
    try {
      res.json(platform.dacp.getOverviewSnapshot());
    } catch (err) {
      sendError(res, 500, 'DACP_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.get('/dacp/ledger/pull', (req, res) => {
    try {
      const afterSequence = Number(req.query.afterSequence ?? 0);
      const pageSize = Number(req.query.pageSize ?? 20);
      res.json(
        platform.dacp.pullRevocationLedger({
          afterSequence: Number.isFinite(afterSequence) ? Math.max(0, Math.floor(afterSequence)) : 0,
          pageSize: Number.isFinite(pageSize) ? pageSize : 20,
        })
      );
    } catch (err) {
      sendError(res, 400, 'DACP_LEDGER_PULL_ERROR', (err as Error).message);
    }
  });

  router.post('/dacp/revocations', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (!body.record || typeof body.record !== 'object') {
        sendError(res, 400, 'INVALID_ARR', 'Signed Authority Revocation Record (record) is required.');
        return;
      }
      const trustedRevokerKeyIds = Array.isArray(body.trustedRevokerKeyIds)
        ? body.trustedRevokerKeyIds.map(String)
        : undefined;
      const result = await platform.dacp.applyRevocationRecord(body.record, { trustedRevokerKeyIds });
      res.status(result.accepted ? 201 : result.conflictRaised ? 409 : 400).json(result);
    } catch (err) {
      sendError(res, 400, 'DACP_REVOCATION_ERROR', (err as Error).message);
    }
  });

  router.post('/dacp/recovery/provision', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      const threshold = Number(body.threshold ?? 2);
      const custodians = Array.isArray(body.custodians) ? body.custodians.map(String) : [];
      if (custodians.length < 2) {
        sendError(res, 400, 'INVALID_CUSTODIANS', 'At least 2 independently controlled custodians are required.');
        return;
      }
      const provisioned = platform.dacp.provisionThresholdRecovery(threshold, custodians);
      res.status(201).json(provisioned);
    } catch (err) {
      sendError(res, 400, 'DACP_RECOVERY_PROVISION_ERROR', (err as Error).message);
    }
  });

  router.post('/dacp/recovery/start', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      const ceremonyId = typeof body.ceremonyId === 'string' ? body.ceremonyId.trim() : '';
      const compromisedPublicKeyId =
        typeof body.compromisedPublicKeyId === 'string' ? body.compromisedPublicKeyId.trim() : '';
      if (!ceremonyId || !compromisedPublicKeyId) {
        sendError(res, 400, 'INVALID_RECOVERY_START', 'ceremonyId and compromisedPublicKeyId are required.');
        return;
      }
      const started = platform.dacp.startRecoveryCeremony(ceremonyId, compromisedPublicKeyId);
      res.status(started.started ? 201 : 409).json(started);
    } catch (err) {
      sendError(res, 400, 'DACP_RECOVERY_START_ERROR', (err as Error).message);
    }
  });

  router.post('/dacp/recovery/submit-share', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const ceremonyId = typeof body.ceremonyId === 'string' ? body.ceremonyId.trim() : '';
      if (!ceremonyId || !body.share || typeof body.share !== 'object') {
        sendError(res, 400, 'INVALID_RECOVERY_SHARE', 'ceremonyId and share object are required.');
        return;
      }
      const outcome = await platform.dacp.submitRecoveryShare(ceremonyId, body.share);
      res.status(outcome.accepted ? 200 : 400).json(outcome);
    } catch (err) {
      sendError(res, 400, 'DACP_RECOVERY_SHARE_ERROR', (err as Error).message);
    }
  });

  router.post('/dacp/recovery/re-enroll', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      if (!body.newAdminIdentity || typeof body.newAdminIdentity !== 'object') {
        sendError(res, 400, 'INVALID_REENROLL', 'newAdminIdentity is required.');
        return;
      }
      const outcome = platform.dacp.reEnrollAdministrator(body.newAdminIdentity);
      res.status(outcome.enrolled ? 200 : 409).json(outcome);
    } catch (err) {
      sendError(res, 400, 'DACP_REENROLL_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Universal Operational Intelligence Architecture (Catalogue + UOIC + UECL + ARE)
  // =========================================================================

  router.get('/operations/overview', async (_req, res) => {
    try {
      const overview = await platform.operations.getOverviewSnapshot();
      res.json(overview);
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.get('/operations/audit', (_req, res) => {
    try {
      res.json(platform.operations.getConsolidationAuditReport());
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_AUDIT_ERROR', (err as Error).message);
    }
  });

  router.get('/operations/catalogue', (req, res) => {
    try {
      const opKey = typeof req.query.operationKey === 'string' && req.query.operationKey.trim()
        ? req.query.operationKey.trim()
        : undefined;
      res.json({
        layerAGenericOperations: platform.operations.catalogue.listGenericOperations(),
        layerBManufacturerImplementations: platform.operations.catalogue.listManufacturerImplementations(opKey),
      });
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_CATALOGUE_ERROR', (err as Error).message);
    }
  });

  router.get('/operations/environment', async (req, res) => {
    try {
      const deviceId =
        typeof req.query.deviceId === 'string' && req.query.deviceId.trim()
          ? req.query.deviceId.trim()
          : undefined;
      const systemId =
        typeof req.query.systemId === 'string' && req.query.systemId.trim()
          ? req.query.systemId.trim()
          : undefined;
      const profile = await platform.operations.uecl.inspectTargetEnvironment({ deviceId, systemId });
      res.json(profile);
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_ENV_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/compile', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const intentText = typeof body.intentText === 'string' ? body.intentText.trim() : undefined;
      const operationKey = typeof body.operationKey === 'string' ? body.operationKey.trim() : undefined;
      if (!intentText && !operationKey) {
        sendError(res, 400, 'INVALID_COMPILE_REQUEST', 'Either intentText or operationKey is required.');
        return;
      }
      const ir = await platform.operations.uoic.compile({
        intentText,
        operationKey,
        parameters: body.parameters && typeof body.parameters === 'object' ? body.parameters : {},
        mode: body.mode === 'autonomous_routine' ? 'autonomous_routine' : 'single_action',
        priority: typeof body.priority === 'number' ? body.priority : 50,
        actorId: typeof body.actorId === 'string' && body.actorId.trim() ? body.actorId.trim() : getOperatorId(req),
        targetDeviceId: typeof body.targetDeviceId === 'string' && body.targetDeviceId.trim() ? body.targetDeviceId.trim() : undefined,
        targetSystemId: typeof body.targetSystemId === 'string' && body.targetSystemId.trim() ? body.targetSystemId.trim() : undefined,
        targetNodeId: typeof body.targetNodeId === 'string' && body.targetNodeId.trim() ? body.targetNodeId.trim() : undefined,
        preferredPlatform: typeof body.preferredPlatform === 'string' ? body.preferredPlatform : undefined,
        preferredManufacturerId: typeof body.preferredManufacturerId === 'string' ? body.preferredManufacturerId : undefined,
        requireHardwareVerified: Boolean(body.requireHardwareVerified),
        allowFallbackPathways: body.allowFallbackPathways !== false,
        preferredBackend: typeof body.preferredBackend === 'string' ? body.preferredBackend : undefined,
        bypassTranslationCache: Boolean(body.bypassTranslationCache),
      });
      res.status(200).json(ir);
    } catch (err) {
      sendError(res, 400, 'UOIC_COMPILE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/validate-ir', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      const report = platform.operations.uoic.validateIR(body.ir ?? body);
      res.status(report.valid ? 200 : 422).json(report);
    } catch (err) {
      sendError(res, 400, 'UOIC_VALIDATE_IR_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/execute-single', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const intentText = typeof body.intentText === 'string' ? body.intentText.trim() : undefined;
      const operationKey = typeof body.operationKey === 'string' ? body.operationKey.trim() : undefined;
      if (!intentText && !operationKey) {
        sendError(res, 400, 'INVALID_SINGLE_ACTION', 'Either intentText or operationKey is required.');
        return;
      }
      const actorId = typeof body.actorId === 'string' && body.actorId.trim() ? body.actorId.trim() : getOperatorId(req);
      const outcome = await platform.operations.are.executeSingleAction(
        {
          intentText,
          operationKey,
          parameters: body.parameters && typeof body.parameters === 'object' ? body.parameters : {},
          priority: typeof body.priority === 'number' ? body.priority : 50,
          actorId,
          targetDeviceId: typeof body.targetDeviceId === 'string' && body.targetDeviceId.trim() ? body.targetDeviceId.trim() : undefined,
          targetSystemId: typeof body.targetSystemId === 'string' && body.targetSystemId.trim() ? body.targetSystemId.trim() : undefined,
          preferredPlatform: typeof body.preferredPlatform === 'string' ? body.preferredPlatform : undefined,
          preferredManufacturerId: typeof body.preferredManufacturerId === 'string' ? body.preferredManufacturerId : undefined,
          requireHardwareVerified: Boolean(body.requireHardwareVerified),
          allowFallbackPathways: body.allowFallbackPathways !== false,
          preferredBackend: typeof body.preferredBackend === 'string' ? body.preferredBackend : undefined,
          bypassTranslationCache: Boolean(body.bypassTranslationCache),
        },
        {
          explicitApprovalGranted: Boolean(body.explicitApprovalGranted),
          approvedBy: body.explicitApprovalGranted ? getOperatorId(req) : undefined,
          allowCompatibilityFallback: Boolean(body.allowCompatibilityFallback),
          preferredBackend: typeof body.preferredBackend === 'string' ? body.preferredBackend : undefined,
          bypassTranslationCache: Boolean(body.bypassTranslationCache),
        }
      );
      const status =
        outcome.execution.status === 'completed'
          ? 200
          : outcome.execution.status === 'awaiting_approval'
            ? 202
            : outcome.execution.status === 'blocked_resource_contention'
              ? 409
              : 400;
      res.status(status).json(outcome);
    } catch (err) {
      sendError(res, 400, 'OPERATIONS_SINGLE_EXECUTE_ERROR', (err as Error).message);
    }
  });

  router.get('/operations/routines', (_req, res) => {
    try {
      res.json({
        routines: platform.operations.are.listRoutines(),
        backgroundService: platform.operations.are.inspectBackgroundServiceCapabilities(),
      });
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_ROUTINES_LIST_ERROR', (err as Error).message);
    }
  });

  router.get('/operations/routines/history', (req, res) => {
    try {
      const routineId =
        typeof req.query.routineId === 'string' && req.query.routineId.trim()
          ? req.query.routineId.trim()
          : undefined;
      const limit = Number(req.query.limit ?? 50);
      res.json({
        history: platform.operations.are.listHistory(
          routineId,
          Number.isFinite(limit) ? limit : 50
        ),
      });
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_HISTORY_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/routines', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.name !== 'string' || !body.name.trim() || !Array.isArray(body.steps) || body.steps.length === 0) {
        sendError(res, 400, 'INVALID_ROUTINE', 'name and non-empty steps[] are required.');
        return;
      }
      const created = await platform.operations.are.createRoutine({
        name: body.name.trim(),
        description: typeof body.description === 'string' ? body.description.trim() : undefined,
        createdBy: getOperatorId(req),
        authorizedActorId:
          typeof body.authorizedActorId === 'string' && body.authorizedActorId.trim()
            ? body.authorizedActorId.trim()
            : getOperatorId(req),
        trigger: body.trigger && typeof body.trigger === 'object' ? body.trigger : { kind: 'manual_sequence' },
        operatingWindow: body.operatingWindow,
        retryPolicy: body.retryPolicy,
        stopConditions: body.stopConditions,
        resourceAwareScheduling: body.resourceAwareScheduling,
        boundDeviceIds: Array.isArray(body.boundDeviceIds) ? body.boundDeviceIds.map(String) : undefined,
        boundSystemIds: Array.isArray(body.boundSystemIds) ? body.boundSystemIds.map(String) : undefined,
        steps: body.steps,
        autoApproveStandard: Boolean(body.autoApproveStandard),
      });
      res.status(201).json(created);
    } catch (err) {
      sendError(res, 400, 'CREATE_ROUTINE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/routines/:routineId/approve', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const routineId = String(req.params.routineId);
      const note = typeof req.body?.note === 'string' ? req.body.note.trim() : undefined;
      const approved = await platform.operations.are.approveRoutine(routineId, getOperatorId(req), note);
      res.json(approved);
    } catch (err) {
      sendError(res, 400, 'APPROVE_ROUTINE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/routines/:routineId/run', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const routineId = String(req.params.routineId);
      const triggerReason =
        typeof req.body?.triggerReason === 'string' && req.body.triggerReason.trim()
          ? req.body.triggerReason.trim()
          : `operator:${getOperatorId(req)}`;
      const entry = await platform.operations.are.triggerRoutineRun(routineId, triggerReason);
      res.json(entry);
    } catch (err) {
      sendError(res, 400, 'RUN_ROUTINE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/routines/:routineId/suspend', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const routineId = String(req.params.routineId);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : undefined;
      const updated = await platform.operations.are.suspendRoutine(routineId, getOperatorId(req), reason);
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'SUSPEND_ROUTINE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/routines/:routineId/resume', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const routineId = String(req.params.routineId);
      const updated = await platform.operations.are.resumeRoutine(routineId, getOperatorId(req));
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'RESUME_ROUTINE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/routines/:routineId/revoke', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const routineId = String(req.params.routineId);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : undefined;
      const revoked = await platform.operations.are.revokeAndTerminateRoutine(
        routineId,
        getOperatorId(req),
        reason
      );
      res.json(revoked);
    } catch (err) {
      sendError(res, 400, 'REVOKE_ROUTINE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/events/emit', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const topic = typeof req.body?.topic === 'string' ? req.body.topic.trim() : '';
      if (!topic) {
        sendError(res, 400, 'INVALID_EVENT_TOPIC', 'topic is required.');
        return;
      }
      const payload = req.body?.payload && typeof req.body.payload === 'object' ? req.body.payload : {};
      const result = await platform.operations.are.emitEvent(topic, payload);
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'EMIT_EVENT_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/devices/:deviceId/disconnect', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const deviceId = String(req.params.deviceId);
      const reason = typeof req.body?.reason === 'string' ? req.body.reason.trim() : undefined;
      const result = await platform.handleDeviceDisconnect(deviceId, reason, getOperatorId(req));
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'DEVICE_DISCONNECT_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/devices/:deviceId/reconnect', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const deviceId = String(req.params.deviceId);
      const result = await platform.operations.are.handleDeviceReconnect(deviceId);
      res.status(result.revalidated ? 200 : 409).json(result);
    } catch (err) {
      sendError(res, 400, 'DEVICE_RECONNECT_ERROR', (err as Error).message);
    }
  });

  // FEX-Emu & Box64 Runtime Compatibility, Dynablock Cache, Native Bridges, Profiles & Live Benchmarks
  router.get('/operations/backends', async (_req, res) => {
    try {
      const env = await platform.operations.uecl.inspectTargetEnvironment();
      res.json({
        backends: platform.operations.backends.listBackends(),
        hostCpuFeatures: env.hostCpuFeatures,
      });
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_BACKENDS_ERROR', (err as Error).message);
    }
  });

  router.get('/operations/cache', (_req, res) => {
    try {
      res.json({
        stats: platform.operations.cache.getStats(),
        blocks: platform.operations.cache.listBlocks().map((b) => ({
          blockKey: b.blockKey,
          operationKey: b.operationKey,
          implementationId: b.implementationId,
          backendId: b.backendId,
          targetArch: b.targetArch,
          profileId: b.profileId,
          hitCount: b.hitCount,
          estimatedBytes: b.estimatedBytes,
          compiledAt: b.compiledAt,
          lastUsedAt: b.lastUsedAt,
        })),
      });
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_CACHE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/cache/invalidate', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const reason =
        typeof req.body?.reason === 'string' && req.body.reason.trim()
          ? req.body.reason.trim()
          : `Operator manual invalidation (${getOperatorId(req)})`;
      const invalidatedCount = platform.operations.cache.invalidateAll(reason);
      res.json({ invalidatedCount, stats: platform.operations.cache.getStats() });
    } catch (err) {
      sendError(res, 400, 'OPERATIONS_CACHE_INVALIDATE_ERROR', (err as Error).message);
    }
  });

  router.get('/operations/bridges', (_req, res) => {
    try {
      res.json({ bridges: platform.operations.nativeBridges.listBridges() });
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_BRIDGES_ERROR', (err as Error).message);
    }
  });

  router.get('/operations/profiles', (_req, res) => {
    try {
      res.json({ profiles: platform.operations.profiles.listProfiles() });
    } catch (err) {
      sendError(res, 500, 'OPERATIONS_PROFILES_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/profiles', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.name !== 'string' || !body.name.trim() || typeof body.scope !== 'string' || typeof body.matchPattern !== 'string') {
        sendError(res, 400, 'INVALID_PROFILE', 'name, scope, and matchPattern are required.');
        return;
      }
      const saved = await platform.operations.profiles.upsertProfile({
        profileId: typeof body.profileId === 'string' ? body.profileId : undefined,
        name: body.name.trim(),
        scope: body.scope,
        matchPattern: body.matchPattern.trim(),
        settings: body.settings && typeof body.settings === 'object' ? body.settings : {},
        updatedBy: getOperatorId(req),
        notes: typeof body.notes === 'string' ? body.notes.trim() : undefined,
      });
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'OPERATIONS_PROFILE_SAVE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/profiles/:profileId/delete', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const deleted = await platform.operations.profiles.deleteProfile(String(req.params.profileId));
      res.json({ deleted });
    } catch (err) {
      sendError(res, 400, 'OPERATIONS_PROFILE_DELETE_ERROR', (err as Error).message);
    }
  });

  router.post('/operations/benchmarks/run', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const iterations = typeof req.body?.iterations === 'number' ? req.body.iterations : 10;
      const report = await platform.operations.runBenchmarks(getOperatorId(req), iterations);
      res.json(report);
    } catch (err) {
      sendError(res, 400, 'OPERATIONS_BENCHMARK_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // UDIDE — Universal Device Intelligence & Discovery Engine + Operational Memory
  // =========================================================================

  router.get('/udide/overview', (_req, res) => {
    try {
      res.json(platform.udide.getOverview());
    } catch (err) {
      sendError(res, 500, 'UDIDE_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.get('/udide/providers', (_req, res) => {
    try {
      res.json({
        providers: platform.udide.providers.listDescriptors(),
        securityPolicy: platform.udide.governor.policy,
      });
    } catch (err) {
      sendError(res, 500, 'UDIDE_PROVIDERS_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/search', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const session = await platform.udide.universalSearch(
        {
          query: typeof body.query === 'string' ? body.query : '',
          manufacturer: typeof body.manufacturer === 'string' ? body.manufacturer : undefined,
          model: typeof body.model === 'string' ? body.model : undefined,
          productId: typeof body.productId === 'string' ? body.productId : undefined,
          usbVendorId: typeof body.usbVendorId === 'string' ? body.usbVendorId : undefined,
          usbProductId: typeof body.usbProductId === 'string' ? body.usbProductId : undefined,
          chipset: typeof body.chipset === 'string' ? body.chipset : undefined,
          protocolHint: typeof body.protocolHint === 'string' ? body.protocolHint : undefined,
          dimensions: Array.isArray(body.dimensions) ? body.dimensions : undefined,
          providerIds: Array.isArray(body.providerIds) ? body.providerIds : undefined,
          maxResultsPerProvider: typeof body.maxResultsPerProvider === 'number' ? body.maxResultsPerProvider : undefined,
        },
        getOperatorId(req)
      );
      res.json(session);
    } catch (err) {
      sendError(res, 400, 'UDIDE_SEARCH_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/research', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const result = await platform.udide.researchDevice({
        query: typeof body.query === 'string' ? body.query : undefined,
        udcrDeviceId: typeof body.udcrDeviceId === 'string' ? body.udcrDeviceId : undefined,
        manufacturer: typeof body.manufacturer === 'string' ? body.manufacturer : undefined,
        model: typeof body.model === 'string' ? body.model : undefined,
        productId: typeof body.productId === 'string' ? body.productId : undefined,
        hardwareRevision: typeof body.hardwareRevision === 'string' ? body.hardwareRevision : undefined,
        usbVendorId: typeof body.usbVendorId === 'string' ? body.usbVendorId : undefined,
        usbProductId: typeof body.usbProductId === 'string' ? body.usbProductId : undefined,
        chipset: typeof body.chipset === 'string' ? body.chipset : undefined,
        osName: typeof body.osName === 'string' ? body.osName : undefined,
        firmwareVersion: typeof body.firmwareVersion === 'string' ? body.firmwareVersion : undefined,
        protocolHint: typeof body.protocolHint === 'string' ? body.protocolHint : undefined,
        dimensions: Array.isArray(body.dimensions) ? body.dimensions : undefined,
        providerIds: Array.isArray(body.providerIds) ? body.providerIds : undefined,
        actorId: getOperatorId(req),
      });
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'UDIDE_RESEARCH_ERROR', (err as Error).message);
    }
  });

  router.get('/udide/entities', (req, res) => {
    try {
      const entities = platform.udide.knowledge.listEntities({
        query: typeof req.query.query === 'string' ? req.query.query : undefined,
        type: typeof req.query.type === 'string' ? (req.query.type as any) : undefined,
        evidenceState: typeof req.query.evidenceState === 'string' ? (req.query.evidenceState as any) : undefined,
        manufacturer: typeof req.query.manufacturer === 'string' ? req.query.manufacturer : undefined,
        chipset: typeof req.query.chipset === 'string' ? req.query.chipset : undefined,
        protocol: typeof req.query.protocol === 'string' ? req.query.protocol : undefined,
      });
      res.json({ entities, relations: platform.udide.knowledge.listRelations() });
    } catch (err) {
      sendError(res, 500, 'UDIDE_ENTITIES_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/entities', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.name !== 'string' || !body.name.trim() || typeof body.type !== 'string') {
        sendError(res, 400, 'INVALID_ENTITY', 'type and name are required.');
        return;
      }
      const saved = await platform.udide.knowledge.upsertEntity({
        ...body,
        evidenceState: body.evidenceState === 'VERIFIED' ? 'DOCUMENTED' : body.evidenceState,
        actorId: getOperatorId(req),
      });
      res.status(saved.created ? 201 : 200).json(saved);
    } catch (err) {
      sendError(res, 400, 'UDIDE_ENTITY_SAVE_ERROR', (err as Error).message);
    }
  });

  router.delete('/udide/entities/:entityId', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const deleted = await platform.udide.knowledge.deleteEntity(String(req.params.entityId));
      res.json({ deleted });
    } catch (err) {
      sendError(res, 400, 'UDIDE_ENTITY_DELETE_ERROR', (err as Error).message);
    }
  });

  router.get('/udide/entities/:entityId/compatibility', (req, res) => {
    try {
      res.json(platform.udide.getCompatibilityRecommendations(String(req.params.entityId)));
    } catch (err) {
      sendError(res, 404, 'UDIDE_COMPATIBILITY_ERROR', (err as Error).message);
    }
  });

  router.get('/udide/entities/:entityId/graph', (req, res) => {
    try {
      const depthRaw = req.query.depth ? Number(req.query.depth) : 2;
      const depth = Number.isFinite(depthRaw) ? Math.max(1, Math.min(4, Math.floor(depthRaw))) : 2;
      res.json(platform.udide.traverseKnowledgeGraph(String(req.params.entityId), depth));
    } catch (err) {
      sendError(res, 404, 'UDIDE_GRAPH_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/entities/:entityId/fill-gaps', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const result = await platform.udide.identifyKnowledgeGapsAndResearch(String(req.params.entityId), {
        providerIds: Array.isArray(body.providerIds) ? body.providerIds : undefined,
        actorId: getOperatorId(req),
      });
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'UDIDE_GAP_RESEARCH_ERROR', (err as Error).message);
    }
  });

  router.get('/udide/binary-specs', (req, res) => {
    try {
      const layer = req.query.osiLayer ? Number(req.query.osiLayer) : undefined;
      res.json({
        binarySpecs: platform.udide.knowledge.listBinarySpecs({
          query: typeof req.query.query === 'string' ? req.query.query : undefined,
          osiLayer: layer && layer >= 1 && layer <= 7 ? (layer as any) : undefined,
        }),
      });
    } catch (err) {
      sendError(res, 500, 'UDIDE_SPECS_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/binary-specs', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const saved = await platform.udide.knowledge.saveBinarySpec({
        ...body,
        evidenceState: body.evidenceState === 'VERIFIED' ? 'DOCUMENTED' : body.evidenceState,
      });
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'UDIDE_SPEC_SAVE_ERROR', (err as Error).message);
    }
  });

  router.get('/udide/claims', (req, res) => {
    try {
      res.json({
        claims: platform.udide.evidence.listClaims({
          entityId: typeof req.query.entityId === 'string' ? req.query.entityId : undefined,
          state: typeof req.query.state === 'string' ? (req.query.state as any) : undefined,
        }),
        stateCounts: platform.udide.evidence.getStateCounts(),
      });
    } catch (err) {
      sendError(res, 500, 'UDIDE_CLAIMS_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/claims/:claimId/verify', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const updated = await platform.udide.evidence.recordVerification(String(req.params.claimId), {
        verifiedBy: getOperatorId(req),
        outcome: body.outcome === 'failed' || body.outcome === 'inconclusive' ? body.outcome : 'passed',
        method:
          body.method === 'protocol_capture_validation' ||
          body.method === 'isolated_decoder_test' ||
          body.method === 'driver_conformance'
            ? body.method
            : 'physical_hardware_test',
        hardwareRevision: typeof body.hardwareRevision === 'string' ? body.hardwareRevision : undefined,
        firmwareVersion: typeof body.firmwareVersion === 'string' ? body.firmwareVersion : undefined,
        testConditions: typeof body.testConditions === 'string' ? body.testConditions : '',
        notes: typeof body.notes === 'string' ? body.notes : undefined,
      });
      const agg = platform.udide.evidence.computeAggregateEntityState(updated.entityId);
      await platform.udide.knowledge.syncEntityEvidenceState(updated.entityId, agg, getOperatorId(req));
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'UDIDE_VERIFY_CLAIM_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/adaptive-analyze', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const result = await platform.udide.analyzeUnknownDevice({
        deviceLabel: typeof body.deviceLabel === 'string' ? body.deviceLabel : 'Unknown Device',
        usbVendorId: typeof body.usbVendorId === 'string' ? body.usbVendorId : undefined,
        usbProductId: typeof body.usbProductId === 'string' ? body.usbProductId : undefined,
        chipsetHint: typeof body.chipsetHint === 'string' ? body.chipsetHint : undefined,
        interfaceHint: typeof body.interfaceHint === 'string' ? body.interfaceHint : undefined,
        sampleFrameHex: typeof body.sampleFrameHex === 'string' ? body.sampleFrameHex : undefined,
        sampleFrameUtf8: typeof body.sampleFrameUtf8 === 'string' ? body.sampleFrameUtf8 : undefined,
        providerIds: Array.isArray(body.providerIds) ? body.providerIds : undefined,
        actorId: getOperatorId(req),
      });
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'UDIDE_ADAPTIVE_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/consult', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.deviceRef !== 'string' || !body.deviceRef.trim()) {
        sendError(res, 400, 'INVALID_CONSULTATION', 'deviceRef is required.');
        return;
      }
      const consultation = platform.udide.consultKnowledgeForDevice({
        deviceRef: body.deviceRef,
        manufacturer: typeof body.manufacturer === 'string' ? body.manufacturer : undefined,
        model: typeof body.model === 'string' ? body.model : undefined,
        usbVendorId: typeof body.usbVendorId === 'string' ? body.usbVendorId : undefined,
        chipset: typeof body.chipset === 'string' ? body.chipset : undefined,
        hardwareRevision: typeof body.hardwareRevision === 'string' ? body.hardwareRevision : undefined,
        firmwareVersion: typeof body.firmwareVersion === 'string' ? body.firmwareVersion : undefined,
        subjectSystemId: typeof body.subjectSystemId === 'string' ? body.subjectSystemId : undefined,
      });
      res.json(consultation);
    } catch (err) {
      sendError(res, 400, 'UDIDE_CONSULT_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/memory/connections', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const result = await platform.udide.operationalMemory.recordConnection({
        deviceIdentityRef: String(body.deviceIdentityRef ?? ''),
        entityId: typeof body.entityId === 'string' ? body.entityId : undefined,
        connectionMethod: String(body.connectionMethod ?? ''),
        transport: String(body.transport ?? ''),
        config: body.config && typeof body.config === 'object' ? body.config : undefined,
        prerequisites: Array.isArray(body.prerequisites) ? body.prerequisites : undefined,
        compatibleSoftwareVersions: Array.isArray(body.compatibleSoftwareVersions) ? body.compatibleSoftwareVersions : undefined,
        hardwareRevision: typeof body.hardwareRevision === 'string' ? body.hardwareRevision : undefined,
        firmwareVersion: typeof body.firmwareVersion === 'string' ? body.firmwareVersion : undefined,
        establishmentResult:
          body.establishmentResult === 'failed' || body.establishmentResult === 'degraded'
            ? body.establishmentResult
            : 'succeeded',
        knownLimitations: Array.isArray(body.knownLimitations) ? body.knownLimitations : undefined,
        approvedFallbackMethods: Array.isArray(body.approvedFallbackMethods) ? body.approvedFallbackMethods : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'UDIDE_MEMORY_CONNECTION_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/memory/connections/:recordId/outdated', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const updated = await platform.udide.operationalMemory.markConnectionOutdated(
        String(req.params.recordId),
        typeof req.body?.reason === 'string' ? req.body.reason : 'Flagged outdated by operator'
      );
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'UDIDE_MEMORY_OUTDATED_ERROR', (err as Error).message);
    }
  });

  router.post('/udide/memory/operations', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const saved = await platform.udide.operationalMemory.recordOperation({
        requestedOperation: String(body.requestedOperation ?? ''),
        deviceOrSubsystemRef: String(body.deviceOrSubsystemRef ?? ''),
        entityId: typeof body.entityId === 'string' ? body.entityId : undefined,
        approvedExecutionPath: String(body.approvedExecutionPath ?? 'manual_operator_verification'),
        outcome:
          body.outcome === 'failed' || body.outcome === 'partially_succeeded' || body.outcome === 'aborted'
            ? body.outcome
            : 'succeeded',
        failureCategory: typeof body.failureCategory === 'string' ? body.failureCategory : undefined,
        errorSummary: typeof body.errorSummary === 'string' ? body.errorSummary : undefined,
        recoveryOutcome: typeof body.recoveryOutcome === 'string' ? body.recoveryOutcome : undefined,
        evidenceSummary: String(body.evidenceSummary ?? 'Recorded operational outcome.'),
        hardwareRevision: typeof body.hardwareRevision === 'string' ? body.hardwareRevision : undefined,
        firmwareVersion: typeof body.firmwareVersion === 'string' ? body.firmwareVersion : undefined,
        reusedKnowledgeRecordIds: Array.isArray(body.reusedKnowledgeRecordIds) ? body.reusedKnowledgeRecordIds : undefined,
      });
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'UDIDE_MEMORY_OP_ERROR', (err as Error).message);
    }
  });

  router.get('/udide/export', (_req, res) => {
    try {
      res.json({
        utki: platform.udide.knowledge.exportSnapshot(),
        operationalMemory: platform.udide.operationalMemory.exportSnapshot(),
        evidenceClaims: platform.udide.evidence.listClaims(),
        aiSessions: platform.intelligence.listSessions(100),
      });
    } catch (err) {
      sendError(res, 500, 'UDIDE_EXPORT_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Collaborative Multi-Model AI Intelligence Engine
  // =========================================================================

  router.get('/intelligence/overview', (_req, res) => {
    try {
      res.json(platform.intelligence.getOverview());
    } catch (err) {
      sendError(res, 500, 'INTELLIGENCE_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/sessions', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.prompt !== 'string' || !body.prompt.trim()) {
        sendError(res, 400, 'INVALID_PROMPT', 'prompt is required.');
        return;
      }
      const session = await platform.intelligence.runSession({
        prompt: body.prompt,
        mode: typeof body.mode === 'string' ? (body.mode as any) : 'auto',
        providerIds: Array.isArray(body.providerIds) ? body.providerIds : undefined,
        deviceRef: typeof body.deviceRef === 'string' ? body.deviceRef : undefined,
        entityId: typeof body.entityId === 'string' ? body.entityId : undefined,
        includeUdideResearch: typeof body.includeUdideResearch === 'boolean' ? body.includeUdideResearch : undefined,
        maxDiscussionRounds: typeof body.maxDiscussionRounds === 'number' ? body.maxDiscussionRounds : undefined,
        budgetLimitUsd: typeof body.budgetLimitUsd === 'number' ? body.budgetLimitUsd : undefined,
        timeoutMs: typeof body.timeoutMs === 'number' ? body.timeoutMs : undefined,
        stopOnConsensus: typeof body.stopOnConsensus === 'boolean' ? body.stopOnConsensus : undefined,
        dataSharingOverride: typeof body.dataSharingOverride === 'string' ? (body.dataSharingOverride as any) : undefined,
        actorId: getOperatorId(req),
      });
      res.status(201).json(session);
    } catch (err) {
      sendError(res, 400, 'INTELLIGENCE_SESSION_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/sessions/:sessionId/cancel', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const cancelled = platform.intelligence.cancelSession(String(req.params.sessionId));
      res.json({ cancelled });
    } catch (err) {
      sendError(res, 400, 'INTELLIGENCE_CANCEL_ERROR', (err as Error).message);
    }
  });

  router.delete('/intelligence/sessions/:sessionId', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const deleted = await platform.intelligence.deleteSession(String(req.params.sessionId));
      res.json({ deleted });
    } catch (err) {
      sendError(res, 400, 'INTELLIGENCE_DELETE_ERROR', (err as Error).message);
    }
  });

  router.post(
    '/intelligence/sessions/:sessionId/arbitrate',
    sessionGuard.requireOperatorSession,
    async (req, res) => {
      try {
        const session = platform.intelligence.getSession(String(req.params.sessionId));
        if (!session) {
          sendError(res, 404, 'INTELLIGENCE_SESSION_NOT_FOUND', `Session "${req.params.sessionId}" not found.`);
          return;
        }
        const body = req.body ?? {};
        const verdict = await platform.brain.evaluateIntelligenceRecommendation({
          session,
          actorId: getOperatorId(req),
          capabilityId: typeof body.capabilityId === 'string' && body.capabilityId.trim() ? body.capabilityId.trim() : undefined,
          operationId: typeof body.operationId === 'string' && body.operationId.trim() ? body.operationId.trim() : undefined,
          preferredSystemId:
            typeof body.preferredSystemId === 'string' && body.preferredSystemId.trim()
              ? body.preferredSystemId.trim()
              : undefined,
          deviceIdentityRef:
            typeof body.deviceIdentityRef === 'string' && body.deviceIdentityRef.trim()
              ? body.deviceIdentityRef.trim()
              : undefined,
        });
        res.json(verdict);
      } catch (err) {
        sendError(res, 400, 'INTELLIGENCE_ARBITRATION_ERROR', (err as Error).message);
      }
    }
  );

  router.post('/intelligence/providers/:providerId/config', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const updated = await platform.intelligence.providers.updateProviderConfig(String(req.params.providerId), {
        enabled: typeof body.enabled === 'boolean' ? body.enabled : undefined,
        modelId: typeof body.modelId === 'string' && body.modelId.trim() ? body.modelId.trim() : undefined,
        maxCostUsdPerSession: typeof body.maxCostUsdPerSession === 'number' ? body.maxCostUsdPerSession : undefined,
        maxContextChars: typeof body.maxContextChars === 'number' ? body.maxContextChars : undefined,
        timeoutMs: typeof body.timeoutMs === 'number' ? body.timeoutMs : undefined,
        dataSharingPolicy:
          body.dataSharingPolicy === 'local_only' ||
          body.dataSharingPolicy === 'redacted_technical' ||
          body.dataSharingPolicy === 'full_non_secret'
            ? body.dataSharingPolicy
            : undefined,
      });
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'INTELLIGENCE_PROVIDER_CONFIG_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/governance', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const updated = await platform.intelligence.updateGovernance({
        defaultMaxDiscussionRounds: typeof body.defaultMaxDiscussionRounds === 'number' ? body.defaultMaxDiscussionRounds : undefined,
        hardCapDiscussionRounds: typeof body.hardCapDiscussionRounds === 'number' ? body.hardCapDiscussionRounds : undefined,
        defaultSessionBudgetUsd: typeof body.defaultSessionBudgetUsd === 'number' ? body.defaultSessionBudgetUsd : undefined,
        defaultTimeoutMs: typeof body.defaultTimeoutMs === 'number' ? body.defaultTimeoutMs : undefined,
        defaultExternalDataSharing:
          body.defaultExternalDataSharing === 'local_only' ||
          body.defaultExternalDataSharing === 'redacted_technical' ||
          body.defaultExternalDataSharing === 'full_non_secret'
            ? body.defaultExternalDataSharing
            : undefined,
        allowBackgroundContinuousKnowledge:
          typeof body.allowBackgroundContinuousKnowledge === 'boolean' ? body.allowBackgroundContinuousKnowledge : undefined,
        backgroundResearchRateLimitPerHour:
          typeof body.backgroundResearchRateLimitPerHour === 'number' ? body.backgroundResearchRateLimitPerHour : undefined,
        retentionDays: typeof body.retentionDays === 'number' ? body.retentionDays : undefined,
      });
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'INTELLIGENCE_GOVERNANCE_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // General Intelligence Layer (GIL) — Unified Domain-Independent Reasoning
  // =========================================================================
  router.get('/intelligence/gil/overview', (_req, res) => {
    try {
      res.json(platform.generalIntelligence.getOverview());
    } catch (err) {
      sendError(res, 500, 'GIL_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/gil/observe', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
      if (body.captureEnvironment === true) {
        const result = await platform.generalIntelligence.captureEnvironmentObservations({
          adapterIds: Array.isArray(body.adapterIds) ? body.adapterIds.map(String) : undefined,
          actorId,
        });
        res.json(result);
        return;
      }
      const record = await platform.generalIntelligence.recordObservation({
        domain: String(body.domain ?? 'general'),
        subjectRef: String(body.subjectRef ?? ''),
        attributeKey: String(body.attributeKey ?? 'state'),
        statement: String(body.statement ?? ''),
        structuredValue:
          body.structuredValue && typeof body.structuredValue === 'object' ? body.structuredValue : undefined,
        epistemicOrigin: body.epistemicOrigin ?? 'directly_observed',
        sourceKind: body.sourceKind ?? 'operator_input',
        sourceAdapterId: String(body.sourceAdapterId ?? body.sourceRef ?? `operator:${actorId}`),
        sourceActorId: actorId,
        confidence: typeof body.confidence === 'number' ? body.confidence : undefined,
        scope: typeof body.scope === 'string' ? body.scope : undefined,
        validUntilIso: typeof body.validUntilIso === 'string' ? body.validUntilIso : undefined,
      });
      res.status(201).json(record);
    } catch (err) {
      sendError(res, 400, 'GIL_OBSERVE_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/gil/hypotheses', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
      const hyp = await platform.generalIntelligence.formulateHypothesis({
        domain: String(body.domain ?? 'general'),
        subjectRef: String(body.subjectRef ?? ''),
        unknownCondition: String(body.unknownCondition ?? ''),
        explanations: Array.isArray(body.explanations)
          ? body.explanations.map((e: Record<string, unknown>) => ({
              statement: String(e?.statement ?? ''),
              distinguishingEvidenceRequired:
                typeof e?.distinguishingEvidenceRequired === 'string'
                  ? e.distinguishingEvidenceRequired
                  : undefined,
              initialConfidence: typeof e?.initialConfidence === 'number' ? e.initialConfidence : undefined,
            }))
          : [],
        distinguishingEvidenceNeeded: Array.isArray(body.distinguishingEvidenceNeeded)
          ? body.distinguishingEvidenceNeeded.map(String)
          : undefined,
        validUntilIso: typeof body.validUntilIso === 'string' ? body.validUntilIso : undefined,
        actorId,
      });
      res.status(201).json(hyp);
    } catch (err) {
      sendError(res, 400, 'GIL_HYPOTHESIS_ERROR', (err as Error).message);
    }
  });

  router.post(
    '/intelligence/gil/hypotheses/:hypothesisId/request-verification',
    sessionGuard.requireOperatorSession,
    async (req, res) => {
      try {
        const body = req.body ?? {};
        const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
        const allowedMethods = [
          'read_only_probe',
          'operator_inspection',
          'cab_preflight_check',
          'isolated_conformance_test',
          'external_documentation',
        ] as const;
        const rawMethod = String(body.method ?? 'read_only_probe');
        const method = (allowedMethods as readonly string[]).includes(rawMethod)
          ? (rawMethod as (typeof allowedMethods)[number])
          : 'read_only_probe';
        const updated = await platform.generalIntelligence.requestHypothesisVerification(
          String(req.params.hypothesisId),
          {
            method,
            proposedCheck: String(body.proposedCheck ?? body.description ?? 'Read-only verification check'),
            requiredCapabilityId: typeof body.requiredCapabilityId === 'string' ? body.requiredCapabilityId : undefined,
            requiredOperationId: typeof body.requiredOperationId === 'string' ? body.requiredOperationId : undefined,
            actorId,
          }
        );
        res.json(updated);
      } catch (err) {
        sendError(res, 400, 'GIL_VERIFICATION_REQUEST_ERROR', (err as Error).message);
      }
    }
  );

  router.post(
    '/intelligence/gil/hypotheses/:hypothesisId/evaluate',
    sessionGuard.requireOperatorSession,
    async (req, res) => {
      try {
        const body = req.body ?? {};
        const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
        const updated = await platform.generalIntelligence.evaluateHypothesisEvidence(
          String(req.params.hypothesisId),
          {
            outcome: body.outcome ?? 'inconclusive',
            evidenceSummary: String(body.evidenceSummary ?? ''),
            epistemicOrigin: body.epistemicOrigin ?? 'inferred',
            selectedExplanationId: typeof body.selectedExplanationId === 'string' ? body.selectedExplanationId : undefined,
            supportingObservationIds: Array.isArray(body.supportingObservationIds)
              ? body.supportingObservationIds.map(String)
              : undefined,
            confidenceOverride: typeof body.confidenceOverride === 'number' ? body.confidenceOverride : undefined,
            actorId,
          }
        );
        res.json(updated);
      } catch (err) {
        sendError(res, 400, 'GIL_HYPOTHESIS_EVALUATE_ERROR', (err as Error).message);
      }
    }
  );

  router.post('/intelligence/gil/recommend', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
      const rec = await platform.generalIntelligence.generateRecommendation({
        domain: String(body.domain ?? 'general'),
        subjectRef: String(body.subjectRef ?? ''),
        objective: String(body.objective ?? ''),
        proposedCapabilityId: typeof body.proposedCapabilityId === 'string' && body.proposedCapabilityId.trim()
          ? body.proposedCapabilityId.trim()
          : undefined,
        proposedOperationId: typeof body.proposedOperationId === 'string' && body.proposedOperationId.trim()
          ? body.proposedOperationId.trim()
          : undefined,
        preferredSystemId: typeof body.preferredSystemId === 'string' && body.preferredSystemId.trim()
          ? body.preferredSystemId.trim()
          : undefined,
        requiredScopes: Array.isArray(body.requiredScopes) ? body.requiredScopes.map(String) : undefined,
        collaborativeSessionId: typeof body.collaborativeSessionId === 'string' ? body.collaborativeSessionId : undefined,
        actorId,
        cycleId: typeof body.cycleId === 'string' ? body.cycleId : undefined,
      });
      res.status(201).json(rec);
    } catch (err) {
      sendError(res, 400, 'GIL_RECOMMEND_ERROR', (err as Error).message);
    }
  });

  router.post(
    '/intelligence/gil/recommendations/:recommendationId/coordinate',
    sessionGuard.requireOperatorSession,
    async (req, res) => {
      try {
        const body = req.body ?? {};
        const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
        const result = await platform.generalIntelligence.coordinateRecommendationThroughCab(
          String(req.params.recommendationId),
          {
            actorId,
            operatorApproved: body.operatorApproved === true || body.explicitOperatorApproval === true,
            executeIfAuthorized: body.executeIfAuthorized === true || body.executeNow === true,
            input:
              body.input && typeof body.input === 'object'
                ? body.input
                : body.operationInput && typeof body.operationInput === 'object'
                  ? body.operationInput
                  : undefined,
          }
        );
        res.json(result);
      } catch (err) {
        sendError(res, 400, 'GIL_COORDINATE_ERROR', (err as Error).message);
      }
    }
  );

  router.post('/intelligence/gil/reflect', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
      const lesson = await platform.generalIntelligence.reflectOnOutcome({
        domain: String(body.domain ?? 'general'),
        subjectRef: String(body.subjectRef ?? ''),
        operationRef: String(body.operationRef ?? ''),
        expectedOutcome: String(body.expectedOutcome ?? ''),
        actualOutcome: String(body.actualOutcome ?? ''),
        matchedExpectation:
          body.matchedExpectation !== undefined ? Boolean(body.matchedExpectation) : body.succeeded === true,
        epistemicOrigin: body.epistemicOrigin ?? 'verified',
        sourceProvenance: String(body.sourceProvenance ?? 'operator_api_reflection'),
        recommendationId: typeof body.recommendationId === 'string' ? body.recommendationId : undefined,
        hypothesisId: typeof body.hypothesisId === 'string' ? body.hypothesisId : undefined,
        validUntilIso: typeof body.validUntilIso === 'string' ? body.validUntilIso : undefined,
        actorId,
      });
      res.status(201).json(lesson);
    } catch (err) {
      sendError(res, 400, 'GIL_REFLECT_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/gil/reevaluate', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      const report = await platform.generalIntelligence.reevaluateStaleAndContradictoryKnowledge();
      res.json(report);
    } catch (err) {
      sendError(res, 500, 'GIL_REEVALUATE_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/gil/cycles', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
      const cycle = await platform.generalIntelligence.startIntelligenceCycle({
        domain: String(body.domain ?? 'general'),
        subjectRef: String(body.subjectRef ?? 'environment'),
        objective: String(body.objective ?? ''),
        readOnlyMode: body.readOnlyMode !== false,
        actorId,
      });
      res.status(201).json(cycle);
    } catch (err) {
      sendError(res, 400, 'GIL_CYCLE_START_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/gil/cycles/:cycleId/advance', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
      const updated = await platform.generalIntelligence.advanceIntelligenceCycle(String(req.params.cycleId), {
        nextStage: body.nextStage,
        note: String(body.note ?? ''),
        pauseForHuman: body.pauseForHuman === true,
        actorId,
      });
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'GIL_CYCLE_ADVANCE_ERROR', (err as Error).message);
    }
  });

  router.post('/intelligence/gil/cycles/:cycleId/terminate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const actorId = (req as unknown as { operatorSession?: { actorId?: string } }).operatorSession?.actorId ?? 'operator';
      const updated = await platform.generalIntelligence.terminateIntelligenceCycle(
        String(req.params.cycleId),
        String(body.reason ?? 'Terminated by operator'),
        actorId
      );
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'GIL_CYCLE_TERMINATE_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // Device-Agnostic Systems-of-Systems Coordination APIs (Stages 1–11)
  // =========================================================================

  router.get('/coordination/overview', async (_req, res) => {
    try {
      const overview = await platform.eac.getCoordinationOverview();
      res.json({
        ...overview,
        tupleSpace: {
          size: platform.distributedExtensions.tupleSpace.size(),
          spaces: platform.distributedExtensions.tupleSpace.listSpaces(),
        },
        dtnQueuedBundles: platform.distributedExtensions.dtnQueue
          .listBundles()
          .filter((b) => b.status === 'queued_for_link').length,
      });
    } catch (err) {
      sendError(res, 500, 'COORDINATION_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.get('/coordination/adapters/matrix', async (_req, res) => {
    try {
      res.json(await platform.operations.uecl.buildAdapterSupportMatrix());
    } catch (err) {
      sendError(res, 500, 'ADAPTER_MATRIX_ERROR', (err as Error).message);
    }
  });

  router.post('/coordination/topology/discover', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      const result = await platform.topology.discoverLocalTopology();
      res.json({
        ...result,
        snapshot: platform.topology.getSnapshot(),
      });
    } catch (err) {
      sendError(res, 500, 'TOPOLOGY_DISCOVER_ERROR', (err as Error).message);
    }
  });

  router.post('/coordination/plans/compile', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (typeof body.intendedOutcome !== 'string' || !Array.isArray(body.tasks)) {
        sendError(res, 400, 'INVALID_MULTI_STEP_PLAN', 'intendedOutcome (string) and tasks (array) are required.');
        return;
      }
      const plan = await platform.operations.uoic.compileMultiStepPlan({
        actorId: getOperatorId(req),
        intendedOutcome: body.intendedOutcome,
        completionCriteria: Array.isArray(body.completionCriteria) ? body.completionCriteria.map(String) : undefined,
        tasks: body.tasks,
      });
      res.status(plan.valid ? 200 : 422).json(plan);
    } catch (err) {
      sendError(res, 400, 'MULTI_STEP_COMPILE_ERROR', (err as Error).message);
    }
  });

  router.post('/coordination/plans/execute', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      if (!body.plan || typeof body.plan !== 'object') {
        sendError(res, 400, 'INVALID_TRACKED_PLAN', 'A compiled UOIC multi-step plan object is required.');
        return;
      }
      const actorId = getOperatorId(req);
      const tracked = await platform.continuity.executeTrackedPlan(body.plan, {
        actorId,
        explicitApprovalGranted: body.explicitApprovalGranted === true,
        approvedBy: body.explicitApprovalGranted === true ? actorId : undefined,
        selectedPathId: typeof body.selectedPathId === 'string' ? body.selectedPathId : undefined,
        maxRetries: typeof body.maxRetries === 'number' ? body.maxRetries : undefined,
      });
      res.status(tracked.status === 'completed' ? 200 : 202).json(tracked);
    } catch (err) {
      sendError(res, 400, 'TRACKED_EXECUTION_ERROR', (err as Error).message);
    }
  });

  router.post('/coordination/paths/select', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const sourceNodeId =
        typeof body.sourceNodeId === 'string' && body.sourceNodeId.trim()
          ? body.sourceNodeId.trim()
          : platform.nodeIdentity.getNodeId();
      const targetNodeId = typeof body.targetNodeId === 'string' ? body.targetNodeId.trim() : '';
      if (!targetNodeId) {
        sendError(res, 400, 'INVALID_PATH_SELECT', 'targetNodeId is required.');
        return;
      }
      const selection = await platform.pathSelector.selectBestPath({
        actorId: getOperatorId(req),
        sourceNodeId,
        targetNodeId,
        targetSystemId: typeof body.targetSystemId === 'string' ? body.targetSystemId : undefined,
        capabilityId: typeof body.capabilityId === 'string' ? body.capabilityId : undefined,
        operationId: typeof body.operationId === 'string' ? body.operationId : undefined,
        requiredPermissions: Array.isArray(body.requiredPermissions) ? body.requiredPermissions.map(String) : undefined,
        requireVerifiedCapability: body.requireVerifiedCapability === true,
        priority: typeof body.priority === 'number' ? body.priority : undefined,
        urgency: body.urgency,
        preferLowPower: body.preferLowPower === true,
        preferHighBandwidth: body.preferHighBandwidth === true,
        maxHops: typeof body.maxHops === 'number' ? body.maxHops : undefined,
        resourceKey: typeof body.resourceKey === 'string' ? body.resourceKey : undefined,
      });
      res.status(selection.found ? 200 : 404).json(selection);
    } catch (err) {
      sendError(res, 400, 'PATH_SELECT_ERROR', (err as Error).message);
    }
  });

  router.post('/coordination/multihop/coordinate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const sourceNodeId =
        typeof body.sourceNodeId === 'string' && body.sourceNodeId.trim()
          ? body.sourceNodeId.trim()
          : platform.nodeIdentity.getNodeId();
      const targetNodeId = typeof body.targetNodeId === 'string' ? body.targetNodeId.trim() : '';
      if (!targetNodeId) {
        sendError(res, 400, 'INVALID_MULTIHOP', 'targetNodeId is required.');
        return;
      }
      const outcome = await platform.multiHop.coordinateMultiHopOperation({
        actorId: getOperatorId(req),
        sourceNodeId,
        targetNodeId,
        targetSystemId: typeof body.targetSystemId === 'string' ? body.targetSystemId : undefined,
        capabilityId: typeof body.capabilityId === 'string' ? body.capabilityId : undefined,
        operationKey: typeof body.operationKey === 'string' ? body.operationKey : undefined,
        requiredPermissions: Array.isArray(body.requiredPermissions) ? body.requiredPermissions.map(String) : undefined,
        requireVerifiedCapability: body.requireVerifiedCapability === true,
        payload: body.payload && typeof body.payload === 'object' ? body.payload : {},
        priority: typeof body.priority === 'number' ? body.priority : undefined,
        urgency: body.urgency,
        maxHops: typeof body.maxHops === 'number' ? body.maxHops : undefined,
        allowStoreAndForward: body.allowStoreAndForward === true,
      });
      res.status(outcome.succeeded ? 200 : 409).json(outcome);
    } catch (err) {
      sendError(res, 400, 'MULTIHOP_COORDINATION_ERROR', (err as Error).message);
    }
  });

  router.get('/coordination/operations', (_req, res) => {
    try {
      res.json({ operations: platform.continuity.listOperations(50) });
    } catch (err) {
      sendError(res, 500, 'CONTINUITY_LIST_ERROR', (err as Error).message);
    }
  });

  router.post('/coordination/operations/:operationId/resume', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const updated = await platform.eac.resumeTrackedOperation(
        String(req.params.operationId),
        getOperatorId(req),
        body.explicitApprovalGranted === true
      );
      res.status(updated.status === 'blocked_revalidation' ? 403 : 200).json(updated);
    } catch (err) {
      sendError(res, 400, 'CONTINUITY_RESUME_ERROR', (err as Error).message);
    }
  });

  router.post('/coordination/operations/:operationId/cancel', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const updated = await platform.eac.cancelTrackedOperation(
        String(req.params.operationId),
        getOperatorId(req),
        typeof body.reason === 'string' ? body.reason : 'Cancelled by operator'
      );
      res.json(updated);
    } catch (err) {
      sendError(res, 400, 'CONTINUITY_CANCEL_ERROR', (err as Error).message);
    }
  });

  // ---------------------------------------------------------------------------
  // UMADE — Universal Multi-Architecture Deployment & Execution
  // ---------------------------------------------------------------------------
  router.get('/umade/overview', (_req, res) => {
    try {
      res.json(platform.umade.getOverview());
    } catch (err) {
      sendError(res, 500, 'UMADE_OVERVIEW_ERROR', (err as Error).message);
    }
  });

  router.get('/umade/architecture', (_req, res) => {
    try {
      res.json({ profile: platform.umade.detectHostArchitecture() });
    } catch (err) {
      sendError(res, 500, 'UMADE_ARCH_ERROR', (err as Error).message);
    }
  });

  router.post('/umade/publishers', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const record = await platform.umade.registerTrustedPublisher(
        {
          publisherId: String(body.publisherId ?? ''),
          displayName: String(body.displayName ?? ''),
          keyId: String(body.keyId ?? 'default'),
          publicKeyPem: String(body.publicKeyPem ?? ''),
        },
        getOperatorId(req)
      );
      res.status(201).json({ publisher: record });
    } catch (err) {
      sendError(res, 400, 'UMADE_PUBLISHER_ERROR', (err as Error).message);
    }
  });

  router.post('/umade/manifests', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const outcome = await platform.umade.registerManifest(req.body?.manifest ?? req.body, getOperatorId(req));
      if (!outcome.accepted) {
        sendError(res, 400, 'UMADE_MANIFEST_INVALID', outcome.errors.join(' '));
        return;
      }
      res.status(201).json(outcome);
    } catch (err) {
      sendError(res, 400, 'UMADE_MANIFEST_ERROR', (err as Error).message);
    }
  });

  router.post('/umade/select', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      const componentId = typeof body.componentId === 'string' ? body.componentId.trim() : '';
      if (!componentId) {
        sendError(res, 400, 'UMADE_INVALID_SELECT', 'componentId is required.');
        return;
      }
      const selection = platform.umade.selectBinary(componentId, body.targetProfile, {
        version: typeof body.version === 'string' ? body.version : undefined,
        preferredTranslationEngine: body.preferredTranslationEngine,
      });
      res.json(selection);
    } catch (err) {
      sendError(res, 400, 'UMADE_SELECT_ERROR', (err as Error).message);
    }
  });

  router.post('/umade/deploy', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const componentId = typeof body.componentId === 'string' ? body.componentId.trim() : '';
      if (!componentId) {
        sendError(res, 400, 'UMADE_INVALID_DEPLOY', 'componentId is required.');
        return;
      }
      const record = await platform.umade.deployAndExecute({
        componentId,
        version: typeof body.version === 'string' ? body.version : undefined,
        actorId: getOperatorId(req),
        targetNodeId: typeof body.targetNodeId === 'string' ? body.targetNodeId : undefined,
        targetProfile: body.targetProfile,
        allowTranslation: body.allowTranslation === true,
        preferredTranslationEngine: body.preferredTranslationEngine,
        executeAfterVerify: body.executeAfterVerify === true,
        executionArgs: Array.isArray(body.executionArgs) ? body.executionArgs.map(String) : undefined,
        verifyBinaryHeader: body.verifyBinaryHeader === true,
        timeoutMs: typeof body.timeoutMs === 'number' ? body.timeoutMs : undefined,
      });
      res.status(record.status === 'succeeded' ? 200 : 409).json(record);
    } catch (err) {
      sendError(res, 400, 'UMADE_DEPLOY_ERROR', (err as Error).message);
    }
  });

  router.post('/umade/rollback', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const componentId = typeof body.componentId === 'string' ? body.componentId.trim() : '';
      const targetNodeId = typeof body.targetNodeId === 'string' ? body.targetNodeId.trim() : '';
      if (!componentId || !targetNodeId) {
        sendError(res, 400, 'UMADE_INVALID_ROLLBACK', 'componentId and targetNodeId are required.');
        return;
      }
      const record = await platform.umade.rollbackComponent({
        componentId,
        targetNodeId,
        actorId: getOperatorId(req),
        reason: typeof body.reason === 'string' ? body.reason : undefined,
      });
      res.status(record.status === 'rolled_back' ? 200 : 409).json(record);
    } catch (err) {
      sendError(res, 400, 'UMADE_ROLLBACK_ERROR', (err as Error).message);
    }
  });

  router.post('/umade/revoke', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const targetType = body.targetType;
      const targetId = typeof body.targetId === 'string' ? body.targetId.trim() : '';
      if (!['publisher', 'entry', 'sha256'].includes(targetType) || !targetId) {
        sendError(res, 400, 'UMADE_INVALID_REVOKE', 'targetType (publisher|entry|sha256) and targetId are required.');
        return;
      }
      const record = await platform.umade.revokeTarget(
        {
          targetType,
          targetId,
          reason: typeof body.reason === 'string' ? body.reason : 'Revoked via UMADE console',
        },
        getOperatorId(req)
      );
      platform.uecte.invalidateCache();
      res.json({ revocation: record });
    } catch (err) {
      sendError(res, 400, 'UMADE_REVOKE_ERROR', (err as Error).message);
    }
  });

  // UECTE — Heterogeneous Hardware Profiler, 10-Factor Adaptive Planner & Authenticated Peer Delegation
  router.get('/umade/hardware', (_req, res) => {
    try {
      res.json({ hardware: platform.uecte.getHardwareProfile() });
    } catch (err) {
      sendError(res, 500, 'UECTE_HARDWARE_ERROR', (err as Error).message);
    }
  });

  router.post('/umade/plan', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      const componentId = typeof body.componentId === 'string' ? body.componentId.trim() : '';
      if (!componentId) {
        sendError(res, 400, 'UECTE_INVALID_PLAN', 'componentId is required.');
        return;
      }
      const plan = platform.uecte.planExecution({
        componentId,
        targetProfile: body.targetProfile,
        requiredAccelerator: body.requiredAccelerator,
        allowRemotePeers: body.allowRemotePeers !== false,
        version: typeof body.version === 'string' ? body.version : undefined,
      });
      res.json(plan);
    } catch (err) {
      sendError(res, 400, 'UECTE_PLAN_ERROR', (err as Error).message);
    }
  });

  router.post('/umade/delegate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const componentId = typeof body.componentId === 'string' ? body.componentId.trim() : '';
      const targetPeerNodeId = typeof body.targetPeerNodeId === 'string' ? body.targetPeerNodeId.trim() : '';
      if (!componentId || !targetPeerNodeId) {
        sendError(res, 400, 'UECTE_INVALID_DELEGATION', 'componentId and targetPeerNodeId are required.');
        return;
      }
      const record = await platform.uecte.delegateToAuthorizedPeer({
        componentId,
        targetPeerNodeId,
        actorId: getOperatorId(req),
        entryId: typeof body.entryId === 'string' ? body.entryId : undefined,
        requiredAccelerator: body.requiredAccelerator,
        timeoutMs: typeof body.timeoutMs === 'number' ? body.timeoutMs : undefined,
      });
      res.status(record.status === 'authorized_and_dispatched' ? 200 : 409).json(record);
    } catch (err) {
      sendError(res, 400, 'UECTE_DELEGATE_ERROR', (err as Error).message);
    }
  });

  router.get('/umade/delegations', (_req, res) => {
    try {
      res.json({ delegations: platform.uecte.listDelegations(40) });
    } catch (err) {
      sendError(res, 500, 'UECTE_DELEGATIONS_ERROR', (err as Error).message);
    }
  });

  // ---------------------------------------------------------------------------
  // Operational Device Sessions — Live Connect, Device Operations & Authorized Execution
  // ---------------------------------------------------------------------------
  router.post('/devices/connect', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const systemId = typeof body.systemId === 'string' ? body.systemId.trim() : '';
      const name = typeof body.name === 'string' ? body.name.trim() : systemId;
      const endpointUri = typeof body.endpointUri === 'string' ? body.endpointUri.trim() : '';
      if (!systemId) {
        sendError(res, 400, 'INVALID_DEVICE_CONNECT', 'systemId is required.');
        return;
      }
      const connected = await platform.connectDiscoveredDevice({
        systemId,
        name,
        classification: body.classification,
        transportKind: body.transportKind,
        connectorCategory: typeof body.connectorCategory === 'string' ? body.connectorCategory : undefined,
        endpointUri,
        manufacturerName: typeof body.manufacturerName === 'string' ? body.manufacturerName : undefined,
        adbSerial: typeof body.adbSerial === 'string' ? body.adbSerial : undefined,
        authBearerToken: typeof body.authBearerToken === 'string' ? body.authBearerToken : undefined,
        discoveredVia: typeof body.discoveredVia === 'string' ? body.discoveredVia : undefined,
        liveDetails: body.liveDetails && typeof body.liveDetails === 'object' ? body.liveDetails : undefined,
      });
      await platform.security.recordAudit({
        category: 'identity',
        actorId: getOperatorId(req),
        targetSystemId: systemId,
        action: 'device_session_connected',
        outcome: 'allowed',
        details: {
          transportKind: connected.session.transportKind,
          executionReadiness: connected.session.executionReadiness,
          sessionVerified: connected.session.sessionVerified,
        },
      });
      res.status(201).json(connected);
    } catch (err) {
      sendError(res, 400, 'DEVICE_CONNECT_ERROR', (err as Error).message);
    }
  });

  router.get('/devices/:systemId/operations', (req, res) => {
    try {
      const systemId = String(req.params.systemId);
      const profile = platform.eac.getDeviceOperationalProfile(systemId);
      if (!profile) {
        sendError(res, 404, 'DEVICE_NOT_FOUND', `Device "${systemId}" is not registered.`);
        return;
      }
      res.json(profile);
    } catch (err) {
      sendError(res, 500, 'DEVICE_OPERATIONS_ERROR', (err as Error).message);
    }
  });

  router.post('/devices/:systemId/execute', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const systemId = String(req.params.systemId);
      const body = req.body ?? {};
      const operationId = typeof body.operationId === 'string' ? body.operationId.trim() : '';
      if (!operationId) {
        sendError(res, 400, 'INVALID_DEVICE_OPERATION', 'operationId is required.');
        return;
      }
      const actionId = operationId.startsWith('usic:') ? operationId : `usic:${systemId}:${operationId}`;
      const parameters =
        body.parameters && typeof body.parameters === 'object' ? (body.parameters as Record<string, unknown>) : {};
      const command = await platform.eac.submitCommand({
        requestedBy: getOperatorId(req),
        title: typeof body.title === 'string' && body.title.trim() ? body.title.trim() : `Device operation ${operationId} on ${systemId}`,
        intentSummary: `Authorized execution of ${operationId} on ${systemId}`,
        steps: [
          {
            actionId,
            targetSystemId: systemId,
            parameters,
          },
        ],
        source: 'device_operations',
      });
      res.status(command.status === 'failed' || command.status === 'rejected' ? 409 : 200).json({ command });
    } catch (err) {
      sendError(res, 400, 'DEVICE_EXECUTE_ERROR', (err as Error).message);
    }
  });

  // ---------------------------------------------------------------------------
  // Central Intelligence Supervisor & Live Operational Event Stream (SSE)
  // ---------------------------------------------------------------------------
  router.get('/brain/supervisor/status', (_req, res) => {
    try {
      res.json(platform.supervisor.getStatusSnapshot());
    } catch (err) {
      sendError(res, 500, 'SUPERVISOR_STATUS_ERROR', (err as Error).message);
    }
  });

  router.post('/brain/supervisor/cycle', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      const trace = await platform.supervisor.runCycle('manual_trigger');
      res.json(trace);
    } catch (err) {
      sendError(res, 400, 'SUPERVISOR_CYCLE_ERROR', (err as Error).message);
    }
  });

  router.post('/brain/supervisor/event', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const type = typeof body.type === 'string' ? body.type.trim() : '';
      const summary = typeof body.summary === 'string' ? body.summary.trim() : '';
      if (!type || !summary) {
        sendError(res, 400, 'SUPERVISOR_INVALID_EVENT', 'type and summary are required.');
        return;
      }
      const evt = platform.eventBus.publish({
        source: (typeof body.source === 'string' ? body.source : 'operations') as any,
        type: type as any,
        severity: (['info', 'warning', 'critical'].includes(body.severity) ? body.severity : 'info') as any,
        subjectId: typeof body.subjectId === 'string' ? body.subjectId : undefined,
        summary,
        payload: body.payload && typeof body.payload === 'object' ? body.payload : {},
      });
      res.status(202).json({ event: evt });
    } catch (err) {
      sendError(res, 400, 'SUPERVISOR_EVENT_ERROR', (err as Error).message);
    }
  });

  router.post('/brain/supervisor/telemetry', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = req.body ?? {};
      const snap = platform.supervisor.ingestDeviceTelemetry({
        sourceNodeId:
          typeof body.sourceNodeId === 'string' && body.sourceNodeId.trim()
            ? body.sourceNodeId.trim()
            : platform.nodeIdentity.getNodeId(),
        batteryPct: typeof body.batteryPct === 'number' ? body.batteryPct : undefined,
        isCharging: typeof body.isCharging === 'boolean' ? body.isCharging : undefined,
        thermalStatus: body.thermalStatus,
      });
      res.json({ resourceTelemetry: snap });
    } catch (err) {
      sendError(res, 400, 'SUPERVISOR_TELEMETRY_ERROR', (err as Error).message);
    }
  });

  router.post('/brain/supervisor/proposals/:proposalId/resolve', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const decision = req.body?.decision === 'approve' ? 'approve' : req.body?.decision === 'reject' ? 'reject' : null;
      if (!decision) {
        sendError(res, 400, 'SUPERVISOR_INVALID_DECISION', 'decision must be "approve" or "reject".');
        return;
      }
      const updated = await platform.supervisor.resolveProposal(
        String(req.params.proposalId),
        decision,
        getOperatorId(req),
        typeof req.body?.note === 'string' ? req.body.note : undefined
      );
      res.json({ proposal: updated });
    } catch (err) {
      sendError(res, 400, 'SUPERVISOR_RESOLVE_ERROR', (err as Error).message);
    }
  });

  router.post('/brain/supervisor/policies/:actionKind', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = req.body ?? {};
      const updated = await platform.supervisor.updatePolicy(
        String(req.params.actionKind) as any,
        {
          autonomousAllowed: typeof body.autonomousAllowed === 'boolean' ? body.autonomousAllowed : undefined,
          requireOperatorApproval: typeof body.requireOperatorApproval === 'boolean' ? body.requireOperatorApproval : undefined,
          maxPriorityAutoExecute: typeof body.maxPriorityAutoExecute === 'number' ? body.maxPriorityAutoExecute : undefined,
        },
        getOperatorId(req)
      );
      res.json({ policy: updated });
    } catch (err) {
      sendError(res, 400, 'SUPERVISOR_POLICY_ERROR', (err as Error).message);
    }
  });

  router.get('/stream/events', (req, res) => {
    const isAuthenticated = Boolean(sessionGuard.verifyBearer(req.header('Authorization')));
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (typeof res.flushHeaders === 'function') res.flushHeaders();

    const sanitizeEvt = (evt: any) =>
      isAuthenticated
        ? evt
        : {
            eventId: evt.eventId,
            timestamp: evt.timestamp,
            source: evt.source,
            type: evt.type,
            severity: evt.severity,
            subjectId: evt.subjectId,
            summary: evt.summary,
          };

    const writeEvent = (eventName: string, data: unknown) => {
      try {
        res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
      } catch {
        // Client disconnected
      }
    };

    writeEvent('init', {
      connectedAt: new Date().toISOString(),
      authenticated: isAuthenticated,
      supervisorActive: platform.supervisor.getStatusSnapshot().active,
      cadence: platform.supervisor.getStatusSnapshot().cadence,
      recentEvents: platform.eventBus.listRecent(15).map(sanitizeEvt),
    });

    const unsubscribe = platform.eventBus.subscribe((evt) => {
      writeEvent('operational_event', sanitizeEvt(evt));
    });

    const keepalive = setInterval(() => {
      try {
        res.write(`: keepalive ${Date.now()}\n\n`);
      } catch {
        // Ignore
      }
    }, 25_000);
    if (typeof keepalive.unref === 'function') keepalive.unref();

    req.on('close', () => {
      clearInterval(keepalive);
      unsubscribe();
    });
  });

  // ---------------------------------------------------------------------------
  // UBDE — Universal Binary Decoding & Encoding Engine API
  // ---------------------------------------------------------------------------
  const parseUbdeInputBuffer = (body: Record<string, unknown>): Buffer => {
    const maxBytes = platform.ubde.securityLimits.maxInputBytes;
    if (typeof body.hex === 'string' && body.hex.trim().length > 0) {
      const clean = body.hex.replace(/[\s:-]+/g, '').replace(/^0x/i, '');
      if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length % 2 !== 0) {
        throw new Error('hex must be a valid even-length hexadecimal string.');
      }
      if (clean.length / 2 > maxBytes) {
        throw new Error(`Input exceeds maximum allowed size (${maxBytes} bytes).`);
      }
      return Buffer.from(clean, 'hex');
    }
    if (typeof body.base64 === 'string' && body.base64.trim().length > 0) {
      const raw = Buffer.from(body.base64.trim(), 'base64');
      if (raw.byteLength > maxBytes) {
        throw new Error(`Input exceeds maximum allowed size (${maxBytes} bytes).`);
      }
      return raw;
    }
    if (typeof body.utf8 === 'string') {
      const raw = Buffer.from(body.utf8, 'utf8');
      if (raw.byteLength > maxBytes) {
        throw new Error(`Input exceeds maximum allowed size (${maxBytes} bytes).`);
      }
      return raw;
    }
    throw new Error('Provide binary input via "hex", "base64", or "utf8".');
  };

  router.get('/ubde/overview', (_req, res) => {
    res.json(platform.ubde.getOverview());
  });

  router.post('/ubde/inspect', (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const buf = parseUbdeInputBuffer(body);
      const verifyChecksum =
        body.checksumAlgorithm && typeof body.checksumAlgorithm === 'string'
          ? {
              algorithm: body.checksumAlgorithm as any,
              expectedHex: typeof body.expectedChecksumHex === 'string' ? body.expectedChecksumHex : undefined,
            }
          : undefined;
      const result = platform.ubde.inspect(buf, {
        sourceDeviceId: typeof body.sourceDeviceId === 'string' ? body.sourceDeviceId : undefined,
        endianness: body.endianness === 'LE' ? 'LE' : 'BE',
        verifyChecksum,
      });
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'UBDE_INSPECT_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/decode', (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const buf = parseUbdeInputBuffer(body);
      const result = platform.ubde.decode(buf, {
        format: typeof body.format === 'string' && body.format.trim() ? body.format.trim() : undefined,
        schemaId: typeof body.schemaId === 'string' && body.schemaId.trim() ? body.schemaId.trim() : undefined,
        endianness: body.endianness === 'LE' ? 'LE' : body.endianness === 'BE' ? 'BE' : undefined,
        sourceDeviceId: typeof body.sourceDeviceId === 'string' ? body.sourceDeviceId : undefined,
        tlvBerMode: Boolean(body.tlvBerMode),
        verifyChecksum:
          typeof body.checksumAlgorithm === 'string' && body.checksumAlgorithm
            ? {
                algorithm: body.checksumAlgorithm as any,
                expectedHex: typeof body.expectedChecksumHex === 'string' ? body.expectedChecksumHex : undefined,
              }
            : undefined,
      });
      res.status(result.ok ? 200 : 422).json(result);
    } catch (err) {
      sendError(res, 400, 'UBDE_DECODE_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/encode', (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const format = typeof body.format === 'string' ? body.format.trim() : '';
      if (!format) {
        sendError(res, 400, 'UBDE_MISSING_FORMAT', 'Target format is required.');
        return;
      }
      const result = platform.ubde.encode(body.data, {
        format,
        schemaId: typeof body.schemaId === 'string' && body.schemaId.trim() ? body.schemaId.trim() : undefined,
        endianness: body.endianness === 'LE' ? 'LE' : body.endianness === 'BE' ? 'BE' : undefined,
        tlvBerMode: Boolean(body.tlvBerMode),
        canonical: Boolean(body.canonical),
        appendChecksum:
          typeof body.appendChecksum === 'string' && body.appendChecksum ? (body.appendChecksum as any) : undefined,
      });
      const { buffer: _omitBuf, ...serializable } = result;
      res.status(result.ok ? 200 : 422).json(serializable);
    } catch (err) {
      sendError(res, 400, 'UBDE_ENCODE_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/translate', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const buf = parseUbdeInputBuffer(body);
      const targetFormat = typeof body.targetFormat === 'string' ? body.targetFormat.trim() : '';
      if (!targetFormat) {
        sendError(res, 400, 'UBDE_MISSING_TARGET_FORMAT', 'targetFormat is required.');
        return;
      }
      const record = await platform.ubde.translate({
        rawBuffer: buf,
        sourceFormat:
          typeof body.sourceFormat === 'string' && body.sourceFormat.trim() ? body.sourceFormat.trim() : undefined,
        targetFormat,
        sourceSchemaId:
          typeof body.sourceSchemaId === 'string' && body.sourceSchemaId.trim() ? body.sourceSchemaId.trim() : undefined,
        targetSchemaId:
          typeof body.targetSchemaId === 'string' && body.targetSchemaId.trim() ? body.targetSchemaId.trim() : undefined,
        sourceDeviceId: typeof body.sourceDeviceId === 'string' ? body.sourceDeviceId : undefined,
        targetSystemId:
          typeof body.targetSystemId === 'string' && body.targetSystemId.trim() ? body.targetSystemId.trim() : undefined,
        targetOperationId:
          typeof body.targetOperationId === 'string' && body.targetOperationId.trim()
            ? body.targetOperationId.trim()
            : undefined,
        actorId:
          typeof body.actorId === 'string' && body.actorId.trim() ? body.actorId.trim() : ORCHESTRATOR_SYSTEM_ID,
        endianness: body.endianness === 'LE' ? 'LE' : body.endianness === 'BE' ? 'BE' : undefined,
        targetEndianness:
          body.targetEndianness === 'LE' ? 'LE' : body.targetEndianness === 'BE' ? 'BE' : undefined,
        appendChecksum:
          typeof body.appendChecksum === 'string' && body.appendChecksum ? (body.appendChecksum as any) : undefined,
        transmit: Boolean(body.transmit),
      });
      const httpCode =
        record.status === 'translated' || record.status === 'translated_and_transmitted'
          ? 200
          : record.status === 'rejected_authorization'
            ? 403
            : record.status === 'rejected_arbitration'
              ? 409
              : 422;
      res.status(httpCode).json(record);
    } catch (err) {
      sendError(res, 400, 'UBDE_TRANSLATE_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/recommend-hardware', (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const rec = platform.ubde.recommendEncodingForTarget({
        deviceId: typeof body.deviceId === 'string' ? body.deviceId : undefined,
        architecture: typeof body.architecture === 'string' ? body.architecture : undefined,
        endianness: body.endianness === 'BE' ? 'BE' : body.endianness === 'LE' ? 'LE' : undefined,
        ramMb: typeof body.ramMb === 'number' ? body.ramMb : undefined,
        maxPayloadBytes: typeof body.maxPayloadBytes === 'number' ? body.maxPayloadBytes : undefined,
        supportedFormats: Array.isArray(body.supportedFormats)
          ? body.supportedFormats.filter((v): v is string => typeof v === 'string')
          : undefined,
      });
      res.json(rec);
    } catch (err) {
      sendError(res, 400, 'UBDE_RECOMMEND_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/schemas', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const created = await platform.ubde.registerSchema({
        schemaId: String(body.schemaId ?? ''),
        name: String(body.name ?? ''),
        version: String(body.version ?? '1.0.0'),
        format: String(body.format ?? 'protobuf'),
        endianness: body.endianness === 'LE' ? 'LE' : 'BE',
        description: String(body.description ?? ''),
        fields: Array.isArray(body.fields) ? (body.fields as any) : [],
      });
      res.status(201).json({ schema: created });
    } catch (err) {
      sendError(res, 400, 'UBDE_SCHEMA_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/streams', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const mode = String(body.framingMode ?? 'length_prefix_u16be') as any;
      const snapshot = platform.ubde.createStreamSession({
        streamId: typeof body.streamId === 'string' && body.streamId.trim() ? body.streamId.trim() : undefined,
        framing: {
          mode,
          delimiterHex: typeof body.delimiterHex === 'string' ? body.delimiterHex : undefined,
          fixedSizeBytes: typeof body.fixedSizeBytes === 'number' ? body.fixedSizeBytes : undefined,
          maxFrameBytes: typeof body.maxFrameBytes === 'number' ? body.maxFrameBytes : undefined,
          maxBufferBytes: typeof body.maxBufferBytes === 'number' ? body.maxBufferBytes : undefined,
        },
        decodeOptions: {
          format: typeof body.format === 'string' && body.format.trim() ? body.format.trim() : undefined,
          schemaId: typeof body.schemaId === 'string' && body.schemaId.trim() ? body.schemaId.trim() : undefined,
        },
      });
      res.status(201).json({ stream: snapshot });
    } catch (err) {
      sendError(res, 400, 'UBDE_STREAM_CREATE_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/streams/:streamId/ingest', sessionGuard.requireOperatorSession, (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const chunk = parseUbdeInputBuffer(body);
      const out = platform.ubde.ingestStreamChunk(String(req.params.streamId), chunk);
      res.json({
        snapshot: out.snapshot,
        framesAssembledNow: out.frames.length,
        framesHex: out.frames.map((f) => f.toString('hex')),
        decoded: out.decoded,
      });
    } catch (err) {
      sendError(res, 400, 'UBDE_STREAM_INGEST_ERROR', (err as Error).message);
    }
  });

  router.delete('/ubde/streams/:streamId', sessionGuard.requireOperatorSession, (req, res) => {
    const closed = platform.ubde.closeStreamSession(String(req.params.streamId));
    res.json({ closed, streamId: String(req.params.streamId) });
  });

  // UBDE Semantic Representation & Compression Endpoints
  router.post('/ubde/semantic/uir', (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const uir = platform.ubde.semantic.buildUir(
        (body.data ?? {}) as Record<string, unknown>,
        typeof body.sourceFormat === 'string' ? body.sourceFormat : 'json',
        typeof body.schemaId === 'string' && body.schemaId ? body.schemaId : undefined
      );
      res.json(uir);
    } catch (err) {
      sendError(res, 400, 'UBDE_UIR_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/semantic/compress', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const result = await platform.ubde.compressSemantic({
        input: body.input as any,
        sourceFormat: typeof body.sourceFormat === 'string' ? body.sourceFormat : undefined,
        schemaId: typeof body.schemaId === 'string' && body.schemaId ? body.schemaId : undefined,
        contextChannelId: typeof body.contextChannelId === 'string' && body.contextChannelId ? body.contextChannelId : undefined,
        fidelityMode: body.fidelityMode as any,
        preferredStrategy: body.preferredStrategy as any,
        lossyPolicyAuthorized: Boolean(body.lossyPolicyAuthorized),
        errorTolerance: body.errorTolerance as any,
        adaptiveContext: body.adaptiveContext as any,
      });
      const status = result.ok ? 200 : result.error?.code === 'UBDE_LOSSY_FORBIDDEN_ON_CRITICAL_DATA' || result.error?.code === 'UBDE_LOSSY_NOT_AUTHORIZED' ? 403 : 422;
      res.status(status).json(result);
    } catch (err) {
      sendError(res, 400, 'UBDE_SEMANTIC_COMPRESS_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/semantic/decompress', (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const buf = parseUbdeInputBuffer(body);
      const result = platform.ubde.decompressSemantic(buf);
      res.status(result.ok ? 200 : 422).json(result);
    } catch (err) {
      sendError(res, 400, 'UBDE_SEMANTIC_DECOMPRESS_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/provisional/:candidateId/verify', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const extraVectors = Array.isArray(body.testVectors) ? (body.testVectors as any) : [];
      const updated = await platform.ubde.verifyProvisionalCodec(String(req.params.candidateId), extraVectors);
      res.json({ candidate: updated });
    } catch (err) {
      sendError(res, 400, 'UBDE_PROVISIONAL_VERIFY_ERROR', (err as Error).message);
    }
  });

  // UBDE Exhaustive Mathematical Analysis, Differential Analysis & Unsolved Research Endpoints
  router.post('/ubde/math/analyze', async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const buf = parseUbdeInputBuffer(body);
      const report = await platform.ubde.analyzeMathematically(buf, {
        sourceLabel: typeof body.sourceLabel === 'string' ? body.sourceLabel : undefined,
        budget: body.budget && typeof body.budget === 'object' ? (body.budget as any) : undefined,
        recordUnsolvedResearch: body.recordUnsolvedResearch !== false,
      });
      res.json(report);
    } catch (err) {
      sendError(res, 400, 'UBDE_MATH_ANALYZE_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/math/differential', async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (!Array.isArray(body.samples) || body.samples.length < 2) {
        sendError(res, 400, 'UBDE_DIFFERENTIAL_ERROR', 'Provide an array of at least 2 samples with "hex" strings.');
        return;
      }
      const parsedSamples = body.samples.map((s: any, idx: number) => ({
        sampleId: typeof s?.sampleId === 'string' ? s.sampleId : `sample_${idx + 1}`,
        rawBuffer: parseUbdeInputBuffer(s ?? {}),
        variables: s?.variables && typeof s.variables === 'object' ? s.variables : undefined,
      }));
      const report = await platform.ubde.analyzeDifferential(parsedSamples);
      res.json(report);
    } catch (err) {
      sendError(res, 400, 'UBDE_DIFFERENTIAL_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/math/research/:researchId/revisit', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const extraSamples = Array.isArray(body.samples)
        ? body.samples.map((s: any, idx: number) => ({
            sampleId: typeof s?.sampleId === 'string' ? s.sampleId : `extra_${idx + 1}`,
            rawBuffer: parseUbdeInputBuffer(s ?? {}),
            variables: s?.variables && typeof s.variables === 'object' ? s.variables : undefined,
          }))
        : [];
      const out = await platform.ubde.math.revisitResearchRecord(String(req.params.researchId), extraSamples);
      res.json(out);
    } catch (err) {
      sendError(res, 400, 'UBDE_RESEARCH_REVISIT_ERROR', (err as Error).message);
    }
  });

  // Automated Binary Reverse-Engineering Laboratory (5-stage pipeline + A-E Epistemological Classification)
  router.get('/ubde/lab/reports', (_req, res) => {
    res.json({ reports: platform.ubde.lab.listReports() });
  });

  router.post('/ubde/lab/investigate', async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const rawSamples = Array.isArray(body.samples)
        ? body.samples
        : body.hex || body.base64 || body.utf8
          ? [body]
          : [];
      if (rawSamples.length === 0) {
        sendError(res, 400, 'UBDE_LAB_ERROR', 'Provide at least 1 sample via "samples" array or "hex"/"base64"/"utf8".');
        return;
      }
      if (rawSamples.length > 32) {
        sendError(res, 400, 'UBDE_LAB_ERROR', 'Maximum 32 samples per lab investigation.');
        return;
      }
      const parsedSamples = rawSamples.map((s: any, idx: number) => ({
        sampleId: typeof s?.sampleId === 'string' ? s.sampleId : `sample_${idx + 1}`,
        rawBuffer: parseUbdeInputBuffer(s ?? {}),
        variables: s?.variables && typeof s.variables === 'object' ? s.variables : undefined,
      }));
      const report = await platform.ubde.investigateInLab(parsedSamples, {
        sourceLabel: typeof body.sourceLabel === 'string' ? body.sourceLabel : undefined,
        maxTimeMs: typeof body.maxTimeMs === 'number' ? Math.min(3000, Math.max(100, body.maxTimeMs)) : 1200,
      });
      res.json(report);
    } catch (err) {
      sendError(res, 400, 'UBDE_LAB_ERROR', (err as Error).message);
    }
  });

  // Full Modbus RTU Semantic & Multi-Frame Validator
  router.post('/ubde/modbus/parse', (req, res) => {
    try {
      const buf = parseUbdeInputBuffer((req.body ?? {}) as Record<string, unknown>);
      res.json(platform.ubde.parseModbusRtu(buf));
    } catch (err) {
      sendError(res, 400, 'UBDE_MODBUS_PARSE_ERROR', (err as Error).message);
    }
  });

  // Shared 5-Layer SRCE & Universal Language & Encoding Registry (ULER) Endpoints
  router.get('/ubde/srce/overview', (_req, res) => {
    res.json(platform.srce.getOverview());
  });

  router.get('/ubde/srce/benchmark', (_req, res) => {
    res.json(platform.srce.benchmarkSrce());
  });

  router.get('/ubde/srce/retrieve/:entryId', (req, res) => {
    try {
      const rawLevel = Number(req.query.level ?? 2);
      const level = ([1, 2, 3, 4].includes(rawLevel) ? rawLevel : 2) as 1 | 2 | 3 | 4;
      res.json(platform.srce.retrieveAtResolution(String(req.params.entryId), level));
    } catch (err) {
      sendError(res, 404, 'SRCE_ENTRY_NOT_FOUND', (err as Error).message);
    }
  });

  router.post('/ubde/srce/register', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const title = typeof body.title === 'string' ? body.title.trim() : '';
      const domain = typeof body.domain === 'string' ? body.domain.trim() : '';
      if (!title || !domain) {
        sendError(res, 400, 'SRCE_INVALID_INPUT', 'title and domain are required.');
        return;
      }
      const rawBytes = body.hex || body.base64 || body.utf8 ? parseUbdeInputBuffer(body) : undefined;
      const saved = await platform.srce.registerKnowledge({
        entryId: typeof body.entryId === 'string' ? body.entryId.trim() : undefined,
        title,
        domain: domain as any,
        sourceRef: typeof body.sourceRef === 'string' ? body.sourceRef : undefined,
        tags: Array.isArray(body.tags) ? body.tags.filter((t): t is string => typeof t === 'string') : [],
        rawBytes,
        specification: body.specification && typeof body.specification === 'object' ? (body.specification as any) : undefined,
        hints: body.hints && typeof body.hints === 'object' ? (body.hints as any) : undefined,
      });
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'SRCE_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.post('/ubde/srce/compare', (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const rawBuffer = body.hex || body.base64 || body.utf8 ? parseUbdeInputBuffer(body) : undefined;
      const conceptIds = Array.isArray(body.conceptIds)
        ? body.conceptIds.filter((c): c is string => typeof c === 'string')
        : undefined;
      const matches = platform.srce.compareAgainstRegistry({
        conceptIds,
        rawBuffer,
        domainFilter: typeof body.domainFilter === 'string' ? (body.domainFilter as any) : undefined,
      });
      res.json({ matches });
    } catch (err) {
      sendError(res, 400, 'SRCE_COMPARE_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // STAGE 2: UNIFIED EXPERIENTIAL KNOWLEDGE GRAPH & STAGE 3–6 CONTRACTS
  // =========================================================================

  router.get('/knowledge-graph/overview', (_req, res) => {
    res.json(platform.knowledgeGraph.getOverview());
  });

  router.get('/knowledge-graph/nodes', (req, res) => {
    const text = typeof req.query.q === 'string' ? req.query.q : undefined;
    const kind = typeof req.query.kind === 'string' ? (req.query.kind as any) : undefined;
    const provenance = typeof req.query.provenance === 'string' ? (req.query.provenance as any) : undefined;
    const limit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 80;
    res.json({
      nodes: platform.knowledgeGraph.querySemanticIndex({
        text,
        kind,
        provenance,
        limit: Number.isFinite(limit) ? limit : 80,
      }),
    });
  });

  router.get('/knowledge-graph/contradictions', (_req, res) => {
    res.json({ contradictions: platform.knowledgeGraph.listContradictions() });
  });

  router.get('/knowledge-graph/path', (req, res) => {
    const from = typeof req.query.from === 'string' ? req.query.from.trim() : '';
    const to = typeof req.query.to === 'string' ? req.query.to.trim() : '';
    const maxHops = typeof req.query.maxHops === 'string' ? Number(req.query.maxHops) : 4;
    if (!from || !to) {
      sendError(res, 400, 'KG_PATH_INVALID', 'Query parameters "from" and "to" are required.');
      return;
    }
    const paths = platform.knowledgeGraph.queryMultiHopPaths({
      fromNodeId: from,
      toNodeId: to,
      maxHops: Number.isFinite(maxHops) ? maxHops : 4,
    });
    res.json({ from, to, paths });
  });

  router.get('/knowledge-graph/advisory/:systemId', (req, res) => {
    const capabilityId = typeof req.query.capabilityId === 'string' ? req.query.capabilityId : undefined;
    res.json(platform.knowledgeGraph.getAdvisoryForTarget(String(req.params.systemId), capabilityId));
  });

  router.get('/knowledge-graph/reconstruct/:entryId', (req, res) => {
    try {
      res.json(platform.knowledgeGraph.reconstructLossless(String(req.params.entryId)));
    } catch (err) {
      sendError(res, 404, 'KG_RECONSTRUCT_NOT_FOUND', (err as Error).message);
    }
  });

  router.post('/knowledge-graph/sync', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      const synced = await platform.knowledgeGraph.syncFromSubsystems();
      res.json(synced);
    } catch (err) {
      sendError(res, 500, 'KG_SYNC_ERROR', (err as Error).message);
    }
  });

  router.post('/knowledge-graph/infer', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      await platform.knowledgeGraph.syncFromSubsystems();
      const run = await platform.knowledgeGraph.runSymbolicInference();
      res.json(run);
    } catch (err) {
      sendError(res, 500, 'KG_INFER_ERROR', (err as Error).message);
    }
  });

  router.post('/knowledge-graph/assert', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const sourceNodeId = typeof body.sourceNodeId === 'string' ? body.sourceNodeId.trim() : '';
      const targetNodeId = typeof body.targetNodeId === 'string' ? body.targetNodeId.trim() : '';
      const predicate = typeof body.predicate === 'string' ? body.predicate.trim() : '';
      const provenance = typeof body.provenance === 'string' ? body.provenance.trim() : '';
      if (
        !sourceNodeId ||
        !targetNodeId ||
        !predicate ||
        !['observed', 'inferred', 'verified'].includes(provenance)
      ) {
        sendError(
          res,
          400,
          'KG_ASSERT_INVALID',
          'sourceNodeId, targetNodeId, predicate, and provenance (observed|inferred|verified) are required.'
        );
        return;
      }
      const result = await platform.knowledgeGraph.assertEdge({
        sourceNodeId,
        targetNodeId,
        predicate: predicate as any,
        provenance: provenance as any,
        sourceSubsystem: typeof body.sourceSubsystem === 'string' ? body.sourceSubsystem : 'operator_api',
        evidenceSummary:
          typeof body.evidenceSummary === 'string' && body.evidenceSummary.trim()
            ? body.evidenceSummary.trim()
            : `Asserted by ${getOperatorId(req)}`,
        assertionKey: typeof body.assertionKey === 'string' ? body.assertionKey : undefined,
        assertionValue: typeof body.assertionValue === 'string' ? body.assertionValue : undefined,
        confidence: typeof body.confidence === 'number' ? body.confidence : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      sendError(res, 400, 'KG_ASSERT_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // STAGE 2: AUTOMATED CONNECTION INTELLIGENCE ENGINE
  // =========================================================================

  router.get('/connections/intelligence/overview', (_req, res) => {
    res.json(platform.connectionIntelligence.getOverview());
  });

  router.get('/connections/intelligence/verified/:systemId', (req, res) => {
    res.json(platform.connectionIntelligence.getVerifiedTransportsForDestination(String(req.params.systemId)));
  });

  router.post('/connections/intelligence/discover', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const targetSystemId = typeof body.targetSystemId === 'string' ? body.targetSystemId.trim() : undefined;
      const discovered = await platform.connectionIntelligence.discoverSystemTransports(targetSystemId || undefined);
      await platform.knowledgeGraph.syncFromSubsystems();
      res.json({ discoveredCount: discovered.length, transports: discovered });
    } catch (err) {
      sendError(res, 400, 'CONN_DISCOVER_ERROR', (err as Error).message);
    }
  });

  router.post('/connections/intelligence/register', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const targetSystemId = typeof body.targetSystemId === 'string' ? body.targetSystemId.trim() : '';
      const transportKind = typeof body.transportKind === 'string' ? body.transportKind.trim() : '';
      const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
      const label = typeof body.label === 'string' ? body.label.trim() : `${transportKind} (${endpoint})`;
      if (!targetSystemId || !transportKind || !endpoint) {
        sendError(res, 400, 'CONN_REGISTER_INVALID', 'targetSystemId, transportKind, and endpoint are required.');
        return;
      }
      const saved = await platform.connectionIntelligence.registerTransportCandidate({
        transportId: typeof body.transportId === 'string' ? body.transportId : undefined,
        targetSystemId,
        label,
        transportKind: transportKind as any,
        endpoint,
        protocol: typeof body.protocol === 'string' ? body.protocol : undefined,
        initialState: body.initialState === 'advertised' ? 'advertised' : 'discovered',
        priorityWeight: typeof body.priorityWeight === 'number' ? body.priorityWeight : undefined,
      });
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'CONN_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.post('/connections/intelligence/probe', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const transportId = typeof body.transportId === 'string' ? body.transportId.trim() : '';
      const subjectSystemId =
        typeof body.subjectSystemId === 'string' && body.subjectSystemId.trim()
          ? body.subjectSystemId.trim()
          : ORCHESTRATOR_SYSTEM_ID;
      if (!transportId) {
        sendError(res, 400, 'CONN_PROBE_INVALID', 'transportId is required.');
        return;
      }
      const result = await platform.connectionIntelligence.probeAndVerifyTransport({
        transportId,
        subjectSystemId,
        capabilityId: typeof body.capabilityId === 'string' ? body.capabilityId : undefined,
        operationId: typeof body.operationId === 'string' ? body.operationId : undefined,
        requiredScopes: Array.isArray(body.requiredScopes)
          ? body.requiredScopes.filter((s): s is string => typeof s === 'string')
          : undefined,
        timeoutMs: typeof body.timeoutMs === 'number' ? Math.min(5000, Math.max(200, body.timeoutMs)) : 2000,
      });
      res.status(result.authorized ? 200 : 403).json(result);
    } catch (err) {
      sendError(res, 400, 'CONN_PROBE_ERROR', (err as Error).message);
    }
  });

  router.post('/connections/intelligence/establish', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const targetSystemId = typeof body.targetSystemId === 'string' ? body.targetSystemId.trim() : '';
      const subjectSystemId =
        typeof body.subjectSystemId === 'string' && body.subjectSystemId.trim()
          ? body.subjectSystemId.trim()
          : ORCHESTRATOR_SYSTEM_ID;
      if (!targetSystemId) {
        sendError(res, 400, 'CONN_ESTABLISH_INVALID', 'targetSystemId is required.');
        return;
      }
      const result = await platform.connectionIntelligence.establishOptimalConnection({
        subjectSystemId,
        targetSystemId,
        capabilityId: typeof body.capabilityId === 'string' ? body.capabilityId : undefined,
        operationId: typeof body.operationId === 'string' ? body.operationId : undefined,
        requiredScopes: Array.isArray(body.requiredScopes)
          ? body.requiredScopes.filter((s): s is string => typeof s === 'string')
          : undefined,
        leaseMode: body.leaseMode === 'shared' ? 'shared' : 'exclusive',
        preferredTransportId: typeof body.preferredTransportId === 'string' ? body.preferredTransportId : undefined,
        allowFailoverOnContention:
          typeof body.allowFailoverOnContention === 'boolean' ? body.allowFailoverOnContention : true,
        probeTimeoutMs:
          typeof body.probeTimeoutMs === 'number' ? Math.min(5000, Math.max(200, body.probeTimeoutMs)) : 2000,
      });
      const statusCode = result.established ? 201 : !result.authorized ? 403 : result.status === 'denied_contention' ? 409 : 422;
      res.status(statusCode).json(result);
    } catch (err) {
      sendError(res, 400, 'CONN_ESTABLISH_ERROR', (err as Error).message);
    }
  });

  router.post('/connections/intelligence/sessions/:sessionId/verify', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const result = await platform.connectionIntelligence.verifyOrRecoverSession(
        String(req.params.sessionId),
        typeof body.timeoutMs === 'number' ? Math.min(5000, Math.max(200, body.timeoutMs)) : 2000
      );
      res.status(result.revoked ? 403 : 200).json(result);
    } catch (err) {
      sendError(res, 404, 'CONN_SESSION_VERIFY_ERROR', (err as Error).message);
    }
  });

  router.post('/connections/intelligence/sessions/:sessionId/close', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const closed = await platform.connectionIntelligence.closeSession(
        String(req.params.sessionId),
        typeof body.reason === 'string' ? body.reason : `Closed by ${getOperatorId(req)}`
      );
      res.json(closed);
    } catch (err) {
      sendError(res, 404, 'CONN_SESSION_CLOSE_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // CAPABILITY DISCOVERY & SPECIALIST PROMPT CATALOGUE (RESEARCH PIPELINE)
  // =========================================================================

  router.get('/capability-discovery/overview', (_req, res) => {
    res.json(platform.capabilityCatalogue.getOverview());
  });

  router.get('/capability-discovery/entries', (req, res) => {
    res.json({
      entries: platform.capabilityCatalogue.listEntries({
        capabilityFamily: typeof req.query.family === 'string' ? (req.query.family as any) : undefined,
        discoveryClass: typeof req.query.class === 'string' ? (req.query.class as any) : undefined,
        priorityTier: typeof req.query.priority === 'string' ? (req.query.priority as any) : undefined,
        lifecycleStatus: typeof req.query.status === 'string' ? (req.query.status as any) : undefined,
        text: typeof req.query.q === 'string' ? req.query.q : undefined,
      }),
    });
  });

  router.get('/capability-discovery/entries/:entryId/prompt', (req, res) => {
    const prompt = platform.capabilityCatalogue.getSpecialistPrompt(String(req.params.entryId));
    if (!prompt) {
      sendError(res, 404, 'CAP_DISC_NOT_FOUND', `Unknown catalogue entry "${req.params.entryId}".`);
      return;
    }
    res.json({ entryId: req.params.entryId, prompt });
  });

  router.get('/capability-discovery/report', (_req, res) => {
    res.json(platform.capabilityCatalogue.exportExpansionReport());
  });

  router.post('/capability-discovery/entries', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.title !== 'string' || !body.title.trim() || typeof body.capabilityFamily !== 'string') {
        sendError(res, 400, 'CAP_DISC_INVALID', 'title and capabilityFamily are required.');
        return;
      }
      const saved = await platform.capabilityCatalogue.registerEntry(body as any);
      res.status(201).json(saved);
    } catch (err) {
      sendError(res, 400, 'CAP_DISC_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.patch('/capability-discovery/entries/:entryId/status', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const status = typeof body.lifecycleStatus === 'string' ? body.lifecycleStatus : '';
      if (!['catalogued', 'approved_for_implementation', 'in_progress', 'verified', 'deferred'].includes(status)) {
        sendError(res, 400, 'CAP_DISC_STATUS_INVALID', 'Valid lifecycleStatus is required.');
        return;
      }
      const updated = await platform.capabilityCatalogue.updateLifecycleStatus(
        String(req.params.entryId),
        status as any,
        typeof body.reviewerNote === 'string' ? body.reviewerNote : undefined
      );
      res.json(updated);
    } catch (err) {
      sendError(res, 404, 'CAP_DISC_STATUS_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // VERIFIED WAVE-1 INTELLIGENCE & COORDINATION ENGINES
  // (Red-Team Gate · MDL Grammar · L* Mealy · CRDT+HLC · CSP Scheduler)
  // =========================================================================

  router.get('/advanced-intelligence/overview', (_req, res) => {
    res.json({
      advisoryOrSandboxOnly: true,
      canBypassSecurityEngine: false,
      canBypassUral: false,
      redTeamHarness: platform.redTeamHarness.getOverview(),
      mdlGrammar: platform.mdlGrammar.getOverview(),
      automataLearner: platform.automataLearner.getOverview(),
      crdtHlc: platform.crdtHlc.getPublicOverview(),
      cspScheduler: platform.cspScheduler.getOverview(),
    });
  });

  // 1. Adversarial Red-Team Verification Harness Gate
  router.get('/redteam/overview', (_req, res) => {
    res.json(platform.redTeamHarness.getOverview());
  });

  router.get('/redteam/runs', sessionGuard.requireOperatorSession, (req, res) => {
    const limit = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 10;
    res.json({ runs: platform.redTeamHarness.getRecentRuns(Number.isFinite(limit) ? limit : 10) });
  });

  router.post('/redteam/run', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (body.categories !== undefined && !Array.isArray(body.categories)) {
        sendError(res, 400, 'REDTEAM_INVALID_CATEGORIES', 'categories must be a non-empty array of valid attack categories.');
        return;
      }
      const categories = body.categories as any[] | undefined;
      const report = await platform.redTeamHarness.runVerificationGate({ categories });
      res.json(report);
    } catch (err) {
      sendError(res, 400, 'REDTEAM_RUN_ERROR', (err as Error).message);
    }
  });

  // 2. MDL Binary Grammar Inference Engine
  router.get('/ubde/mdl/overview', (_req, res) => {
    res.json(platform.mdlGrammar.getOverview());
  });

  router.get('/ubde/mdl/runs', sessionGuard.requireOperatorSession, (req, res) => {
    const limit = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 10;
    res.json({ runs: platform.mdlGrammar.getRecentRuns(Number.isFinite(limit) ? limit : 10) });
  });

  router.post('/ubde/mdl/infer', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (!Array.isArray(body.samplesHex)) {
        sendError(res, 400, 'MDL_SAMPLES_REQUIRED', 'At least 2 hex samples in samplesHex[] are required.');
        return;
      }
      if (body.samplesHex.length > 128) {
        sendError(res, 400, 'MDL_CORPUS_TOO_LARGE', 'samplesHex[] exceeds maximum API corpus bound of 128 frames.');
        return;
      }
      const samplesHex: string[] = [];
      for (let i = 0; i < body.samplesHex.length; i++) {
        const entry = body.samplesHex[i];
        if (typeof entry !== 'string' || entry.trim().length === 0) {
          sendError(res, 400, 'MDL_INVALID_SAMPLE', `samplesHex[${i}] must be a non-empty hexadecimal string.`);
          return;
        }
        if (entry.length > 8192) {
          sendError(res, 400, 'MDL_SAMPLE_TOO_LARGE', `samplesHex[${i}] exceeds maximum API frame length of 8192 hex chars.`);
          return;
        }
        samplesHex.push(entry);
      }
      if (samplesHex.length < 2) {
        sendError(res, 400, 'MDL_SAMPLES_REQUIRED', 'At least 2 hex samples in samplesHex[] are required.');
        return;
      }
      const report = await platform.mdlGrammar.inferGrammar(samplesHex, {
        corpusLabel: typeof body.corpusLabel === 'string' ? body.corpusLabel : undefined,
        maxAlignmentLength:
          typeof body.maxAlignmentLength === 'number' ? body.maxAlignmentLength : undefined,
      });
      res.json(report);
    } catch (err) {
      sendError(res, 400, 'MDL_INFER_ERROR', (err as Error).message);
    }
  });

  // 3. Active Automata Learning (Angluin L* / Mealy Machines)
  router.get('/protocol/lstar/overview', (_req, res) => {
    res.json(platform.automataLearner.getOverview());
  });

  router.get('/protocol/lstar/runs', sessionGuard.requireOperatorSession, (req, res) => {
    const limit = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 10;
    res.json({ runs: platform.automataLearner.getRecentRuns(Number.isFinite(limit) ? limit : 10) });
  });

  router.post('/protocol/lstar/learn', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      let refModel: MealyMachineModel;
      if (body.customModel && typeof body.customModel === 'object') {
        const cm = body.customModel as MealyMachineModel;
        if (
          !Array.isArray(cm.states) ||
          cm.states.length === 0 ||
          cm.states.length > 32 ||
          !cm.states.every((s) => typeof s === 'string' && s.trim().length > 0) ||
          !Array.isArray(cm.alphabet) ||
          cm.alphabet.length === 0 ||
          cm.alphabet.length > 16 ||
          !Array.isArray(cm.transitions) ||
          cm.transitions.length > 512 ||
          typeof cm.initialState !== 'string' ||
          !cm.states.includes(cm.initialState)
        ) {
          sendError(
            res,
            400,
            'LSTAR_INVALID_MODEL',
            'customModel requires valid states[] (1..32), alphabet[] (1..16), initialState in states[], and transitions[] (<= 512).'
          );
          return;
        }
        refModel = {
          ...cm,
          machineId: typeof cm.machineId === 'string' && cm.machineId.trim() ? cm.machineId.trim() : 'custom.mealy',
        };
      } else {
        const preset =
          body.preset === 'modbus_session_6state' || body.preset === 'protocol_12state'
            ? body.preset
            : 'auth_handshake_5state';
        refModel = buildReferenceMealyMachine(preset);
      }

      const sul = createMealyModelSul(refModel);
      const rawBudget =
        body.budget && typeof body.budget === 'object' ? (body.budget as Record<string, unknown>) : undefined;
      const clampedBudget = rawBudget
        ? {
            maxQueries:
              typeof rawBudget.maxQueries === 'number' && Number.isFinite(rawBudget.maxQueries)
                ? Math.min(15_000, Math.max(5, Math.round(rawBudget.maxQueries)))
                : undefined,
            maxStates:
              typeof rawBudget.maxStates === 'number' && Number.isFinite(rawBudget.maxStates)
                ? Math.min(32, Math.max(1, Math.round(rawBudget.maxStates)))
                : undefined,
            maxWallClockMs:
              typeof rawBudget.maxWallClockMs === 'number' && Number.isFinite(rawBudget.maxWallClockMs)
                ? Math.min(3_000, Math.max(20, Math.round(rawBudget.maxWallClockMs)))
                : undefined,
          }
        : undefined;
      const report = await platform.automataLearner.learnMealyMachine({
        sul,
        budget: clampedBudget,
      });
      const isomorphism = checkMealyIsomorphism(refModel, report.hypothesis);
      res.json({ report, isomorphism });
    } catch (err) {
      sendError(res, 400, 'LSTAR_LEARN_ERROR', (err as Error).message);
    }
  });

  // 4. CRDT + Hybrid Logical Clock (HLC) Convergence Engine
  router.get('/hybrid/crdt-hlc/overview', (_req, res) => {
    res.json(platform.crdtHlc.getPublicOverview());
  });

  router.get('/hybrid/crdt-hlc/snapshot', sessionGuard.requireOperatorSession, (_req, res) => {
    res.json(platform.crdtHlc.exportSnapshot());
  });

  router.post('/hybrid/crdt-hlc/register', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.key !== 'string' || !body.key.trim()) {
        sendError(res, 400, 'CRDT_KEY_REQUIRED', 'key is required.');
        return;
      }
      const result = await platform.crdtHlc.setRegister(body.key.trim(), body.value, {
        preserveConflicts: typeof body.preserveConflicts === 'boolean' ? body.preserveConflicts : undefined,
        exclusiveHardware: typeof body.exclusiveHardware === 'boolean' ? body.exclusiveHardware : undefined,
      });
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'CRDT_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.post('/hybrid/crdt-hlc/orset', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.setName !== 'string' || typeof body.element !== 'string') {
        sendError(res, 400, 'CRDT_ORSET_INVALID', 'setName and element are required.');
        return;
      }
      const op = body.operation === 'remove' ? 'remove' : 'add';
      const result =
        op === 'remove'
          ? await platform.crdtHlc.removeFromOrSet(body.setName, body.element)
          : await platform.crdtHlc.addToOrSet(body.setName, body.element);
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'CRDT_ORSET_ERROR', (err as Error).message);
    }
  });

  router.post('/hybrid/crdt-hlc/counter', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.counterKey !== 'string' || typeof body.delta !== 'number') {
        sendError(res, 400, 'CRDT_COUNTER_INVALID', 'counterKey and numeric delta are required.');
        return;
      }
      const result = await platform.crdtHlc.incrementCounter(body.counterKey, body.delta);
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'CRDT_COUNTER_ERROR', (err as Error).message);
    }
  });

  router.post('/hybrid/crdt-hlc/merge', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const snapshot = (body.snapshot ?? body) as any;
      if (!snapshot || typeof snapshot !== 'object' || !snapshot.latestHlc) {
        sendError(res, 400, 'CRDT_SNAPSHOT_INVALID', 'Valid CRDT+HLC snapshot with latestHlc is required.');
        return;
      }
      const result = await platform.crdtHlc.mergeRemoteSnapshot(snapshot);
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'CRDT_MERGE_ERROR', (err as Error).message);
    }
  });

  router.post('/hybrid/crdt-hlc/simulate-partition', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const result = await platform.crdtHlc.simulatePartitionConvergence({
        nodeCount: typeof body.nodeCount === 'number' ? body.nodeCount : undefined,
        maxClockSkewMs: typeof body.maxClockSkewMs === 'number' ? body.maxClockSkewMs : undefined,
      });
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'CRDT_SIM_ERROR', (err as Error).message);
    }
  });

  // 5. CSP / Weighted MaxSAT Multi-Device Schedule Optimizer
  router.get('/coordination/csp-scheduler/overview', (_req, res) => {
    res.json(platform.cspScheduler.getOverview());
  });

  router.get('/coordination/csp-scheduler/runs', sessionGuard.requireOperatorSession, (req, res) => {
    const limit = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 10;
    res.json({ runs: platform.cspScheduler.getRecentRuns(Number.isFinite(limit) ? limit : 10) });
  });

  router.post('/coordination/csp-scheduler/solve', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (!Array.isArray(body.tasks)) {
        sendError(res, 400, 'CSP_TASKS_REQUIRED', 'tasks[] array is required.');
        return;
      }
      if (body.tasks.length > 64) {
        sendError(res, 400, 'CSP_TASKS_LIMIT', 'tasks[] exceeds maximum API limit of 64 tasks.');
        return;
      }
      if (Array.isArray(body.softClauses) && body.softClauses.length > 128) {
        sendError(res, 400, 'CSP_CLAUSES_LIMIT', 'softClauses[] exceeds maximum API limit of 128 clauses.');
        return;
      }
      const rawOpts = body.options && typeof body.options === 'object' ? (body.options as Record<string, unknown>) : undefined;
      const result = await platform.cspScheduler.solveSchedule(
        {
          tasks: body.tasks as any[],
          softClauses: Array.isArray(body.softClauses) ? (body.softClauses as any[]) : undefined,
        },
        rawOpts
          ? {
              ...(rawOpts as any),
              maxWallClockMs:
                typeof rawOpts.maxWallClockMs === 'number' && Number.isFinite(rawOpts.maxWallClockMs)
                  ? Math.min(500, Math.max(2, rawOpts.maxWallClockMs))
                  : undefined,
              maxSearchNodes:
                typeof rawOpts.maxSearchNodes === 'number' && Number.isFinite(rawOpts.maxSearchNodes)
                  ? Math.min(40_000, Math.max(1, rawOpts.maxSearchNodes))
                  : undefined,
            }
          : undefined
      );
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'CSP_SOLVE_ERROR', (err as Error).message);
    }
  });

  // =========================================================================
  // BRAIN COMMUNICATION INTERFACE (BCI) & GRADUATED AUTONOMY (LEVELS 0-5)
  // =========================================================================

  // Public non-sensitive HUD summary (omits raw transcripts and secrets)
  router.get('/brain/bci/overview', (_req, res) => {
    res.json(platform.bci.getPublicOverview());
  });

  router.get('/brain/bci/threads', sessionGuard.requireOperatorSession, (req, res) => {
    const limit = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 20;
    res.json({ threads: platform.bci.listThreads(Number.isFinite(limit) ? limit : 20) });
  });

  router.get('/brain/bci/threads/:threadId', sessionGuard.requireOperatorSession, (req, res) => {
    const found = platform.bci.getThread(req.params.threadId);
    if (!found) {
      sendError(res, 404, 'BCI_THREAD_NOT_FOUND', `Thread "${req.params.threadId}" not found.`);
      return;
    }
    res.json(found);
  });

  router.post('/brain/bci/message', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.text !== 'string' || !body.text.trim()) {
        sendError(res, 400, 'BCI_TEXT_REQUIRED', 'text is required.');
        return;
      }
      const session = (req as any).operatorSession;
      const response = await platform.bci.sendMessage({
        text: body.text,
        operatorId: session?.operatorId ?? 'operator',
        threadId: typeof body.threadId === 'string' ? body.threadId : undefined,
        inputMode: body.inputMode === 'voice' ? 'voice' : 'text',
        targetSystemId: typeof body.targetSystemId === 'string' ? body.targetSystemId : undefined,
      });
      res.json(response);
    } catch (err) {
      sendError(res, 400, 'BCI_MESSAGE_ERROR', (err as Error).message);
    }
  });

  router.post('/brain/bci/interrupt', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const session = (req as any).operatorSession;
      const result = await platform.bci.interrupt({
        operatorId: session?.operatorId ?? 'operator',
        threadId: typeof body.threadId === 'string' ? body.threadId : undefined,
        taskId: typeof body.taskId === 'string' ? body.taskId : undefined,
        action:
          body.action === 'stop_speaking' ||
          body.action === 'pause_task' ||
          body.action === 'cancel_task' ||
          body.action === 'redirect'
            ? body.action
            : 'pause_task',
        newInstruction: typeof body.newInstruction === 'string' ? body.newInstruction : undefined,
      });
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'BCI_INTERRUPT_ERROR', (err as Error).message);
    }
  });

  router.get('/brain/bci/tasks', sessionGuard.requireOperatorSession, (req, res) => {
    const limit = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 30;
    res.json({ tasks: platform.autonomousTasks.listTasks(Number.isFinite(limit) ? limit : 30) });
  });

  router.get('/brain/bci/tasks/:taskId', sessionGuard.requireOperatorSession, (req, res) => {
    const task = platform.autonomousTasks.getTask(req.params.taskId);
    if (!task) {
      sendError(res, 404, 'BCI_TASK_NOT_FOUND', `Autonomous task "${req.params.taskId}" not found.`);
      return;
    }
    res.json(task);
  });

  router.post('/brain/bci/tasks/:taskId/control', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const action = body.action;
      if (action !== 'pause' && action !== 'resume' && action !== 'cancel') {
        sendError(res, 400, 'BCI_TASK_ACTION_INVALID', 'action must be pause, resume, or cancel.');
        return;
      }
      const session = (req as any).operatorSession;
      const task = await platform.autonomousTasks.controlTask(
        req.params.taskId,
        action,
        session?.operatorId ?? 'operator',
        typeof body.reason === 'string' ? body.reason : undefined
      );
      res.json(task);
    } catch (err) {
      sendError(res, 400, 'BCI_TASK_CONTROL_ERROR', (err as Error).message);
    }
  });

  router.get('/brain/bci/escalations', sessionGuard.requireOperatorSession, (req, res) => {
    const onlyPending = req.query.pending === 'true';
    res.json({ escalations: platform.autonomousTasks.listEscalations(onlyPending) });
  });

  router.post('/brain/bci/escalations/:escalationId/resolve', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const decision = body.decision;
      if (decision !== 'approve_once' && decision !== 'approve_envelope' && decision !== 'reject') {
        sendError(res, 400, 'BCI_ESCALATION_DECISION_INVALID', 'decision must be approve_once, approve_envelope, or reject.');
        return;
      }
      const session = (req as any).operatorSession;
      const result = await platform.autonomousTasks.resolveEscalation(
        req.params.escalationId,
        decision,
        session?.operatorId ?? 'operator',
        typeof body.note === 'string' ? body.note : undefined
      );
      res.json(result);
    } catch (err) {
      sendError(res, 400, 'BCI_ESCALATION_RESOLVE_ERROR', (err as Error).message);
    }
  });

  router.get('/brain/autonomy/envelopes', sessionGuard.requireOperatorSession, (_req, res) => {
    res.json({
      globalAutonomyLevel: platform.supervisor.getGlobalAutonomyLevel(),
      envelopes: platform.supervisor.listAutonomyEnvelopes(),
      proactiveNotifications: platform.supervisor.listProactiveNotifications(false),
    });
  });

  router.put('/brain/autonomy/level', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const session = (req as any).operatorSession;
      const out = await platform.supervisor.setGlobalAutonomyLevel(
        Number(body.level),
        session?.operatorId ?? 'operator'
      );
      res.json(out);
    } catch (err) {
      sendError(res, 400, 'AUTONOMY_LEVEL_ERROR', (err as Error).message);
    }
  });

  router.put('/brain/autonomy/envelopes/:envelopeId', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const session = (req as any).operatorSession;
      const env = await platform.supervisor.upsertAutonomyEnvelope(
        req.params.envelopeId,
        {
          label: typeof body.label === 'string' ? body.label : req.params.envelopeId,
          maxAutonomyLevel: Number(body.maxAutonomyLevel),
          allowedDomains: Array.isArray(body.allowedDomains) ? (body.allowedDomains as any[]) : [],
          allowedActionKinds: Array.isArray(body.allowedActionKinds) ? (body.allowedActionKinds as string[]) : [],
          allowedTargetSystemIds: Array.isArray(body.allowedTargetSystemIds)
            ? (body.allowedTargetSystemIds as string[])
            : undefined,
          allowedScopes: Array.isArray(body.allowedScopes) ? (body.allowedScopes as string[]) : [],
          expiresAt: typeof body.expiresAt === 'string' ? body.expiresAt : null,
          limits: body.limits && typeof body.limits === 'object' ? (body.limits as any) : undefined,
        },
        session?.operatorId ?? 'operator'
      );
      res.json(env);
    } catch (err) {
      sendError(res, 400, 'AUTONOMY_ENVELOPE_ERROR', (err as Error).message);
    }
  });

  router.post('/brain/autonomy/envelopes/:envelopeId/revoke', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const session = (req as any).operatorSession;
      const env = await platform.supervisor.revokeAutonomyEnvelope(
        req.params.envelopeId,
        session?.operatorId ?? 'operator',
        typeof body.reason === 'string' ? body.reason : 'Revoked by operator'
      );
      res.json(env);
    } catch (err) {
      sendError(res, 400, 'AUTONOMY_REVOKE_ERROR', (err as Error).message);
    }
  });

  // ============================================================================
  // GLOBAL CONNECTIVITY ATLAS (/api/v1/atlas/*)
  // ============================================================================

  router.get('/atlas/overview', sessionGuard.requireOperatorSession, (_req, res) => {
    res.json(platform.atlas.getOverview());
  });

  router.get('/atlas/prefix', sessionGuard.requireOperatorSession, (req, res) => {
    const query = typeof req.query.ip === 'string' ? req.query.ip.trim() : '';
    if (!query || query.length > 64) {
      sendError(res, 400, 'INVALID_PREFIX_QUERY', 'Query parameter "ip" (IPv4/IPv6 or CIDR) is required.');
      return;
    }
    res.json(platform.atlas.lookupPrefix(query));
  });

  router.get('/atlas/asn/:asn', sessionGuard.requireOperatorSession, (req, res) => {
    const asn = Number.parseInt(req.params.asn, 10);
    if (!Number.isFinite(asn) || asn <= 0) {
      sendError(res, 400, 'INVALID_ASN', 'Valid positive integer ASN is required.');
      return;
    }
    res.json(platform.atlas.lookupAsn(asn));
  });

  router.get('/atlas/relays', sessionGuard.requireOperatorSession, (req, res) => {
    const includeRevoked = req.query.includeRevoked !== 'false';
    res.json({ relays: platform.atlas.relayRegistry.listRelays(includeRevoked) });
  });

  router.post('/atlas/ingest', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const sourceKind = typeof body.sourceKind === 'string' ? body.sourceKind.trim() : '';
      const sourceRef = typeof body.sourceRef === 'string' ? body.sourceRef.trim() : undefined;

      if (sourceKind === 'bgp_ris' && Array.isArray(body.entries)) {
        res.status(201).json(await platform.atlas.ingestRipeRisBgp(body.entries.slice(0, 500), sourceRef));
        return;
      }
      if (sourceKind === 'caida_as_rel' && (typeof body.text === 'string' || Array.isArray(body.entries))) {
        const input = typeof body.text === 'string' ? body.text.slice(0, 256 * 1024) : (body.entries as any[]).slice(0, 500);
        res.status(201).json(await platform.atlas.ingestCaidaAsRelationships(input, sourceRef));
        return;
      }
      if (sourceKind === 'peeringdb' && body.snapshot && typeof body.snapshot === 'object') {
        res.status(201).json(await platform.atlas.ingestPeeringDb(body.snapshot as any, sourceRef));
        return;
      }
      if (sourceKind === 'rir_allocation' && Array.isArray(body.allocations)) {
        res.status(201).json(await platform.atlas.ingestRirAllocations(body.allocations.slice(0, 500), sourceRef));
        return;
      }
      if (sourceKind === 'submarine_cable_map' && Array.isArray(body.cables)) {
        res.status(201).json(await platform.atlas.ingestSubmarineCables(body.cables.slice(0, 200), sourceRef));
        return;
      }
      if (sourceKind === 'ripe_atlas' && Array.isArray(body.measurements)) {
        res.status(201).json(await platform.atlas.ingestRipeAtlasMeasurements(body.measurements.slice(0, 500), sourceRef));
        return;
      }
      if (sourceKind === 'local_medium' && typeof body.fromNodeId === 'string' && typeof body.toNodeId === 'string') {
        const seg = await platform.atlas.registerMediumSegment({
          fromNodeId: body.fromNodeId,
          fromLabel: typeof body.fromLabel === 'string' ? body.fromLabel : undefined,
          toNodeId: body.toNodeId,
          toLabel: typeof body.toLabel === 'string' ? body.toLabel : undefined,
          medium: (typeof body.medium === 'string' ? body.medium : 'wired_ethernet') as any,
          epistemicTier: body.epistemicTier === 'verified_capability' ? 'verified_capability' : 'observed_connectivity',
          latencyMs: typeof body.latencyMs === 'number' ? body.latencyMs : undefined,
          bandwidthMbps: typeof body.bandwidthMbps === 'number' ? body.bandwidthMbps : undefined,
          intermittentDtn: Boolean(body.intermittentDtn),
          sourceRef,
        });
        res.status(201).json(seg);
        return;
      }

      sendError(
        res,
        400,
        'INVALID_ATLAS_INGESTION_PAYLOAD',
        'Supported sourceKind values: bgp_ris, caida_as_rel, peeringdb, rir_allocation, submarine_cable_map, ripe_atlas, local_medium.'
      );
    } catch (err) {
      sendError(res, 400, 'ATLAS_INGESTION_ERROR', (err as Error).message);
    }
  });

  router.post('/atlas/corridors/plan', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.sourceNodeId !== 'string' || typeof body.targetNodeId !== 'string') {
        sendError(res, 400, 'INVALID_CORRIDOR_REQUEST', 'sourceNodeId and targetNodeId are required.');
        return;
      }
      const plan = await platform.atlas.planCorridors({
        sourceNodeId: body.sourceNodeId,
        targetNodeId: body.targetNodeId,
        actorId: getOperatorId(req),
        maxHops: typeof body.maxHops === 'number' ? body.maxHops : undefined,
        allowedMedia: Array.isArray(body.allowedMedia) ? (body.allowedMedia as any[]) : undefined,
        excludedNodeIds: Array.isArray(body.excludedNodeIds) ? (body.excludedNodeIds as string[]) : undefined,
        allowDtnStoreAndForward: typeof body.allowDtnStoreAndForward === 'boolean' ? body.allowDtnStoreAndForward : undefined,
      });
      res.json(plan);
    } catch (err) {
      sendError(res, 400, 'ATLAS_CORRIDOR_PLAN_ERROR', (err as Error).message);
    }
  });

  router.post('/atlas/relays/register', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const result = await platform.atlas.registerParticipatingRelay({
        nodeId: typeof body.nodeId === 'string' ? body.nodeId : '',
        systemId: typeof body.systemId === 'string' ? body.systemId : '',
        displayName: typeof body.displayName === 'string' ? body.displayName : '',
        actorId: getOperatorId(req),
        allowedMedia: Array.isArray(body.allowedMedia) ? (body.allowedMedia as any[]) : [],
        supportedProtocols: Array.isArray(body.supportedProtocols) ? (body.supportedProtocols as string[]) : undefined,
        maxConcurrentRelays: typeof body.maxConcurrentRelays === 'number' ? body.maxConcurrentRelays : undefined,
        maxBandwidthMbps: typeof body.maxBandwidthMbps === 'number' ? body.maxBandwidthMbps : undefined,
        supportsStoreAndForward: Boolean(body.supportsStoreAndForward),
        asn: typeof body.asn === 'number' ? body.asn : undefined,
      });
      res.status(result.registered ? 201 : 403).json(result);
    } catch (err) {
      sendError(res, 400, 'ATLAS_RELAY_REGISTER_ERROR', (err as Error).message);
    }
  });

  router.post('/atlas/relays/:nodeId/revoke', sessionGuard.requireOperatorSession, async (req, res) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const revoked = await platform.atlas.handleRevocation(
        req.params.nodeId,
        getOperatorId(req),
        typeof body.reason === 'string' ? body.reason : 'Revoked via Atlas API'
      );
      res.json({ revokedCount: revoked.length, revoked });
    } catch (err) {
      sendError(res, 400, 'ATLAS_RELAY_REVOKE_ERROR', (err as Error).message);
    }
  });

  router.post('/atlas/sync/platform', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      const syncResult = await platform.atlas.syncVerifiedPlatformCapabilities();
      res.json(syncResult);
    } catch (err) {
      sendError(res, 400, 'ATLAS_SYNC_ERROR', (err as Error).message);
    }
  });

  router.post('/atlas/prune', sessionGuard.requireOperatorSession, async (_req, res) => {
    try {
      const pruneResult = await platform.atlas.pruneExpiredRecords();
      res.json(pruneResult);
    } catch (err) {
      sendError(res, 400, 'ATLAS_PRUNE_ERROR', (err as Error).message);
    }
  });

  return { router, sessionGuard };
}


