import crypto from 'node:crypto';
import { ORCHESTRATOR_SYSTEM_ID } from '../orchestration/types.js';
import { StorageAdapter } from '../storage/storage.js';
import { IntegrationOrigin } from '../usic/types.js';
import {
  AuditRecord,
  AuthorizationCheckRequest,
  AuthorizationDecision,
  PermissionGrant,
  PermissionRequest,
  SystemIdentity,
  SystemSession,
  TrustClassification,
} from './types.js';

const IDENTITIES_NS = 'security_identities';
const GRANTS_NS = 'security_grants';
const REQUESTS_NS = 'security_requests';
const AUDIT_NS = 'security_audit';

/**
 * DOMAIN 5: Deterministic Security Engine.
 * Enforces least-privilege access control, cryptographic credential hashing,
 * session validation, approval/rejection/revocation workflows, and audit logging.
 * AI suggestions can NEVER bypass this engine.
 */
export class SecurityEngine {
  private identities = new Map<string, SystemIdentity>();
  private sessions = new Map<string, SystemSession>();
  private grants = new Map<string, PermissionGrant>();
  private requests = new Map<string, PermissionRequest>();
  private auditLog: AuditRecord[] = [];
  private readonly hmacSecret: Buffer;
  private onGrantRevoked?: (grant: PermissionGrant, reason: string) => void | Promise<void>;

  constructor(private readonly storage: StorageAdapter, signingSecret?: string) {
    // Use provided secret, environment secret, or ephemeral cryptographically random key
    const raw = signingSecret ?? process.env.SOSC_SIGNING_SECRET;
    this.hmacSecret = raw ? crypto.createHash('sha256').update(raw).digest() : crypto.randomBytes(32);
  }

  setGrantRevocationListener(
    listener: (grant: PermissionGrant, reason: string) => void | Promise<void>
  ): void {
    this.onGrantRevoked = listener;
  }

  async hydrate(): Promise<void> {
    this.identities.clear();
    for (const id of await this.storage.list<SystemIdentity>(IDENTITIES_NS)) {
      this.identities.set(id.systemId, id);
    }
    this.grants.clear();
    for (const g of await this.storage.list<PermissionGrant>(GRANTS_NS)) {
      this.grants.set(g.grantId, g);
    }
    this.requests.clear();
    for (const r of await this.storage.list<PermissionRequest>(REQUESTS_NS)) {
      this.requests.set(r.requestId, r);
    }
    this.auditLog = (await this.storage.list<AuditRecord>(AUDIT_NS)).sort((a, b) =>
      a.timestamp.localeCompare(b.timestamp)
    );
  }

  private hashSecret(secret: string): string {
    return crypto.createHmac('sha256', this.hmacSecret).update(secret).digest('hex');
  }

  private timingSafeEqualHex(a: string, b: string): boolean {
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(Buffer.from(a, 'utf-8'), Buffer.from(b, 'utf-8'));
  }

  /**
   * Provisions a unique cryptographic identity for a participating system.
   * Starts in `provisional` trust with ZERO resource permissions (least privilege).
   */
  async registerIdentity(
    systemId: string,
    displayName: string,
    origin: IntegrationOrigin,
    initialTrust: TrustClassification = 'provisional'
  ): Promise<{ identity: SystemIdentity; issuedSecret: string }> {
    const now = new Date().toISOString();
    const existing = this.identities.get(systemId);
    const issuedSecret = `sosc_cred_${crypto.randomBytes(24).toString('hex')}`;
    const credentialHash = this.hashSecret(issuedSecret);

    const identity: SystemIdentity = existing
      ? {
          ...existing,
          displayName,
          credentialHash,
          updatedAt: now,
        }
      : {
          identityId: `id_${crypto.randomBytes(8).toString('hex')}`,
          systemId,
          displayName,
          origin,
          fingerprint: crypto
            .createHash('sha256')
            .update(`${systemId}:${now}:${crypto.randomBytes(8).toString('hex')}`)
            .digest('hex')
            .slice(0, 24),
          credentialHash,
          trustLevel: initialTrust,
          active: true,
          createdAt: now,
          updatedAt: now,
        };

    this.identities.set(systemId, identity);
    await this.storage.set(IDENTITIES_NS, systemId, identity);

    await this.recordAudit({
      category: 'identity',
      actorId: 'sosc.security',
      targetSystemId: systemId,
      action: existing ? 'rotate_identity_credential' : 'register_identity',
      outcome: 'recorded',
      details: { identityId: identity.identityId, trustLevel: identity.trustLevel, origin },
    });

    return { identity, issuedSecret };
  }

  async setTrustClassification(
    systemId: string,
    trustLevel: TrustClassification,
    actorId: string,
    reason: string
  ): Promise<SystemIdentity> {
    const identity = this.identities.get(systemId);
    if (!identity) {
      throw new Error(`Identity for system "${systemId}" not found.`);
    }
    const previous = identity.trustLevel;
    identity.trustLevel = trustLevel;
    identity.active = trustLevel !== 'revoked';
    identity.updatedAt = new Date().toISOString();
    await this.storage.set(IDENTITIES_NS, systemId, identity);

    // If revoked, invalidate active sessions immediately
    if (trustLevel === 'revoked') {
      for (const session of this.sessions.values()) {
        if (session.systemId === systemId) {
          session.revoked = true;
        }
      }
    }

    await this.recordAudit({
      category: 'identity',
      actorId,
      targetSystemId: systemId,
      action: 'update_trust_classification',
      outcome: 'recorded',
      details: { previous, next: trustLevel, reason },
    });

    return identity;
  }

  /**
   * Authenticates a registered system credential and issues a bounded session token.
   */
  async authenticateSystem(
    systemId: string,
    secret: string,
    ttlSeconds = 3600
  ): Promise<{ authenticated: boolean; session?: SystemSession; token?: string; reason?: string }> {
    const identity = this.identities.get(systemId);
    if (!identity) {
      await this.recordAudit({
        category: 'authentication',
        actorId: systemId,
        action: 'authenticate_system',
        outcome: 'denied',
        details: { reason: 'Unknown system identity' },
      });
      return { authenticated: false, reason: 'Unknown system identity.' };
    }

    if (!identity.active || identity.trustLevel === 'revoked' || identity.trustLevel === 'untrusted') {
      await this.recordAudit({
        category: 'authentication',
        actorId: systemId,
        action: 'authenticate_system',
        outcome: 'denied',
        details: { reason: `Identity trust level "${identity.trustLevel}" cannot authenticate.` },
      });
      return { authenticated: false, reason: `System trust level "${identity.trustLevel}" is blocked.` };
    }

    const candidateHash = this.hashSecret(secret);
    if (!this.timingSafeEqualHex(candidateHash, identity.credentialHash)) {
      await this.recordAudit({
        category: 'authentication',
        actorId: systemId,
        action: 'authenticate_system',
        outcome: 'denied',
        details: { reason: 'Credential verification failed' },
      });
      return { authenticated: false, reason: 'Invalid system credentials.' };
    }

    const token = `sosc_sess_${crypto.randomBytes(24).toString('hex')}`;
    const now = Date.now();
    const session: SystemSession = {
      sessionId: `sess_${crypto.randomBytes(6).toString('hex')}`,
      systemId,
      tokenHash: this.hashSecret(token),
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttlSeconds * 1000).toISOString(),
      revoked: false,
    };
    this.sessions.set(session.sessionId, session);

    await this.recordAudit({
      category: 'authentication',
      actorId: systemId,
      action: 'authenticate_system',
      outcome: 'allowed',
      details: { sessionId: session.sessionId, expiresAt: session.expiresAt },
    });

    return { authenticated: true, session, token };
  }

  validateSessionToken(systemId: string, token: string): SystemSession | null {
    const targetHash = this.hashSecret(token);
    const now = Date.now();
    for (const session of this.sessions.values()) {
      if (
        session.systemId === systemId &&
        !session.revoked &&
        Date.parse(session.expiresAt) > now &&
        this.timingSafeEqualHex(session.tokenHash, targetHash)
      ) {
        return session;
      }
    }
    return null;
  }

  async requestPermission(params: {
    subjectSystemId: string;
    targetSystemId: string;
    capabilityId: string;
    operationId?: string;
    requestedScopes: string[];
    justification: string;
    requestedBy: string;
  }): Promise<PermissionRequest> {
    const req: PermissionRequest = {
      requestId: `preq_${crypto.randomBytes(6).toString('hex')}`,
      subjectSystemId: params.subjectSystemId,
      targetSystemId: params.targetSystemId,
      capabilityId: params.capabilityId,
      operationId: params.operationId,
      requestedScopes: Array.from(new Set(params.requestedScopes)),
      justification: params.justification,
      requestedBy: params.requestedBy,
      status: 'pending',
      createdAt: new Date().toISOString(),
    };
    this.requests.set(req.requestId, req);
    await this.storage.set(REQUESTS_NS, req.requestId, req);

    await this.recordAudit({
      category: 'permission_request',
      actorId: params.requestedBy,
      targetSystemId: params.targetSystemId,
      action: 'create_permission_request',
      outcome: 'recorded',
      details: {
        requestId: req.requestId,
        subjectSystemId: req.subjectSystemId,
        capabilityId: req.capabilityId,
        scopes: req.requestedScopes,
      },
    });

    return req;
  }

  async approvePermissionRequest(
    requestId: string,
    decidedBy: string,
    decisionReason = 'Approved by operator',
    ttlSeconds?: number
  ): Promise<{ request: PermissionRequest; grant: PermissionGrant }> {
    const req = this.requests.get(requestId);
    if (!req) throw new Error(`Permission request "${requestId}" not found.`);
    if (req.status !== 'pending') {
      throw new Error(`Permission request "${requestId}" is already "${req.status}".`);
    }

    const now = new Date();
    const grant: PermissionGrant = {
      grantId: `grant_${crypto.randomBytes(6).toString('hex')}`,
      subjectSystemId: req.subjectSystemId,
      targetSystemId: req.targetSystemId,
      capabilityId: req.capabilityId,
      scopes: [...req.requestedScopes],
      status: 'active',
      grantedBy: decidedBy,
      reason: decisionReason,
      grantedAt: now.toISOString(),
      expiresAt: ttlSeconds ? new Date(now.getTime() + ttlSeconds * 1000).toISOString() : undefined,
    };

    req.status = 'approved';
    req.decidedAt = now.toISOString();
    req.decidedBy = decidedBy;
    req.decisionReason = decisionReason;
    req.grantId = grant.grantId;

    this.grants.set(grant.grantId, grant);
    await this.storage.set(GRANTS_NS, grant.grantId, grant);
    await this.storage.set(REQUESTS_NS, req.requestId, req);

    await this.recordAudit({
      category: 'permission_decision',
      actorId: decidedBy,
      targetSystemId: req.targetSystemId,
      action: 'approve_permission_request',
      outcome: 'allowed',
      details: {
        requestId: req.requestId,
        grantId: grant.grantId,
        subjectSystemId: req.subjectSystemId,
        capabilityId: req.capabilityId,
        scopes: grant.scopes,
        reason: decisionReason,
      },
    });

    return { request: req, grant };
  }

  async rejectPermissionRequest(
    requestId: string,
    decidedBy: string,
    decisionReason = 'Rejected by operator'
  ): Promise<PermissionRequest> {
    const req = this.requests.get(requestId);
    if (!req) throw new Error(`Permission request "${requestId}" not found.`);
    if (req.status !== 'pending') {
      throw new Error(`Permission request "${requestId}" is already "${req.status}".`);
    }

    req.status = 'rejected';
    req.decidedAt = new Date().toISOString();
    req.decidedBy = decidedBy;
    req.decisionReason = decisionReason;
    await this.storage.set(REQUESTS_NS, req.requestId, req);

    await this.recordAudit({
      category: 'permission_decision',
      actorId: decidedBy,
      targetSystemId: req.targetSystemId,
      action: 'reject_permission_request',
      outcome: 'denied',
      details: {
        requestId: req.requestId,
        subjectSystemId: req.subjectSystemId,
        capabilityId: req.capabilityId,
        scopes: req.requestedScopes,
        reason: decisionReason,
      },
    });

    return req;
  }

  async revokeGrant(grantId: string, revokedBy: string, reason = 'Revoked by operator'): Promise<PermissionGrant> {
    const grant = this.grants.get(grantId);
    if (!grant) throw new Error(`Permission grant "${grantId}" not found.`);

    grant.status = 'revoked';
    grant.revokedAt = new Date().toISOString();
    grant.revokedBy = revokedBy;
    await this.storage.set(GRANTS_NS, grant.grantId, grant);

    for (const req of this.requests.values()) {
      if (req.grantId === grantId) {
        req.status = 'revoked';
        await this.storage.set(REQUESTS_NS, req.requestId, req);
      }
    }

    await this.recordAudit({
      category: 'permission_revocation',
      actorId: revokedBy,
      targetSystemId: grant.targetSystemId,
      action: 'revoke_permission_grant',
      outcome: 'recorded',
      details: {
        grantId,
        subjectSystemId: grant.subjectSystemId,
        capabilityId: grant.capabilityId,
        scopes: grant.scopes,
        reason,
      },
    });

    if (this.onGrantRevoked) {
      await this.onGrantRevoked(grant, reason);
    }

    return grant;
  }

  /**
   * Resolves the SecurityEngine subjectSystemId for an execution request without
   * ever falling back to bypass:
   * - Registered identities (including ungranted/revoked subjects) are always checked under their own ID.
   * - Local interactive operator labels (`operator.*` / `op.*`) or omitted actorId map to
   *   `ORCHESTRATOR_SYSTEM_ID` (`sosc.orchestrator.core`), which MUST hold an active, revocable SecurityEngine grant.
   * - Any other unrecognized actorId is returned as-is so `authorize()` denies fail-closed.
   */
  resolveExecutionSubject(actorId?: string): string {
    const trimmed = actorId?.trim();
    if (!trimmed) return ORCHESTRATOR_SYSTEM_ID;
    if (this.identities.has(trimmed)) return trimmed;
    if (/^(operator|op)\.[a-zA-Z0-9._-]+$/i.test(trimmed)) {
      return ORCHESTRATOR_SYSTEM_ID;
    }
    return trimmed;
  }

  /**
   * Deterministic capability-level authorization check.
   * Enforces:
   * 1. Valid active identity with non-revoked/non-untrusted classification.
   * 2. Valid session token when supplied or required.
   * 3. Active, non-expired permission grants covering ALL required scopes.
   * 4. Records every decision in the immutable audit log.
   */
  async authorize(req: AuthorizationCheckRequest): Promise<AuthorizationDecision> {
    const checkedAt = new Date().toISOString();
    const subject = this.identities.get(req.subjectSystemId);

    if (!subject) {
      const audit = await this.recordAudit({
        category: 'authorization_check',
        actorId: req.subjectSystemId,
        targetSystemId: req.targetSystemId,
        action: `authorize:${req.operationId}`,
        outcome: 'denied',
        correlationId: req.correlationId,
        details: { reason: 'Subject system identity is not registered', requiredScopes: req.requiredScopes },
      });
      return {
        allowed: false,
        reason: `Subject system "${req.subjectSystemId}" has no registered security identity.`,
        missingScopes: [...req.requiredScopes],
        checkedAt,
        auditRecordId: audit.auditId,
      };
    }

    if (!subject.active || subject.trustLevel === 'revoked' || subject.trustLevel === 'untrusted') {
      const audit = await this.recordAudit({
        category: 'authorization_check',
        actorId: req.subjectSystemId,
        targetSystemId: req.targetSystemId,
        action: `authorize:${req.operationId}`,
        outcome: 'denied',
        correlationId: req.correlationId,
        details: { reason: `Trust level "${subject.trustLevel}" denies execution` },
      });
      return {
        allowed: false,
        reason: `Subject identity "${req.subjectSystemId}" is classified as "${subject.trustLevel}".`,
        missingScopes: [...req.requiredScopes],
        checkedAt,
        auditRecordId: audit.auditId,
      };
    }

    if (req.sessionToken) {
      const validSession = this.validateSessionToken(req.subjectSystemId, req.sessionToken);
      if (!validSession) {
        const audit = await this.recordAudit({
          category: 'authorization_check',
          actorId: req.subjectSystemId,
          targetSystemId: req.targetSystemId,
          action: `authorize:${req.operationId}`,
          outcome: 'denied',
          correlationId: req.correlationId,
          details: { reason: 'Invalid or expired session token' },
        });
        return {
          allowed: false,
          reason: 'Session token is invalid, expired, or revoked.',
          missingScopes: [...req.requiredScopes],
          checkedAt,
          auditRecordId: audit.auditId,
        };
      }
    }

    // Collect active non-expired grants matching (subject, target, capability)
    const now = Date.now();
    const matchingGrants = Array.from(this.grants.values()).filter((g) => {
      if (g.status !== 'active') return false;
      if (g.expiresAt && Date.parse(g.expiresAt) <= now) {
        g.status = 'expired';
        return false;
      }
      const subjectMatch = g.subjectSystemId === req.subjectSystemId || g.subjectSystemId === '*';
      const targetMatch = g.targetSystemId === req.targetSystemId;
      const capMatch = g.capabilityId === req.capabilityId || g.capabilityId === '*';
      return subjectMatch && targetMatch && capMatch;
    });

    const grantedScopes = new Set<string>();
    for (const g of matchingGrants) {
      for (const s of g.scopes) grantedScopes.add(s);
    }

    const missingScopes = req.requiredScopes.filter((scope) => !grantedScopes.has(scope));

    if (missingScopes.length > 0) {
      const audit = await this.recordAudit({
        category: 'authorization_check',
        actorId: req.subjectSystemId,
        targetSystemId: req.targetSystemId,
        action: `authorize:${req.operationId}`,
        outcome: 'denied',
        correlationId: req.correlationId,
        details: {
          capabilityId: req.capabilityId,
          requiredScopes: req.requiredScopes,
          missingScopes,
        },
      });
      return {
        allowed: false,
        reason: `Missing required permission scopes on "${req.targetSystemId}": ${missingScopes.join(', ')}`,
        missingScopes,
        checkedAt,
        auditRecordId: audit.auditId,
      };
    }

    const matchedGrantId = matchingGrants[0]?.grantId;
    const audit = await this.recordAudit({
      category: 'authorization_check',
      actorId: req.subjectSystemId,
      targetSystemId: req.targetSystemId,
      action: `authorize:${req.operationId}`,
      outcome: 'allowed',
      correlationId: req.correlationId,
      details: {
        capabilityId: req.capabilityId,
        requiredScopes: req.requiredScopes,
        matchedGrantId,
      },
    });

    return {
      allowed: true,
      reason: 'All required capability scopes are authorised.',
      missingScopes: [],
      matchedGrantId,
      checkedAt,
      auditRecordId: audit.auditId,
    };
  }

  async recordAudit(entry: Omit<AuditRecord, 'auditId' | 'timestamp'>): Promise<AuditRecord> {
    const record: AuditRecord = {
      ...entry,
      auditId: `aud_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: new Date().toISOString(),
    };
    this.auditLog.push(record);
    if (this.auditLog.length > 1000) {
      this.auditLog = this.auditLog.slice(-1000);
    }
    await this.storage.set(AUDIT_NS, record.auditId, record);
    return record;
  }

  listIdentities(): Array<Omit<SystemIdentity, 'credentialHash'>> {
    return Array.from(this.identities.values()).map(({ credentialHash: _h, ...safe }) => safe);
  }

  getIdentity(systemId: string): Omit<SystemIdentity, 'credentialHash'> | undefined {
    const id = this.identities.get(systemId);
    if (!id) return undefined;
    const { credentialHash: _h, ...safe } = id;
    return safe;
  }

  listGrants(): PermissionGrant[] {
    return Array.from(this.grants.values()).sort((a, b) => b.grantedAt.localeCompare(a.grantedAt));
  }

  listPermissionRequests(): PermissionRequest[] {
    return Array.from(this.requests.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  listAuditRecords(limit = 200): AuditRecord[] {
    return this.auditLog.slice(-limit).reverse();
  }

  getSecuritySummary() {
    const grants = this.listGrants();
    const requests = this.listPermissionRequests();
    const audits = this.auditLog;
    return {
      registeredIdentities: this.identities.size,
      activeGrants: grants.filter((g) => g.status === 'active').length,
      pendingRequests: requests.filter((r) => r.status === 'pending').length,
      revokedGrants: grants.filter((g) => g.status === 'revoked').length,
      totalAuditRecords: audits.length,
      deniedChecks: audits.filter((a) => a.category === 'authorization_check' && a.outcome === 'denied').length,
    };
  }
}
