import { IntegrationOrigin } from '../usic/types.js';

/**
 * DOMAIN 5: Identity, Security and Trust
 * Deterministic, least-privilege security enforcement.
 * System registration NEVER automatically grants resource access.
 */

export type TrustClassification = 'untrusted' | 'provisional' | 'verified' | 'privileged' | 'revoked';

export interface SystemIdentity {
  identityId: string;
  systemId: string;
  displayName: string;
  origin: IntegrationOrigin;
  fingerprint: string;
  credentialHash: string;
  trustLevel: TrustClassification;
  active: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SystemSession {
  sessionId: string;
  systemId: string;
  tokenHash: string;
  issuedAt: string;
  expiresAt: string;
  revoked: boolean;
}

export type PermissionDecisionStatus = 'pending' | 'approved' | 'rejected' | 'revoked' | 'expired';

export interface PermissionGrant {
  grantId: string;
  subjectSystemId: string;
  targetSystemId: string;
  capabilityId: string;
  scopes: string[];
  status: 'active' | 'revoked' | 'expired';
  grantedBy: string;
  reason: string;
  grantedAt: string;
  expiresAt?: string;
  revokedAt?: string;
  revokedBy?: string;
}

export interface PermissionRequest {
  requestId: string;
  subjectSystemId: string;
  targetSystemId: string;
  capabilityId: string;
  operationId?: string;
  requestedScopes: string[];
  justification: string;
  requestedBy: string;
  status: PermissionDecisionStatus;
  createdAt: string;
  decidedAt?: string;
  decidedBy?: string;
  decisionReason?: string;
  grantId?: string;
}

export interface AuthorizationCheckRequest {
  subjectSystemId: string;
  targetSystemId: string;
  capabilityId: string;
  operationId: string;
  requiredScopes: string[];
  sessionToken?: string;
  correlationId?: string;
}

export interface AuthorizationDecision {
  allowed: boolean;
  reason: string;
  missingScopes: string[];
  matchedGrantId?: string;
  checkedAt: string;
  auditRecordId: string;
}

export interface AuditRecord {
  auditId: string;
  timestamp: string;
  category:
    | 'identity'
    | 'authentication'
    | 'permission_request'
    | 'permission_decision'
    | 'permission_revocation'
    | 'authorization_check'
    | 'operation_execution'
    | 'orchestration'
    | 'hybrid_event';
  actorId: string;
  targetSystemId?: string;
  action: string;
  outcome: 'allowed' | 'denied' | 'success' | 'failure' | 'recorded';
  correlationId?: string;
  details: Record<string, unknown>;
}
