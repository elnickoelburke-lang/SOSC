import crypto from 'node:crypto';
import { StorageAdapter } from '../storage/storage.js';
import {
  ALL_EVIDENCE_STATES,
  EvidenceCitation,
  EvidenceClaim,
  EvidenceState,
  VerificationRecord,
} from './types.js';

const EVIDENCE_NS = 'udide_evidence_claims';

function normalizeAttributeValue(value: string): string {
  return value.trim().toLowerCase().replace(/\s+/g, ' ');
}

/**
 * 7-State Evidence & Verification Engine:
 * DISCOVERED | DOCUMENTED | CORROBORATED | VERIFIED | UNAVAILABLE | UNKNOWN | CONFLICTING
 *
 * Invariants:
 * 1. External discovery and documentation can NEVER promote a claim to VERIFIED.
 *    Only an explicit VerificationRecord with outcome === 'passed' and documented
 *    test conditions can transition a claim to VERIFIED.
 * 2. Evaluates evidence impartially across providers — manufacturer docs are never
 *    blindly privileged over independent open-source/kernel/engineering findings.
 * 3. Contradictory claims on the same (entityId, attributeKey) are explicitly marked
 *    CONFLICTING with mutual cross-links rather than silently overwritten.
 */
export class UdideEvidenceEngine {
  private readonly storage: StorageAdapter;
  private readonly claims = new Map<string, EvidenceClaim>();

  constructor(storage: StorageAdapter) {
    this.storage = storage;
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<EvidenceClaim>(EVIDENCE_NS);
    this.claims.clear();
    for (const claim of saved) {
      if (claim?.claimId) {
        this.claims.set(claim.claimId, claim);
      }
    }
  }

  listClaims(filters?: {
    entityId?: string;
    state?: EvidenceState;
    attributeKey?: string;
  }): EvidenceClaim[] {
    let items = Array.from(this.claims.values());
    if (filters?.entityId) {
      items = items.filter((c) => c.entityId === filters.entityId);
    }
    if (filters?.state) {
      items = items.filter((c) => c.state === filters.state);
    }
    if (filters?.attributeKey) {
      const key = filters.attributeKey.toLowerCase();
      items = items.filter((c) => c.attributeKey.toLowerCase() === key);
    }
    return items.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  getClaim(claimId: string): EvidenceClaim | undefined {
    return this.claims.get(claimId);
  }

  getStateCounts(): Record<EvidenceState, number> {
    const counts = Object.fromEntries(ALL_EVIDENCE_STATES.map((s) => [s, 0])) as Record<EvidenceState, number>;
    for (const claim of this.claims.values()) {
      counts[claim.state] = (counts[claim.state] ?? 0) + 1;
    }
    return counts;
  }

  /**
   * Records or merges an evidence claim from discovery/documentation.
   * Rejects any attempt to inject VERIFIED directly through discovery ingestion.
   */
  async recordClaim(params: {
    entityId: string;
    attributeKey: string;
    value: string;
    citation: EvidenceCitation;
    requestedInitialState?: Exclude<EvidenceState, 'VERIFIED'>;
  }): Promise<EvidenceClaim> {
    const entityId = params.entityId.trim();
    const attributeKey = params.attributeKey.trim();
    const value = params.value.trim();
    if (!entityId || !attributeKey || !value) {
      throw new Error('Evidence claim requires non-empty entityId, attributeKey, and value.');
    }

    const now = new Date().toISOString();
    const normVal = normalizeAttributeValue(value);

    // Find existing claims on the same (entityId, attributeKey)
    const siblingClaims = Array.from(this.claims.values()).filter(
      (c) => c.entityId === entityId && c.attributeKey.toLowerCase() === attributeKey.toLowerCase()
    );

    const exactMatch = siblingClaims.find((c) => normalizeAttributeValue(c.value) === normVal);
    let target: EvidenceClaim;

    if (exactMatch) {
      target = {
        ...exactMatch,
        citations: [...exactMatch.citations],
        conflictWithClaimIds: [...exactMatch.conflictWithClaimIds],
        verifications: [...exactMatch.verifications],
        updatedAt: now,
      };
      const alreadyCited = target.citations.some(
        (c) => c.provenanceHash === params.citation.provenanceHash && c.providerId === params.citation.providerId
      );
      if (!alreadyCited) {
        target.citations.push(params.citation);
      }
    } else {
      const claimId = `claim_${crypto.randomBytes(6).toString('hex')}`;
      target = {
        claimId,
        entityId,
        attributeKey,
        value,
        state: params.requestedInitialState ?? this.inferInitialState(params.citation),
        independentSourceCount: 1,
        citations: [params.citation],
        conflictWithClaimIds: [],
        verifications: [],
        createdAt: now,
        updatedAt: now,
      };
    }

    target.independentSourceCount = new Set(target.citations.map((c) => c.providerId)).size;

    // Recompute non-VERIFIED state from independent sources (never auto-promotes to VERIFIED)
    if (target.state !== 'VERIFIED' && target.state !== 'UNAVAILABLE' && target.state !== 'UNKNOWN') {
      if (target.independentSourceCount >= 2) {
        target.state = 'CORROBORATED';
      } else if (
        params.requestedInitialState === 'DOCUMENTED' ||
        this.inferInitialState(params.citation) === 'DOCUMENTED'
      ) {
        target.state = 'DOCUMENTED';
      } else {
        target.state = 'DISCOVERED';
      }
    }

    // Check for contradictory values on the same (entityId, attributeKey)
    const conflictingSiblings = siblingClaims.filter(
      (s) =>
        s.claimId !== target.claimId &&
        normalizeAttributeValue(s.value) !== normVal &&
        s.state !== 'UNAVAILABLE' &&
        s.state !== 'UNKNOWN'
    );

    if (conflictingSiblings.length > 0 && target.state !== 'VERIFIED') {
      for (const sibling of conflictingSiblings) {
        if (!target.conflictWithClaimIds.includes(sibling.claimId)) {
          target.conflictWithClaimIds.push(sibling.claimId);
        }
        const updatedSibling: EvidenceClaim = {
          ...sibling,
          conflictWithClaimIds: Array.from(new Set([...sibling.conflictWithClaimIds, target.claimId])),
          state: sibling.state === 'VERIFIED' ? 'VERIFIED' : 'CONFLICTING',
          conflictExplanation:
            sibling.state === 'VERIFIED'
              ? `Verified value "${sibling.value}" conflicts with unverified external claim "${target.value}".`
              : `Conflicting values reported for "${attributeKey}": "${sibling.value}" vs "${target.value}".`,
          updatedAt: now,
        };
        this.claims.set(updatedSibling.claimId, updatedSibling);
        await this.storage.set(EVIDENCE_NS, updatedSibling.claimId, updatedSibling);
      }

      target.state = 'CONFLICTING';
      target.conflictExplanation = `Conflicting values reported for "${attributeKey}": "${target.value}" differs from ${conflictingSiblings.map((s) => `"${s.value}"`).join(', ')}.`;
    }

    this.claims.set(target.claimId, target);
    await this.storage.set(EVIDENCE_NS, target.claimId, target);
    return target;
  }

  /**
   * Explicitly records an UNKNOWN or UNAVAILABLE attribute claim so missing or inaccessible
   * specifications are transparently surfaced instead of guessed.
   */
  async recordGapClaim(params: {
    entityId: string;
    attributeKey: string;
    state: 'UNKNOWN' | 'UNAVAILABLE';
    reason: string;
    providerId?: string;
    providerName?: string;
  }): Promise<EvidenceClaim> {
    const now = new Date().toISOString();
    const claimId = `claim_${crypto.randomBytes(6).toString('hex')}`;
    const claim: EvidenceClaim = {
      claimId,
      entityId: params.entityId.trim(),
      attributeKey: params.attributeKey.trim(),
      value: params.reason.trim(),
      state: params.state,
      independentSourceCount: params.providerId ? 1 : 0,
      citations: params.providerId
        ? [
            {
              citationId: `cit_${crypto.randomBytes(5).toString('hex')}`,
              providerId: params.providerId,
              providerName: params.providerName ?? params.providerId,
              channelKind: 'internal_sosc',
              sourceAuthority: 'internal_sosc',
              title: `${params.state}: ${params.attributeKey}`,
              retrievedAt: now,
              provenanceHash: crypto
                .createHash('sha256')
                .update(`${params.entityId}:${params.attributeKey}:${params.state}:${params.reason}`)
                .digest('hex'),
              excerpt: params.reason.trim(),
            },
          ]
        : [],
      conflictWithClaimIds: [],
      verifications: [],
      createdAt: now,
      updatedAt: now,
    };
    this.claims.set(claim.claimId, claim);
    await this.storage.set(EVIDENCE_NS, claim.claimId, claim);
    return claim;
  }

  /**
   * The ONLY pathway that may transition an EvidenceClaim to VERIFIED.
   * Requires explicit test conditions, actor identity, and passed verification outcome.
   */
  async recordVerification(
    claimId: string,
    input: {
      verifiedBy: string;
      outcome: VerificationRecord['outcome'];
      method: VerificationRecord['method'];
      hardwareRevision?: string;
      firmwareVersion?: string;
      testConditions: string;
      notes?: string;
    }
  ): Promise<EvidenceClaim> {
    const existing = this.claims.get(claimId);
    if (!existing) {
      throw new Error(`Evidence claim "${claimId}" not found.`);
    }
    if (!input.verifiedBy?.trim()) {
      throw new Error('Verification requires verifiedBy operator or test harness identifier.');
    }
    if (!input.testConditions?.trim() || input.testConditions.trim().length < 6) {
      throw new Error('Verification requires explicit testConditions describing how verification was performed.');
    }

    const now = new Date().toISOString();
    const record: VerificationRecord = {
      verificationId: `ver_${crypto.randomBytes(6).toString('hex')}`,
      verifiedBy: input.verifiedBy.trim(),
      verifiedAt: now,
      outcome: input.outcome,
      method: input.method,
      hardwareRevision: input.hardwareRevision?.trim() || undefined,
      firmwareVersion: input.firmwareVersion?.trim() || undefined,
      testConditions: input.testConditions.trim(),
      notes: input.notes?.trim() || undefined,
    };

    let nextState: EvidenceState = existing.state;
    if (input.outcome === 'passed') {
      nextState = 'VERIFIED';
    } else if (input.outcome === 'failed') {
      nextState = existing.citations.length > 0 ? 'CONFLICTING' : 'UNAVAILABLE';
    }

    const updated: EvidenceClaim = {
      ...existing,
      state: nextState,
      verifications: [record, ...existing.verifications],
      conflictExplanation:
        input.outcome === 'failed'
          ? `Verification (${input.method}) failed under conditions: ${input.testConditions.trim()}.`
          : existing.conflictExplanation,
      updatedAt: now,
    };

    this.claims.set(updated.claimId, updated);
    await this.storage.set(EVIDENCE_NS, updated.claimId, updated);
    return updated;
  }

  /**
   * Computes an honest aggregate evidence state for an entity based on its claims.
   * Never returns VERIFIED unless at least one claim has an explicit passed VerificationRecord.
   */
  computeAggregateEntityState(entityId: string, fallback: EvidenceState = 'DISCOVERED'): EvidenceState {
    const entityClaims = this.listClaims({ entityId });
    if (entityClaims.length === 0) {
      return fallback === 'VERIFIED' ? 'DISCOVERED' : fallback;
    }
    if (entityClaims.some((c) => c.state === 'CONFLICTING')) return 'CONFLICTING';
    if (entityClaims.some((c) => c.state === 'VERIFIED' && c.verifications.some((v) => v.outcome === 'passed'))) {
      return 'VERIFIED';
    }
    if (entityClaims.some((c) => c.state === 'CORROBORATED')) return 'CORROBORATED';
    if (entityClaims.some((c) => c.state === 'DOCUMENTED')) return 'DOCUMENTED';
    if (entityClaims.some((c) => c.state === 'DISCOVERED')) return 'DISCOVERED';
    if (entityClaims.every((c) => c.state === 'UNAVAILABLE')) return 'UNAVAILABLE';
    return 'UNKNOWN';
  }

  private inferInitialState(citation: EvidenceCitation): Exclude<EvidenceState, 'VERIFIED'> {
    if (
      citation.sourceAuthority === 'standards_body' ||
      citation.sourceAuthority === 'manufacturer' ||
      citation.sourceAuthority === 'academic'
    ) {
      return 'DOCUMENTED';
    }
    return 'DISCOVERED';
  }
}
