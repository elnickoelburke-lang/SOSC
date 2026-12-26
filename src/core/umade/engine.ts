import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { CentralIntelligenceEventBus } from '../brain/event-bus.js';
import { SecurityEngine } from '../security/engine.js';
import { StorageAdapter } from '../storage/storage.js';
import { ResourceArbitrator } from '../udca/arbitrator.js';
import {
  compareVersionStrings,
  detectHostArchitectureProfile,
} from './architecture-detector.js';
import { inspectBinaryHeaderFile, verifyHeaderAgainstManifest } from './binary-inspector.js';
import {
  computeFileSha256,
  UMADE_MANIFEST_SCHEMA_VERSION,
  validateUmadeManifest,
  verifyUmadeBinaryEntrySignature,
  verifyUmadeManifestSignature,
} from './manifest-schema.js';
import {
  UmadeArchitectureProfile,
  UmadeCandidateEvaluation,
  UmadeDeploymentManifest,
  UmadeDeploymentRecord,
  UmadeDeploymentRequest,
  UmadeManifestBinaryEntry,
  UmadeRevocationRecord,
  UmadeRollbackRecord,
  UmadeSelectionResult,
  UmadeTranslationAlternative,
  UmadeTranslationEngineStatus,
  UmadeTrustedPublisher,
} from './types.js';

const execFileAsync = promisify(execFile);

const MANIFESTS_NS = 'umade_manifests';
const PUBLISHERS_NS = 'umade_publishers';
const REVOCATIONS_NS = 'umade_revocations';
const DEPLOYMENTS_NS = 'umade_deployments';
const ACTIVE_VERSIONS_NS = 'umade_active_versions';
const ROLLBACKS_NS = 'umade_rollbacks';

export const UMADE_SYSTEM_ID = 'sosc.umade.engine';
export const UMADE_CAPABILITY_ID = 'cap.umade.deploy';

interface ActiveComponentState {
  key: string;
  componentId: string;
  targetNodeId: string;
  currentEntryId: string;
  currentVersion: string;
  history: Array<{
    entryId: string;
    version: string;
    deploymentId: string;
    deployedAt: string;
  }>;
  updatedAt: string;
}

function dependencySatisfied(required: string, available: string[]): boolean {
  const req = required.trim().toLowerCase();
  if (!req) return true;
  const [reqName, reqMinVer] = req.split(':');
  for (const avail of available) {
    const clean = avail.trim().toLowerCase();
    const [availName, availVer] = clean.split(':');
    if (clean === req) return true;
    if (availName === reqName) {
      if (!reqMinVer) return true;
      if (availVer && compareVersionStrings(availVer, reqMinVer) >= 0) return true;
    }
  }
  return false;
}

function isAbiAndArchCompatibleNatively(
  entry: UmadeManifestBinaryEntry,
  profile: UmadeArchitectureProfile
): { ok: boolean; reason?: string; isUniversalMachO?: boolean } {
  if (entry.os !== profile.os) {
    return {
      ok: false,
      reason: `OS mismatch: binary targets "${entry.os}" but destination host is "${profile.os}".`,
    };
  }

  // Genuine macOS Universal Mach-O binary support (only on macOS!)
  if (
    entry.os === 'macos' &&
    entry.fileFormat === 'macho-universal' &&
    entry.abi === 'darwin-macho-universal'
  ) {
    const supported = entry.supportedArchitectures ?? ['arm64', 'x86_64'];
    if (supported.includes(profile.cpuArch)) {
      return { ok: true, isUniversalMachO: true };
    }
    return {
      ok: false,
      reason: `Universal Mach-O binary does not contain slice for "${profile.cpuArch}".`,
    };
  }

  if (entry.cpuArch !== profile.cpuArch) {
    return {
      ok: false,
      reason: `CPU architecture mismatch: binary targets "${entry.cpuArch}" but destination is "${profile.cpuArch}".`,
    };
  }

  if (entry.abi !== profile.abi) {
    return {
      ok: false,
      reason: `ABI mismatch despite shared ISA (${profile.cpuArch}): binary ABI "${entry.abi}" is incompatible with destination ABI "${profile.abi}".`,
    };
  }

  return { ok: true };
}

function resolveConfinedPath(rootDir: string, relativeOrPath: string): string {
  const resolvedRoot = path.resolve(rootDir);
  const candidate = path.isAbsolute(relativeOrPath)
    ? path.resolve(relativeOrPath)
    : path.resolve(resolvedRoot, relativeOrPath);
  if (candidate !== resolvedRoot && !candidate.startsWith(resolvedRoot + path.sep)) {
    throw new Error('Binary path escapes authorized UMADE artifact root directory.');
  }
  return candidate;
}

export class UmadeDeploymentEngine {
  private readonly manifests = new Map<string, UmadeDeploymentManifest>();
  private readonly publishers = new Map<string, UmadeTrustedPublisher>();
  private readonly revocations = new Map<string, UmadeRevocationRecord>();
  private readonly deployments: UmadeDeploymentRecord[] = [];
  private readonly activeStates = new Map<string, ActiveComponentState>();
  private readonly rollbacks: UmadeRollbackRecord[] = [];
  private readonly authorizedTranslationEngines = new Set<string>([
    'fex_emu',
    'box64',
    'box86',
    'qemu_user',
    'rosetta2',
    'windows_prism',
  ]);
  private readonly defaultArtifactRootDir: string;
  private readonly eventBus?: CentralIntelligenceEventBus;

  constructor(
    private readonly storage: StorageAdapter,
    private readonly security: SecurityEngine,
    private readonly arbitrator: ResourceArbitrator,
    options?: { artifactRootDir?: string; eventBus?: CentralIntelligenceEventBus }
  ) {
    this.defaultArtifactRootDir = path.resolve(
      options?.artifactRootDir ?? path.join(process.cwd(), '.sosc-workspace', 'umade-artifacts')
    );
    this.eventBus = options?.eventBus;
  }

  async initialize(): Promise<void> {
    const [manifests, publishers, revocations, deployments, activeStates, rollbacks] =
      await Promise.all([
        this.storage.list<UmadeDeploymentManifest>(MANIFESTS_NS),
        this.storage.list<UmadeTrustedPublisher>(PUBLISHERS_NS),
        this.storage.list<UmadeRevocationRecord>(REVOCATIONS_NS),
        this.storage.list<UmadeDeploymentRecord>(DEPLOYMENTS_NS),
        this.storage.list<ActiveComponentState>(ACTIVE_VERSIONS_NS),
        this.storage.list<UmadeRollbackRecord>(ROLLBACKS_NS),
      ]);

    for (const m of manifests) this.manifests.set(m.manifestId, m);
    for (const p of publishers) this.publishers.set(p.publisherId, p);
    for (const r of revocations) this.revocations.set(r.revocationId, r);
    for (const a of activeStates) this.activeStates.set(a.key, a);

    this.deployments.splice(
      0,
      this.deployments.length,
      ...deployments.sort((a, b) => b.startedAt.localeCompare(a.startedAt))
    );
    this.rollbacks.splice(
      0,
      this.rollbacks.length,
      ...rollbacks.sort((a, b) => b.timestamp.localeCompare(a.timestamp))
    );
  }

  detectHostArchitecture(): UmadeArchitectureProfile {
    return detectHostArchitectureProfile(this.authorizedTranslationEngines);
  }

  setTranslationEngineAuthorization(
    engineId: UmadeTranslationEngineStatus['engineId'],
    authorized: boolean
  ): void {
    if (authorized) {
      this.authorizedTranslationEngines.add(engineId);
    } else {
      this.authorizedTranslationEngines.delete(engineId);
    }
  }

  async registerTrustedPublisher(
    input: {
      publisherId: string;
      displayName: string;
      keyId: string;
      publicKeyPem: string;
    },
    actorId: string
  ): Promise<UmadeTrustedPublisher> {
    const publisherId = input.publisherId.trim();
    if (!publisherId || !input.publicKeyPem.includes('BEGIN PUBLIC KEY')) {
      throw new Error('Valid publisherId and Ed25519 PEM publicKeyPem are required.');
    }

    const record: UmadeTrustedPublisher = {
      publisherId,
      displayName: input.displayName.trim() || publisherId,
      keyId: input.keyId.trim() || 'default',
      publicKeyPem: input.publicKeyPem,
      trustedAt: new Date().toISOString(),
      revoked: false,
    };

    this.publishers.set(publisherId, record);
    await this.storage.set(PUBLISHERS_NS, publisherId, record);
    await this.security.recordAudit({
      category: 'identity',
      actorId,
      targetSystemId: UMADE_SYSTEM_ID,
      action: 'umade_register_publisher',
      outcome: 'allowed',
      details: { publisherId, keyId: record.keyId },
    });
    return record;
  }

  listTrustedPublishers(): UmadeTrustedPublisher[] {
    return Array.from(this.publishers.values());
  }

  async revokeTarget(
    input: {
      targetType: 'publisher' | 'entry' | 'sha256';
      targetId: string;
      reason: string;
    },
    actorId: string
  ): Promise<UmadeRevocationRecord> {
    const targetId = input.targetId.trim();
    if (!targetId) {
      throw new Error('targetId is required for revocation.');
    }
    const record: UmadeRevocationRecord = {
      revocationId: `rev_${crypto.randomBytes(6).toString('hex')}`,
      targetType: input.targetType,
      targetId,
      reason: input.reason.trim() || 'Revoked by operator',
      revokedBy: actorId,
      revokedAt: new Date().toISOString(),
    };
    this.revocations.set(record.revocationId, record);
    await this.storage.set(REVOCATIONS_NS, record.revocationId, record);

    if (input.targetType === 'publisher') {
      const pub = this.publishers.get(targetId);
      if (pub) {
        pub.revoked = true;
        pub.revokedAt = record.revokedAt;
        pub.revocationReason = record.reason;
        await this.storage.set(PUBLISHERS_NS, pub.publisherId, pub);
      }
    }

    await this.security.recordAudit({
      category: 'permission_revocation',
      actorId,
      targetSystemId: UMADE_SYSTEM_ID,
      action: `umade_revoke_${input.targetType}`,
      outcome: 'recorded',
      details: { targetType: input.targetType, targetId, reason: record.reason },
    });
    return record;
  }

  listRevocations(): UmadeRevocationRecord[] {
    return Array.from(this.revocations.values()).sort((a, b) =>
      b.revokedAt.localeCompare(a.revokedAt)
    );
  }

  isEntryRevoked(entry: UmadeManifestBinaryEntry): { revoked: boolean; reason?: string } {
    if (entry.compatibilityStatus === 'revoked') {
      return { revoked: true, reason: `Entry "${entry.entryId}" is marked revoked in manifest.` };
    }
    const pub = this.publishers.get(entry.signature.publisherId);
    if (pub?.revoked) {
      return {
        revoked: true,
        reason: `Publisher "${pub.publisherId}" is revoked: ${pub.revocationReason ?? 'operator revocation'}.`,
      };
    }
    for (const rev of this.revocations.values()) {
      if (rev.targetType === 'publisher' && rev.targetId === entry.signature.publisherId) {
        return { revoked: true, reason: `Publisher "${rev.targetId}" is revoked: ${rev.reason}` };
      }
      if (rev.targetType === 'entry' && rev.targetId === entry.entryId) {
        return { revoked: true, reason: `Binary entry "${rev.targetId}" is revoked: ${rev.reason}` };
      }
      if (rev.targetType === 'sha256' && rev.targetId.toLowerCase() === entry.sha256.toLowerCase()) {
        return { revoked: true, reason: `Binary checksum "${rev.targetId}" is revoked: ${rev.reason}` };
      }
    }
    return { revoked: false };
  }

  verifyEntryTrustAndSignature(entry: UmadeManifestBinaryEntry): {
    publisherTrusted: boolean;
    signatureValid: boolean;
    revoked: boolean;
    reason?: string;
  } {
    const revCheck = this.isEntryRevoked(entry);
    if (revCheck.revoked) {
      return {
        publisherTrusted: false,
        signatureValid: false,
        revoked: true,
        reason: revCheck.reason,
      };
    }
    const pub = this.publishers.get(entry.signature.publisherId);
    if (!pub) {
      return {
        publisherTrusted: false,
        signatureValid: false,
        revoked: false,
        reason: `Publisher "${entry.signature.publisherId}" is not in the UMADE trusted publisher registry.`,
      };
    }
    if (pub.keyId !== entry.signature.keyId) {
      return {
        publisherTrusted: false,
        signatureValid: false,
        revoked: false,
        reason: `Key ID mismatch for publisher "${pub.publisherId}" (expected "${pub.keyId}", got "${entry.signature.keyId}").`,
      };
    }
    const sigOk = verifyUmadeBinaryEntrySignature(entry, pub.publicKeyPem);
    if (!sigOk) {
      return {
        publisherTrusted: true,
        signatureValid: false,
        revoked: false,
        reason: `Ed25519 digital signature verification failed for entry "${entry.entryId}".`,
      };
    }
    return { publisherTrusted: true, signatureValid: true, revoked: false };
  }

  async registerManifest(
    manifestInput: unknown,
    actorId: string
  ): Promise<{ accepted: boolean; manifest?: UmadeDeploymentManifest; errors: string[] }> {
    const validation = validateUmadeManifest(manifestInput);
    if (!validation.valid) {
      await this.security.recordAudit({
        category: 'authorization_check',
        actorId,
        targetSystemId: UMADE_SYSTEM_ID,
        action: 'umade_register_manifest',
        outcome: 'denied',
        details: { reason: 'Manifest schema validation failed', errors: validation.errors },
      });
      return { accepted: false, errors: validation.errors };
    }

    const manifest = manifestInput as UmadeDeploymentManifest;

    // Require signed manifest verified against a trusted, non-revoked publisher (fail-closed)
    if (!manifest.signature) {
      return {
        accepted: false,
        errors: ['Unsigned deployment manifests are rejected under UMADE fail-closed policy.'],
      };
    }
    const pub = this.publishers.get(manifest.signature.publisherId);
    if (!pub || pub.revoked) {
      return {
        accepted: false,
        errors: [
          `Manifest publisher "${manifest.signature.publisherId}" is ${pub?.revoked ? 'revoked' : 'not trusted'}.`,
        ],
      };
    }
    if (!verifyUmadeManifestSignature(manifest, pub.publicKeyPem)) {
      await this.security.recordAudit({
        category: 'authorization_check',
        actorId,
        targetSystemId: UMADE_SYSTEM_ID,
        action: 'umade_register_manifest',
        outcome: 'denied',
        details: { manifestId: manifest.manifestId, reason: 'Manifest Ed25519 signature invalid' },
      });
      return {
        accepted: false,
        errors: ['Manifest Ed25519 signature verification failed.'],
      };
    }

    this.manifests.set(manifest.manifestId, manifest);
    await this.storage.set(MANIFESTS_NS, manifest.manifestId, manifest);
    await this.security.recordAudit({
      category: 'authorization_check',
      actorId,
      targetSystemId: UMADE_SYSTEM_ID,
      action: 'umade_register_manifest',
      outcome: 'allowed',
      details: {
        manifestId: manifest.manifestId,
        releaseVersion: manifest.releaseVersion,
        binaryCount: manifest.binaries.length,
        publisherId: manifest.publisherId,
      },
    });
    return { accepted: true, manifest, errors: [] };
  }

  listManifests(): UmadeDeploymentManifest[] {
    return Array.from(this.manifests.values()).sort((a, b) =>
      b.generatedAt.localeCompare(a.generatedAt)
    );
  }

  listAllBinaries(): UmadeManifestBinaryEntry[] {
    const out: UmadeManifestBinaryEntry[] = [];
    for (const m of this.manifests.values()) {
      for (const b of m.binaries) out.push(b);
    }
    return out;
  }

  findEntryById(entryId: string): UmadeManifestBinaryEntry | undefined {
    for (const m of this.manifests.values()) {
      const found = m.binaries.find((b) => b.entryId === entryId);
      if (found) return found;
    }
    return undefined;
  }

  /**
   * Phases 5 & 6 — Evaluates all registered binaries for a component against a destination
   * architecture profile, ranks verified native candidates, and evaluates authorized translation
   * alternatives ONLY when no compatible native binary exists.
   */
  selectBinary(
    componentId: string,
    targetProfile?: UmadeArchitectureProfile,
    options?: { version?: string; preferredTranslationEngine?: UmadeTranslationEngineStatus['engineId'] }
  ): UmadeSelectionResult {
    const profile = targetProfile ?? this.detectHostArchitecture();
    const candidates = this.listAllBinaries().filter(
      (b) => b.componentId === componentId && (!options?.version || b.version === options.version)
    );

    if (candidates.length === 0) {
      return {
        componentId,
        targetProfileId: profile.profileId,
        selectedMode: 'rejected',
        candidatesEvaluated: [],
        translationAlternatives: [],
        rejectionReasons: [`No manifest binary entries registered for component "${componentId}".`],
      };
    }

    const evaluations: UmadeCandidateEvaluation[] = [];
    const nativeCompatible: Array<{ entry: UmadeManifestBinaryEntry; evalRec: UmadeCandidateEvaluation }> = [];
    const translationAlternatives: UmadeTranslationAlternative[] = [];

    for (const entry of candidates) {
      const reasons: string[] = [];
      const trust = this.verifyEntryTrustAndSignature(entry);
      if (trust.revoked) reasons.push(trust.reason ?? 'Revoked artifact/publisher.');
      if (!trust.publisherTrusted && !trust.revoked) reasons.push(trust.reason ?? 'Untrusted publisher.');
      if (!trust.signatureValid && trust.publisherTrusted) reasons.push(trust.reason ?? 'Invalid signature.');

      if (entry.runtimeRequirements.requiresPrivilege) {
        reasons.push('Binary requires privilege elevation, which is prohibited by UMADE policy.');
      }

      const missingDependencies = entry.requiredDependencies.filter(
        (dep) => !dependencySatisfied(dep, profile.availableDependencies)
      );
      if (missingDependencies.length > 0) {
        reasons.push(`Missing required dependencies: ${missingDependencies.join(', ')}.`);
      }

      const hostCapsLower = new Set(profile.instructionSetCapabilities.map((c) => c.toLowerCase()));
      const missingCapabilities = entry.hardwareCapabilities.filter(
        (cap) => !hostCapsLower.has(cap.toLowerCase())
      );
      if (missingCapabilities.length > 0) {
        reasons.push(`Missing required CPU/hardware capabilities: ${missingCapabilities.join(', ')}.`);
      }

      const osVersionOk = compareVersionStrings(profile.osVersion, entry.minOsVersion) >= 0;
      if (!osVersionOk) {
        reasons.push(
          `Minimum OS version "${entry.minOsVersion}" not met by destination OS version "${profile.osVersion}".`
        );
      }

      const abiCheck = isAbiAndArchCompatibleNatively(entry, profile);
      if (!abiCheck.ok && abiCheck.reason) {
        reasons.push(abiCheck.reason);
      }

      const nativeOk =
        abiCheck.ok &&
        osVersionOk &&
        missingDependencies.length === 0 &&
        missingCapabilities.length === 0 &&
        trust.publisherTrusted &&
        trust.signatureValid &&
        !trust.revoked &&
        !entry.runtimeRequirements.requiresPrivilege;

      let rankScore = 0;
      if (nativeOk) {
        rankScore = 100;
        if (entry.compatibilityStatus === 'verified_native') rankScore += 25;
        if (entry.buildProvenance.hardwareValidation === 'VERIFIED_ON_HOST') rankScore += 15;
        if (!abiCheck.isUniversalMachO) rankScore += 5; // Exact single-arch native slice slightly preferred when equal
      }

      const evalRec: UmadeCandidateEvaluation = {
        entryId: entry.entryId,
        componentId: entry.componentId,
        version: entry.version,
        os: entry.os,
        cpuArch: entry.cpuArch,
        abi: entry.abi,
        compatible: nativeOk,
        mode: nativeOk ? 'native' : 'incompatible',
        rankScore,
        reasons: nativeOk ? ['Verified compatible native binary.'] : reasons,
        missingDependencies,
        missingCapabilities,
        signatureValid: trust.signatureValid,
        publisherTrusted: trust.publisherTrusted,
        revoked: trust.revoked,
      };
      evaluations.push(evalRec);

      if (nativeOk) {
        nativeCompatible.push({ entry, evalRec });
        continue;
      }

      // Phase 6: Only check translation if OS/security/dependencies/minOsVersion are satisfied
      // and the ONLY incompatibility is CPU architecture / ABI!
      const eligibleForTranslation =
        trust.publisherTrusted &&
        trust.signatureValid &&
        !trust.revoked &&
        !entry.runtimeRequirements.requiresPrivilege &&
        osVersionOk &&
        missingDependencies.length === 0 &&
        entry.os === profile.os &&
        entry.cpuArch !== profile.cpuArch;

      if (eligibleForTranslation) {
        for (const engine of profile.translationEngines) {
          const supportsHost =
            engine.supportedHostOs.includes(profile.os) &&
            engine.supportedHostArch.includes(profile.cpuArch);
          const supportsGuest = engine.supportedGuestTargets.some(
            (gt) =>
              gt.os === entry.os &&
              gt.cpuArch === entry.cpuArch &&
              (!gt.abi || gt.abi === entry.abi)
          );
          if (supportsHost && supportsGuest && engine.available && engine.authorized) {
            translationAlternatives.push({
              entryId: entry.entryId,
              componentId: entry.componentId,
              version: entry.version,
              engineId: engine.engineId,
              engineName: engine.name,
              guestOs: entry.os,
              guestArch: entry.cpuArch,
              guestAbi: entry.abi,
              emulationNecessary: true,
              engineAvailable: engine.available,
              engineAuthorized: engine.authorized,
              estimatedOverhead: engine.estimatedOverhead,
              memoryOverheadMb: engine.memoryOverheadMb,
              requiresExplicitAuthorization: true,
              notes: `${engine.name} can translate ${entry.os}/${entry.cpuArch} (${entry.abi}) on ${profile.os}/${profile.cpuArch}. Explicit operator authorisation required.`,
            });
          }
        }
      }
    }

    // 1. Prefer verified native binary whenever available (never translate unnecessarily!)
    if (nativeCompatible.length > 0) {
      nativeCompatible.sort((a, b) => {
        if (b.evalRec.rankScore !== a.evalRec.rankScore) {
          return b.evalRec.rankScore - a.evalRec.rankScore;
        }
        return compareVersionStrings(b.entry.version, a.entry.version);
      });
      return {
        componentId,
        targetProfileId: profile.profileId,
        selectedMode: 'native',
        selectedEntry: nativeCompatible[0].entry,
        candidatesEvaluated: evaluations,
        translationAlternatives: [],
        rejectionReasons: [],
      };
    }

    // 2. No native binary exists — offer ranked translation alternative if authorized engine exists
    if (translationAlternatives.length > 0) {
      const overheadRank = { low: 3, moderate: 2, high: 1 };
      translationAlternatives.sort((a, b) => {
        if (options?.preferredTranslationEngine) {
          if (a.engineId === options.preferredTranslationEngine && b.engineId !== options.preferredTranslationEngine) return -1;
          if (b.engineId === options.preferredTranslationEngine && a.engineId !== options.preferredTranslationEngine) return 1;
        }
        return overheadRank[b.estimatedOverhead] - overheadRank[a.estimatedOverhead];
      });
      const bestAlt = translationAlternatives[0];
      const bestEntry = candidates.find((c) => c.entryId === bestAlt.entryId);
      return {
        componentId,
        targetProfileId: profile.profileId,
        selectedMode: 'translation_available',
        selectedEntry: bestEntry,
        selectedTranslation: bestAlt,
        candidatesEvaluated: evaluations,
        translationAlternatives,
        rejectionReasons: [],
      };
    }

    // 3. Fail-closed rejection
    const rejectionReasons = Array.from(
      new Set(evaluations.flatMap((e) => e.reasons))
    );
    return {
      componentId,
      targetProfileId: profile.profileId,
      selectedMode: 'rejected',
      candidatesEvaluated: evaluations,
      translationAlternatives: [],
      rejectionReasons:
        rejectionReasons.length > 0
          ? rejectionReasons
          : [`No compatible verified binary or authorized translation engine available for "${componentId}".`],
    };
  }

  /**
   * Phases 5, 6, 7 — End-to-end verified selection, security authorization, URAL resource
   * arbitration, SHA-256 integrity verification, optional execution, and audit recording.
   */
  async deployAndExecute(req: UmadeDeploymentRequest): Promise<UmadeDeploymentRecord> {
    const startedAt = new Date().toISOString();
    const deploymentId = `dep_${crypto.randomBytes(6).toString('hex')}`;
    const profile = req.targetProfile ?? this.detectHostArchitecture();
    const targetNodeId = (req.targetNodeId || profile.hostname || 'local-node').trim();
    const artifactRootDir = path.resolve(req.artifactRootDir ?? this.defaultArtifactRootDir);

    const baseEnv = {
      os: profile.os,
      osVersion: profile.osVersion,
      cpuArch: profile.cpuArch,
      abi: profile.abi,
      hostname: profile.hostname,
    };

    const recordResult = async (rec: UmadeDeploymentRecord): Promise<UmadeDeploymentRecord> => {
      this.deployments.unshift(rec);
      if (this.deployments.length > 200) this.deployments.length = 200;
      await this.storage.set(DEPLOYMENTS_NS, rec.deploymentId, rec);
      await this.security.recordAudit({
        category: 'orchestration',
        actorId: req.actorId,
        targetSystemId: UMADE_SYSTEM_ID,
        action: `umade_deploy:${req.componentId}`,
        outcome: rec.status === 'succeeded' ? 'allowed' : 'denied',
        details: {
          deploymentId: rec.deploymentId,
          status: rec.status,
          executionMode: rec.executionMode,
          entryId: rec.entryId,
          version: rec.version,
          reason: rec.reason,
        },
      });
      return rec;
    };

    // Step 1-6: Candidate selection & compatibility check
    const selection = this.selectBinary(req.componentId, profile, {
      version: req.version,
      preferredTranslationEngine: req.preferredTranslationEngine,
    });

    if (selection.selectedMode === 'rejected' || !selection.selectedEntry) {
      const anyRevoked = selection.candidatesEvaluated.some((c) => c.revoked);
      const anyDepMissing = selection.candidatesEvaluated.some((c) => c.missingDependencies.length > 0);
      const anySigBad = selection.candidatesEvaluated.some((c) => !c.signatureValid || !c.publisherTrusted);

      const status: UmadeDeploymentRecord['status'] = anyRevoked
        ? 'rejected_revoked'
        : anySigBad && !anyDepMissing
        ? 'rejected_security'
        : anyDepMissing
        ? 'rejected_dependency'
        : 'rejected_incompatible';

      return recordResult({
        deploymentId,
        componentId: req.componentId,
        version: req.version ?? 'unselected',
        actorId: req.actorId,
        targetNodeId,
        status,
        executionMode: 'none',
        actualEnvironment: baseEnv,
        verification: {
          schemaValid: true,
          signatureValid: !anySigBad,
          publisherTrusted: !anySigBad,
          checksumVerified: false,
          dependenciesVerified: !anyDepMissing,
          permissionAuthorized: false,
          arbitrationGranted: false,
          revocationChecked: true,
        },
        reason: selection.rejectionReasons.join(' '),
        hardwareValidation: profile.hardwareValidation,
        startedAt,
        completedAt: new Date().toISOString(),
      });
    }

    const selectedEntry = selection.selectedEntry;
    const isTranslated = selection.selectedMode === 'translation_available';

    if (isTranslated && !req.allowTranslation) {
      return recordResult({
        deploymentId,
        componentId: req.componentId,
        version: selectedEntry.version,
        entryId: selectedEntry.entryId,
        actorId: req.actorId,
        targetNodeId,
        status: 'rejected_security',
        executionMode: 'none',
        selectedAbi: selectedEntry.abi,
        selectedOs: selectedEntry.os,
        selectedArch: selectedEntry.cpuArch,
        actualEnvironment: baseEnv,
        verification: {
          schemaValid: true,
          signatureValid: true,
          publisherTrusted: true,
          checksumVerified: false,
          dependenciesVerified: true,
          permissionAuthorized: false,
          arbitrationGranted: false,
          revocationChecked: true,
        },
        reason: `No native binary exists; translation via ${selection.selectedTranslation?.engineName} is available but requires explicit allowTranslation authorization.`,
        hardwareValidation: profile.hardwareValidation,
        startedAt,
        completedAt: new Date().toISOString(),
      });
    }

    // Step 7a: Fail-closed re-verification of publisher trust, revocation, and signature
    const trustCheck = this.verifyEntryTrustAndSignature(selectedEntry);
    if (trustCheck.revoked || !trustCheck.publisherTrusted || !trustCheck.signatureValid) {
      return recordResult({
        deploymentId,
        componentId: req.componentId,
        version: selectedEntry.version,
        entryId: selectedEntry.entryId,
        actorId: req.actorId,
        targetNodeId,
        status: trustCheck.revoked ? 'rejected_revoked' : 'rejected_security',
        executionMode: 'none',
        selectedAbi: selectedEntry.abi,
        selectedOs: selectedEntry.os,
        selectedArch: selectedEntry.cpuArch,
        actualEnvironment: baseEnv,
        verification: {
          schemaValid: true,
          signatureValid: trustCheck.signatureValid,
          publisherTrusted: trustCheck.publisherTrusted,
          checksumVerified: false,
          dependenciesVerified: true,
          permissionAuthorized: false,
          arbitrationGranted: false,
          revocationChecked: true,
        },
        reason: trustCheck.reason ?? 'Signature or trust verification failed.',
        hardwareValidation: profile.hardwareValidation,
        startedAt,
        completedAt: new Date().toISOString(),
      });
    }

    // Step 8a: Pass proposed deployment/execution through SoSC SecurityEngine
    const requiredScopes = ['umade:deploy'];
    if (req.executeAfterVerify) requiredScopes.push('umade:execute');
    if (isTranslated) requiredScopes.push('umade:execute_translated');

    const authDecision = await this.security.authorize({
      subjectSystemId: req.actorId,
      targetSystemId: UMADE_SYSTEM_ID,
      capabilityId: UMADE_CAPABILITY_ID,
      operationId: isTranslated ? 'op.umade.deploy_translated' : 'op.umade.deploy_native',
      requiredScopes,
      correlationId: deploymentId,
    });

    if (!authDecision.allowed) {
      return recordResult({
        deploymentId,
        componentId: req.componentId,
        version: selectedEntry.version,
        entryId: selectedEntry.entryId,
        actorId: req.actorId,
        targetNodeId,
        status: 'rejected_security',
        executionMode: 'none',
        selectedAbi: selectedEntry.abi,
        selectedOs: selectedEntry.os,
        selectedArch: selectedEntry.cpuArch,
        actualEnvironment: baseEnv,
        verification: {
          schemaValid: true,
          signatureValid: true,
          publisherTrusted: true,
          checksumVerified: false,
          dependenciesVerified: true,
          permissionAuthorized: false,
          arbitrationGranted: false,
          revocationChecked: true,
        },
        reason: `SecurityEngine denied deployment: ${authDecision.reason}`,
        hardwareValidation: profile.hardwareValidation,
        startedAt,
        completedAt: new Date().toISOString(),
      });
    }

    // Step 8b: Pass through URAL ResourceArbitrator to prevent concurrent deployment races
    const resourceKey = `umade:deploy:${req.componentId}:${targetNodeId}`;
    const leaseDecision = await this.arbitrator.requestLease({
      resourceKey,
      ownerSystemId: UMADE_SYSTEM_ID,
      requesterSystemId: req.actorId,
      holderNodeId: targetNodeId,
      mode: 'exclusive',
      queueIfBusy: false,
      priority: 65,
      ttlSeconds: Math.max(5, Math.ceil((req.leaseTtlMs ?? 30_000) / 1000)),
      purpose: `UMADE deployment ${deploymentId} for ${req.componentId}@${selectedEntry.version}`,
    });

    if (!leaseDecision.granted || !leaseDecision.lease) {
      return recordResult({
        deploymentId,
        componentId: req.componentId,
        version: selectedEntry.version,
        entryId: selectedEntry.entryId,
        actorId: req.actorId,
        targetNodeId,
        status: 'rejected_arbitration',
        executionMode: 'none',
        selectedAbi: selectedEntry.abi,
        selectedOs: selectedEntry.os,
        selectedArch: selectedEntry.cpuArch,
        actualEnvironment: baseEnv,
        verification: {
          schemaValid: true,
          signatureValid: true,
          publisherTrusted: true,
          checksumVerified: false,
          dependenciesVerified: true,
          permissionAuthorized: true,
          arbitrationGranted: false,
          revocationChecked: true,
        },
        reason: `URAL ResourceArbitrator rejected concurrent deployment: ${leaseDecision.reason}`,
        hardwareValidation: profile.hardwareValidation,
        startedAt,
        completedAt: new Date().toISOString(),
      });
    }

    const leaseId = leaseDecision.lease.leaseId;
    try {
      // Step 7b: Binary SHA-256 integrity verification on confined artifact file
      let resolvedBinaryPath: string;
      try {
        resolvedBinaryPath = resolveConfinedPath(
          artifactRootDir,
          req.stagedBinaryPath ?? selectedEntry.binaryLocation
        );
      } catch (err) {
        return await recordResult({
          deploymentId,
          componentId: req.componentId,
          version: selectedEntry.version,
          entryId: selectedEntry.entryId,
          actorId: req.actorId,
          targetNodeId,
          status: 'rejected_integrity',
          executionMode: 'none',
          selectedAbi: selectedEntry.abi,
          selectedOs: selectedEntry.os,
          selectedArch: selectedEntry.cpuArch,
          actualEnvironment: baseEnv,
          verification: {
            schemaValid: true,
            signatureValid: true,
            publisherTrusted: true,
            checksumVerified: false,
            dependenciesVerified: true,
            permissionAuthorized: true,
            arbitrationGranted: true,
            revocationChecked: true,
            leaseId,
          },
          reason: (err as Error).message,
          hardwareValidation: profile.hardwareValidation,
          startedAt,
          completedAt: new Date().toISOString(),
        });
      }

      if (!fs.existsSync(resolvedBinaryPath)) {
        return await recordResult({
          deploymentId,
          componentId: req.componentId,
          version: selectedEntry.version,
          entryId: selectedEntry.entryId,
          actorId: req.actorId,
          targetNodeId,
          status: 'rejected_integrity',
          executionMode: 'none',
          selectedAbi: selectedEntry.abi,
          selectedOs: selectedEntry.os,
          selectedArch: selectedEntry.cpuArch,
          actualEnvironment: baseEnv,
          verification: {
            schemaValid: true,
            signatureValid: true,
            publisherTrusted: true,
            checksumVerified: false,
            dependenciesVerified: true,
            permissionAuthorized: true,
            arbitrationGranted: true,
            revocationChecked: true,
            leaseId,
          },
          reason: `Staged binary artifact not found at confined location "${selectedEntry.binaryLocation}".`,
          hardwareValidation: profile.hardwareValidation,
          startedAt,
          completedAt: new Date().toISOString(),
        });
      }

      const actualSha256 = computeFileSha256(resolvedBinaryPath);
      if (actualSha256.toLowerCase() !== selectedEntry.sha256.toLowerCase()) {
        return await recordResult({
          deploymentId,
          componentId: req.componentId,
          version: selectedEntry.version,
          entryId: selectedEntry.entryId,
          actorId: req.actorId,
          targetNodeId,
          status: 'rejected_integrity',
          executionMode: 'none',
          selectedAbi: selectedEntry.abi,
          selectedOs: selectedEntry.os,
          selectedArch: selectedEntry.cpuArch,
          actualEnvironment: baseEnv,
          verification: {
            schemaValid: true,
            signatureValid: true,
            publisherTrusted: true,
            checksumVerified: false,
            dependenciesVerified: true,
            permissionAuthorized: true,
            arbitrationGranted: true,
            revocationChecked: true,
            leaseId,
          },
          reason: `SHA-256 integrity mismatch (expected ${selectedEntry.sha256.slice(0, 16)}..., computed ${actualSha256.slice(0, 16)}...). Execution aborted fail-closed.`,
          hardwareValidation: profile.hardwareValidation,
          startedAt,
          completedAt: new Date().toISOString(),
        });
      }

      // Step 7c: Optional magic-byte executable header inspection (UECTE)
      if (req.verifyBinaryHeader) {
        const headerInfo = await inspectBinaryHeaderFile(resolvedBinaryPath);
        const headerCheck = verifyHeaderAgainstManifest(headerInfo, {
          fileFormat: selectedEntry.fileFormat,
          os: selectedEntry.os,
          cpuArch: selectedEntry.cpuArch,
          supportedArchitectures: selectedEntry.supportedArchitectures,
        });
        if (!headerCheck.matchesManifest) {
          return await recordResult({
            deploymentId,
            componentId: req.componentId,
            version: selectedEntry.version,
            entryId: selectedEntry.entryId,
            actorId: req.actorId,
            targetNodeId,
            status: 'rejected_integrity',
            executionMode: 'none',
            selectedAbi: selectedEntry.abi,
            selectedOs: selectedEntry.os,
            selectedArch: selectedEntry.cpuArch,
            actualEnvironment: baseEnv,
            verification: {
              schemaValid: true,
              signatureValid: true,
              publisherTrusted: true,
              checksumVerified: true,
              dependenciesVerified: true,
              permissionAuthorized: true,
              arbitrationGranted: true,
              revocationChecked: true,
              leaseId,
            },
            reason: `Binary header verification failed: ${headerCheck.mismatches.join(' ')}`,
            hardwareValidation: profile.hardwareValidation,
            startedAt,
            completedAt: new Date().toISOString(),
          });
        }
      }

      // Step 9: Execute verified binary only if requested and host-executable
      let executionResult: UmadeDeploymentRecord['executionResult'] = {
        executed: false,
        commandSummary: isTranslated
          ? `Verified for translated execution via ${selection.selectedTranslation?.engineName}`
          : 'Verified native deployment staged (execution not requested)',
      };

      if (req.executeAfterVerify && !isTranslated && profile.hardwareValidation === 'VERIFIED_ON_HOST') {
        const execStart = Date.now();
        try {
          const safeArgs = (req.executionArgs ?? []).map((a) => String(a).slice(0, 256)).slice(0, 16);
          const { stdout, stderr } = await execFileAsync(resolvedBinaryPath, safeArgs, {
            timeout: typeof req.timeoutMs === 'number' && req.timeoutMs > 0 ? Math.min(60_000, req.timeoutMs) : 10_000,
            maxBuffer: 256 * 1024,
            windowsHide: true,
          });
          executionResult = {
            executed: true,
            exitCode: 0,
            stdout: String(stdout ?? '').slice(0, 4000),
            stderr: String(stderr ?? '').slice(0, 2000),
            durationMs: Date.now() - execStart,
            commandSummary: `${path.basename(resolvedBinaryPath)} ${safeArgs.join(' ')}`.trim(),
          };
        } catch (err: any) {
          return await recordResult({
            deploymentId,
            componentId: req.componentId,
            version: selectedEntry.version,
            entryId: selectedEntry.entryId,
            actorId: req.actorId,
            targetNodeId,
            status: 'execution_failed',
            executionMode: 'native',
            selectedAbi: selectedEntry.abi,
            selectedOs: selectedEntry.os,
            selectedArch: selectedEntry.cpuArch,
            actualEnvironment: baseEnv,
            verification: {
              schemaValid: true,
              signatureValid: true,
              publisherTrusted: true,
              checksumVerified: true,
              dependenciesVerified: true,
              permissionAuthorized: true,
              arbitrationGranted: true,
              revocationChecked: true,
              leaseId,
            },
            executionResult: {
              executed: true,
              exitCode: typeof err?.code === 'number' ? err.code : 1,
              stdout: String(err?.stdout ?? '').slice(0, 2000),
              stderr: String(err?.stderr ?? err?.message ?? 'Execution failed').slice(0, 2000),
              durationMs: Date.now() - execStart,
              commandSummary: path.basename(resolvedBinaryPath),
            },
            reason: `Verified binary execution returned non-zero exit status: ${err?.message ?? 'unknown error'}`,
            hardwareValidation: profile.hardwareValidation,
            startedAt,
            completedAt: new Date().toISOString(),
          });
        }
      }

      // Step 10: Record active component version for deterministic rollback support
      const stateKey = `${req.componentId}@${targetNodeId}`;
      const existingState = this.activeStates.get(stateKey);
      const history = existingState ? [...existingState.history] : [];
      history.push({
        entryId: selectedEntry.entryId,
        version: selectedEntry.version,
        deploymentId,
        deployedAt: new Date().toISOString(),
      });
      const updatedState: ActiveComponentState = {
        key: stateKey,
        componentId: req.componentId,
        targetNodeId,
        currentEntryId: selectedEntry.entryId,
        currentVersion: selectedEntry.version,
        history: history.slice(-20),
        updatedAt: new Date().toISOString(),
      };
      this.activeStates.set(stateKey, updatedState);
      await this.storage.set(ACTIVE_VERSIONS_NS, stateKey.replace(/[^a-zA-Z0-9._-]/g, '_'), updatedState);

      return await recordResult({
        deploymentId,
        componentId: req.componentId,
        version: selectedEntry.version,
        entryId: selectedEntry.entryId,
        actorId: req.actorId,
        targetNodeId,
        status: 'succeeded',
        executionMode: isTranslated ? 'translated' : 'native',
        translationEngineUsed: isTranslated ? selection.selectedTranslation?.engineId : undefined,
        selectedAbi: selectedEntry.abi,
        selectedOs: selectedEntry.os,
        selectedArch: selectedEntry.cpuArch,
        actualEnvironment: baseEnv,
        verification: {
          schemaValid: true,
          signatureValid: true,
          publisherTrusted: true,
          checksumVerified: true,
          dependenciesVerified: true,
          permissionAuthorized: true,
          arbitrationGranted: true,
          revocationChecked: true,
          leaseId,
        },
        executionResult,
        reason: isTranslated
          ? `Authorized translated deployment via ${selection.selectedTranslation?.engineName} verified and recorded.`
          : 'Verified native binary selected, integrity-checked, authorized, and recorded.',
        hardwareValidation: profile.hardwareValidation,
        startedAt,
        completedAt: new Date().toISOString(),
      });
    } finally {
      await this.arbitrator.releaseLease(leaseId, { actorSystemId: req.actorId });
    }
  }

  /**
   * Phase 7 — Verified rollback to the previous non-revoked deployed version of a component.
   */
  async rollbackComponent(input: {
    componentId: string;
    targetNodeId: string;
    actorId: string;
    reason?: string;
  }): Promise<UmadeRollbackRecord> {
    const rollbackId = `rb_${crypto.randomBytes(6).toString('hex')}`;
    const timestamp = new Date().toISOString();
    const stateKey = `${input.componentId}@${input.targetNodeId}`;
    const state = this.activeStates.get(stateKey);

    const authDecision = await this.security.authorize({
      subjectSystemId: input.actorId,
      targetSystemId: UMADE_SYSTEM_ID,
      capabilityId: UMADE_CAPABILITY_ID,
      operationId: 'op.umade.rollback',
      requiredScopes: ['umade:rollback'],
      correlationId: rollbackId,
    });

    if (!authDecision.allowed) {
      const rejected: UmadeRollbackRecord = {
        rollbackId,
        componentId: input.componentId,
        targetNodeId: input.targetNodeId,
        fromVersion: state?.currentVersion ?? 'none',
        toVersion: 'none',
        toEntryId: 'none',
        actorId: input.actorId,
        reason: `SecurityEngine denied rollback: ${authDecision.reason}`,
        status: 'rejected',
        timestamp,
      };
      this.rollbacks.unshift(rejected);
      await this.storage.set(ROLLBACKS_NS, rollbackId, rejected);
      return rejected;
    }

    if (!state || state.history.length < 2) {
      const rejected: UmadeRollbackRecord = {
        rollbackId,
        componentId: input.componentId,
        targetNodeId: input.targetNodeId,
        fromVersion: state?.currentVersion ?? 'none',
        toVersion: 'none',
        toEntryId: 'none',
        actorId: input.actorId,
        reason: 'No previous verified version is available for rollback.',
        status: 'rejected',
        timestamp,
      };
      this.rollbacks.unshift(rejected);
      await this.storage.set(ROLLBACKS_NS, rollbackId, rejected);
      return rejected;
    }

    // Find most recent prior version that is still trusted and not revoked
    const fromVersion = state.currentVersion;
    let targetPrev: ActiveComponentState['history'][number] | undefined;
    for (let i = state.history.length - 2; i >= 0; i--) {
      const candidate = state.history[i];
      const entry = this.findEntryById(candidate.entryId);
      if (entry) {
        const trust = this.verifyEntryTrustAndSignature(entry);
        if (trust.publisherTrusted && trust.signatureValid && !trust.revoked) {
          targetPrev = candidate;
          break;
        }
      }
    }

    if (!targetPrev) {
      const rejected: UmadeRollbackRecord = {
        rollbackId,
        componentId: input.componentId,
        targetNodeId: input.targetNodeId,
        fromVersion,
        toVersion: 'none',
        toEntryId: 'none',
        actorId: input.actorId,
        reason: 'All previous versions are revoked or fail trust verification; rollback blocked fail-closed.',
        status: 'rejected',
        timestamp,
      };
      this.rollbacks.unshift(rejected);
      await this.storage.set(ROLLBACKS_NS, rollbackId, rejected);
      return rejected;
    }

    state.currentEntryId = targetPrev.entryId;
    state.currentVersion = targetPrev.version;
    state.history.push({
      entryId: targetPrev.entryId,
      version: targetPrev.version,
      deploymentId: rollbackId,
      deployedAt: timestamp,
    });
    state.updatedAt = timestamp;
    await this.storage.set(ACTIVE_VERSIONS_NS, stateKey.replace(/[^a-zA-Z0-9._-]/g, '_'), state);

    const record: UmadeRollbackRecord = {
      rollbackId,
      componentId: input.componentId,
      targetNodeId: input.targetNodeId,
      fromVersion,
      toVersion: targetPrev.version,
      toEntryId: targetPrev.entryId,
      actorId: input.actorId,
      reason: input.reason?.trim() || 'Operator initiated verified rollback',
      status: 'rolled_back',
      timestamp,
    };
    this.rollbacks.unshift(record);
    await this.storage.set(ROLLBACKS_NS, rollbackId, record);

    await this.security.recordAudit({
      category: 'orchestration',
      actorId: input.actorId,
      targetSystemId: UMADE_SYSTEM_ID,
      action: `umade_rollback:${input.componentId}`,
      outcome: 'allowed',
      details: { fromVersion, toVersion: targetPrev.version, toEntryId: targetPrev.entryId },
    });

    return record;
  }

  getActiveComponentVersion(componentId: string, targetNodeId: string): ActiveComponentState | null {
    return this.activeStates.get(`${componentId}@${targetNodeId}`) ?? null;
  }

  listDeployments(limit = 50): UmadeDeploymentRecord[] {
    return this.deployments.slice(0, limit);
  }

  listRollbacks(limit = 30): UmadeRollbackRecord[] {
    return this.rollbacks.slice(0, limit);
  }

  getOverview() {
    const hostProfile = this.detectHostArchitecture();
    const manifests = this.listManifests();
    const binaries = this.listAllBinaries();
    const publishers = this.listTrustedPublishers();
    const revocations = this.listRevocations();

    const supportedTargetsMatrix = [
      { os: 'android', arch: 'arm64', abi: 'arm64-v8a', sourceComponent: 'android-agent (Kotlin/Gradle APK split)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
      { os: 'android', arch: 'arm32', abi: 'armeabi-v7a', sourceComponent: 'android-agent (Kotlin/Gradle APK split)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
      { os: 'android', arch: 'x86_64', abi: 'android-x86_64', sourceComponent: 'android-agent (Kotlin/Gradle APK split)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
      { os: 'android', arch: 'x86', abi: 'android-x86', sourceComponent: 'android-agent (Kotlin/Gradle APK split)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
      { os: 'linux', arch: 'x86_64', abi: 'linux-gnu-sysv-amd64', sourceComponent: 'native/sosc-arch-probe (C99 ELF64)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: hostProfile.os === 'linux' && hostProfile.cpuArch === 'x86_64' ? 'VERIFIED_ON_HOST' : 'PENDING' },
      { os: 'linux', arch: 'arm64', abi: 'linux-gnu-aapcs64', sourceComponent: 'native/sosc-arch-probe (aarch64-linux-gnu-gcc ELF64)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: hostProfile.os === 'linux' && hostProfile.cpuArch === 'arm64' ? 'VERIFIED_ON_HOST' : 'PENDING' },
      { os: 'windows', arch: 'x86_64', abi: 'win64-msvc-x64', sourceComponent: 'windows-agent (.NET 8 win-x64)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
      { os: 'windows', arch: 'arm64', abi: 'win64-msvc-arm64', sourceComponent: 'windows-agent (.NET 8 win-arm64)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
      { os: 'macos', arch: 'x86_64', abi: 'darwin-macho-x86_64', sourceComponent: 'native/sosc-arch-probe (clang -arch x86_64)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
      { os: 'macos', arch: 'arm64', abi: 'darwin-macho-arm64', sourceComponent: 'native/sosc-arch-probe (clang -arch arm64)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
      { os: 'macos', arch: 'universal', abi: 'darwin-macho-universal', sourceComponent: 'native/sosc-arch-probe (lipo Universal Mach-O)', ciPipeline: 'umade-multiarch-build.yml', hardwareValidation: 'PENDING' },
    ];

    // Evaluate every registered binary against current host profile for immediate visibility
    const componentIds = Array.from(new Set(binaries.map((b) => b.componentId)));
    const liveSelections = componentIds.map((cid) => this.selectBinary(cid, hostProfile));

    return {
      schemaVersion: UMADE_MANIFEST_SCHEMA_VERSION,
      hostProfile,
      supportedTargetsMatrix,
      manifests,
      binaries,
      publishers,
      revocations,
      liveSelections,
      activeComponents: Array.from(this.activeStates.values()),
      deployments: this.listDeployments(30),
      rollbacks: this.listRollbacks(20),
      summary: {
        supportedTargetsCount: supportedTargetsMatrix.length,
        registeredManifests: manifests.length,
        availableBinaries: binaries.length,
        trustedPublishers: publishers.filter((p) => !p.revoked).length,
        revocationsCount: revocations.length,
        deploymentsCount: this.deployments.length,
        successfulDeployments: this.deployments.filter((d) => d.status === 'succeeded').length,
        availableTranslationEngines: hostProfile.translationEngines.filter((t) => t.available).length,
      },
    };
  }
}
