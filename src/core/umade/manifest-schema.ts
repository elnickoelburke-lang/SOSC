import AjvModule from 'ajv';
import addFormatsModule from 'ajv-formats';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { canonicalizeJson } from '../udca/identity.js';
import {
  UmadeDeploymentManifest,
  UmadeManifestBinaryEntry,
  UmadeSignatureMetadata,
} from './types.js';

const AjvCtor = (AjvModule as unknown as { default?: typeof AjvModule }).default ?? AjvModule;
const addFormats =
  (addFormatsModule as unknown as { default?: (ajv: unknown) => void }).default ??
  (addFormatsModule as unknown as (ajv: unknown) => void);

export const UMADE_MANIFEST_SCHEMA_VERSION = '1.0.0' as const;

export const UMADE_MANIFEST_JSON_SCHEMA_V1 = {
  $schema: 'http://json-schema.org/draft-07/schema#',
  $id: 'https://sosc.uif.spec/schemas/umade-manifest-v1.0.0.json',
  title: 'SoSC UMADE Universal Deployment Manifest v1.0.0',
  type: 'object',
  additionalProperties: false,
  required: ['schemaVersion', 'manifestId', 'releaseVersion', 'generatedAt', 'publisherId', 'binaries'],
  properties: {
    schemaVersion: { type: 'string', const: '1.0.0' },
    manifestId: { type: 'string', minLength: 3, maxLength: 128 },
    releaseVersion: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+(-[a-zA-Z0-9.-]+)?$' },
    generatedAt: { type: 'string', format: 'date-time' },
    publisherId: { type: 'string', minLength: 3, maxLength: 128 },
    signature: { $ref: '#/definitions/signature' },
    binaries: {
      type: 'array',
      minItems: 1,
      items: { $ref: '#/definitions/binaryEntry' },
    },
  },
  definitions: {
    signature: {
      type: 'object',
      additionalProperties: false,
      required: ['algorithm', 'publisherId', 'keyId', 'signatureBase64', 'signedAt'],
      properties: {
        algorithm: { type: 'string', const: 'ed25519' },
        publisherId: { type: 'string', minLength: 3, maxLength: 128 },
        keyId: { type: 'string', minLength: 3, maxLength: 128 },
        signatureBase64: { type: 'string', minLength: 32 },
        signedAt: { type: 'string', format: 'date-time' },
      },
    },
    binaryEntry: {
      type: 'object',
      additionalProperties: false,
      required: [
        'entryId',
        'componentId',
        'version',
        'os',
        'cpuArch',
        'abi',
        'minOsVersion',
        'requiredDependencies',
        'runtimeRequirements',
        'hardwareCapabilities',
        'fileFormat',
        'binaryLocation',
        'sha256',
        'signature',
        'buildProvenance',
        'compatibilityStatus',
      ],
      properties: {
        entryId: { type: 'string', minLength: 3, maxLength: 160 },
        componentId: { type: 'string', minLength: 2, maxLength: 128, pattern: '^[a-zA-Z0-9._-]+$' },
        version: { type: 'string', pattern: '^[0-9]+\\.[0-9]+\\.[0-9]+(-[a-zA-Z0-9.-]+)?$' },
        os: { type: 'string', enum: ['android', 'linux', 'windows', 'macos'] },
        cpuArch: {
          type: 'string',
          enum: ['arm64', 'arm32', 'x86_64', 'x86', 'riscv64', 'loongarch64', 'universal'],
        },
        abi: {
          type: 'string',
          enum: [
            'arm64-v8a',
            'armeabi-v7a',
            'android-x86_64',
            'android-x86',
            'linux-gnu-sysv-amd64',
            'linux-musl-sysv-amd64',
            'linux-gnu-aapcs64',
            'linux-musl-aapcs64',
            'linux-gnu-armhf',
            'win64-msvc-x64',
            'win64-msvc-arm64',
            'win32-msvc-x86',
            'darwin-macho-arm64',
            'darwin-macho-x86_64',
            'darwin-macho-universal',
          ],
        },
        supportedArchitectures: {
          type: 'array',
          items: { type: 'string', enum: ['arm64', 'arm32', 'x86_64', 'x86', 'riscv64', 'loongarch64'] },
        },
        minOsVersion: { type: 'string', minLength: 1, maxLength: 64 },
        requiredDependencies: { type: 'array', items: { type: 'string', minLength: 1 } },
        runtimeRequirements: {
          type: 'object',
          additionalProperties: false,
          required: ['minMemoryMb'],
          properties: {
            minMemoryMb: { type: 'number', minimum: 0 },
            requiresPrivilege: { type: 'boolean' },
            runtimeName: { type: 'string' },
            minRuntimeVersion: { type: 'string' },
          },
        },
        hardwareCapabilities: { type: 'array', items: { type: 'string', minLength: 1 } },
        fileFormat: {
          type: 'string',
          enum: ['elf64', 'elf32', 'pe64', 'pe32', 'macho64', 'macho-universal', 'apk', 'aab'],
        },
        binaryLocation: { type: 'string', minLength: 1, maxLength: 512 },
        sha256: { type: 'string', pattern: '^[a-f0-9]{64}$' },
        sizeBytes: { type: 'number', minimum: 0 },
        signature: { $ref: '#/definitions/signature' },
        buildProvenance: {
          type: 'object',
          additionalProperties: false,
          required: [
            'repository',
            'commitSha',
            'workflowName',
            'buildTimestamp',
            'toolchain',
            'runnerOs',
            'hardwareValidation',
          ],
          properties: {
            repository: { type: 'string', minLength: 1 },
            commitSha: { type: 'string', minLength: 4 },
            workflowName: { type: 'string', minLength: 1 },
            buildTimestamp: { type: 'string', format: 'date-time' },
            toolchain: { type: 'string', minLength: 1 },
            runnerOs: { type: 'string', minLength: 1 },
            hardwareValidation: { type: 'string', enum: ['VERIFIED_ON_HOST', 'PENDING'] },
          },
        },
        compatibilityStatus: {
          type: 'string',
          enum: [
            'verified_native',
            'ci_built_pending_hardware',
            'translation_candidate',
            'incompatible',
            'revoked',
          ],
        },
      },
    },
  },
} as const;

const ajv = new AjvCtor({ allErrors: true, strict: false });
addFormats(ajv);
const compiledManifestValidator = ajv.compile(UMADE_MANIFEST_JSON_SCHEMA_V1);

export interface ManifestValidationResult {
  valid: boolean;
  errors: string[];
}

export function validateUmadeManifest(manifest: unknown): ManifestValidationResult {
  const valid = Boolean(compiledManifestValidator(manifest));
  if (valid) {
    // Additional structural check: unique entryId values
    const m = manifest as UmadeDeploymentManifest;
    const seen = new Set<string>();
    const dupes: string[] = [];
    for (const entry of m.binaries) {
      if (seen.has(entry.entryId)) {
        dupes.push(`Duplicate binary entryId "${entry.entryId}".`);
      }
      seen.add(entry.entryId);
    }
    if (dupes.length > 0) {
      return { valid: false, errors: dupes };
    }
    return { valid: true, errors: [] };
  }

  const errors = (compiledManifestValidator.errors ?? []).map((e) => {
    const loc = e.instancePath || '/';
    return `${loc} ${e.message ?? 'invalid value'}`.trim();
  });
  return { valid: false, errors };
}

/**
 * Canonical signing payload for a single manifest binary entry (excludes signature field).
 */
export function buildBinaryEntrySigningPayload(entry: Omit<UmadeManifestBinaryEntry, 'signature'>): string {
  const { signature: _ignored, ...rest } = entry as UmadeManifestBinaryEntry;
  return canonicalizeJson(rest);
}

/**
 * Canonical signing payload for an entire manifest envelope (excludes top-level signature field).
 */
export function buildManifestSigningPayload(manifest: Omit<UmadeDeploymentManifest, 'signature'>): string {
  const { signature: _ignored, ...rest } = manifest as UmadeDeploymentManifest;
  return canonicalizeJson(rest);
}

export function generateEd25519PublisherKeyPair(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

export function signUmadeBinaryEntry(
  entryWithoutSignature: Omit<UmadeManifestBinaryEntry, 'signature'>,
  params: { publisherId: string; keyId: string; privateKeyPem: string; signedAt?: string }
): UmadeManifestBinaryEntry {
  const payload = Buffer.from(buildBinaryEntrySigningPayload(entryWithoutSignature), 'utf8');
  const sigBuf = crypto.sign(null, payload, crypto.createPrivateKey(params.privateKeyPem));
  const signature: UmadeSignatureMetadata = {
    algorithm: 'ed25519',
    publisherId: params.publisherId,
    keyId: params.keyId,
    signatureBase64: sigBuf.toString('base64'),
    signedAt: params.signedAt ?? new Date().toISOString(),
  };
  return {
    ...entryWithoutSignature,
    signature,
  };
}

export function verifyUmadeBinaryEntrySignature(
  entry: UmadeManifestBinaryEntry,
  publicKeyPem: string
): boolean {
  try {
    if (!entry.signature || entry.signature.algorithm !== 'ed25519') return false;
    const payload = Buffer.from(buildBinaryEntrySigningPayload(entry), 'utf8');
    const sigBuf = Buffer.from(entry.signature.signatureBase64, 'base64');
    return crypto.verify(null, payload, crypto.createPublicKey(publicKeyPem), sigBuf);
  } catch {
    return false;
  }
}

export function signUmadeManifest(
  manifestWithoutSignature: Omit<UmadeDeploymentManifest, 'signature'>,
  params: { publisherId: string; keyId: string; privateKeyPem: string; signedAt?: string }
): UmadeDeploymentManifest {
  const payload = Buffer.from(buildManifestSigningPayload(manifestWithoutSignature), 'utf8');
  const sigBuf = crypto.sign(null, payload, crypto.createPrivateKey(params.privateKeyPem));
  return {
    ...manifestWithoutSignature,
    signature: {
      algorithm: 'ed25519',
      publisherId: params.publisherId,
      keyId: params.keyId,
      signatureBase64: sigBuf.toString('base64'),
      signedAt: params.signedAt ?? new Date().toISOString(),
    },
  };
}

export function verifyUmadeManifestSignature(
  manifest: UmadeDeploymentManifest,
  publicKeyPem: string
): boolean {
  try {
    if (!manifest.signature || manifest.signature.algorithm !== 'ed25519') return false;
    const payload = Buffer.from(buildManifestSigningPayload(manifest), 'utf8');
    const sigBuf = Buffer.from(manifest.signature.signatureBase64, 'base64');
    return crypto.verify(null, payload, crypto.createPublicKey(publicKeyPem), sigBuf);
  } catch {
    return false;
  }
}

export function computeBufferSha256(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function computeFileSha256(filePath: string): string {
  const buf = fs.readFileSync(filePath);
  return computeBufferSha256(buf);
}
