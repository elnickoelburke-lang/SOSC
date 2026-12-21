import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { StorageAdapter } from '../storage/storage.js';
import {
  SdimAssuranceTier,
  SdimHardwareAttestation,
  SdimKeyProvider,
  SdimStoredKeyMaterial,
} from './types.js';

const SDIM_VAULT_NS = 'sdim_key_vault';
const SDIM_KEY_ENTRY = 'operational_identity_envelope';
const SDIM_KEK_SALT_ENTRY = 'vault_kek_salt';

interface EncryptedKeyEnvelope {
  format: 'sdim-aes-256-gcm-v1';
  kekBinding?: 'portable-host-v2' | 'legacy-path-v1';
  ivBase64: string;
  authTagBase64: string;
  ciphertextBase64: string;
  keyVersion: number;
  logicalNodeId: string;
  updatedAt: string;
}

interface StoredVaultSalt {
  saltHex: string;
  createdAt: string;
}

function detectHostTpmPresence(): boolean {
  try {
    return fs.existsSync('/dev/tpmrm0') || fs.existsSync('/dev/tpm0');
  } catch {
    return false;
  }
}

/**
 * Pluggable SDIM Key Provider for Node.js/Linux/Windows/macOS hosts.
 *
 * Security behavior:
 * - When backed by filesystem persistence, private keys are NEVER written in plaintext JSON;
 *   they are wrapped with AES-256-GCM authenticated encryption using a scrypt-derived key
 *   from `SOSC_SDIM_VAULT_SECRET` (when configured) or an owner-only (`0600`) local host seed
 *   combined with a per-vault random salt.
 * - Reports honest assurance tier (`tier1_os_protected` for encrypted filesystem vault,
 *   `tier0_software` for in-memory test runs) and never fabricates Secure Element claims.
 */
export class EncryptedVaultKeyProvider implements SdimKeyProvider {
  readonly providerId: string;
  readonly assuranceTier: SdimAssuranceTier;
  readonly hardwareBacked = false;

  private readonly storage: StorageAdapter;
  private readonly vaultSecretOverride?: string;
  private readonly tpmDetected: boolean;
  private cachedKeyMaterial: SdimStoredKeyMaterial | null = null;
  private ephemeralMemoryKey: Buffer | null = null;

  constructor(storage: StorageAdapter, options: { vaultSecret?: string } = {}) {
    this.storage = storage;
    this.vaultSecretOverride = options.vaultSecret;
    this.tpmDetected = detectHostTpmPresence();

    if (storage.driver === 'filesystem') {
      this.providerId = 'sdim.provider.encrypted_vault_aes256gcm';
      this.assuranceTier = 'tier1_os_protected';
    } else {
      this.providerId = 'sdim.provider.memory_software';
      this.assuranceTier = 'tier0_software';
    }
  }

  getAttestation(): SdimHardwareAttestation {
    return {
      providerId: this.providerId,
      assuranceTier: this.assuranceTier,
      hardwareBacked: this.hardwareBacked,
      hwRootAlgorithm: this.cachedKeyMaterial?.hwRootPublicKeyPem ? 'ECDSA-P256' : undefined,
      hwRootPublicKeyPem: this.cachedKeyMaterial?.hwRootPublicKeyPem,
      attestationFormat:
        this.assuranceTier === 'tier1_os_protected' ? 'os_vault_envelope' : 'software_unattested',
      tpmDeviceDetected: this.tpmDetected,
      details:
        this.assuranceTier === 'tier1_os_protected'
          ? `Operational Ed25519 key encrypted at rest via AES-256-GCM envelope (${this.tpmDetected ? 'host TPM device detected for future native binding' : 'no host TPM device exposed'}).`
          : 'In-memory software key provider (non-hardware-backed test/ephemeral runtime).',
    };
  }

  private getConfiguredSecret(): string | undefined {
    const raw = this.vaultSecretOverride ?? process.env.SOSC_SDIM_VAULT_SECRET;
    return raw && raw.trim().length > 0 ? raw.trim() : undefined;
  }

  private async deriveKek(binding: 'portable-host-v2' | 'legacy-path-v1' = 'portable-host-v2'): Promise<Buffer> {
    const envSecret = this.getConfiguredSecret();
    let saltRecord = await this.storage.get<StoredVaultSalt>(SDIM_VAULT_NS, SDIM_KEK_SALT_ENTRY);
    if (!saltRecord?.saltHex) {
      saltRecord = {
        saltHex: crypto.randomBytes(32).toString('hex'),
        createdAt: new Date().toISOString(),
      };
      await this.storage.set(SDIM_VAULT_NS, SDIM_KEK_SALT_ENTRY, saltRecord);
    }

    if (envSecret) {
      return crypto.scryptSync(envSecret, Buffer.from(saltRecord.saltHex, 'hex'), 32);
    }

    if (this.storage.driver === 'filesystem') {
      const seedPath = path.resolve(this.storage.location, '.sdim_vault_seed');
      let seedHex: string;
      if (fs.existsSync(seedPath)) {
        seedHex = fs.readFileSync(seedPath, 'utf8').trim();
      } else {
        fs.mkdirSync(path.dirname(seedPath), { recursive: true });
        seedHex = crypto.randomBytes(32).toString('hex');
        const tmp = `${seedPath}.${process.pid}.tmp`;
        fs.writeFileSync(tmp, seedHex, { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tmp, seedPath);
        try {
          fs.chmodSync(seedPath, 0o600);
        } catch {
          // Best-effort on non-POSIX filesystems
        }
      }
      const hostContext =
        binding === 'legacy-path-v1'
          ? `${os.platform()}:${os.arch()}:${this.storage.location}`
          : `${os.platform()}:${os.arch()}:sosc-sdim-vault-v2`;
      return crypto.scryptSync(`${seedHex}:${hostContext}`, Buffer.from(saltRecord.saltHex, 'hex'), 32);
    }

    if (!this.ephemeralMemoryKey) {
      this.ephemeralMemoryKey = crypto.randomBytes(32);
    }
    return this.ephemeralMemoryKey;
  }

  private decryptEnvelope(envelope: EncryptedKeyEnvelope, kek: Buffer): SdimStoredKeyMaterial {
    const iv = Buffer.from(envelope.ivBase64, 'base64');
    const authTag = Buffer.from(envelope.authTagBase64, 'base64');
    const ciphertext = Buffer.from(envelope.ciphertextBase64, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', kek, iv);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    return JSON.parse(plaintext) as SdimStoredKeyMaterial;
  }

  async loadKeyMaterial(): Promise<SdimStoredKeyMaterial | null> {
    if (this.cachedKeyMaterial) {
      return { ...this.cachedKeyMaterial };
    }

    const envelope = await this.storage.get<EncryptedKeyEnvelope>(SDIM_VAULT_NS, SDIM_KEY_ENTRY);
    if (!envelope || envelope.format !== 'sdim-aes-256-gcm-v1') {
      return null;
    }

    const explicitSecret = this.getConfiguredSecret();
    const candidateBindings: Array<'portable-host-v2' | 'legacy-path-v1'> =
      envelope.kekBinding === 'portable-host-v2'
        ? ['portable-host-v2', 'legacy-path-v1']
        : ['legacy-path-v1', 'portable-host-v2'];

    let lastError: unknown;
    for (const binding of explicitSecret ? (['portable-host-v2'] as const) : candidateBindings) {
      try {
        const kek = await this.deriveKek(binding);
        const parsed = this.decryptEnvelope(envelope, kek);
        this.cachedKeyMaterial = parsed;
        if (!explicitSecret && binding === 'legacy-path-v1' && envelope.kekBinding !== 'portable-host-v2') {
          await this.saveKeyMaterial(parsed);
        }
        return { ...parsed };
      } catch (err) {
        lastError = err;
      }
    }

    // Fail closed whenever an explicit operator vault secret is configured and cannot authenticate the envelope.
    if (explicitSecret) {
      throw lastError instanceof Error
        ? lastError
        : new Error('Unable to authenticate SDIM encrypted key envelope with configured vault secret.');
    }

    // In auto-seed filesystem mode (e.g. workspace moved to a new container/host without the 0600 local seed),
    // archive the unreadable envelope and allow SDIM to provision a fresh operational identity cleanly.
    const backupKey = `${SDIM_KEY_ENTRY}_migrated_${Date.now()}`;
    await this.storage.set(SDIM_VAULT_NS, backupKey, {
      ...envelope,
      archivedAt: new Date().toISOString(),
      archiveReason: 'host_seed_or_path_mismatch_recovery',
    });
    await this.storage.delete(SDIM_VAULT_NS, SDIM_KEY_ENTRY);
    console.warn(
      `[SoSC SDIM] Archived unreadable auto-seed key envelope (${backupKey}) after host/seed migration; provisioning a fresh operational identity.`
    );
    return null;
  }

  async saveKeyMaterial(material: SdimStoredKeyMaterial): Promise<void> {
    const kek = await this.deriveKek('portable-host-v2');
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', kek, iv);
    const serialized = JSON.stringify(material);
    const ciphertext = Buffer.concat([cipher.update(serialized, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const envelope: EncryptedKeyEnvelope = {
      format: 'sdim-aes-256-gcm-v1',
      kekBinding: 'portable-host-v2',
      ivBase64: iv.toString('base64'),
      authTagBase64: authTag.toString('base64'),
      ciphertextBase64: ciphertext.toString('base64'),
      keyVersion: material.keyVersion,
      logicalNodeId: material.logicalNodeId,
      updatedAt: new Date().toISOString(),
    };

    await this.storage.set(SDIM_VAULT_NS, SDIM_KEY_ENTRY, envelope);
    this.cachedKeyMaterial = { ...material };
  }
}
