import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { MemoryStorageAdapter, StorageAdapter } from '../core/storage/storage.js';

const OPERATOR_AUTH_NS = 'operator_auth';
const OPERATOR_CRED_KEY = 'primary_operator';

export interface OperatorSession {
  sessionId: string;
  operatorId: string;
  tokenHash: string;
  issuedAt: string;
  expiresAt: number;
  revoked: boolean;
}

interface StoredOperatorCredential {
  operatorId: string;
  saltHex: string;
  hashHex: string;
  algorithm: 'scrypt-n16384-r8-p1';
  claimedAt: string;
}

export type OperatorAuthMode = 'env_passcode' | 'claimed_password' | 'unclaimed';

export interface OperatorAuthStatus {
  mode: OperatorAuthMode;
  authenticated: boolean;
  operatorId?: string;
  claimedOperatorId?: string;
  sessionExpiresAt?: string;
}

interface RateLimitBucket {
  failures: number;
  resetAt: number;
}

/**
 * Genuine server-side operator authentication & session guard for /api/v1/* mutating actions.
 *
 * Security invariants:
 * - Never issues a session token without verifying credentials.
 * - Supports a configured server-side passcode (`SOSC_OPERATOR_PASSCODE`) which always takes precedence.
 * - When no env passcode is set, supports a one-time atomic first-run password claim persisted
 *   as an `scrypt` salted hash (never plaintext). Once claimed, the claim route locks permanently.
 * - Tokens are verified in constant time and held strictly in client JS memory (never localStorage).
 */
export class OperatorSessionGuard {
  private sessions = new Map<string, OperatorSession>();
  private rateLimits = new Map<string, RateLimitBucket>();
  private claimedCredential: StoredOperatorCredential | null = null;
  private readonly sessionSecret: Buffer;
  private readonly storage: StorageAdapter;
  private readonly envPasscodeOverride?: string;
  private claimLock = false;

  constructor(options: { storage?: StorageAdapter; passcodeOverride?: string; sessionSecret?: string } = {}) {
    if (options.passcodeOverride !== undefined && process.env.NODE_ENV === 'production') {
      const err = new Error(
        'Test-only passcodeOverride cannot be enabled when NODE_ENV=production. Configure SOSC_OPERATOR_PASSCODE or use first-run scrypt password claim.'
      ) as Error & { code: string };
      err.code = 'AUTH_OVERRIDE_FORBIDDEN_IN_PRODUCTION';
      throw err;
    }
    this.storage = options.storage ?? new MemoryStorageAdapter();
    this.envPasscodeOverride = options.passcodeOverride;
    const rawSecret = options.sessionSecret ?? process.env.SOSC_SIGNING_SECRET;
    this.sessionSecret = rawSecret
      ? crypto.createHash('sha256').update(rawSecret).digest()
      : crypto.randomBytes(32);
  }

  isUsingTestOverride(): boolean {
    return this.envPasscodeOverride !== undefined;
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.get<StoredOperatorCredential>(OPERATOR_AUTH_NS, OPERATOR_CRED_KEY);
    if (saved && saved.saltHex && saved.hashHex && saved.operatorId) {
      this.claimedCredential = saved;
    }
  }

  private getConfiguredEnvPasscode(): string | null {
    if (this.envPasscodeOverride !== undefined && process.env.NODE_ENV !== 'production') {
      return this.envPasscodeOverride.trim() || null;
    }
    const raw = process.env.SOSC_OPERATOR_PASSCODE;
    if (!raw || !raw.trim()) return null;
    return raw.trim();
  }

  getAuthMode(): OperatorAuthMode {
    if (this.getConfiguredEnvPasscode()) return 'env_passcode';
    if (this.claimedCredential) return 'claimed_password';
    return 'unclaimed';
  }

  getAuthStatus(authHeader?: string): OperatorAuthStatus {
    const mode = this.getAuthMode();
    const session = this.verifyBearer(authHeader);
    return {
      mode,
      authenticated: Boolean(session),
      operatorId: session?.operatorId,
      claimedOperatorId: mode === 'claimed_password' ? this.claimedCredential?.operatorId : undefined,
      sessionExpiresAt: session ? new Date(session.expiresAt).toISOString() : undefined,
    };
  }

  private hashSessionToken(token: string): string {
    return crypto.createHmac('sha256', this.sessionSecret).update(token).digest('hex');
  }

  private hashPasswordScrypt(password: string, saltHex: string): string {
    return crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), 64).toString('hex');
  }

  private timingSafeEqualStr(a: string, b: string): boolean {
    const hashA = crypto.createHash('sha256').update(a).digest();
    const hashB = crypto.createHash('sha256').update(b).digest();
    return crypto.timingSafeEqual(hashA, hashB);
  }

  private validateOperatorId(rawOperatorId?: string): string {
    const clean = typeof rawOperatorId === 'string' ? rawOperatorId.trim() : '';
    if (!clean || !/^[a-zA-Z0-9._-]{2,64}$/.test(clean)) {
      throw new Error('Operator ID must be 2-64 characters using letters, numbers, dots, underscores, or hyphens.');
    }
    return clean;
  }

  private checkRateLimit(clientKey: string): void {
    const now = Date.now();
    const bucket = this.rateLimits.get(clientKey);
    if (bucket && bucket.resetAt > now && bucket.failures >= 10) {
      throw new Error('Too many failed sign-in attempts. Wait before trying again.');
    }
    if (bucket && bucket.resetAt <= now) {
      this.rateLimits.delete(clientKey);
    }
  }

  private recordFailure(clientKey: string): void {
    const now = Date.now();
    const existing = this.rateLimits.get(clientKey);
    if (!existing || existing.resetAt <= now) {
      this.rateLimits.set(clientKey, { failures: 1, resetAt: now + 15 * 60 * 1000 });
    } else {
      existing.failures += 1;
    }
  }

  private clearRateLimit(clientKey: string): void {
    this.rateLimits.delete(clientKey);
  }

  private issueVerifiedSession(operatorId: string): {
    sessionId: string;
    operatorId: string;
    token: string;
    expiresAt: string;
    mode: OperatorAuthMode;
  } {
    const token = `sosc_op_${crypto.randomBytes(24).toString('hex')}`;
    const sessionId = `opsess_${crypto.randomBytes(6).toString('hex')}`;
    const expiresAtMs = Date.now() + 12 * 60 * 60 * 1000;
    this.sessions.set(sessionId, {
      sessionId,
      operatorId,
      tokenHash: this.hashSessionToken(token),
      issuedAt: new Date().toISOString(),
      expiresAt: expiresAtMs,
      revoked: false,
    });
    return {
      sessionId,
      operatorId,
      token,
      expiresAt: new Date(expiresAtMs).toISOString(),
      mode: this.getAuthMode(),
    };
  }

  /**
   * One-time first-run operator setup. Atomically hashes and stores the operator password
   * with `scrypt` and permanently locks further claim attempts.
   */
  async claimFirstRunOperator(
    rawOperatorId: string,
    password: string
  ): Promise<{ sessionId: string; operatorId: string; token: string; expiresAt: string; mode: OperatorAuthMode }> {
    if (this.claimLock || this.getAuthMode() !== 'unclaimed') {
      const err = new Error('Operator credentials are already configured. Sign in with the existing operator password.') as Error & {
        statusCode: number;
        code: string;
      };
      err.statusCode = 409;
      err.code = 'OPERATOR_ALREADY_CONFIGURED';
      throw err;
    }

    this.claimLock = true;
    try {
      const operatorId = this.validateOperatorId(rawOperatorId);
      if (typeof password !== 'string' || password.length < 10) {
        const err = new Error('Operator password must be at least 10 characters long.') as Error & {
          statusCode: number;
          code: string;
        };
        err.statusCode = 400;
        err.code = 'WEAK_PASSWORD';
        throw err;
      }

      const saltHex = crypto.randomBytes(16).toString('hex');
      const hashHex = this.hashPasswordScrypt(password, saltHex);
      const record: StoredOperatorCredential = {
        operatorId,
        saltHex,
        hashHex,
        algorithm: 'scrypt-n16384-r8-p1',
        claimedAt: new Date().toISOString(),
      };

      await this.storage.set(OPERATOR_AUTH_NS, OPERATOR_CRED_KEY, record);
      this.claimedCredential = record;
      return this.issueVerifiedSession(operatorId);
    } finally {
      this.claimLock = false;
    }
  }

  /**
   * Verifies operator credentials against `SOSC_OPERATOR_PASSCODE` (if configured)
   * or the persisted `scrypt` password hash. Never mints a token without verification.
   */
  async authenticateOperator(
    rawOperatorId: string | undefined,
    password: string,
    clientKey = 'default'
  ): Promise<{ sessionId: string; operatorId: string; token: string; expiresAt: string; mode: OperatorAuthMode }> {
    this.checkRateLimit(clientKey);
    const mode = this.getAuthMode();

    if (mode === 'unclaimed') {
      const err = new Error('No operator password has been claimed yet. Complete first-run setup first.') as Error & {
        statusCode: number;
        code: string;
      };
      err.statusCode = 409;
      err.code = 'OPERATOR_NOT_CONFIGURED';
      throw err;
    }

    if (typeof password !== 'string' || !password) {
      this.recordFailure(clientKey);
      const err = new Error('Invalid operator credentials.') as Error & { statusCode: number; code: string };
      err.statusCode = 401;
      err.code = 'INVALID_CREDENTIALS';
      throw err;
    }

    if (mode === 'env_passcode') {
      const configuredPasscode = this.getConfiguredEnvPasscode()!;
      const operatorId = rawOperatorId?.trim()
        ? this.validateOperatorId(rawOperatorId)
        : 'operator.admin';
      if (!this.timingSafeEqualStr(password, configuredPasscode)) {
        this.recordFailure(clientKey);
        const err = new Error('Invalid operator passcode.') as Error & { statusCode: number; code: string };
        err.statusCode = 401;
        err.code = 'INVALID_CREDENTIALS';
        throw err;
      }
      this.clearRateLimit(clientKey);
      return this.issueVerifiedSession(operatorId);
    }

    // mode === 'claimed_password'
    const stored = this.claimedCredential!;
    if (rawOperatorId?.trim() && rawOperatorId.trim() !== stored.operatorId) {
      this.recordFailure(clientKey);
      const err = new Error('Invalid operator ID or password.') as Error & { statusCode: number; code: string };
      err.statusCode = 401;
      err.code = 'INVALID_CREDENTIALS';
      throw err;
    }

    const candidateHex = this.hashPasswordScrypt(password, stored.saltHex);
    const ok =
      candidateHex.length === stored.hashHex.length &&
      crypto.timingSafeEqual(Buffer.from(candidateHex, 'hex'), Buffer.from(stored.hashHex, 'hex'));

    if (!ok) {
      this.recordFailure(clientKey);
      const err = new Error('Invalid operator ID or password.') as Error & { statusCode: number; code: string };
      err.statusCode = 401;
      err.code = 'INVALID_CREDENTIALS';
      throw err;
    }

    this.clearRateLimit(clientKey);
    return this.issueVerifiedSession(stored.operatorId);
  }

  revokeSessionByHeader(authHeader?: string): boolean {
    const session = this.verifyBearer(authHeader);
    if (!session) return false;
    session.revoked = true;
    this.sessions.delete(session.sessionId);
    return true;
  }

  verifyBearer(authHeader?: string): OperatorSession | null {
    if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) return null;
    const hashed = this.hashSessionToken(token);
    const now = Date.now();

    for (const session of this.sessions.values()) {
      if (session.revoked || session.expiresAt <= now) continue;
      if (
        session.tokenHash.length === hashed.length &&
        crypto.timingSafeEqual(Buffer.from(session.tokenHash), Buffer.from(hashed))
      ) {
        return session;
      }
    }
    return null;
  }

  requireOperatorSession = (req: Request, res: Response, next: NextFunction): void => {
    const session = this.verifyBearer(req.header('Authorization'));
    if (!session) {
      res.status(401).json({
        error: {
          code: 'OPERATOR_SESSION_REQUIRED',
          message: 'Authenticated operator Bearer session is required. Sign in to perform state-mutating actions.',
        },
      });
      return;
    }
    (req as Request & { operatorSession?: OperatorSession }).operatorSession = session;
    next();
  };
}
