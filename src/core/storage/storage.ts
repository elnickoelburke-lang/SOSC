import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * StorageAdapter defines a vendor-independent persistence contract
 * so the SoSC core framework can persist state to disk, memory, or
 * future distributed stores without coupling to any proprietary database.
 */
export interface StorageAdapter {
  readonly driver: 'memory' | 'filesystem';
  readonly location: string;
  get<T>(namespace: string, key: string): Promise<T | null>;
  set<T>(namespace: string, key: string, value: T): Promise<void>;
  delete(namespace: string, key: string): Promise<boolean>;
  list<T>(namespace: string): Promise<T[]>;
  clear(namespace?: string): Promise<void>;
}

/**
 * In-memory storage adapter intended for isolated tests, stateless runs,
 * and fallback operation when filesystem persistence is disabled.
 */
export class MemoryStorageAdapter implements StorageAdapter {
  readonly driver = 'memory' as const;
  readonly location = 'in-memory';
  private store = new Map<string, Map<string, unknown>>();

  async get<T>(namespace: string, key: string): Promise<T | null> {
    const ns = this.store.get(namespace);
    if (!ns || !ns.has(key)) return null;
    return structuredClone(ns.get(key) as T);
  }

  async set<T>(namespace: string, key: string, value: T): Promise<void> {
    let ns = this.store.get(namespace);
    if (!ns) {
      ns = new Map<string, unknown>();
      this.store.set(namespace, ns);
    }
    ns.set(key, structuredClone(value));
  }

  async delete(namespace: string, key: string): Promise<boolean> {
    const ns = this.store.get(namespace);
    if (!ns) return false;
    return ns.delete(key);
  }

  async list<T>(namespace: string): Promise<T[]> {
    const ns = this.store.get(namespace);
    if (!ns) return [];
    return Array.from(ns.values()).map((v) => structuredClone(v as T));
  }

  async clear(namespace?: string): Promise<void> {
    if (namespace) {
      this.store.delete(namespace);
    } else {
      this.store.clear();
    }
  }
}

/**
 * FileSystemStorageAdapter persists JSON state inside a strictly confined
 * base directory on the host filesystem, enforcing path-confinement checks
 * and per-key write serialization to prevent path traversal and concurrent rename races.
 */
export class FileSystemStorageAdapter implements StorageAdapter {
  readonly driver = 'filesystem' as const;
  readonly location: string;
  private readonly baseDir: string;
  private readonly writeLocks = new Map<string, Promise<void>>();

  constructor(baseDir: string) {
    this.baseDir = path.resolve(baseDir);
    this.location = this.baseDir;
    fs.mkdirSync(this.baseDir, { recursive: true });
  }

  private sanitizeSegment(segment: string): string {
    if (!/^[a-zA-Z0-9._-]+$/.test(segment) || segment === '.' || segment === '..') {
      throw new Error(`Invalid storage identifier: "${segment}"`);
    }
    return segment;
  }

  private sanitizeKey(key: string): string {
    if (!/^[a-zA-Z0-9._:-]+$/.test(key) || key === '.' || key === '..') {
      throw new Error(`Invalid storage identifier: "${key}"`);
    }
    return key.replace(/:/g, '__');
  }

  private resolveNamespaceDir(namespace: string): string {
    const safeNs = this.sanitizeSegment(namespace);
    const resolved = path.resolve(this.baseDir, safeNs);
    if (!resolved.startsWith(this.baseDir + path.sep)) {
      throw new Error('Storage namespace escaped confined base directory');
    }
    return resolved;
  }

  private resolveKeyPath(namespace: string, key: string): string {
    const nsDir = this.resolveNamespaceDir(namespace);
    const safeKey = this.sanitizeKey(key);
    const resolved = path.resolve(nsDir, `${safeKey}.json`);
    if (!resolved.startsWith(nsDir + path.sep)) {
      throw new Error('Storage key escaped confined namespace directory');
    }
    return resolved;
  }

  async get<T>(namespace: string, key: string): Promise<T | null> {
    const filePath = this.resolveKeyPath(namespace, key);
    if (!fs.existsSync(filePath)) return null;
    const raw = await fs.promises.readFile(filePath, 'utf-8');
    return JSON.parse(raw) as T;
  }

  async set<T>(namespace: string, key: string, value: T): Promise<void> {
    const nsDir = this.resolveNamespaceDir(namespace);
    const filePath = this.resolveKeyPath(namespace, key);
    const previous = this.writeLocks.get(filePath) ?? Promise.resolve();
    const payload = JSON.stringify(value, null, 2);

    const next = previous
      .catch(() => {})
      .then(async () => {
        await fs.promises.mkdir(nsDir, { recursive: true });
        const tempPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
        await fs.promises.writeFile(tempPath, payload, 'utf-8');
        await fs.promises.rename(tempPath, filePath);
      });

    this.writeLocks.set(filePath, next);
    try {
      await next;
    } finally {
      if (this.writeLocks.get(filePath) === next) {
        this.writeLocks.delete(filePath);
      }
    }
  }

  async delete(namespace: string, key: string): Promise<boolean> {
    const filePath = this.resolveKeyPath(namespace, key);
    if (!fs.existsSync(filePath)) return false;
    await fs.promises.unlink(filePath);
    return true;
  }

  async list<T>(namespace: string): Promise<T[]> {
    const nsDir = this.resolveNamespaceDir(namespace);
    if (!fs.existsSync(nsDir)) return [];
    const entries = await fs.promises.readdir(nsDir);
    const results: T[] = [];
    for (const entry of entries) {
      if (!entry.endsWith('.json')) continue;
      const fullPath = path.resolve(nsDir, entry);
      if (!fullPath.startsWith(nsDir + path.sep)) continue;
      const raw = await fs.promises.readFile(fullPath, 'utf-8');
      results.push(JSON.parse(raw) as T);
    }
    return results;
  }

  async clear(namespace?: string): Promise<void> {
    if (namespace) {
      const nsDir = this.resolveNamespaceDir(namespace);
      if (fs.existsSync(nsDir)) {
        await fs.promises.rm(nsDir, { recursive: true, force: true });
      }
      return;
    }
    if (fs.existsSync(this.baseDir)) {
      const entries = await fs.promises.readdir(this.baseDir);
      for (const entry of entries) {
        const target = path.resolve(this.baseDir, entry);
        if (target.startsWith(this.baseDir + path.sep)) {
          await fs.promises.rm(target, { recursive: true, force: true });
        }
      }
    }
  }
}
