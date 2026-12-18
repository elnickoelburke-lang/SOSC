import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createWorkspaceInboxContract } from '../../usic/examples.js';
import { USICContract } from '../../usic/types.js';
import { BaseConnector } from '../base-connector.js';
import { ConnectorCategory, ConnectorOperationRequest } from '../types.js';

/**
 * Genuine Local Disk Archive Inbox Connector.
 * Writes verified file payloads to real host disk storage inside a strictly
 * confined inbox directory and re-reads from disk to verify SHA-256 integrity.
 */
export class WorkspaceInboxConnector extends BaseConnector {
  readonly connectorId: string;
  readonly category: ConnectorCategory = 'linux';
  readonly origin = 'local_host' as const;
  readonly version = '1.0.0';

  private readonly systemId: string;
  private readonly inboxDir: string;

  constructor(
    inboxDir = path.resolve(process.cwd(), '.sosc-workspace', 'inbox'),
    systemId = 'sys.storage.workspace-inbox',
    connectorId = 'conn.storage.inbox-01'
  ) {
    super();
    this.systemId = systemId;
    this.connectorId = connectorId;
    this.inboxDir = path.resolve(inboxDir);
    fs.mkdirSync(this.inboxDir, { recursive: true });
  }

  private resolveSafeFile(fileName: string): string {
    if (
      !fileName ||
      fileName.includes('/') ||
      fileName.includes('\\') ||
      fileName.includes('..') ||
      !/^[a-zA-Z0-9._-]+$/.test(fileName)
    ) {
      const err = new Error(`Invalid file name "${fileName}".`) as Error & { code: string; retryable: boolean };
      err.code = 'INVALID_FILENAME';
      err.retryable = false;
      throw err;
    }
    const resolved = path.resolve(this.inboxDir, fileName);
    if (!resolved.startsWith(this.inboxDir + path.sep)) {
      throw new Error('Inbox file path escaped confined directory.');
    }
    return resolved;
  }

  protected buildContract(): USICContract {
    return createWorkspaceInboxContract(this.systemId);
  }

  protected async executeNativeOperation(
    operationId: string,
    input: Record<string, unknown>,
    _request: ConnectorOperationRequest
  ): Promise<Record<string, unknown>> {
    switch (operationId) {
      case 'op.inbox.file.receive': {
        const diskPath = this.resolveSafeFile(String(input.fileName));
        const decoded = Buffer.from(String(input.contentBase64), 'base64');
        const expectedSha256 = String(input.expectedSha256).toLowerCase();
        const computed = crypto.createHash('sha256').update(decoded).digest('hex');

        if (computed !== expectedSha256) {
          const err = new Error(`SHA-256 mismatch: expected ${expectedSha256}, computed ${computed}.`) as Error & {
            code: string;
            retryable: boolean;
          };
          err.code = 'CHECKSUM_MISMATCH';
          err.retryable = true;
          throw err;
        }

        await fs.promises.mkdir(this.inboxDir, { recursive: true });
        await fs.promises.writeFile(diskPath, decoded);

        // Re-read actual bytes from disk to verify write integrity
        const persisted = await fs.promises.readFile(diskPath);
        const verifiedSha256 = crypto.createHash('sha256').update(persisted).digest('hex');

        return {
          diskPath,
          sizeBytes: persisted.byteLength,
          verifiedSha256,
          integrityMatch: verifiedSha256 === expectedSha256,
        };
      }
      case 'op.inbox.file.verify': {
        const diskPath = this.resolveSafeFile(String(input.fileName));
        const expectedSha256 = String(input.expectedSha256).toLowerCase();
        if (!fs.existsSync(diskPath)) {
          const err = new Error(`File "${path.basename(diskPath)}" not found in disk inbox.`) as Error & {
            code: string;
            retryable: boolean;
          };
          err.code = 'FILE_NOT_FOUND';
          err.retryable = false;
          throw err;
        }
        const persisted = await fs.promises.readFile(diskPath);
        const verifiedSha256 = crypto.createHash('sha256').update(persisted).digest('hex');
        return {
          exists: true,
          verifiedSha256,
          integrityMatch: verifiedSha256 === expectedSha256,
        };
      }
      case 'op.inbox.file.list': {
        await fs.promises.mkdir(this.inboxDir, { recursive: true });
        const entries = await fs.promises.readdir(this.inboxDir, { withFileTypes: true });
        const files = [];
        for (const entry of entries) {
          if (!entry.isFile()) continue;
          const fullPath = path.resolve(this.inboxDir, entry.name);
          const buf = await fs.promises.readFile(fullPath);
          const stat = await fs.promises.stat(fullPath);
          files.push({
            fileName: entry.name,
            diskPath: fullPath,
            sizeBytes: stat.size,
            sha256: crypto.createHash('sha256').update(buf).digest('hex'),
            receivedAt: stat.mtime.toISOString(),
          });
        }
        return { files };
      }
      default:
        throw new Error(`Unsupported inbox operation: ${operationId}`);
    }
  }
}
