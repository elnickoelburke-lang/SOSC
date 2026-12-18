import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHostRuntimeContract } from '../../usic/examples.js';
import { USICContract } from '../../usic/types.js';
import { BaseConnector } from '../base-connector.js';
import { ConnectorCategory, ConnectorOperationRequest } from '../types.js';

/**
 * Genuine Local Host OS Runtime Connector.
 * Reads real live OS metrics from `node:os` and performs real file I/O
 * strictly confined within the designated host exports directory.
 */
export class HostRuntimeConnector extends BaseConnector {
  readonly connectorId: string;
  readonly category: ConnectorCategory = 'linux';
  readonly origin = 'local_host' as const;
  readonly version = '1.0.0';

  private readonly systemId: string;
  private readonly exportDir: string;

  constructor(
    exportDir = path.resolve(process.cwd(), '.sosc-workspace', 'exports'),
    systemId = 'sys.host.linux-runtime',
    connectorId = 'conn.host.runtime-01'
  ) {
    super();
    this.systemId = systemId;
    this.connectorId = connectorId;
    this.exportDir = path.resolve(exportDir);
    fs.mkdirSync(this.exportDir, { recursive: true });
  }

  private resolveSafeFile(fileName: string): string {
    if (
      !fileName ||
      fileName.includes('/') ||
      fileName.includes('\\') ||
      fileName.includes('..') ||
      !/^[a-zA-Z0-9._-]+$/.test(fileName)
    ) {
      const err = new Error(`Invalid file name "${fileName}". Use alphanumeric characters, dots, underscores, or hyphens without path separators.`) as Error & {
        code: string;
        retryable: boolean;
      };
      err.code = 'INVALID_FILENAME';
      err.retryable = false;
      throw err;
    }
    const resolved = path.resolve(this.exportDir, fileName);
    if (!resolved.startsWith(this.exportDir + path.sep)) {
      throw new Error('File path escaped confined export directory.');
    }
    return resolved;
  }

  async writeExportFile(fileName: string, content: string | Buffer) {
    const diskPath = this.resolveSafeFile(fileName);
    const buf = typeof content === 'string' ? Buffer.from(content, 'utf-8') : content;
    await fs.promises.writeFile(diskPath, buf);
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    return {
      fileName: path.basename(diskPath),
      sizeBytes: buf.byteLength,
      sha256,
      diskPath,
    };
  }

  protected buildContract(): USICContract {
    return createHostRuntimeContract(this.systemId);
  }

  protected async executeNativeOperation(
    operationId: string,
    input: Record<string, unknown>,
    _request: ConnectorOperationRequest
  ): Promise<Record<string, unknown>> {
    switch (operationId) {
      case 'op.host.telemetry.read': {
        return {
          hostname: os.hostname(),
          platform: os.platform(),
          arch: os.arch(),
          cpuCount: os.cpus().length,
          totalMemMb: Math.round(os.totalmem() / (1024 * 1024)),
          freeMemMb: Math.round(os.freemem() / (1024 * 1024)),
          uptimeSeconds: Math.round(os.uptime()),
        };
      }
      case 'op.host.file.list': {
        await fs.promises.mkdir(this.exportDir, { recursive: true });
        const entries = await fs.promises.readdir(this.exportDir, { withFileTypes: true });
        const files = [];
        for (const entry of entries) {
          if (!entry.isFile()) continue;
          const fullPath = path.resolve(this.exportDir, entry.name);
          const buf = await fs.promises.readFile(fullPath);
          const stat = await fs.promises.stat(fullPath);
          files.push({
            fileName: entry.name,
            sizeBytes: stat.size,
            sha256: crypto.createHash('sha256').update(buf).digest('hex'),
            modifiedAt: stat.mtime.toISOString(),
          });
        }
        return { files };
      }
      case 'op.host.file.write': {
        return this.writeExportFile(String(input.fileName), String(input.content));
      }
      case 'op.host.file.export': {
        const diskPath = this.resolveSafeFile(String(input.fileName));
        if (!fs.existsSync(diskPath)) {
          const err = new Error(`File "${path.basename(diskPath)}" does not exist on disk in ${this.exportDir}.`) as Error & {
            code: string;
            retryable: boolean;
          };
          err.code = 'FILE_NOT_FOUND';
          err.retryable = false;
          throw err;
        }
        const buf = await fs.promises.readFile(diskPath);
        const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
        return {
          fileName: path.basename(diskPath),
          sizeBytes: buf.byteLength,
          sha256,
          contentBase64: buf.toString('base64'),
          diskPath,
        };
      }
      default:
        throw new Error(`Unsupported host operation: ${operationId}`);
    }
  }
}
