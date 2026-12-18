import crypto from 'node:crypto';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { validateUSICContract } from '../usic/schema.js';
import {
  ConnectorConfig,
  ConnectorEvent,
  ConnectorHealthReport,
  ConnectorLogEntry,
  ConnectorSummary,
  ConnectorTestReport,
  UniversalConnector,
} from './types.js';

const CONNECTOR_RECORDS_NS = 'connector_registrations';
const CONNECTOR_LOGS_NS = 'connector_logs';

export interface PersistedConnectorRecord {
  connectorId: string;
  systemId: string;
  category: string;
  origin: string;
  connectorKind: 'host_runtime' | 'workspace_inbox' | 'remote_rest' | 'external_sdk' | 'custom';
  config: ConnectorConfig;
  desiredConnected: boolean;
  lastActivityAt: string;
}

/**
 * ConnectorManager manages connector registration, persistent metadata/config storage,
 * lifecycle transitions, health monitoring, logging, and automated verification tests.
 */
export class ConnectorManager {
  private connectors = new Map<string, UniversalConnector>();
  private systemToConnector = new Map<string, string>();
  private persistedRecords = new Map<string, PersistedConnectorRecord>();
  private unsubscribers = new Map<string, () => void>();
  private logs: ConnectorLogEntry[] = [];
  private lastActivity = new Map<string, string>();
  private globalListeners = new Set<(event: ConnectorEvent) => void>();
  private readonly storage: StorageAdapter;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
  }

  async hydrate(): Promise<PersistedConnectorRecord[]> {
    this.persistedRecords.clear();
    const saved = await this.storage.list<PersistedConnectorRecord>(CONNECTOR_RECORDS_NS);
    for (const rec of saved) {
      this.persistedRecords.set(rec.connectorId, rec);
      this.lastActivity.set(rec.connectorId, rec.lastActivityAt);
    }
    this.logs = (await this.storage.list<ConnectorLogEntry>(CONNECTOR_LOGS_NS)).sort((a, b) =>
      a.timestamp.localeCompare(b.timestamp)
    );
    return saved;
  }

  listPersistedConnectorRecords(): PersistedConnectorRecord[] {
    return Array.from(this.persistedRecords.values());
  }

  private inferConnectorKind(connector: UniversalConnector, systemId: string): PersistedConnectorRecord['connectorKind'] {
    if (systemId === 'sys.host.linux-runtime') return 'host_runtime';
    if (systemId === 'sys.storage.workspace-inbox') return 'workspace_inbox';
    if (systemId === 'sys.sdk.text-processor-01' || connector.externalSdk) return 'external_sdk';
    if (connector.category === 'rest_service') return 'remote_rest';
    return 'custom';
  }

  async registerConnector(
    connector: UniversalConnector,
    config?: ConnectorConfig,
    options: { persist?: boolean; desiredConnected?: boolean } = {}
  ): Promise<ConnectorSummary> {
    if (this.connectors.has(connector.connectorId)) {
      throw new Error(`Connector "${connector.connectorId}" is already registered.`);
    }

    await connector.initialize(config);
    const contract = await connector.identify();
    const validation = validateUSICContract(contract);
    if (!validation.valid) {
      throw new Error(
        `Connector "${connector.connectorId}" produced an invalid USIC contract: ${validation.issues
          .map((i) => `${i.path}: ${i.message}`)
          .join('; ')}`
      );
    }

    const now = new Date().toISOString();
    this.connectors.set(connector.connectorId, connector);
    this.systemToConnector.set(contract.systemId, connector.connectorId);
    this.lastActivity.set(connector.connectorId, now);

    if (options.persist !== false) {
      const rec: PersistedConnectorRecord = {
        connectorId: connector.connectorId,
        systemId: contract.systemId,
        category: connector.category,
        origin: connector.origin,
        connectorKind: this.inferConnectorKind(connector, contract.systemId),
        config: connector.getConfig(),
        desiredConnected: options.desiredConnected ?? true,
        lastActivityAt: now,
      };
      this.persistedRecords.set(connector.connectorId, rec);
      await this.storage.set(CONNECTOR_RECORDS_NS, connector.connectorId, rec);
    }

    const unsubscribe = connector.onEvent((event) => {
      this.lastActivity.set(connector.connectorId, event.timestamp);
      void this.appendLog(
        connector.connectorId,
        event.type === 'error' ? 'error' : 'info',
        `[${event.type}] ${event.message}`,
        event.data
      );
      for (const listener of this.globalListeners) {
        listener(event);
      }
    });
    this.unsubscribers.set(connector.connectorId, unsubscribe);

    await this.appendLog(
      connector.connectorId,
      'info',
      `Registered connector (${connector.category}, origin=${connector.origin}) for system ${contract.systemId}`
    );

    return this.toSummary(connector);
  }

  async unregisterConnector(connectorId: string): Promise<boolean> {
    const connector = this.connectors.get(connectorId);
    if (!connector) {
      const deleted = await this.storage.delete(CONNECTOR_RECORDS_NS, connectorId);
      this.persistedRecords.delete(connectorId);
      return deleted;
    }

    const contract = await connector.identify();
    await connector.disconnect();
    this.unsubscribers.get(connectorId)?.();
    this.unsubscribers.delete(connectorId);
    this.connectors.delete(connectorId);
    this.systemToConnector.delete(contract.systemId);
    this.persistedRecords.delete(connectorId);
    await this.storage.delete(CONNECTOR_RECORDS_NS, connectorId);
    await this.appendLog(connectorId, 'info', 'Unregistered connector');
    return true;
  }

  getConnector(connectorId: string): UniversalConnector | undefined {
    return this.connectors.get(connectorId);
  }

  getConnectorBySystemId(systemId: string): UniversalConnector | undefined {
    const id = this.systemToConnector.get(systemId);
    return id ? this.connectors.get(id) : undefined;
  }

  async listConnectors(): Promise<ConnectorSummary[]> {
    const summaries: ConnectorSummary[] = [];
    for (const connector of this.connectors.values()) {
      summaries.push(await this.toSummary(connector));
    }
    return summaries;
  }

  private async persistStateUpdate(connectorId: string, patch: Partial<PersistedConnectorRecord>): Promise<void> {
    const existing = this.persistedRecords.get(connectorId);
    if (!existing) return;
    const updated: PersistedConnectorRecord = {
      ...existing,
      ...patch,
      lastActivityAt: new Date().toISOString(),
    };
    this.persistedRecords.set(connectorId, updated);
    await this.storage.set(CONNECTOR_RECORDS_NS, connectorId, updated);
  }

  async connectConnector(connectorId: string): Promise<ConnectorSummary> {
    const connector = this.requireConnector(connectorId);
    await connector.connect();
    this.lastActivity.set(connectorId, new Date().toISOString());
    await this.persistStateUpdate(connectorId, { desiredConnected: true, config: connector.getConfig() });
    return this.toSummary(connector);
  }

  async disconnectConnector(connectorId: string): Promise<ConnectorSummary> {
    const connector = this.requireConnector(connectorId);
    await connector.disconnect();
    this.lastActivity.set(connectorId, new Date().toISOString());
    await this.persistStateUpdate(connectorId, { desiredConnected: false });
    return this.toSummary(connector);
  }

  async recoverConnector(connectorId: string): Promise<{ recovered: boolean; detail: string; summary: ConnectorSummary }> {
    const connector = this.requireConnector(connectorId);
    const result = await connector.recover();
    this.lastActivity.set(connectorId, new Date().toISOString());
    await this.persistStateUpdate(connectorId, { desiredConnected: result.recovered });
    return { ...result, summary: await this.toSummary(connector) };
  }

  async checkHealth(connectorId: string): Promise<ConnectorHealthReport> {
    const connector = this.requireConnector(connectorId);
    return connector.reportState();
  }

  async updateConfig(connectorId: string, patch: Partial<ConnectorConfig>): Promise<ConnectorSummary> {
    const connector = this.requireConnector(connectorId);
    connector.updateConfig(patch);
    await this.persistStateUpdate(connectorId, { config: connector.getConfig() });
    return this.toSummary(connector);
  }

  async testConnector(connectorId: string): Promise<ConnectorTestReport> {
    const started = Date.now();
    const connector = this.requireConnector(connectorId);
    const checks: ConnectorTestReport['checks'] = [];
    let systemId = 'unknown';

    try {
      const contract = await connector.identify();
      systemId = contract.systemId;
      const validation = validateUSICContract(contract);
      checks.push({
        name: 'USIC Contract Schema & Version Check',
        passed: validation.valid,
        detail: validation.valid
          ? `Valid USIC v${contract.contractVersion} contract (${contract.capabilities.length} capabilities)`
          : validation.issues.map((i) => `${i.path}: ${i.message}`).join('; '),
      });

      const caps = await connector.discoverCapabilities();
      checks.push({
        name: 'Capability Discovery',
        passed: caps.length === contract.capabilities.length,
        detail: `Discovered ${caps.length} declared capabilities`,
      });

      const health = await connector.reportState();
      const connectedOk = health.status === 'connected' || health.status === 'authenticated';
      checks.push({
        name: 'Connection & Health State',
        passed: connectedOk && health.healthStatus !== 'unhealthy',
        detail: `status=${health.status}, operationalState=${health.operationalState}, health=${health.healthStatus}`,
      });
    } catch (err) {
      checks.push({
        name: 'Connector Test Execution',
        passed: false,
        detail: (err as Error).message,
      });
    }

    const passed = checks.every((c) => c.passed);
    await this.appendLog(connectorId, passed ? 'info' : 'warn', `Connector test ${passed ? 'PASSED' : 'FAILED'}`);

    return {
      connectorId,
      systemId,
      passed,
      checks,
      testedAt: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - started),
    };
  }

  getLogs(connectorId?: string, limit = 100): ConnectorLogEntry[] {
    const filtered = connectorId ? this.logs.filter((l) => l.connectorId === connectorId) : this.logs;
    return filtered.slice(-limit).reverse();
  }

  onAnyEvent(listener: (event: ConnectorEvent) => void): () => void {
    this.globalListeners.add(listener);
    return () => {
      this.globalListeners.delete(listener);
    };
  }

  private requireConnector(connectorId: string): UniversalConnector {
    const connector = this.connectors.get(connectorId);
    if (!connector) {
      throw new Error(`Connector "${connectorId}" not found.`);
    }
    return connector;
  }

  private async appendLog(
    connectorId: string,
    level: ConnectorLogEntry['level'],
    message: string,
    context?: Record<string, unknown>
  ): Promise<void> {
    const entry: ConnectorLogEntry = {
      id: `clog_${crypto.randomBytes(5).toString('hex')}`,
      connectorId,
      level,
      message,
      timestamp: new Date().toISOString(),
      context,
    };
    this.logs.push(entry);
    if (this.logs.length > 250) {
      this.logs = this.logs.slice(-250);
    }
    await this.storage.set(CONNECTOR_LOGS_NS, entry.id, entry);
  }

  private async toSummary(connector: UniversalConnector): Promise<ConnectorSummary> {
    const contract = await connector.identify();
    return {
      connectorId: connector.connectorId,
      systemId: contract.systemId,
      name: contract.name,
      category: connector.category,
      origin: connector.origin,
      version: connector.version,
      status: connector.getStatus(),
      healthStatus: contract.healthStatus,
      operationalState: contract.operationalState,
      config: connector.getConfig(),
      capabilityCount: contract.capabilities.length,
      lastActivityAt: this.lastActivity.get(connector.connectorId) ?? contract.updatedAt,
      externalSdk: Boolean(connector.externalSdk),
    };
  }
}
