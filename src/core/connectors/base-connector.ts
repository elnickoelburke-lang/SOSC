import crypto from 'node:crypto';
import {
  CapabilityDeclaration,
  HealthStatus,
  IntegrationOrigin,
  OperationalState,
  USICContract,
} from '../usic/types.js';
import { validatePayloadAgainstSchema } from '../usic/schema.js';
import {
  ConnectorAuthCredentials,
  ConnectorCategory,
  ConnectorConfig,
  ConnectorEvent,
  ConnectorHealthReport,
  ConnectorOperationRequest,
  ConnectorOperationResult,
  ConnectorStatus,
  UniversalConnector,
} from './types.js';

/**
 * Abstract SDK base class for building SoSC connectors.
 * External developers extend BaseConnector without modifying core framework code.
 */
export abstract class BaseConnector implements UniversalConnector {
  abstract readonly connectorId: string;
  abstract readonly category: ConnectorCategory;
  abstract readonly origin: IntegrationOrigin;
  abstract readonly version: string;
  readonly externalSdk: boolean = false;

  protected status: ConnectorStatus = 'uninitialized';
  protected operationalState: OperationalState = 'initializing';
  protected healthStatus: HealthStatus = 'unknown';
  protected config: ConnectorConfig = { timeoutMs: 10000, retryLimit: 2 };
  protected authenticatedPrincipal: string | null = null;
  private eventHandlers = new Set<(event: ConnectorEvent) => void>();

  protected abstract buildContract(): USICContract;

  protected abstract executeNativeOperation(
    operationId: string,
    input: Record<string, unknown>,
    request: ConnectorOperationRequest
  ): Promise<Record<string, unknown>>;

  async initialize(config?: ConnectorConfig): Promise<void> {
    if (config) {
      this.config = { ...this.config, ...config };
    }
    this.status = 'initialized';
    this.operationalState = 'initializing';
    this.healthStatus = 'unknown';
    this.emitEvent('state_change', 'Connector initialized');
  }

  async connect(): Promise<void> {
    if (this.status === 'uninitialized') {
      await this.initialize();
    }
    this.status = 'connecting';
    this.emitEvent('state_change', 'Connecting to endpoint');
    this.status = 'connected';
    this.operationalState = 'ready';
    this.healthStatus = 'healthy';
    this.emitEvent('state_change', 'Endpoint connected');
  }

  async authenticate(credentials: ConnectorAuthCredentials): Promise<{ authenticated: boolean; reason?: string }> {
    if (this.status !== 'connected' && this.status !== 'authenticated') {
      return { authenticated: false, reason: `Connector is in state "${this.status}" and must be connected first.` };
    }
    if (credentials.scheme !== 'none' && (!credentials.token || credentials.token.length < 8)) {
      this.emitEvent('error', 'Authentication rejected: missing or short token');
      return { authenticated: false, reason: 'Invalid or missing authentication token.' };
    }
    this.authenticatedPrincipal = credentials.principalId ?? 'authenticated-system';
    this.status = 'authenticated';
    this.emitEvent('state_change', `Authenticated principal ${this.authenticatedPrincipal}`);
    return { authenticated: true };
  }

  async identify(): Promise<USICContract> {
    const contract = this.buildContract();
    return {
      ...contract,
      operationalState: this.operationalState,
      healthStatus: this.healthStatus,
      updatedAt: new Date().toISOString(),
    };
  }

  async discoverCapabilities(): Promise<CapabilityDeclaration[]> {
    const contract = await this.identify();
    return contract.capabilities;
  }

  async reportState(): Promise<ConnectorHealthReport> {
    const started = Date.now();
    const contract = this.buildContract();
    return {
      connectorId: this.connectorId,
      systemId: contract.systemId,
      status: this.status,
      operationalState: this.operationalState,
      healthStatus: this.healthStatus,
      checkedAt: new Date().toISOString(),
      latencyMs: Math.max(1, Date.now() - started),
      details: `${contract.name} [${this.origin}] state=${this.status}`,
    };
  }

  async invokeOperation(request: ConnectorOperationRequest): Promise<ConnectorOperationResult> {
    const started = Date.now();
    const executedAt = new Date().toISOString();

    if (this.status !== 'connected' && this.status !== 'authenticated') {
      return {
        success: false,
        operationId: request.operationId,
        correlationId: request.correlationId,
        error: {
          code: 'CONNECTOR_NOT_CONNECTED',
          message: `Connector "${this.connectorId}" is "${this.status}" and cannot execute operations.`,
          retryable: true,
        },
        durationMs: Date.now() - started,
        executedAt,
      };
    }

    const contract = this.buildContract();
    const opDef = contract.operations.find((op) => op.operationId === request.operationId);
    if (!opDef) {
      return {
        success: false,
        operationId: request.operationId,
        correlationId: request.correlationId,
        error: {
          code: 'OPERATION_NOT_SUPPORTED',
          message: `Operation "${request.operationId}" is not declared in contract "${contract.systemId}".`,
          retryable: false,
        },
        durationMs: Date.now() - started,
        executedAt,
      };
    }

    const inputCheck = validatePayloadAgainstSchema(request.input, opDef.inputSchema);
    if (!inputCheck.valid) {
      return {
        success: false,
        operationId: request.operationId,
        correlationId: request.correlationId,
        error: {
          code: 'INVALID_INPUT_SCHEMA',
          message: `Input validation failed: ${inputCheck.errors.join('; ')}`,
          retryable: false,
        },
        durationMs: Date.now() - started,
        executedAt,
      };
    }

    try {
      const output = await this.executeNativeOperation(request.operationId, request.input, request);
      const outputCheck = validatePayloadAgainstSchema(output, opDef.outputSchema);
      if (!outputCheck.valid) {
        return {
          success: false,
          operationId: request.operationId,
          correlationId: request.correlationId,
          error: {
            code: 'INVALID_OUTPUT_SCHEMA',
            message: `Adapter output failed contract schema: ${outputCheck.errors.join('; ')}`,
            retryable: false,
          },
          durationMs: Date.now() - started,
          executedAt,
        };
      }
      this.emitEvent('operation_event', `Executed ${request.operationId}`, {
        correlationId: request.correlationId,
      });
      return {
        success: true,
        operationId: request.operationId,
        correlationId: request.correlationId,
        output,
        durationMs: Math.max(1, Date.now() - started),
        executedAt,
      };
    } catch (err) {
      const errorObj = err as Error & { code?: string; retryable?: boolean };
      this.reportError(errorObj, { operationId: request.operationId, correlationId: request.correlationId });
      return {
        success: false,
        operationId: request.operationId,
        correlationId: request.correlationId,
        error: {
          code: errorObj.code || 'OPERATION_EXECUTION_FAILED',
          message: errorObj.message || 'Unknown operation failure',
          retryable: Boolean(errorObj.retryable),
        },
        durationMs: Math.max(1, Date.now() - started),
        executedAt,
      };
    }
  }

  onEvent(handler: (event: ConnectorEvent) => void): () => void {
    this.eventHandlers.add(handler);
    return () => {
      this.eventHandlers.delete(handler);
    };
  }

  reportError(error: Error, context?: Record<string, unknown>): void {
    this.emitEvent('error', error.message, context);
  }

  async disconnect(): Promise<void> {
    this.status = 'disconnected';
    this.operationalState = 'offline';
    this.healthStatus = 'unhealthy';
    this.authenticatedPrincipal = null;
    this.emitEvent('state_change', 'Endpoint disconnected');
  }

  async recover(): Promise<{ recovered: boolean; detail: string }> {
    try {
      await this.connect();
      this.emitEvent('recovery', 'Connector recovered to connected state');
      return { recovered: true, detail: `Connector ${this.connectorId} reconnected and healthy.` };
    } catch (err) {
      this.status = 'error';
      this.operationalState = 'error';
      this.healthStatus = 'unhealthy';
      return { recovered: false, detail: (err as Error).message };
    }
  }

  getStatus(): ConnectorStatus {
    return this.status;
  }

  getConfig(): ConnectorConfig {
    return { ...this.config };
  }

  updateConfig(patch: Partial<ConnectorConfig>): void {
    this.config = { ...this.config, ...patch };
    this.emitEvent('state_change', 'Connector configuration updated');
  }

  protected emitEvent(type: ConnectorEvent['type'], message: string, data?: Record<string, unknown>): void {
    const contract = this.buildContract();
    const event: ConnectorEvent = {
      eventId: `evt_${crypto.randomBytes(6).toString('hex')}`,
      connectorId: this.connectorId,
      systemId: contract.systemId,
      type,
      message,
      timestamp: new Date().toISOString(),
      data,
    };
    for (const handler of this.eventHandlers) {
      try {
        handler(event);
      } catch {
        // Isolate subscriber failures from connector lifecycle
      }
    }
  }
}
