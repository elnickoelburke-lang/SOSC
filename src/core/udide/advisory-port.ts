import type { PersistentOperationalMemory } from './operational-memory.js';
import type { KnowledgeConsultationResult, OperationalKnowledgeRecord } from './types.js';

/**
 * Structural advisory interface exposed by UniversalDeviceDiscoveryEngine (UDIDE)
 * to CentralApplicationBrain and OperationalIntelligenceCoordinator (UOIC/UECL).
 * Extracted into a leaf module to prevent circular ES module imports between
 * brain, operations, and udide.
 */
export interface UdideAdvisoryPort {
  readonly operationalMemory: Pick<PersistentOperationalMemory, 'recordOperation'>;
  consultKnowledgeForDevice(params: {
    deviceRef: string;
    manufacturer?: string;
    model?: string;
    usbVendorId?: string;
    chipset?: string;
    hardwareRevision?: string;
    firmwareVersion?: string;
    subjectSystemId?: string;
  }): KnowledgeConsultationResult;
  refineKnowledgeFromOutcome(record: OperationalKnowledgeRecord): Promise<{
    refinedEntityId?: string;
    recordedOperationId: string;
  }>;
}
