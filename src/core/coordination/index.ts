export {
  analyzeIpv4CidrRoute,
  TopologyRelationshipGraph,
  type AnalyzedIpv4Route,
  type InterfaceMediaKind,
  type NetworkRoutingKind,
  type TopologyCandidatePath,
  type TopologyCapabilityVerificationState,
  type TopologyEdge,
  type TopologyEdgeTransportKind,
  type TopologyInvalidationEvent,
  type TopologyNode,
  type TopologyRelationshipKind,
} from './topology-graph.js';

export {
  AdaptivePathSelector,
  rankOperationPriorities,
  type AdaptivePathSelectionResult,
  type EvaluatedPathCandidate,
  type OperationPriorityCandidate,
  type PathLearnedPerformance,
  type PathSelectionRequest,
  type RankedOperationPriority,
} from './path-selector.js';

export {
  MultiHopPitStopCoordinator,
  type MultiHopCoordinationResult,
  type MultiHopDeliveryRequest,
  type MultiHopStepRecord,
} from './multihop-coordinator.js';

export {
  OperationContinuityManager,
  type ContinuityHistoryEntry,
  type ContinuityOperationStatus,
  type StepCheckpointRecord,
  type TrackedExecutionOptions,
  type TrackedOperationRecord,
} from './operation-continuity.js';

export {
  AutomatedConnectionIntelligenceEngine,
  type ConnectionIntelligenceDeps,
  type ConnectionIntelligenceEvent,
  type DiscoveredTransportRecord,
  type EstablishConnectionRequest,
  type EstablishConnectionResult,
  type ManagedConnectionSession,
  type ManagedTransportKind,
  type RegisterTransportCandidateInput,
  type SessionFailoverRecord,
  type SessionHealthResult,
  type TransportReadinessState,
} from './connection-intelligence.js';

export {
  CspResourceScheduleOptimizer,
  type CspScheduleResult,
  type CspSolveOptions,
  type ResourceBusyWindow,
  type ScheduledTaskAssignment,
  type ScheduleTaskSpec,
  type SoftConstraintClause,
} from './csp-scheduler.js';


