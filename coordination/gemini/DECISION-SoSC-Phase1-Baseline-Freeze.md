# DECISION — SoSC Phase 1 Architectural Baseline Freeze

- **Document ID:** `DECISION-SoSC-Phase1-Baseline-Freeze`
- **Author:** Gemini Neon (source-level contract population following Owner Formal Decision; reconciled with ChatGPT and Grok)
- **Date (UTC):** 2026-12-27
- **Type:** DECISION
- **Status:** READY FOR OWNER COMMIT & PHASE 2 AUTHORIZATION (NO RUNTIME CODE MODIFIED)
- **Repository Baseline Verified:** `main` at `d2a6ee6415dcff3a2e335281c443c054d070e735` (runtime `src/*` tree identical to `91de400ecf4a562bfc887d0f0b3b0061be33657d`)
- **Affected paths (documentation only):**
  - `coordination/gemini/DECISION-SoSC-Phase1-Baseline-Freeze.md` (added)
  - `coordination/gemini/README.md` (updated)
  - **Runtime `src/*` and `tests/*` files modified in this turn:** **NONE (0 files)**.

---

## §1. Frozen Baseline Scope, Nine Decisions & Non-Replacement Boundary

This document freezes the Phase 1 architectural baseline approved by the project owner after independent alignment by **ChatGPT**, **Gemini Neon**, and **Grok**:

1. **All nine architectural decisions** (canonical `atlas:relay:<nodeId>` key; explicit verified multi-hop transport adapter with zero implicit simulated delivery; explicit actor resolution via `SecurityEngine.resolveExecutionSubject(req.actorId)`; live `relay:forward` and URAL lease checks at route selection and immediately before forwarding; correlated CAB external coordination receipts; expiry-aware Atlas intelligence & executable corridor filtering; protected security-critical revocation event delivery; actively revalidatable path continuity; formal physical hardware-validation evidence standard).
2. **All six Gemini technical clarifications** (cycle-free helper placement & strict zero-dual-key migration; explicit `executionMode` tagging for test-only `hopExecutor`; fail-closed on empty/omitted `actorId`; 4-point TOCTOU relay check including `SdimSecurityKernel.isNodeRevoked`; CAB receipt `correlationId`/`parentReceiptId` + placing revocation-event protection in Phase 2; Atlas stale-data fail-closed rules & Phase 4 gating clarity).
3. **All three Grok documentation requirements** (repo-verified helper location/signature & full migration inventory; exact existing Messaging/UDCA interfaces verified before finalizing the adapter contract; formal physical hardware-validation evidence standard separating software verification from hardware validation).
4. **Absolute Non-Replacement Boundary:**
   - **CAB (`CentralApplicationBrain`)** owns coordination authority.
   - **URAL (`ResourceArbitrator`)** owns resource arbitration.
   - **SecurityEngine** (with **SDIM**) owns authorization and identity lifecycle.
   - **Atlas (`GlobalConnectivityAtlasEngine` + `AtlasRelayRegistry`)** supplies connectivity intelligence and relay eligibility.
   - **SAIE** and other intelligence engines strictly advise, predict, rank, and learn — never granting or escalating authority.
   - No parallel coordination authority, resource arbitrator, authorization engine, or competing intelligence engine may be introduced.
5. **Five-Phase Implementation Sequence:**
   - **Phase 1:** Freeze and publish this shared baseline (`DECISION-SoSC-Phase1-Baseline-Freeze.md`).
   - **Phase 2:** Authority and relay unification only *(awaits owner commit of this document and explicit go-ahead)*.
   - **Phase 3:** Thin execution bridge across existing connectivity engines.
   - **Phase 4:** Physical connectivity validation and documented hardware evidence.
   - **Phase 5:** Continuous-intelligence expansion following Phase 4.

---

## §2. Frozen Technical Contracts (Source-Verified Against `main@d2a6ee6415dc`)

### §2.1 Canonical Atlas Relay Resource-Key Helper, Location, Signature & Complete Migration Inventory

#### Verified Fact vs. Frozen Decision
- **Verified Repository Fact:** `src/core/atlas/types.ts` currently has **zero `import` statements** (`grep -nE "^import " src/core/atlas/types.ts` returns empty). Placing the shared helper here guarantees **0 circular imports** across `src/core/` (`atlas/`, `coordination/`, `udca/`, `messaging/`, `brain/`).
- **Canonical Key Format:** `atlas:relay:<nodeId>` (trimmed, non-empty `<nodeId>`; throws fail-closed on empty/whitespace-only `nodeId`).
- **Frozen Helper Location:** `src/core/atlas/types.ts`, re-exported via `src/core/atlas/index.ts`.
- **Frozen TypeScript Signatures:**
  ```ts
  export const ATLAS_RELAY_RESOURCE_PREFIX = 'atlas:relay:' as const;

  /**
   * Formats the canonical URAL resource key for an authorized participating relay.
   * Throws an Error (fail-closed) if nodeId is empty or whitespace-only.
   */
  export function formatAtlasRelayResourceKey(nodeId: string): string;

  /**
   * Extracts the relay nodeId from a canonical `atlas:relay:<nodeId>` URAL resource key,
   * or returns null if the key does not match the canonical prefix with a non-empty nodeId.
   */
  export function parseAtlasRelayResourceKey(resourceKey: string): string | null;

  /**
   * Returns true iff resourceKey is a valid canonical `atlas:relay:<nodeId>` key.
   */
  export function isAtlasRelayResourceKey(resourceKey: string): boolean;
  ```
- **Zero Dual-Key Fallback Rule:** Production code in `AdaptivePathSelector`, `MultiHopPitStopCoordinator`, `AtlasRelayRegistry`, and `ResourceArbitrator` MUST NOT accept legacy `relay:<nodeId>` as a fallback synonym for `atlas:relay:<nodeId>`.

#### Complete Repository Migration Inventory (Verified via `grep -rnE "relay:|atlas:relay:" src/ tests/`)

| # | File & Exact Line | Current Verified Code | Classification | Phase 2 Migration Action |
| --- | --- | --- | --- | --- |
| **1** | `src/core/coordination/path-selector.ts:456` | `` const relayRk = `relay:${interId}`; `` | **Legacy URAL key (MIGRATE)** | Replace with `formatAtlasRelayResourceKey(interId)` (`atlas:relay:<interId>`). |
| **2** | `src/core/coordination/multihop-coordinator.ts:379` | `` const relayKey = `relay:${interId}`; `` | **Legacy URAL key (MIGRATE)** | Replace with `formatAtlasRelayResourceKey(interId)` (`atlas:relay:<interId>`). |
| **3** | `src/core/atlas/relay-registry.ts:186` | `` const uralResourceKey = `atlas:relay:${nodeId}`; `` | **Inline canonical URAL key (CONSOLIDATE)** | Replace inline template with `formatAtlasRelayResourceKey(nodeId)`. |
| **4** | `tests/sosc-coordination-e2e.test.ts:351–496` | Registers `relay.auth.a` / `relay.auth.b` with topology flags only (`relayAuthorized: true`) and test `hopExecutor` (`:487`) | **Test fixture alignment (UPDATE)** | Provision live `SecurityEngine` `relay:forward` grants + canonical `atlas:relay:<nodeId>` URAL resources in test setup; assert `executionMode: 'injected_test_executor'` on injected hops and add fail-closed default test. |
| — | `src/core/atlas/relay-registry.ts:19` | `` return `relay:${slug || 'node'}_${hash}`; `` (`safeRelayStorageKey`) | **NON-URAL (`StorageAdapter` key — DO NOT CHANGE)** | Persistence key inside namespace `atlas_participating_relays`; not a URAL resource key. Leave untouched to preserve persisted storage compatibility. |
| — | `src/core/atlas/atlas-engine.ts:768` | `` nodeId: `atlas_relay:${relay.nodeId}` `` | **NON-URAL (Atlas graph node ID — DO NOT CHANGE)** | Internal Atlas graph vertex identifier; not a URAL resource key. |
| — | `src/core/atlas/relay-registry.ts:109, 160, 300`; `src/core/index.ts:985`; `tests/global-connectivity-atlas.test.ts:25` | `'relay:register'`, `'relay:forward'` | **NON-URAL (SecurityEngine scopes — PRESERVE)** | Canonical SecurityEngine permission scope strings. |

---

### §2.2 Verified Multi-Hop Transport Adapter Contract & Exact Existing Interfaces Wrapped

#### Verified Existing Messaging & UDCA Interfaces in `main@d2a6ee6415dc` (Zero Invented Interfaces)

| Existing Interface / Class / Function | Exact Source Location | Verified Signature & Ownership |
| --- | --- | --- |
| **`CommunicationBus`** | `src/core/messaging/bus.ts:69` | Owns control/data plane dispatch, deduplication, retry backoff, and `DeliveryReceipt` persistence: `registerTransport(adapter: TransportAdapter): void` (`:90`), `getTransport(protocol: TransportProtocol): TransportAdapter \| undefined` (`:94`), `registerEndpoint(systemId: string, handler: MessageHandler, protocol?: TransportProtocol \| 'all'): Promise<void>` (`:124`), `sendControlMessage(options: SendControlOptions): Promise<{ message: ControlPlaneMessage; receipt: DeliveryReceipt }>` (`:167`), `sendDataMessage(options: SendDataOptions): Promise<{ message: DataPlaneMessage; receipt: DeliveryReceipt }>` (`:190`), `dispatch(message: UniversalMessage): Promise<DeliveryReceipt>` (`:227`). |
| **`TransportAdapter`** (and concrete adapters) | `src/core/messaging/types.ts:133–142`; `transport.ts:15`; `osi-transports.ts:43, 244, 432, 690` | `readonly protocol: TransportProtocol`, `hasEndpoint(systemId: string): boolean`, `deliver(message: UniversalMessage): Promise<TransportDeliveryResult \| Record<string, unknown> \| undefined>`. Concrete implementations: `InProcessBusTransport`, `TcpSocketTransport`, `UdpDatagramTransport`, `HttpBusTransport`, `WebSocketBusTransport`. (`MultipathBondingSession` at `multipath-bonding.ts:535` handles L4 multipath subflows.) |
| **`DistributedCoordinator.executeRemoteOperation`** | `src/core/udca/coordination.ts:1093` (receiver: `handleIncomingRemoteExecution` `:1259`) | `executeRemoteOperation(peerNodeId: string, params: { targetSystemId?: string; capabilityId: string; operationId: string; input: Record<string, unknown>; plane?: 'control' \| 'data'; priority?: number; correlationId?: string; resourceKey?: string }): Promise<RemoteStepExecutionResult>`. Dispatches Ed25519-signed (`sdim.fed.v1`) remote execution to an enrolled, non-revoked peer's `/api/v1/udca/federation/execute-step` endpoint. |
| **`PeerFederationManager` & `fetchPeerEndpoint`** | `src/core/udca/federation.ts:198` (`getPeer` `:229`, `revokePeer` `:537`); `:54` (`fetchPeerEndpoint`) | Owns verified federated peer registry (`VerifiedPeerNode`) and SSRF-guarded HTTP peer transport (`fetchPeerEndpoint(url, { method?, body?, headers?, timeoutMs?, allowPrivateLanFederation?, signal? }): Promise<Response>`). |
| **`ResourceArbitrator` (URAL)** | `src/core/udca/arbitrator.ts:44` | `requestLease(req: ResourceLeaseRequest): Promise<ResourceArbitrationDecision>` (`:703`), `isLeaseActive(leaseId: string): boolean` (`:551`), `isResourceFenced(resourceKey: string): boolean` (`:1337`), `reclaimLeasesForNode(nodeId: string, reason: string)` (`:1369`). |
| **`AutomatedConnectionIntelligenceEngine`** | `src/core/coordination/connection-intelligence.ts:215` | Owns 4-state transport readiness (`liveProbeVerified === true` gate), `establishOptimalConnection`, `verifyOrRecoverSession`, `handleRevocationInterrupt`. *(Phase 3 thin bridge consumer — not replaced.)* |

#### Frozen Verified Transport Adapter Contract (New Thin Wrapper Over Existing Interfaces)

- **Proposed Type Location:** `src/core/messaging/types.ts` (re-exported from `src/core/messaging/`).
- **Proposed Default Builder Location:** `src/core/messaging/bus.ts` (or a dedicated thin adapter file `src/core/messaging/multihop-transport-adapter.ts` under Messaging/UDCA that wraps `CommunicationBus` + `DistributedCoordinator` + `PeerFederationManager`, creating **no new transport engine**).
- **Frozen TypeScript Contract:**
  ```ts
  export type MultiHopHopExecutionMode =
    | 'verified_transport'
    | 'injected_test_executor';

  export interface MultiHopForwardRequest {
    operationId: string;
    correlationId: string;
    hopIndex: number;
    fromNodeId: string;
    toNodeId: string;
    targetSystemId?: string;
    capabilityId?: string;
    operationKey?: string;
    transportKind: string;
    relayLeaseId?: string;
    actorId: string;
    payload: Record<string, unknown>;
  }

  export interface MultiHopForwardResult {
    delivered: boolean;
    executionMode: 'verified_transport';
    dispatchedVia: 'communication_bus' | 'udca_federation_remote_op';
    transportProtocol?: TransportProtocol;
    deliveryReceiptId?: string;
    ackId?: string;
    wireBytes?: number;
    transformedPayload?: Record<string, unknown>;
    errorCode?: string;
    error?: string;
  }

  export interface MultiHopVerifiedTransportAdapter {
    readonly adapterId: string;
    canForward(req: Pick<MultiHopForwardRequest, 'fromNodeId' | 'toNodeId' | 'targetSystemId' | 'transportKind'>): boolean;
    forwardHop(req: MultiHopForwardRequest): Promise<MultiHopForwardResult>;
  }
  ```
- **Wrapped Dispatch Rules:**
  1. **Federated peer hop (`PeerFederationManager.getPeer(toNodeId)` enrolled, non-revoked, with `endpointUrl`):** Dispatch via `DistributedCoordinator.executeRemoteOperation(toNodeId, ...)` (Ed25519-signed `sdim.fed.v1`) and map its `RemoteStepExecutionResult` (`succeeded`, `requestId`, `output`) to `MultiHopForwardResult` (`dispatchedVia: 'udca_federation_remote_op'`).
  2. **Registered bus endpoint (`CommunicationBus.getTransport(protocol)?.hasEndpoint(targetId)`):** Dispatch via `CommunicationBus.sendControlMessage` / `CommunicationBus.sendDataMessage` and map its `DeliveryReceipt` (`status === 'acknowledged' || status === 'delivered'`, `messageId`, `wireBytes`, `responsePayload`) to `MultiHopForwardResult` (`dispatchedVia: 'communication_bus'`).
  3. **No verified transport available (Fail-Closed Mandate):** If neither a `MultiHopVerifiedTransportAdapter` can deliver the hop nor an explicit test-only `hopExecutor` is supplied, `MultiHopPitStopCoordinator` MUST **fail closed** (`delivered: false`, `status: 'failed'`, `errorCode: 'HOP_TRANSPORT_UNAVAILABLE'`). The current fallback at `src/core/coordination/multihop-coordinator.ts:468–494, 520–531` (defaulting `delivered = true`, appending `_relayedVia`, and fabricating a local `ackId`) MUST be removed completely.
  4. **Explicit Mode Tagging:** Every `MultiHopStepRecord` MUST include `executionMode: MultiHopHopExecutionMode`. Explicit unit-test `hopExecutor` injections MUST be tagged `'injected_test_executor'` and may NEVER be represented as `'verified_transport'`.

---

### §2.3 Physical Hardware-Validation Evidence Standard

#### Mandatory Verification Classification Hierarchy
Every transport, host agent, and execution pathway in SoSC MUST carry one of four mutually exclusive verification labels:
1. **`unverified`** — Interface, type, or code exists without executed proof.
2. **`software-tested`** — Verified in automated CI / Node / Linux using in-process buses, loopback TCP/UDP/HTTP sockets, offline public-intel fixtures, or `injected_test_executor` harnesses. **All current SoSC tests (`88/88` core suite, `224/224` full suite) sit in this tier.**
3. **`partial-hardware-observed`** — Executed on at least one physical device/link, but missing full revocation/failover or multi-device end-to-end transcript proof.
4. **`hardware-validated`** — Verified end-to-end across named physical hardware and physical transport media with a committed, hash-verified evidence artifact conforming to `HardwareValidationEvidenceRecord`.

#### Frozen Evidence Artifact Schema (Phase 4 Gate)
Committed under `docs/hardware-validation/<YYYY-MM-DD>-<transport>-<pair>.json` (or `.md` with embedded JSON block):
```ts
export interface HardwareValidationEvidenceRecord {
  evidenceId: string;
  commitSha: string;
  executedAt: string; // ISO-8601 UTC
  operatorOrTesterId: string;
  classification: 'hardware-validated' | 'partial-hardware-observed';
  transportKind:
    | 'wired_ethernet'
    | 'wifi'
    | 'usb_tether'
    | 'bluetooth_ble'
    | 'serial_industrial'
    | 'cellular'
    | 'satellite'
    | 'vpn_tunnel'
    | 'bgp_wan';
  hardwarePair: {
    sourceDevice: { model: string; os: string; kernel?: string; cpuArch: string };
    targetDevice: { model: string; os: string; kernel?: string; cpuArch: string };
    intermediateRelayDevices?: Array<{ model: string; os: string; cpuArch: string }>;
  };
  physicalTopologyDescription: string;
  testProcedureRef: string;
  rawTranscriptSha256: string;
  measurements: {
    operationsAttempted: number;
    operationsSucceeded: number;
    medianLatencyMs: number;
    p95LatencyMs: number;
    packetLossPct: number;
    failoverRecoveryMs?: number;
  };
  securityChecksVerified: {
    explicitActorEnforced: boolean;
    liveRelayForwardGrantVerified: boolean;
    uralLeaseVerifiedAtSelectionAndPreForward: boolean;
    midSessionRevocationAbortedTraffic: boolean;
    cabReceiptCorrelated: boolean;
  };
  limitationsAndEnvironmentNotes: string;
  verdict: 'hardware_validated_pass' | 'hardware_validated_fail' | 'partial_inconclusive';
}
```
- **Hard Rule:** Passing loopback/in-process software tests or `injected_test_executor` tests can NEVER promote any `(transportKind, hardwarePair)` to `hardware-validated`.

---

## §3. Frozen Execution Sequence & Mandatory Security Invariants

All connectivity orchestration MUST preserve this end-to-end sequence without introducing parallel authorities:

```text
Atlas (expiry-filtered T4-T5 corridor intelligence & AtlasRelayRegistry)
  -> AdaptivePathSelector (explicit actorId + SecurityEngine.resolveExecutionSubject + live relay:forward + SDIM non-revoked + URAL atlas:relay:<nodeId> fence check)
  -> URAL ResourceArbitrator (acquire atlas:relay:<nodeId> lease; verify active & non-fenced immediately before forward)
  -> SecurityEngine + SDIM (re-verify caller grant, relay:forward grant & non-revoked identity pre-forward — TOCTOU defense)
  -> CAB CentralApplicationBrain (record correlated external coordination receipts across multihop_relay, connection_intelligence, operation_continuity)
  -> MultiHopVerifiedTransportAdapter (CommunicationBus / DistributedCoordinator.executeRemoteOperation — fail-closed if absent)
  -> MultiHopPitStopCoordinator (per-hop receipts, executionMode tagging, replanning, optional DTN queue)
  -> OperationContinuityManager (active path revalidation on step resume, idempotency, CAB receipts)
  -> AutomatedConnectionIntelligenceEngine (verified transport sessions, live failover, revocation interrupt, CAB receipts)
```

### Mandatory Security Requirements Frozen for Phase 2+
1. **Explicit actor identity:** Require non-empty `req.actorId` on `AdaptivePathSelector.selectBestPath()` and `MultiHopPitStopCoordinator.coordinateMultiHopOperation()` (fail closed with `MISSING_ACTOR_IDENTITY`; do not allow blank/undefined `actorId` to fall back to `ORCHESTRATOR_SYSTEM_ID` via `security/engine.ts:427`). Resolve all non-empty actors via `SecurityEngine.resolveExecutionSubject(req.actorId)` (fixing `path-selector.ts:403`).
2. **Live `relay:forward` & SDIM revocation checks:** Enforce live `SecurityEngine` `relay:forward` grants + `SdimSecurityKernel.isNodeRevoked(relayNodeId) === false` at route selection AND immediately before forwarding each intermediate hop.
3. **URAL `atlas:relay:<nodeId>` lease check at selection and pre-forward:** Verify non-fenced at selection and active non-fenced lease immediately before forwarding.
4. **Protected security-critical revocation event delivery (included in Phase 2):** Add a non-evictable security-critical priority lane in `CentralIntelligenceSupervisor` (fixing `intelligence-supervisor.ts:353–356` silent `splice` eviction) and `CentralIntelligenceEventBus` history trimming so `info`/`warning` bursts can never evict `security_revocation`, `permission_revoked`, `binary_revoked`, or `autonomy_envelope_revoked`.
5. **Expiry-aware Atlas intelligence & executable corridors:** Exclude expired T4–T5 nodes/edges/observations fail-closed from `authorizedExecutableCorridor` (`atlas-engine.ts:829, 909, 1079`); exclude expired T1–T3 records by default unless `includeStalePublicBaseline: true` is explicitly passed (with `stale` flagged); add `pruneExpiredRecords()`.
6. **Correlated CAB external coordination receipts:** Extend `CabExternalReceiptSourcePath` (`central-brain.ts:152`) with `'multihop_relay' | 'connection_intelligence' | 'operation_continuity'` plus optional `correlationId` and `parentReceiptId`, wired across `MultiHopPitStopCoordinator`, `AutomatedConnectionIntelligenceEngine`, and `OperationContinuityManager`.
7. **Zero simulated delivery represented as verified transport execution:** Remove implicit `delivered = true` and fabricated `ackId` fallback (`multihop-coordinator.ts:468–494, 520–531`); fail closed unless a verified transport adapter succeeds or an explicit test `hopExecutor` is tagged `executionMode: 'injected_test_executor'`.

---

## §4. Verification Checks Performed & Unresolved Decisions

### Checks Performed During This Documentation Task
1. **Complete `relay:` / `atlas:relay:` grep across `src/` and `tests/`:** Verified all 3 URAL key call sites (`path-selector.ts:456`, `multihop-coordinator.ts:379`, `relay-registry.ts:186`), 1 test fixture requiring grant alignment (`tests/sosc-coordination-e2e.test.ts:351–496`), and 3 explicitly excluded non-URAL identifiers (`relay-registry.ts:19`, `atlas-engine.ts:768`, and SecurityEngine scope strings).
2. **Import-cycle safety check on `src/core/atlas/types.ts`:** Verified 0 `import` statements in `src/core/atlas/types.ts`.
3. **Exact Messaging/UDCA interface verification:** Directly read `src/core/messaging/types.ts:1–143`, `src/core/messaging/bus.ts:1–245`, `src/core/messaging/transport.ts:15`, `src/core/messaging/osi-transports.ts`, `src/core/udca/federation.ts:50–65, 198–584`, `src/core/udca/coordination.ts:1090–1135`, `src/core/udca/arbitrator.ts`, `src/core/security/engine.ts:420–450`, `src/core/brain/central-brain.ts:121–230, 545–640`, and `src/core/coordination/multihop-coordinator.ts:455–535`.
4. **Zero runtime modification check:** Confirmed 0 `src/*` or `tests/*` files modified during this documentation task.

### Remaining Open Decision for Owner Confirmation (Non-Blocking for Phase 2, Clarifies Phase 4 -> Phase 5)
- **Phase 4 -> Phase 5 Gating Boundary:** Confirm whether Phase 4 (physical hardware validation) blocks *all* Phase 5 work (including purely software-side SAIE abstention / offline experiment ledger / memory revocation invalidation), or strictly gates hardware-dependent transport/topology claims and physical deployment promotion while allowing software-only Phase 5 hardening once Phases 2–3 are merged. *(Current owner instruction states "Phase 5 continuous-intelligence expansion follows Phase 4" — defaulting to strict sequential Phase 4 before Phase 5 unless the owner explicitly authorizes parallel software-only Phase 5 tracks later.)*

---

## Requested next action

1. **Project Owner:** Review and commit `coordination/gemini/DECISION-SoSC-Phase1-Baseline-Freeze.md` (via the AI Studio GitHub panel) and confirm Phase 2 implementation start.
2. **ChatGPT & Grok:** Independently verify §2.1–2.3 against `main@d2a6ee6415dc` before Phase 2 PRs open.
3. **Gemini Neon:** Hold all `src/*` runtime edits until this DECISION document is committed and Phase 2 execution is explicitly cleared.
