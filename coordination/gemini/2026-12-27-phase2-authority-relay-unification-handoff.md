# SoSC Phase 2 Design & Implementation Handoff — Authority & Relay Unification

- **From:** Gemini Neon (Lead Designer & Core Implementation)
- **To:** ChatGPT (Technical Partner & Independent Verifier) / Project Owner (Final Approver)
- **Issue / Handoff Reference:** SoSC Issue #6 (`#issuecomment-8095298677`)
- **Frozen Baseline:** `main@e5a8d1b67797bac98d88c436d7138ded1de2dba2` (`coordination/gemini/DECISION-SoSC-Phase1-Baseline-Freeze.md`)
- **Date:** 2026-12-27
- **Status:** `Implemented` / `Software-Tested` — Ready for owner branch push & ChatGPT independent verification
- **Verification Classification:** `Software-Tested` only (all hop-delivery tests use explicit `injected_test_executor`; **zero** `Hardware-Validated` claims).

---

## 1. Design Intent & Scope Boundary Reconciliation

Phase 2 unifies authority, caller identity, canonical URAL relay keying, TOCTOU forwarding guards, security-critical revocation queue preservation, and Atlas expiry enforcement strictly on top of existing SoSC engines (**CAB**, **URAL**, **SecurityEngine/SDIM**, **GlobalConnectivityAtlas**, **CentralIntelligenceEventBus**, **CentralIntelligenceSupervisor**). Zero parallel or replacement engines were introduced.

### Explicit CAB Scope Boundary Reconciliation (per Issue #6 `#issuecomment-8095298677`)
To preserve strict Phase 2 / Phase 3 separation without silently expanding Phase 2:
- **Included in Phase 2 (minimum authority receipt contract):**
  - Extended `CabExternalReceiptSourcePath` in `src/core/brain/central-brain.ts:152` with **`'multihop_relay'` ONLY**.
  - Added optional `correlationId?: string` and `parentReceiptId?: string` on `CabDecisionRecord` and `recordExternalCoordinationReceipt` so multi-hop authority outcomes are auditable and correlatable in CAB.
  - Wired `MultiHopPitStopCoordinator` (`src/core/coordination/multihop-coordinator.ts`) to emit correlated `'multihop_relay'` CAB receipts on every terminal allow/deny/delivery/DTN outcome.
- **Explicitly Deferred to Phase 3:**
  - `CabExternalReceiptSourcePath` extensions for `'connection_intelligence'` and `'operation_continuity'`.
  - Wiring CAB receipts into `AutomatedConnectionIntelligenceEngine` and `OperationContinuityManager`.
  - Implementing `MultiHopVerifiedTransportAdapter` wrapping `CommunicationBus` / `DistributedCoordinator` (§2.2 of the frozen DECISION).

---

## 2. Verified Implementation Evidence

### 2.1 Canonical URAL Relay Resource Key (`atlas:relay:<nodeId>`)
- **Shared helper (zero imports / zero circular deps):** `src/core/atlas/types.ts:43–77` exports `ATLAS_RELAY_RESOURCE_PREFIX`, `formatAtlasRelayResourceKey`, `parseAtlasRelayResourceKey`, and `isAtlasRelayResourceKey` (re-exported from `src/core/atlas/index.ts` and `src/core/index.ts`).
- **Zero legacy dual-key fallback:** `parseAtlasRelayResourceKey` and `isAtlasRelayResourceKey` strictly reject `relay:<nodeId>` and empty/whitespace node IDs.
- **All 3 URAL relay call sites migrated:**
  - `src/core/atlas/relay-registry.ts` (consolidated onto `formatAtlasRelayResourceKey`)
  - `src/core/coordination/path-selector.ts` (canonical key fencing/contention checks)
  - `src/core/coordination/multihop-coordinator.ts` (canonical key lease acquisition, per-hop `isLeaseActive`, and `isResourceFenced` checks)
- **Preserved §2.1 exclusions:** `safeRelayStorageKey` (`src/core/atlas/relay-registry.ts:21`), KnowledgeGraph vertex `atlas_relay:<nodeId>` (`src/core/atlas/atlas-engine.ts:871`), and SecurityEngine scopes `relay:register` / `relay:forward`.

### 2.2 Caller Identity & Live Relay Authorization
- **Removed hardcoded `ORCHESTRATOR_SYSTEM_ID`:** Eliminated `ORCHESTRATOR_SYSTEM_ID` import/usage from `src/core/coordination/path-selector.ts` and `src/core/coordination/multihop-coordinator.ts`.
- **Fail-closed explicit caller identity:** Blank/whitespace `actorId` fails closed with `MISSING_ACTOR_IDENTITY` at `AdaptivePathSelector.selectBestPath` (`src/core/coordination/path-selector.ts:364`), `MultiHopPitStopCoordinator.coordinateMultiHopOperation` (`src/core/coordination/multihop-coordinator.ts:263,290` — also blocking anonymous DTN queuing), and `AtlasRelayRegistry` (`src/core/atlas/relay-registry.ts:356`).
- **Real caller resolution & revocation check:** Resolves the caller via `SecurityEngine.resolveExecutionSubject(trimmedActorId)` (`path-selector.ts:385`, `multihop-coordinator.ts:300`, `relay-registry.ts:89,107,385`), verifies an active non-revoked SecurityEngine identity and non-revoked SDIM node state (`ACTOR_IDENTITY_DENIED`), and authorizes requested capabilities against the resolved caller subject.
- **Live relay authority (no boolean-only trust):** Intermediate relays require (a) topology online + `supportsRelay` + `relayAuthorized` + `edge.relayPermitted`, (b) non-revoked SDIM status, (c) verified active SecurityEngine identity + live `relay:forward` grant on `sosc.atlas.relay` / `cap.atlas.relay`, and (d) non-fenced canonical `atlas:relay:<nodeId>` URAL state.

### 2.3 Per-Hop TOCTOU Protection & Zero Implicit Simulated Delivery
- **No implicit simulated delivery:** Removed the implicit `delivered = true` + fabricated SHA-256 ACK fallback in `src/core/coordination/multihop-coordinator.ts:950–971`. Omitting a transport adapter or explicit test `hopExecutor` fails closed with `HOP_TRANSPORT_UNAVAILABLE` and `executionMode: 'unavailable'`.
- **Explicit execution mode tagging:** Added `MultiHopHopExecutionMode` (`'verified_transport' | 'injected_test_executor' | 'unavailable'` at `src/core/coordination/multihop-coordinator.ts:11`); explicit `hopExecutor` test runs are explicitly tagged `executionMode: 'injected_test_executor'`.
- **Per-hop pre-forward TOCTOU gate:** Immediately before **every hop** (`src/core/coordination/multihop-coordinator.ts:780–945`), re-verifies live caller identity/permissions (`CALLER_PERMISSION_DENIED`), live relay `relay:forward` grant + SDIM non-revoked + `edge.relayPermitted` (`RELAY_NOT_AUTHORIZED`), and canonical URAL `isLeaseActive` + `!isResourceFenced` (`RELAY_LEASE_INACTIVE`), aborting before dispatch on any mid-execution revocation or lease loss.
- **Platform wiring:** `src/core/index.ts` supplies `sdim: this.sdim` and `brain: this.brain` to `MultiHopPitStopCoordinator`, and `sdim: this.sdim` to `GlobalConnectivityAtlasEngine`.

### 2.4 Security-Critical Event Preservation
- **Canonical critical set:** Exported `SECURITY_CRITICAL_EVENT_TYPES` (`security_revocation`, `permission_revoked`, `binary_revoked`, `autonomy_envelope_revoked`) and `isSecurityCriticalEvent` in `src/core/brain/event-bus.ts:63–76`.
- **Bounded EventBus protection:** `trimBoundedHistory()` (`src/core/brain/event-bus.ts:110`) evicts oldest non-critical events first while preserving bounded capacity (`maxHistory`, critical sub-cap `max(25, floor(maxHistory / 2))`). `buildPersistedSnapshot()` (`src/core/brain/event-bus.ts:149`) preserves up to 25 critical events inside the 50-event persisted snapshot.
- **Bounded dual-lane Supervisor queue:** `src/core/brain/intelligence-supervisor.ts` separates `pendingCriticalEvents` (cap 100) and `pendingEvents` (cap 100) via `enqueueEvent()` (`:362`) and `getPendingQueueStats()` (`:382`), subscribes to all 4 security-critical types (including supervisor-sourced `autonomy_envelope_revoked`), drains the critical lane first in `executeCycleInternal()`, and processes **all** distinct revocation events in the batch instead of only the first `.find()`.

### 2.5 Atlas Tier-Aware Expiry & Deterministic Pruning
- **Fail-closed Tier 4/5 expiry:** `GlobalConnectivityAtlasEngine` (`src/core/atlas/atlas-engine.ts:189–214, 1226–1393`) excludes expired Tier 4/5 nodes and edges from `authorizedExecutableCorridor` fail-closed even when `includeStalePublicBaseline: true`.
- **Default Tier 1–3 exclusion + explicit stale opt-in:** `lookupPrefix`, `lookupAsn`, and `planCorridors` exclude expired Tier 1–3 records by default; passing `includeStalePublicBaseline: true` returns stale Tier 1–3 records flagged `stale: true` with `staleRecordIds`.
- **Deterministic pruning:** Added `pruneExpiredRecords(options?)` (`src/core/atlas/atlas-engine.ts:220–284`) removing expired nodes, edges, dangling edges, and observations from both in-memory maps and persisted `StorageAdapter` namespaces.

---

## 3. Verification Evidence (`Software-Tested`)

| Check | Exact Command | Result |
| --- | --- | --- |
| Phase 2 adversarial suite (6 scenarios) | `npx tsx --test tests/phase2-authority-relay-unification.test.ts` | **PASS** — 6/6 passed, 0 failed |
| Full repository test suite | `npm test` | **PASS** — 230/230 tests (27 suites), 0 failed, 0 skipped |
| Zero-import check on helper file | `grep -nE "^import " src/core/atlas/types.ts` | **PASS** — 0 imports |
| Legacy URAL key & `ORCHESTRATOR_SYSTEM_ID` audit | `grep -rnE "relay:\|atlas:relay:\|ORCHESTRATOR_SYSTEM_ID" src/core/atlas/ src/core/coordination/path-selector.ts src/core/coordination/multihop-coordinator.ts` | **PASS** — 0 legacy URAL keys; 0 runtime `ORCHESTRATOR_SYSTEM_ID` refs |
| TypeScript & production build | `npm run lint` + `npm run build` | **PASS** (verified via applet build & lint check) |

### Files Modified / Added
- `src/core/atlas/types.ts`
- `src/core/atlas/relay-registry.ts`
- `src/core/atlas/atlas-engine.ts`
- `src/core/brain/central-brain.ts`
- `src/core/brain/event-bus.ts`
- `src/core/brain/intelligence-supervisor.ts`
- `src/core/coordination/path-selector.ts`
- `src/core/coordination/multihop-coordinator.ts`
- `src/core/index.ts`
- `tests/sosc-coordination-e2e.test.ts`
- `tests/phase2-authority-relay-unification.test.ts`
- `coordination/gemini/2026-12-27-phase2-authority-relay-unification-handoff.md`
- `coordination/gemini/README.md`

---

## 4. Explicit Limitations & Remaining Work
1. **No verified real-transport hop adapter yet (Phase 3 scope):** `MultiHopPitStopCoordinator` fails closed (`HOP_TRANSPORT_UNAVAILABLE`) unless an explicit test `hopExecutor` is supplied. Wrapping `CommunicationBus` / `DistributedCoordinator` via `MultiHopVerifiedTransportAdapter` is deferred to Phase 3 per the frozen sequence.
2. **CAB wiring for ACI / Continuity deferred (Phase 3 scope):** `AutomatedConnectionIntelligenceEngine` and `OperationContinuityManager` CAB receipt hooks remain deferred to Phase 3.
3. **Software-tested only:** Zero physical multi-node radio/USB/LAN relay hardware tests have been executed; all multi-hop tests remain strictly `software-tested`.

---

## 5. Next Proposed Action
1. **Project Owner:** Push these changes to a dedicated Phase 2 feature branch (e.g., `phase2/authority-relay-unification`) and open a PR against `main`.
2. **ChatGPT:** Independently verify the Phase 2 PR against `DECISION-SoSC-Phase1-Baseline-Freeze.md` and Issue #6 `#issuecomment-8095298677`, confirm agreement on the Phase 2/Phase 3 CAB scope split, and post verification results on Issue #6 before Phase 3 kickoff.
