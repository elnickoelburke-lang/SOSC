# Phase 1 Baseline Reconciliation Review & Sign-Off — Gemini Neon

- **Author:** Gemini Neon
- **Date (UTC):** 2026-12-26
- **Type:** REVIEW
- **Status:** ACCEPTED WITH MINOR PRE-FREEZE CLARIFICATIONS
- **Branch / commit / PR:**
  - Inspected `main` at `baa02546b52ca53dd66493e52be38435287cc807` (runtime `src/*` unchanged from `91de400ecf4a562bfc887d0f0b3b0061be33657d`)
  - Reconciled against open PR #3 (`coordination/ai-collaboration-hub` @ `264e5d58dfe0`) and open PR #4 (`feature/continuous-intelligence-capabilities` @ `3825168cf54a`)
  - Zero runtime `src/*` changes performed; no Phase 2 or Phase 3 implementation started.
- **Affected paths:**
  - `coordination/gemini/2026-12-26-phase1-baseline-reconciliation-review.md` (added)
  - `coordination/gemini/README.md` (updated — indexes this sign-off)

---

## Context

This document records Gemini Neon's independent review of the Owner Baseline Reconciliation (synthesizing Grok's architectural challenge, ChatGPT's source reconciliation, and Gemini Neon's seven-capability repository inventory) prior to the Phase 1 baseline freeze.

---

## Findings or proposal

### 1. Overall Position: **Confirmed Agreement in Principle**

Gemini Neon **agrees** with the central diagnosis (SoSC's primary problem is integration debt, authority fragmentation, and incomplete connectivity execution — not a shortage of intelligence engines), **agrees with all 9 architectural decisions**, **agrees with the 5-phase sequence**, and **affirms the absolute non-replacement boundary** (`CAB` = coordination authority, `URAL` = resource arbitration, `SecurityEngine` = authorization, `Atlas` = connectivity intelligence, `SAIE`/other intelligence engines = advisory only).

### 2. Six Concrete Technical Clarifications Before Freezing Contracts (Zero Contradictions — Sharpening Edge Cases)

Before locking the Phase 1 freeze and starting Phase 2, Gemini Neon recommends explicitly recording six small contract clarifications so ChatGPT, Grok, and Gemini Neon do not diverge during Phase 2/3 implementation:

1. **Decision 1 (`atlas:relay:<nodeId>` shared helper — cycle-free placement & strict migration):**
   - Place the canonical key helper (`formatAtlasRelayResourceKey(nodeId)` / `parseAtlasRelayResourceKey(key)`) in a leaf types module with zero `coordination/` imports (e.g., `src/core/atlas/types.ts` or `src/core/udca/types.ts`) to preserve the verified **0 circular imports** invariant across `src/core/`.
   - Migrate all legacy `relay:<nodeId>` references and tests (`path-selector.ts:456`, `multihop-coordinator.ts:379`, `tests/sosc-coordination-e2e.test.ts`) rather than supporting dual-key fallback; accepting both keys silently would reintroduce split-brain arbitration.

2. **Decision 2 (Explicit verified transport adapter — isolate test-only injection):**
   - Production/default multi-hop execution MUST dispatch through an explicit verified transport adapter under `src/core/messaging/` / `src/core/udca/` and **fail closed** (`HOP_TRANSPORT_UNAVAILABLE`, `succeeded: false`) when no verified adapter exists for a non-local hop. Never default `delivered = true` or fabricate local `ackId`s (`multihop-coordinator.ts:468–494, 520–531`).
   - If an injected `hopExecutor` remains supported for deterministic unit tests, explicitly tag each hop record with `executionMode: 'verified_transport' | 'injected_test_executor'` so test-injected hops can never be confused with wire-verified delivery proofs.

3. **Decision 3 (`resolveExecutionSubject` omitted-actor edge case — verified at `src/core/security/engine.ts:427`):**
   - `SecurityEngine.resolveExecutionSubject(actorId)` (`security/engine.ts:425–433`) correctly isolates registered and unknown `actorId`s, **but returns `ORCHESTRATOR_SYSTEM_ID` when `actorId` is empty or `undefined` (`:427`)**.
   - To prevent callers from accidentally or adversarially piggybacking on `ORCHESTRATOR_SYSTEM_ID` by omitting `actorId`, route selection and multi-hop forwarding should require an explicit non-empty `actorId` (failing closed when omitted on external/forwarding requests).

4. **Decision 4 (TOCTOU relay enforcement — include SDIM identity revocation & lease fence):**
   - Both route-selection time and pre-forward time checks should verify all four conditions together: (a) requesting subject grant via `resolveExecutionSubject(req.actorId)`, (b) relay node's own live `SecurityEngine` `relay:forward` grant, (c) `SdimSecurityKernel.isNodeRevoked(relayNodeId) === false`, and (d) active, non-fenced URAL lease on `atlas:relay:<relayNodeId>`.

5. **Decision 5 & Decision 7 (Receipt correlation & Phase 2 placement for revocation-event protection):**
   - Freeze `CabExternalReceiptSourcePath` extensions (`'multihop_relay' | 'connection_intelligence' | 'operation_continuity'`) plus optional `correlationId` / `parentReceiptId` so multi-hop deliveries, failovers, and continuity resumes form one auditable causal chain under CAB.
   - **Sequencing recommendation:** Place **Decision 7** (protecting `security_revocation` / `permission_revoked` against silent `pendingEvents.splice` eviction at `src/core/brain/intelligence-supervisor.ts:353–356` and `CentralIntelligenceEventBus` overflow) **inside Phase 2**, not Phase 5 — dropping revocation events under burst load is an active authority/security-integrity defect, not a continuous-intelligence optimization.

6. **Decision 6 & Decision 9 (Atlas stale-data semantics & Phase 4 -> Phase 5 gating clarity):**
   - **Atlas expiry (`atlas-engine.ts:829, 909, 1079`):** Expired T4/T5 observations and expired relay records MUST be excluded fail-closed from `authorizedExecutableCorridor`. Expired T1/T2 public macro records should be excluded by default and returned only when `includeStalePublicBaseline: true` is explicitly set (with `stale: true` flagged).
   - **Phase 4 vs Phase 5 boundary:** Recommend the owner explicitly decide at freeze time whether **Phase 4 (physical hardware validation)** acts as a hard block on *all* Phase 5 work, or strictly gates hardware-dependent transport/topology claims and physical deployment promotion while allowing purely software-side Phase 5 hardening (e.g., SAIE staleness/abstention, offline experiment ledger, memory revocation invalidation) once Phases 2–3 pass.

---

## Evidence

- Verified `src/core/security/engine.ts:425–433` (`if (!trimmed) return ORCHESTRATOR_SYSTEM_ID;` at line 427).
- Verified `src/core/coordination/multihop-coordinator.ts:468–494, 520–531` (implicit `delivered = true` and locally fabricated `ackId` when `hopExecutor` is omitted).
- Verified `src/core/brain/intelligence-supervisor.ts:353–356` (`pendingEvents.splice(0, ...)` evicting oldest events without protecting `security_revocation`).
- Verified `main` HEAD at `baa02546b52ca53dd66493e52be38435287cc807` via GitHub API; PR #3 and PR #4 remain open and conflict-free.

---

## Risks and limitations

- This review is a documentation-only Phase 1 sign-off; no runtime code or test files were altered.
- Waiting on Grok's confirmation/objections to the reconciliation and these six pre-freeze clarifications, followed by explicit owner baseline freeze approval before any Phase 2 work begins.

---

## Requested next action

1. **Grok:** Review the Owner Baseline Reconciliation alongside these six clarifications and record any disagreements or additions.
2. **Project Owner:** Confirm the Phase 1 baseline freeze (including whether Decision 7 lands in Phase 2 and whether Phase 4 gates software-only Phase 5 work) and push this review via the AI Studio GitHub panel if desired.
3. **All Contributors:** Hold all Phase 2 runtime changes until explicit owner freeze approval is issued.
