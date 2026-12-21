# SoSC Universal Operational Intelligence, Compilation & Execution Architecture

> **Specification Versions**: `UOIC-IR v1.0.0` · `UECL v1.0.0` · `ARE v1.0.0`  
> **Architectural Consolidation Mandate**: Single coordinated operational intelligence subsystem (`src/core/operations/`) extending and delegating to existing SoSC infrastructure (`CentralApplicationBrain`, `ResourceArbitrator`/URAL, `SdimSecurityKernel`, `SecurityEngine`, `DacpNodeEngine`, `AdaptiveIntelligenceEngine`/SAIE, `UniversalProtocolFabric`/UPF, `UniversalDeviceCapabilityRegistry`/UDCR, `ManufacturerCapabilityRegistry`/MHCR, `PrivilegeExecutionRouter`, `WindowsHostAgentManager`, and `ExecutableActionsEngine`/EAC). Zero duplicate execution engines, capability registries, or competing Central Brains.

---

## 1. Phase 1 Repository Audit & Consolidation Map

Before adding any code, all existing SoSC subsystems were audited directly against source files (not documentation claims):

| Responsibility | Existing SoSC Source Files | Audit Status | Consolidation Decision |
|---|---|---|---|
| Capability definitions & registries (USIC, UDCR, MHCR) | `src/core/registry/registry.ts`, `src/core/discovery/udcr.ts`, `src/core/discovery/ecosystem-registry.ts` | Partial (no two-layer generic-to-vendor operation vocabulary) | **Extend & Unify**: Preserve all 3 registries intact; add `UniversalOperationCatalogue` evaluated live against them |
| Device, OEM, firmware & host architecture detection | `src/core/discovery/udcr.ts`, `src/core/windows/windows-host-agent.ts`, `android-agent/.../HardwareCapabilityInspector.kt` | Implemented | **Preserve & Delegate**: `UECL.inspectTargetEnvironment()` consumes UDCR, `WindowsHostAgentManager`, `PrivilegeExecutionRouter`, and live `node:os` |
| OS compatibility & privilege pathway routing | `src/core/eac/privilege-router.ts`, `src/core/eac/engine.ts` | Implemented | **Preserve & Delegate**: UECL maps verified Linux/Android pathways into Progressive Integration Tiers 1–5 |
| Protocol translation & industrial command framing | `src/core/upf/fabric.ts`, `src/core/upf/industrial-protocols.ts` | Implemented | **Preserve & Delegate**: Layer B Siemens/Rockwell industrial implementations compile directly via `UPF.buildIndustrialCommand()` |
| Intent normalization & typed platform-independent IR | `src/core/orchestration/engine.ts` | Architectural Gap | **New Cohesive Component**: `UniversalOperationCompiler` (`UOIC-IR v1.0`) strictly separating compilation from execution |
| Central Brain coordination, URAL arbitration & failover | `src/core/brain/central-brain.ts`, `src/core/udca/arbitrator.ts`, `src/core/messaging/bus.ts` | Implemented | **Preserve & Delegate**: All USIC operations execute via `CentralApplicationBrain.executeCoordinatedOperation()`; non-USIC operations acquire/release leases via `ResourceArbitrator` |
| Identity, scoped permissions & interrupt-driven revocation | `src/core/sdim/engine.ts`, `src/core/security/engine.ts`, `src/core/dacp/protocol.ts` | Implemented | **Extend & Unify**: Wired `SecurityEngine.setGrantRevocationListener`, `DACP.onRevocationInterrupt`, and `revokePeerAndReclaimLeases` to immediately terminate ARE routines and reclaim URAL leases |
| Autonomous repetitive execution, operating windows & reconnect revalidation | `src/core/eac/engine.ts` | Partial (basic `AutomationRule` only) | **Extend & Unify**: `AutonomousRoutineEngine` (ARE) providing Mode A + Mode B with DAG step dependencies, URAL deferral, retries, stop conditions, and full disconnect/reconnect revalidation |
| Predictive advisory signals & outcome feedback | `src/core/saie/engine.ts` | Implemented | **Preserve & Delegate**: UECL records feedback via `SAIE.recordOutcomeFeedback()`; ARE conditional triggers query SAIE risk predictions strictly in advisory mode |

---

## 2. Architecture & Dependency Map

```
Operator / EAC Console / Authenticated REST API (/api/v1/operations/*)
                         │
                         ▼
       OperationalIntelligenceCoordinator (src/core/operations/index.ts)
        ├── UniversalOperationCatalogue (catalogue.ts)
        │     ├── Layer A: Device-Agnostic Generic Operations (11 core ops)
        │     ├── Layer B: Manufacturer & Platform Implementations (14 bindings)
        │     └── Live 6-State Evaluator (DECLARED | DISCOVERED | AVAILABLE | VERIFIED | AUTHORISED | UNAVAILABLE)
        │           └── reads: CapabilityRegistry, UDCR, UPF, PrivilegeExecutionRouter, SecurityEngine, SDIM
        │
        ├── UniversalOperationCompiler — UOIC (uoic-compiler.ts)
        │     ├── Natural-language & structured intent normalization
        │     ├── Layer A -> Layer B ranking & alternative pathways
        │     ├── Live SDIM / DACP / SecurityEngine / PrivilegeRouter authorization check
        │     ├── Non-mutating URAL resource contention & fence preview
        │     ├── Outputs versioned UOIC-IR v1.0 (strict compile/execute separation)
        │     └── Independent validateIR() schema & compatibility checker
        │
        ├── UniversalExecutionCompatibilityLayer — UECL (uecl-layer.ts)
        │     ├── inspectTargetEnvironment(): OS/arch/SDKs/protocols + Progressive Integration Tiers 1..5
        │     ├── executeCompiledIR():
        │     │     1. Independent UOIC-IR v1.0 validation
        │     │     2. Live SDIM + DACP revocation gate
        │     │     3. Explicit operator approval gate (elevated/critical/mutating ops)
        │     │     4. Mandatory URAL arbitration (CAB delegation for USIC; direct lease for non-USIC)
        │     │     5. Safe non-escalating fallback (never raises integration tier)
        │     │     6. SHA-256 output digest + required field verification + honest provenance
        │     └── Feedback -> SecurityEngine audit + SAIE.recordOutcomeFeedback()
        │
        └── AutonomousRoutineEngine — ARE (are-engine.ts)
              ├── Mode A: executeSingleAction() (compile -> execute -> verify -> terminate)
              ├── Mode B: Persistent autonomous routines (StorageAdapter recovery)
              │     ├── Triggers: scheduled_interval, event_triggered, conditional_trigger, manual_sequence
              │     ├── Operating windows (UTC days/hours) + topological DAG step dependencies
              │     ├── URAL contention deferral + bounded retry/backoff + failure-threshold auto-halt
              │     ├── Stop conditions (maxExecutions, stopAtIso, stopOnOutputEquals)
              │     ├── handleDeviceDisconnect() -> immediate pause + timer disarm
              │     ├── handleDeviceReconnect() -> full SDIM + DACP + UDCR + UOIC revalidation
              │     └── handleRevocationInterrupt() -> immediate termination + URAL lease reclamation
              └── inspectBackgroundServiceCapabilities()
```

---

## 3. Capability Lifecycle & Ground-Truth Provenance Boundaries

- **Six-State Capability Lifecycle**: `DECLARED` → `DISCOVERED` → `AVAILABLE` → `VERIFIED` → `AUTHORISED` (or `UNAVAILABLE`).
  - **Hard Invariant**: `DECLARED` and `DISCOVERED` states **never** authorize execution.
- **Five-Level Ground-Truth Provenance**: `simulated` | `declared` | `discovered` | `physically_available` | `hardware_verified`.
  - Host software inspections (e.g., `node:os`, local USIC connectors, UPF binary frame self-decode) are classified honestly as `physically_available` (or `simulated` when explicitly flagged), never mislabeled as `hardware_verified` physical OEM device verification.
- **Progressive Integration Tiers (1–5)**:
  - **Tier 1 (Application-Level APIs)**: USIC connectors, REST/WebSocket/HTTP bus, Node.js runtime.
  - **Tier 2 (Privileged Native Interfaces)**: Verified Linux `root`/`sudo` or Android Device Owner DPM / Privileged System App (strictly non-transitive).
  - **Tier 3 (OS Services & Authorised Developer Interfaces)**: Verified `systemd`, `polkit`/`pkexec`, ADB bridge, or Shizuku IPC.
  - **Tier 4 (Drivers & HAL)**: Verified Windows Host Agent with WHQL/DSE enabled or UDCR Stage 5 runtime-verified HAL.
  - **Tier 5 (Authorised Firmware & User-Owned Hardware)**: Strictly `reference_only` / fail-closed on host runtime; never emulated or claimed writable without verified OEM signing and physical hardware lock.

---

## 4. EAC Console & REST API Integration

- **EAC Operational Visibility**: Added the **Operational Intelligence** tab inside `src/client/views/EacView.tsx` (implemented in `src/client/components/OperationalIntelligencePanel.tsx`) providing live operator visibility for:
  - UOIC Intent Compiler (dry-run IR inspection) & Mode A Single-Action execution with SHA-256 verification digest.
  - Mode B Autonomous Routine creation, approval, manual trigger, event emission, suspension, resumption, immediate revocation, and run history.
  - Searchable Two-Layer Capability Catalogue (Layer A → Layer B mapping, tier, compatibility status, provenance).
  - UECL Target Environment & Progressive Integration Tiers 1–5.
- **Authenticated REST API (`/api/v1/operations/*`)**:
  - Read-only: `GET /operations/overview`, `GET /operations/audit`, `GET /operations/catalogue`, `GET /operations/environment`, `GET /operations/routines`, `GET /operations/routines/history`.
  - Operator-authenticated mutations (`sessionGuard.requireOperatorSession`): `POST /operations/compile`, `POST /operations/validate-ir`, `POST /operations/execute-single`, `POST /operations/routines`, `POST /operations/routines/:id/{approve,run,suspend,resume,revoke}`, `POST /operations/events/emit`, `POST /operations/devices/:id/{disconnect,reconnect}`.

---

## 5. Verification Boundaries & Outstanding Physical Hardware Validation

### Verified in Automated Host Test Suite (`tests/operational-intelligence.test.ts`)
All 19 operational intelligence test suites run live against the real TypeScript platform, `FileSystemStorageAdapter`, Express REST API, Ed25519 SDIM/DACP cryptography, URAL arbitration, and UPF binary framing — validating intent parsing, Layer A/B mapping, UOIC-IR v1.0 compile/execute separation, independent IR validation, progressive tiers 1–5, Siemens/Rockwell Modbus TCP & OPC-UA frame generation/self-decode, permission enforcement, URAL contention blocking/deferral, Mode A & Mode B DAG execution, operating windows, events, conditionals, retries, failure-threshold auto-halt, SecurityEngine & DACP revocation interrupts, disconnect/reconnect full revalidation, full restart persistence, fail-closed unsupported capabilities, and authenticated REST endpoints.

### Outstanding Physical Hardware Validation (Not Verified on Cloud/Linux Host)
The following integrations remain explicitly gated and require physical hardware in a lab environment before upgrading their provenance to `hardware_verified`:
1. **Physical Industrial PLCs (Siemens S7-1500 / Rockwell ControlLogix)**: Live TCP wire exchange against physical PLC Modbus TCP (port 502) and OPC-UA (port 4840) endpoints (host tests verify binary frame compilation and self-decoding only).
2. **Physical Android Devices (Device Owner DPM, ADB, Samsung Knox)**: Live execution of `mobile.manage_device_policy` against an enrolled physical Android handset running the SoSC Android UDCA Agent.
3. **Physical Windows 11 Host with WHQL/DSE**: Live `windows.inspect_driver_compliance` telemetry reported from an elevated Windows Host Agent with Driver Signature Enforcement active.
4. **Physical SIM/UICC Secure Elements & Tier 5 OEM Firmware**: Hardware-backed PC/SC / OMAPI APDU exchanges and OEM-signed Tier 5 firmware programming under physical target lock.
