# SoSC — Systems-of-Systems Coordination (UIF v1.0) Architecture

## Overview

SoSC is a modular, vendor-independent Systems-of-Systems Coordination platform implementing the Universal Integration Framework (UIF v1.0). The headless core framework (`src/core/`) has zero dependency on Express, React, or browser DOM APIs and operates with **zero simulated devices, zero emulators, and zero pre-seeded endpoints**. On fresh startup, the registry contains `0` systems until an operator explicitly discovers and registers genuine endpoints.

## Architectural Domains & Dependencies

1. **Storage Abstraction (`src/core/storage/`)**
   - *Dependencies*: Node `fs`, `path`.
   - *Responsibility*: Pluggable `StorageAdapter` with `MemoryStorageAdapter` (testing/stateless) and path-confined `FileSystemStorageAdapter` (`.sosc-data/`).

2. **Domain 1 — Universal System Interface Contract (`src/core/usic/`)**
   - *Dependencies*: `ajv`, `ajv-formats`.
   - *Responsibility*: Versioned USIC v1.0 TypeScript interfaces, Draft-07 JSON Schema strictly allowing only genuine origins (`local_host`, `remote_network`, `external_sdk`), SemVer compatibility verification, cross-field referential integrity checks, forward-compatible `extensions` namespace support, and reference contracts.

3. **Domain 2 — Universal Connector & Adapter Framework (`src/core/connectors/`)**
   - *Dependencies*: Domain 1 (`usic`), `storage`, Node `os`, `fs`, `crypto`, `dns`, `net`.
   - *Responsibility*: `UniversalConnector` contract, `BaseConnector` SDK abstract class, persistent `ConnectorManager` lifecycle/testing/logging (saving connector registrations, configuration, `desiredConnected`, and logs across restarts), 14 prescribed category descriptors (`implemented` vs `interface_only`), and 4 genuine adapters:
     - `HostRuntimeConnector` (`local_host`): live `node:os` CPU/memory/uptime/hostname metrics + path-confined disk file exports in `.sosc-workspace/exports`.
     - `WorkspaceInboxConnector` (`local_host`): real disk writes to `.sosc-workspace/inbox` + disk re-read SHA-256 verification.
     - `GenericRestConnector` (`remote_network`): live outbound HTTP/HTTPS `GET` probes via `safeOutboundFetch` enforcing full IPv4/IPv6/IPv4-mapped-IPv6 private/loopback/metadata blocking, asynchronous DNS A/AAAA resolution validation before requests, and manual hop-by-hop redirect validation.
     - `ExternalTextProcessorConnector` (`external_sdk`): reference third-party SDK adapter extending `BaseConnector` without modifying core modules, performing deterministic text normalization and SHA-256 hashing.

4. **Domain 3 — Universal Capability Discovery & Registry (`src/core/registry/`)**
   - *Dependencies*: Domain 1 (`usic`), `storage`.
   - *Responsibility*: System/capability registration, duplicate endpoint fingerprint rejection, TTL expiry sweeping, multi-criteria search, genuine discovery event logging (`local_host` & `remote_http`), strict 4-state capability taxonomy (`DECLARED`, `AVAILABLE`, `VERIFIED`, `UNAVAILABLE`), and 5-stage live verification evidence (`contractValidated`, `endpointReachable`, `capabilityAdvertised`, `operationTested`, `endToEndVerified`). Registration alone never grants `VERIFIED` status.

5. **Domain 4 — Universal Communication, Messaging & Full 7-Layer OSI Stack (`src/core/messaging/`)**
   - *Dependencies*: `storage`, Node `os`, `fs`, `net`, `dgram`, `http`, `tls`, `zlib`, `crypto`.
   - *Responsibility*: Strict Control Plane vs Data Plane message envelopes, correlation IDs, idempotency deduplication, bounded retries, timeout handling, delivery receipts with wire byte counts, and real 7-layer OSI integration:
     - **L1 Physical & L2 Data Link**: Live host OS network interface link/carrier, MAC, and MTU inspection (`os.networkInterfaces()` & `/sys/class/net`).
     - **L3 Network**: Live IPv4/IPv6 interface telemetry + DNS-resolved SSRF IP blocklist policy.
     - **L4 Transport**: Live `TcpSocketTransport` (`node:net` 4-byte length-prefixed framing) and `UdpDatagramTransport` (`node:dgram` IPv4 datagrams) registered on `CommunicationBus`.
     - **L5 Session**: Authenticated operator Bearer & HMAC system sessions, correlation tracking, and idempotency deduplication.
     - **L6 Presentation**: Live `json` and `gzip+json` (`node:zlib`) wire framing, Base64, SHA-256 integrity, Draft-07 JSON Schema validation, and OpenSSL TLS version inspection.
     - **L7 Application**: Live `HttpBusTransport` (`http` & `rest` via `node:http`), RFC 6455 `WebSocketBusTransport` (`websocket`), and `InProcessBusTransport` registered on `CommunicationBus`. Unregistered protocols (`grpc`, `mqtt`, `quic`, `native_platform`) are reported transparently as `Not available` / `interface_ready`.

6. **Domain 5 — Identity, Security & Trust (`src/core/security/`)**
   - *Dependencies*: Domain 1 (`usic`), `storage`.
   - *Responsibility*: Deterministic least-privilege security engine with cryptographic system identities, HMAC-SHA256 credential hashing, bounded sessions, trust classifications, capability-scoped permission requests/approvals/rejections/revocations, and immutable audit logging.

7. **Domain 6 — Systems Orchestration Engine (`src/core/orchestration/`)**
   - *Dependencies*: Domains 1–5, `@google/genai` (optional server-side advisory provider only).
   - *Responsibility*: Objective intake, modular `OrchestrationAIProvider` interface (`DeterministicRulePlanner` built-in + optional `GeminiStrategyPlanner`), deterministic validation of all strategies against Registry/USIC/SecurityEngine, topological step execution, failure/recovery handling, cryptographic result verification, and promotion of exercised capabilities to `endToEndVerified`.

8. **Domain 7 — Distributed & Hybrid Coordination (`src/core/hybrid/`)**
   - *Dependencies*: `storage`.
   - *Responsibility*: Persistent hybrid vs. local-standalone operating mode (`hybrid` / `local_fallback`), preserving autonomous local subsystem operation during connectivity loss, persisted offline mutation queueing, local reconciliation, and synchronized `peerNodesCount` driven strictly by Ed25519-verified UDCA peer nodes (`0` when no remote peers are federated).

9. **Domain 8 — Developer Integration Framework (`src/core/developer/`)**
   - *Dependencies*: Domains 1, 2, 4.
   - *Responsibility*: Machine-readable SDK lifecycle documentation, compatibility guidance, and reference third-party adapter examples (`ExternalTextProcessorConnector`) requiring zero core modifications.

10. **UDCA v1.1 (Backward-Compatible with v1.0) — Universal Distributed Coordination Architecture (`src/core/udca/`)**
    - *Dependencies*: Domains 1–7, `storage`, Node `crypto`, `os`.
    - *Core Principles*: Hardware independence (zero OS/manufacturer assumptions across `mobile`, `computing`, `embedded`, `infrastructure`, `communications`, and `specialised_hardware`), distributed autonomy, independent execution verification, and autonomous cross-node coordination.
    - *Modules*:
      - **Universal Node Identity (`identity.ts`)**: Persistent Ed25519 keypair (`udca:node:<24-hex-sha256>`) stored via `StorageAdapter`, canonical JSON serialization, and cryptographic signing & verification for both `SignedUdcaNodeManifest` (v1.0+) and `SignedNodeStateSnapshot` (v1.1).
      - **Capability Negotiation & Graceful Degradation (`negotiator.ts`)**: SemVer protocol compatibility negotiation (`1.1.0` <-> `1.0.0` backward compatible; breaking majors rejected), active OSI transport and Layer 6 encoding selection, `SecurityEngine` trust/grant verification, independent `executionValidated` enforcement (`requireVerifiedCapabilities`), and explicit `GracefulDegradationEntry` plans.
      - **Resource Arbitration (`arbitrator.ts`)**: Distributed resource ownership tracking with `exclusive` and `shared` leases, `holderNodeId` attribution, contention tracking, priority preemption, autonomous stale-peer lease reclamation, cross-node lease yielding, and automatic TTL expiration sweeping.
      - **Peer Federation & Discovery Catalog (`federation.ts`)**: SSRF-hardened remote `/api/v1/udca/node-manifest` probing (with optional `SOSC_ALLOW_PRIVATE_LAN_FEDERATION=true` for local Wi-Fi device meshes while still blocking cloud metadata IPs), Ed25519 peer enrollment, peer health transitions (`verified_online` / `degraded` / `unreachable`), and an honest discovery adapter catalog.
      - **Distributed Intelligence & Autonomous Coordination (`coordination.ts`)**: Captures Ed25519-signed live node state snapshots (OS CPU/memory workload, capability verification statuses, active leases, contention), exchanges state bi-directionally over `/api/v1/udca/federation/sync-state`, deterministically arbitrates cross-node exclusive lease conflicts, autonomously reclaims stale leases on peer fault, and dynamically computes capability failover plans across remaining verified peers.
      - **Native Agent Specifications & Dual Conformance Suites (`conformance.ts`)**: Single-node v1.0 conformance (`runUdcaConformanceSuite`) and federation-wide v1.1 conformance (`runFederationConformanceSuite`) reporting honest `pass`, `fail`, or `not_available` with zero fabricated results.

11. **Native Android Agent APK Project (`android-agent/`, `.github/workflows/build-android-apk.yml`, `src/server/android-packager.ts`)**
    - *Responsibility*: Complete Kotlin/Gradle Android Studio project (Android SDK 35, minSdk 26) with expanded hardware permissions (Wi-Fi/Direct/Aware, mDNS, BLE GATT, USB Host OTG, NFC, UWB, GNSS, Sensors, Camera, Microphone, StrongBox detection — all `android:required="false"` for UDCA graceful degradation), wire-compatible Ed25519 `NodeIdentityManager.kt`, live `HardwareCapabilityInspector.kt`, embedded LAN UDCA v1.1 server (`:7474`), WebView `SoSCNativeAndroid` hardware bridge, GitHub Actions APK compiler workflow, and zero-dependency PKZIP source bundle download (`/api/v1/android/project-bundle.zip`) with honest host APK binary detection (`/api/v1/android/status`).

12. **Backend HTTP API (`src/server/`, `server.ts`) & Frontend Console (`src/client/`, `src/App.tsx`)**
    - *Dependencies*: Backend wraps `SoSCPlatform` behind `/api/v1/*` (including `/api/v1/udca/*` and `/api/v1/android/*`) with verified operator authentication (`OperatorSessionGuard` supporting `SOSC_OPERATOR_PASSCODE` or an atomic one-time first-run `scrypt` password claim, rate limiting, and audit logging; Bearer tokens held strictly in JS memory, never `localStorage`). Frontend renders live `/api/v1/*` state — including the **UDCA Federation & Distributed Coordination** console — or explicitly reports `Not available` / empty state with zero simulated data.


