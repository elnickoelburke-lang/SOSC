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
   - *Responsibility*: Persistent single-node hybrid vs. local-standalone operating mode (`hybrid` / `local_fallback`), preserving local subsystem operation, persisted offline mutation queueing, and honest single-node local queue reconciliation (`scope: 'single_node_local_queue'`, `peerNodesCount: 0`).

9. **Domain 8 — Developer Integration Framework (`src/core/developer/`)**
   - *Dependencies*: Domains 1, 2, 4.
   - *Responsibility*: Machine-readable SDK lifecycle documentation, compatibility guidance, and reference third-party adapter examples (`ExternalTextProcessorConnector`) requiring zero core modifications.

10. **Backend HTTP API (`src/server/`, `server.ts`) & Frontend Console (`src/client/`, `src/App.tsx`)**
    - *Dependencies*: Backend wraps `SoSCPlatform` behind `/api/v1/*` with verified operator authentication (`OperatorSessionGuard` supporting `SOSC_OPERATOR_PASSCODE` or an atomic one-time first-run `scrypt` password claim, rate limiting, and audit logging; Bearer tokens held strictly in JS memory, never `localStorage`). Frontend renders live `/api/v1/*` state or explicitly reports `Not available` / empty state with zero simulated data.
