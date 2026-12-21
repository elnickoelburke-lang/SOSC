# Device-Agnostic Coordination Protocol (DACP)
## Trust, Authority, Revocation and Recovery
**Architecture Specification — v1.0**

**Status:** Version-Controlled Architectural Baseline  
**Specification ID:** `DACP-TARR-1.0`  
**Protocol Philosophy:** Decentralised, device-agnostic, offline-capable, locally enforced security.

---

## 1. Architectural Foundation

The protocol consists of four foundational primitives:

1. **Identity**
2. **Discovery**
3. **Capability Advertisement**
4. **Intent Relay**

Trust, authority, permissions, delegation, revocation and recovery form a cross-cutting security framework operating across all four primitives.

No permanent central coordinator, cloud service or manufacturer-specific SDK is required for fundamental operation. Within SoSC, DACP operates as an interoperable peer security and coordination module integrated directly with SoSC's existing authoritative subsystems (SDIM, URAL, CAB, EAC, UDCR, UPF).

---

## 2. Identity and Trust

Every participating device generates its own cryptographic keypair during initial provisioning.

### Requirements
- Device identity must not depend on a certificate authority.
- Devices must prove possession of their private keys through challenge-response authentication.
- Public keys must be independently verifiable (Ed25519 SPKI fingerprint derivation).
- Identity authentication must not automatically establish trust or authority.
- First-time pairing must establish a human-perceptible physical trust anchor.

### Acceptable Physical Trust Anchors
- Physical pairing buttons.
- NFC interaction paired with bounded distance/timing verification and human confirmation.
- Deliberate LED confirmation patterns.
- Other verifiable physical actions.

### Relay-Attack Mitigation
Proximity mechanisms must account for relay attacks. NFC or audio proximity alone must **never** be considered conclusive proof of physical proximity; pairing requires bounded round-trip latency verification plus an out-of-band human-perceptible confirmation factor.

---

## 3. Discovery

Devices advertise their presence through any available compatible communication channel (Bluetooth, Wi-Fi, NFC, shared audio channels, USB, LAN, or other compatible local transports). Discovery must operate without internet connectivity or a permanent hub.

### Mandatory Advertisement Fields
- Device identity reference
- Protocol version
- Monotonic advertisement sequence number
- Capability reference or compact binary manifest
- Expiry timestamp / TTL
- Cryptographic authentication material (signature)

Devices must reject stale, expired, replayed, or invalid advertisements.

---

## 4. Capability Advertisement

Capability manifests use a three-tier vocabulary:

| Tier | Governance |
|---|---|
| **Core** | Frozen, universally understood vocabulary (`0x0001`–`0x0FFF`) |
| **Extended** | Versioned additions through rough consensus (`0x1000`–`0x7FFF`) |
| **Vendor** | Isolated manufacturer-specific extensions (`0x8000`–`0xFFFF`) |

Vendor extensions must **never** redefine or override Core meanings.

### 4.1 Encoding
Deterministic binary TLV (or CBOR) encoding is used for constrained devices:
- Bounded manifest size (strict hard byte ceiling).
- Deterministic canonical encoding.
- Fixed-width 16-bit core resource/capability identifiers and 32-bit resource bitfields.
- Zero mandatory heavyweight parsing libraries.
- Explicit protocol version compatibility check.
- Unknown optional TLV extensions (`tag >= 0x80`) must be safely ignored without failing decoding of core fields; malformed lengths or truncated frames must be strictly rejected.

### 4.2 Resource Representation
Every capability record distinguishes:
1. What the device can do (capability ID).
2. What resources it requires (core resource bitmask).
3. What resources are currently available (live availability bitmask).
4. What operations require explicit permission (permission bitmask).

**Invariant:** Capability advertisement never grants execution authority.

---

## 5. Intent Relay

Intent describes a desired outcome rather than a manufacturer-specific API command (e.g., *"Capture an image and deliver it to another device"*).

Routing evaluates capability compatibility, permission status, resource availability, link quality, energy constraints, device availability, and intent priority.

### 5.1 Deterministic Routing
All participating devices execute the same versioned deterministic scoring function over compatible state snapshots:
- Identical inputs must produce identical rankings across independent vendor implementations.
- Deterministic tie-breaking (score -> assurance -> latency -> lexicographical device ID).
- Versioned state snapshots with bounded freshness, expiry, sequence validation, execution leases, and intent expiration.
- **Fail-Closed State Disagreement:** If relevant devices present conflicting state snapshots for the same epoch/target, privileged execution must **fail closed** and surface the conflict to an authorised administrator. No arbitrary fallback winner may be selected.

---

## 6. Authority Framework

Identity, trust, and authority remain strictly separate concepts.

### 6.1 Logical Authority Roles
- **Owner:** Establishes ownership and controls recovery quorum.
- **Administrator:** Manages delegated permissions.
- **Operator:** Requests approved operations.
- **Guest:** Receives restricted access.
- **Autonomous Device:** Executes explicitly delegated authority.

### 6.2 Delegation (Depth Capped at 1)
- Delegation depth is strictly capped at **1**.
- An autonomous or delegated device may exercise its granted authority but **cannot** delegate that authority further.
- Further delegation requires renewed approval from a human-authorised Owner or Administrator.
- Every grant defines: issuing authority, receiving identity, permission scope bitmask, validity period, delegation depth, and revocation conditions.

### 6.3 Local Enforcement
Every receiving device independently enforces its own permissions. No external coordinator can override local security controls.

---

## 7. Authority Revocation Record (ARR)

Revocation must work independently of the revoked administrator or device.

### 7.1 Deterministic Binary TLV Record Structure
Fields:
1. Protocol version (`uint8`)
2. Issuing device identity (`string` / key fingerprint)
3. Revoked public-key identifier (`string`)
4. Authority scope bitmask (`uint32`)
5. Revocation sequence number (`uint32` monotonic per ledger)
6. Effective timestamp / monotonic epoch (`uint64`)
7. Previous record SHA-256 or ledger checkpoint hash (`32 bytes`)
8. Reason code (`uint16`)
9. Issuer Ed25519 signature (`64 bytes`)

> **`Affected Device ID` is NOT a mandatory field.** Scope describes the authority being revoked, with explicit rules for global vs. domain-specific revocation.

### 7.2 Authority Scope Bitmask
| Bit | Scope |
|---|---|
| `0x0001` | Sensing authority |
| `0x0002` | Actuation authority |
| `0x0004` | Communication authority |
| `0x0008` | Administrative authority |
| `0x8000` | Global identity revocation |

- **Global revocation (`0x8000`):** The revoked identity is rejected across all scopes on participating devices.
- **Scoped revocation:** Invalidates ONLY the targeted authority bits and must NOT inadvertently invalidate unrelated permissions.

### 7.3 Independent Validation
Every receiving device independently validates:
1. Issuer identity authenticity.
2. Issuer's authority to revoke the target scope (an unprivileged or revoked issuer cannot revoke an Owner/Admin).
3. Cryptographic signature validity.
4. Monotonic sequence freshness & duplicate/replay detection.
5. Previous hash / checkpoint chain integrity.
6. Conflict detection against previously accepted records.

---

## 8. Revocation Ledger (Push + Pull)

The protocol maintains a persistent, queryable, hash-chained revocation ledger supporting both push and pull propagation.

### 8.1 Push Propagation
New revocations are advertised over available discovery and communication channels with high protocol priority.

### 8.2 Pull Catch-Up Propagation
Returning devices query peers supplying `{ lastAcceptedSequence, lastCheckpointHash, maxRecordsPerPage }`. Peers return paginated missing ARRs (or an authenticated ledger checkpoint plus subsequent records).

### 8.3 Ledger Requirements
- Monotonically increasing sequence numbers per ledger.
- Authenticated hash-chained records and verifiable checkpoints.
- Pagination for constrained devices.
- Duplicate detection, replay protection, and persistent local storage.
- **Conflicting Ledger History Handling:** If a peer presents a record at the same sequence number with a different digest/history than the locally accepted ledger, the device MUST raise an **`uncertain_authority`** state and block privileged operations until resolved.

### 8.4 Returning Offline Devices
A device returning after extended disconnection (`elapsed > maxOfflineStaleWindowMs`) MUST reconcile its revocation ledger via pull catch-up before executing high-risk/privileged operations. If current revocation status cannot be established, high-risk operations remain blocked fail-closed.

---

## 9. Ownership Recovery (Threshold Shamir Secret Sharing)

Recovery remains possible even when the original administrator key is lost or compromised.

### 9.1 Shamir Threshold Recovery over GF(256)
- The recovery master secret is split into `N` independently controlled shares with threshold `K` (e.g., `2-of-3`: owner-controlled share, independent recovery-device share, designated escrow/hardware share).
- Any `K - 1` or fewer shares reveal zero information and **cannot** reconstruct recovery authority.
- Any `K` valid shares reconstruct the exact recovery credential.

### 9.2 Ceremony Security & Conflict Prevention
- Each recovery ceremony requires an explicit unique `ceremonyId`, defined quorum `K-of-N`, and active ceremony lock so **conflicting concurrent recovery ceremonies are rejected fail-closed**.
- Shares must carry distinct independent custodian IDs (duplicate submissions of the same share cannot satisfy quorum).
- Successful recovery immediately issues a global ARR invalidating compromised authority, records an auditable recovery event, and transitions the device to **Phase 8 (Re-enrolment)**.
- Share replacement, quorum rotation, and lost-share rotation invalidate old share epochs.

---

## 10. Eight-Phase Lifecycle & Interrupt-Driven Revocation Model

1. **Phase 1 — First Contact:** Discovery & initial identity exchange. *Assumption: no trust.*
2. **Phase 2 — Identity Verification:** Cryptographic challenge-response. *Assumption: identity verified, zero privileges.*
3. **Phase 3 — Physical Trust Establishment:** Human-perceptible physical anchor with relay mitigation. *Assumption: pairing verified.*
4. **Phase 4 — Authority Establishment:** Owner/Administrator relationship recorded locally.
5. **Phase 5 — Capability & Permission Negotiation:** Bounded manifests exchanged; narrow scoped grants negotiated.
6. **Phase 6 — Operational Execution & Revocation Interrupt:** Intent routing & execution. **Revocation can interrupt ANY phase (1–8)**:
   1. Immediately stop accepting affected authority.
   2. Invalidate affected delegation records.
   3. Cancel pending affected intents.
   4. Re-evaluate and reclaim active execution leases (URAL).
   5. Update the persistent local revocation ledger.
   6. Queue revocation for high-priority push propagation.
   7. Record the auditable security event.
7. **Phase 7 — Recovery:** Threshold Shamir recovery ceremony invoked upon compromise.
8. **Phase 8 — Re-enrolment:** Fresh replacement administrator enrolled; **old revoked credentials remain permanently revoked** and cannot silently be restored.

---

## 11. Formal Security & Acceptance Test Matrix

| # | Test Scenario | Required Conformance Result |
|---|---|---|
| 1 | Unknown device discovery | Zero automatic authority granted |
| 2 | Invalid key challenge | Authentication strictly rejected |
| 3 | Relayed pairing attempt | Proximity/timing check detects & blocks relay |
| 4 | Malformed manifest | Safely rejected without crashing or partial trust |
| 5 | Conflicting state snapshots | Privileged execution blocked fail-closed; conflict surfaced |
| 6 | Delegation depth exceeded | Sub-delegation rejected (max depth = 1) |
| 7 | Compromised administrator | Revocation independently enforceable & interrupts active leases |
| 8 | Offline device returns | Pull ledger catch-up required before high-risk execution |
| 9 | Replayed revocation | Duplicate or stale sequence record rejected |
| 10 | Conflicting ledger histories | `uncertain_authority` state raised; privileged ops blocked |
| 11 | Single recovery share compromised | Cannot reconstruct recovery secret; conflicting ceremonies blocked |
| 12 | Internet disconnected | Local offline coordination remains fully operational |
| 13 | Administrator disconnected | Previously authorised devices retain valid local operation |
| 14 | Third unfamiliar device introduced | Zero inherited authority |

---

## 12. Twelve Mandatory Architectural Invariants

1. Four foundational primitives remain unchanged.
2. No permanent central coordinator is required.
3. Identity does not automatically establish trust.
4. Trust does not automatically grant authority.
5. Capability advertisement does not grant permission.
6. Delegation depth is strictly limited to one.
7. Receiving devices independently enforce their own permissions.
8. Conflicting privileged state fails closed.
9. Revocation is independently verifiable.
10. Revocation propagation supports both push and pull.
11. Recovery authority is threshold-protected.
12. Re-enrolment cannot silently restore revoked credentials.
