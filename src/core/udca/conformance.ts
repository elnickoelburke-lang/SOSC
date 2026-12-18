import crypto from 'node:crypto';
import { CommunicationBus } from '../messaging/bus.js';
import { CapabilityRegistry } from '../registry/registry.js';
import { SecurityEngine } from '../security/engine.js';
import { validateUSICContract } from '../usic/schema.js';
import { ResourceArbitrator } from './arbitrator.js';
import { UniversalNodeIdentityManager, verifySignedNodeManifest } from './identity.js';
import { CapabilityNegotiator, negotiateProtocolVersion } from './negotiator.js';
import {
  ConformanceCheckResult,
  ConformanceReport,
  NativeAgentSpecification,
  UDCA_SPEC_VERSION,
} from './types.js';

/**
 * Hardware-independent Native Agent Specifications for SoSC UDCA.
 * Clearly distinguishes the currently running host runtime from platform agent
 * specifications that have no live device attached to this container.
 */
export const NATIVE_AGENT_SPECIFICATIONS: NativeAgentSpecification[] = [
  {
    agentProfileId: 'agent.infrastructure.node',
    domain: 'infrastructure',
    targetPlatforms: ['linux', 'macos', 'windows'],
    targetArchitectures: ['x86_64', 'arm64', 'riscv64'],
    runtimeStatusInThisHost: 'active_host_runtime',
    identityRequirement: 'Persistent Ed25519 keypair with SHA-256 udca:node:<fingerprint> identity.',
    mandatoryTransports: ['tcp', 'udp', 'http', 'rest', 'websocket'],
    optionalHardwareInterfaces: ['ethernet', 'wifi', 'local_cpu', 'filesystem_storage', 'gpu_compute'],
    degradationPolicy: 'Degrades optional GPU/radio interfaces when absent; preserves core coordination and storage.',
    securityBoundary: 'Least-privilege capability grants, DNS+redirect SSRF enforcement, and path-confined workspace.',
  },
  {
    agentProfileId: 'agent.mobile.android_ios',
    domain: 'mobile',
    targetPlatforms: ['android', 'ios'],
    targetArchitectures: ['arm64', 'arm32'],
    runtimeStatusInThisHost: 'specification_only_no_device_attached',
    identityRequirement: 'Hardware-backed keystore (StrongBox / Secure Enclave) Ed25519 identity.',
    mandatoryTransports: ['websocket', 'http', 'rest'],
    optionalHardwareInterfaces: ['wifi', 'cellular', 'bluetooth_le', 'usb_host', 'local_cpu', 'sensor_bus'],
    degradationPolicy: 'Gracefully degrades when USB host, BLE, or background permissions are revoked by OS.',
    securityBoundary: 'Explicit user consent per hardware interface; zero implicit background access.',
  },
  {
    agentProfileId: 'agent.computing.desktop',
    domain: 'computing',
    targetPlatforms: ['windows', 'linux', 'macos'],
    targetArchitectures: ['x86_64', 'arm64'],
    runtimeStatusInThisHost: 'specification_only_no_device_attached',
    identityRequirement: 'OS keychain-protected Ed25519 device identity.',
    mandatoryTransports: ['tcp', 'udp', 'http', 'websocket'],
    optionalHardwareInterfaces: ['ethernet', 'wifi', 'usb_host', 'gpu_compute', 'local_cpu', 'filesystem_storage'],
    degradationPolicy: 'Falls back from GPU compute to local CPU when discrete accelerator is unavailable.',
    securityBoundary: 'Scoped filesystem roots and explicit operator approval for high-sensitivity scopes.',
  },
  {
    agentProfileId: 'agent.embedded.mcu_rtos',
    domain: 'embedded',
    targetPlatforms: ['rtos_embedded', 'bare_metal'],
    targetArchitectures: ['arm32', 'arm64', 'riscv32', 'riscv64'],
    runtimeStatusInThisHost: 'specification_only_no_device_attached',
    identityRequirement: 'Provisioned Ed25519 key in secure element (ATECC / TPM) or flash.',
    mandatoryTransports: ['udp', 'tcp'],
    optionalHardwareInterfaces: ['sensor_bus', 'industrial_controller', 'mesh_radio', 'bluetooth_le'],
    degradationPolicy: 'Operates autonomously in local_fallback when uplink is intermittent; advertises compact JSON.',
    securityBoundary: 'Signed commands only; hardware watchdog enforces lease TTL release on disconnect.',
  },
  {
    agentProfileId: 'agent.communications.gateway',
    domain: 'communications',
    targetPlatforms: ['linux', 'rtos_embedded'],
    targetArchitectures: ['arm64', 'x86_64', 'mips', 'riscv64'],
    runtimeStatusInThisHost: 'specification_only_no_device_attached',
    identityRequirement: 'Ed25519 gateway node identity with signed peer manifest relay.',
    mandatoryTransports: ['tcp', 'udp', 'http', 'websocket'],
    optionalHardwareInterfaces: ['ethernet', 'wifi', 'cellular', 'satellite', 'mesh_radio'],
    degradationPolicy: 'Routes traffic across highest-availability link; degrades bandwidth-heavy ops on satellite/mesh.',
    securityBoundary: 'Strict network boundary filtering and zero unverified relay forwarding.',
  },
  {
    agentProfileId: 'agent.specialised.industrial',
    domain: 'specialised_hardware',
    targetPlatforms: ['linux', 'rtos_embedded'],
    targetArchitectures: ['arm64', 'arm32', 'x86_64', 'riscv64'],
    runtimeStatusInThisHost: 'specification_only_no_device_attached',
    identityRequirement: 'Dual-verified Ed25519 device identity + operator trust approval.',
    mandatoryTransports: ['tcp', 'http'],
    optionalHardwareInterfaces: ['industrial_controller', 'sensor_bus', 'ethernet'],
    degradationPolicy: 'Read-only telemetry continues if actuator exclusive lease is held or revoked.',
    securityBoundary: 'Exclusive resource lease arbitration mandatory for actuator writes.',
  },
];

/**
 * Live Cross-Platform UDCA Conformance Test Suite.
 * Executes real deterministic checks against the running platform right now.
 * Never fabricates PASS results: checks requiring registered systems return 'not_available' when 0 exist.
 */
export async function runUdcaConformanceSuite(deps: {
  identity: UniversalNodeIdentityManager;
  registry: CapabilityRegistry;
  bus: CommunicationBus;
  security: SecurityEngine;
  negotiator: CapabilityNegotiator;
  arbitrator: ResourceArbitrator;
}): Promise<ConformanceReport> {
  const checks: ConformanceCheckResult[] = [];
  const nodeId = deps.identity.getNodeId();
  const activeTransports = deps.bus
    .getLiveTransportCatalog()
    .filter((t) => t.status === 'active_bus_transport')
    .map((t) => t.protocol);

  // 1. Live Ed25519 Universal Identity & Manifest Signature Check
  {
    const t0 = Date.now();
    try {
      const nonce = crypto.randomBytes(16).toString('hex');
      const sig = deps.identity.signChallenge(nonce);
      const manifest = deps.identity.buildSignedManifest({
        supportedTransports: activeTransports,
        supportedEncodings: ['json', 'gzip+json'],
        registeredSystemCount: deps.registry.listSystems(false).length,
        registeredCapabilityIds: deps.registry.listCapabilities().map((c) => c.capability.capabilityId),
      });
      const verified = verifySignedNodeManifest(manifest);
      const ok = sig.verified && verified.valid;
      checks.push({
        checkId: 'udca.identity.ed25519_manifest',
        category: 'identity',
        title: 'Ed25519 Universal Node Identity & Signed Manifest Verification',
        status: ok ? 'pass' : 'fail',
        durationMs: Date.now() - t0,
        evidence: ok
          ? `Signed & verified challenge nonce and manifest for ${nodeId} (SHA-256=${manifest.payloadSha256.slice(0, 16)}...).`
          : verified.reason || 'Ed25519 signature verification failed.',
      });
    } catch (err) {
      checks.push({
        checkId: 'udca.identity.ed25519_manifest',
        category: 'identity',
        title: 'Ed25519 Universal Node Identity & Signed Manifest Verification',
        status: 'fail',
        durationMs: Date.now() - t0,
        evidence: (err as Error).message,
      });
    }
  }

  // 2. Live USIC v1.0 Hardware-Neutral Contract Conformance
  {
    const t0 = Date.now();
    const systems = deps.registry.listSystems(false);
    if (systems.length === 0) {
      checks.push({
        checkId: 'udca.usic.registered_contracts',
        category: 'contract',
        title: 'Registered System USIC v1.0 Schema & Cross-Reference Validation',
        status: 'not_available',
        durationMs: Date.now() - t0,
        evidence: 'Not available: 0 systems currently registered. Register at least one system to verify live contracts.',
      });
    } else {
      const failures: string[] = [];
      for (const sys of systems) {
        const res = validateUSICContract(sys.contract);
        if (!res.valid) {
          failures.push(`${sys.systemId}: ${res.issues.map((e) => e.message).join('; ')}`);
        }
      }
      checks.push({
        checkId: 'udca.usic.registered_contracts',
        category: 'contract',
        title: 'Registered System USIC v1.0 Schema & Cross-Reference Validation',
        status: failures.length === 0 ? 'pass' : 'fail',
        durationMs: Date.now() - t0,
        evidence:
          failures.length === 0
            ? `Validated ${systems.length} registered system contract(s) with 0 schema or cross-reference errors.`
            : failures.join(' | '),
      });
    }
  }

  // 3. Live SemVer Version Negotiation & Backward Compatibility Check
  {
    const t0 = Date.now();
    const compatMinor = negotiateProtocolVersion(['1.2.0', '1.0.0'], ['1.0.0']);
    const rejectMajor = negotiateProtocolVersion(['2.0.0'], ['1.0.0']);
    const ok = compatMinor.compatible && compatMinor.negotiatedVersion === '1.0.0' && !rejectMajor.compatible;
    checks.push({
      checkId: 'udca.version.semver_negotiation',
      category: 'versioning',
      title: 'SemVer Backward Compatibility & Breaking Major Rejection',
      status: ok ? 'pass' : 'fail',
      durationMs: Date.now() - t0,
      evidence: ok
        ? 'Verified minor backward compatibility (1.2.0 <-> 1.0.0 => 1.0.0) and major incompatibility rejection (2.0.0 <-> 1.0.0).'
        : `Unexpected SemVer negotiation outcome: compat=${JSON.stringify(compatMinor)} reject=${JSON.stringify(rejectMajor)}.`,
    });
  }

  // 4. Live OSI L4/L7 Transport Round-Trip Check
  {
    const t0 = Date.now();
    const systems = deps.registry.listSystems(false);
    if (systems.length === 0) {
      checks.push({
        checkId: 'udca.osi.transport_roundtrip',
        category: 'transport',
        title: 'Live OSI Layer 4 (TCP/UDP) & Layer 7 (WebSocket/HTTP) Dispatch',
        status: 'not_available',
        durationMs: Date.now() - t0,
        evidence: `Not available: 0 active endpoints registered (${activeTransports.length} bus transport adapters ready: ${activeTransports.join(', ')}).`,
      });
    } else {
      const target = systems[0];
      try {
        const tcpRes = await deps.bus.sendControlMessage({
          sourceSystemId: target.systemId,
          targetSystemId: target.systemId,
          messageType: 'discovery',
          transport: 'tcp',
          presentationEncoding: 'gzip+json',
          payload: { conformanceProbe: true },
        });
        const wsRes = await deps.bus.sendControlMessage({
          sourceSystemId: target.systemId,
          targetSystemId: target.systemId,
          messageType: 'discovery',
          transport: 'websocket',
          presentationEncoding: 'gzip+json',
          payload: { conformanceProbe: true },
        });
        const ok = tcpRes.receipt.status === 'acknowledged' && wsRes.receipt.status === 'acknowledged';
        checks.push({
          checkId: 'udca.osi.transport_roundtrip',
          category: 'transport',
          title: 'Live OSI Layer 4 (TCP/UDP) & Layer 7 (WebSocket/HTTP) Dispatch',
          status: ok ? 'pass' : 'fail',
          durationMs: Date.now() - t0,
          evidence: ok
            ? `TCP (L4, ${tcpRes.receipt.wireBytes}B, ${tcpRes.receipt.latencyMs}ms) & WebSocket (L7, ${wsRes.receipt.wireBytes}B, ${wsRes.receipt.latencyMs}ms) acknowledged on ${target.systemId}.`
            : `Transport dispatch failed: tcp=${tcpRes.receipt.status}, ws=${wsRes.receipt.status}.`,
        });
      } catch (err) {
        checks.push({
          checkId: 'udca.osi.transport_roundtrip',
          category: 'transport',
          title: 'Live OSI Layer 4 (TCP/UDP) & Layer 7 (WebSocket/HTTP) Dispatch',
          status: 'fail',
          durationMs: Date.now() - t0,
          evidence: (err as Error).message,
        });
      }
    }
  }

  // 5. Live Capability Negotiation & Graceful Degradation Check
  {
    const t0 = Date.now();
    const systems = deps.registry.listSystems(false);
    if (systems.length === 0) {
      checks.push({
        checkId: 'udca.negotiation.graceful_degradation',
        category: 'negotiation',
        title: 'Capability Negotiation & Graceful Optional Interface Degradation',
        status: 'not_available',
        durationMs: Date.now() - t0,
        evidence: 'Not available: register at least one system to execute live capability negotiation.',
      });
    } else {
      const target = systems[0];
      const firstCap = target.contract.capabilities[0]?.capabilityId;
      if (!firstCap) {
        checks.push({
          checkId: 'udca.negotiation.graceful_degradation',
          category: 'negotiation',
          title: 'Capability Negotiation & Graceful Optional Interface Degradation',
          status: 'not_available',
          durationMs: Date.now() - t0,
          evidence: `Not available: registered system "${target.systemId}" exposes 0 capabilities.`,
        });
      } else {
        const neg = await deps.negotiator.negotiate({
          initiatorSystemId: target.systemId,
          targetSystemId: target.systemId,
          requiredCapabilities: [firstCap],
          optionalCapabilities: ['cap.optional.nonexistent.ble_probe'],
        });
        const ok =
          neg.status === 'negotiated_degraded' &&
          neg.matchedRequired.length === 1 &&
          neg.degradedOptional.length === 1;
        checks.push({
          checkId: 'udca.negotiation.graceful_degradation',
          category: 'negotiation',
          title: 'Capability Negotiation & Graceful Optional Interface Degradation',
          status: ok ? 'pass' : 'fail',
          durationMs: Date.now() - t0,
          evidence: neg.summary,
        });
      }
    }
  }

  // 6. Live Resource Ownership & Exclusive Lease Arbitration Check (zero leftover state)
  {
    const t0 = Date.now();
    const probeResource = `conformance.ephemeral.${crypto.randomBytes(4).toString('hex')}`;
    const first = await deps.arbitrator.requestLease({
      resourceKey: probeResource,
      ownerSystemId: nodeId,
      requesterSystemId: 'conformance.requester.a',
      mode: 'exclusive',
      priority: 50,
      ttlSeconds: 30,
      purpose: 'UDCA conformance exclusivity check',
    });
    const conflict = await deps.arbitrator.requestLease({
      resourceKey: probeResource,
      ownerSystemId: nodeId,
      requesterSystemId: 'conformance.requester.b',
      mode: 'exclusive',
      priority: 50,
      ttlSeconds: 30,
      purpose: 'UDCA conformance conflict check',
    });
    if (first.lease) {
      await deps.arbitrator.deleteLeaseRecord(first.lease.leaseId);
    }
    const ok = first.granted && !conflict.granted && conflict.conflictLeaseIds.length === 1;
    checks.push({
      checkId: 'udca.arbitration.exclusive_lease',
      category: 'arbitration',
      title: 'Exclusive Resource Lease Arbitration & Conflict Rejection',
      status: ok ? 'pass' : 'fail',
      durationMs: Date.now() - t0,
      evidence: ok
        ? 'Verified exclusive lease acquisition, conflicting request rejection, and clean lease teardown.'
        : `Unexpected arbitration outcome: first=${first.granted}, conflict=${conflict.granted}.`,
    });
  }

  // 7. Live Least-Privilege Security Enforcement Check
  {
    const t0 = Date.now();
    const authz = await deps.security.authorize({
      subjectSystemId: 'sys.conformance.unregistered',
      targetSystemId: 'sys.conformance.target',
      capabilityId: 'cap.conformance.restricted',
      operationId: 'op.conformance.restricted',
      requiredScopes: ['admin:write'],
    });
    const ok = !authz.allowed;
    checks.push({
      checkId: 'udca.security.least_privilege_deny',
      category: 'security',
      title: 'Default-Deny Least-Privilege Authorization Enforcement',
      status: ok ? 'pass' : 'fail',
      durationMs: Date.now() - t0,
      evidence: ok
        ? `Confirmed unregistered caller denied by SecurityEngine (${authz.reason}).`
        : 'SecurityEngine failed to deny an unauthenticated/unregistered caller.',
    });
  }

  return {
    runId: `conf_${crypto.randomBytes(5).toString('hex')}`,
    executedAt: new Date().toISOString(),
    udcaVersion: UDCA_SPEC_VERSION,
    nodeId,
    summary: {
      total: checks.length,
      passed: checks.filter((c) => c.status === 'pass').length,
      failed: checks.filter((c) => c.status === 'fail').length,
      notAvailable: checks.filter((c) => c.status === 'not_available').length,
    },
    checks,
  };
}
