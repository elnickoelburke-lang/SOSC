import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  asnNodeId,
  cableNodeId,
  facilityNodeId,
  FileSystemStorageAdapter,
  ixpNodeId,
  MemoryStorageAdapter,
  probeNodeId,
  SoSCPlatform,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function grantRelayForward(platform: SoSCPlatform, systemId: string): Promise<string> {
  const req = await platform.security.requestPermission({
    subjectSystemId: systemId,
    targetSystemId: 'sosc.atlas.relay',
    capabilityId: 'cap.atlas.relay',
    requestedScopes: ['relay:forward'],
    justification: 'Explicit opt-in participating SoSC relay authorization',
    requestedBy: 'op.atlas',
  });
  const approved = await platform.security.approvePermissionRequest(
    req.requestId,
    'op.atlas',
    'Approved verified participating relay'
  );
  return approved.grant.grantId;
}

test('Atlas 1: Public intelligence ingestion (BGP/RIS, CAIDA AS-Rel, PeeringDB, RIR IPv4/IPv6, submarine cables, RIPE Atlas) + LPM lookup', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    const bgpSummary = await platform.atlas.ingestRipeRisBgp(
      [
        {
          prefix: '198.51.100.0/24',
          originAsn: 64512,
          asPath: [3356, 174, 64512],
          collector: 'rrc00',
          rpkiStatus: 'valid',
        },
        {
          prefix: '198.51.100.128/25',
          originAsn: 64513,
          asPath: [3356, 64513],
          collector: 'rrc01',
          rpkiStatus: 'valid',
        },
        {
          prefix: '2001:db8:42::/48',
          originAsn: 64512,
          asPath: [3356, 64512],
          collector: 'rrc00',
          rpkiStatus: 'valid',
        },
      ],
      'fixture:ripe-ris'
    );
    assert.ok(bgpSummary.nodesAddedOrUpdated >= 5);
    assert.ok(bgpSummary.edgesAddedOrUpdated >= 4);

    const caidaSummary = await platform.atlas.ingestCaidaAsRelationships(
      [
        '# CAIDA AS-Rel fixture',
        '3356|64512|-1|bgp',
        '3356|64513|-1|bgp',
        '64512|64513|0|bgp',
      ].join('\n'),
      'fixture:caida'
    );
    assert.equal(caidaSummary.edgesAddedOrUpdated, 3);

    await platform.atlas.ingestPeeringDb(
      {
        ixps: [{ id: 18, name: 'LINX LON1', city: 'London', countryCode: 'GB' }],
        facilities: [{ id: 34, name: 'Equinix LD8', city: 'London', countryCode: 'GB', operator: 'Equinix' }],
        memberships: [
          { asn: 64512, organization: 'Example Edge Net', ixpId: 18, facilityId: 34, speedMbps: 100000 },
          { asn: 64513, organization: 'Example Transit Sub', ixpId: 18, speedMbps: 10000 },
        ],
      },
      'fixture:peeringdb'
    );

    await platform.atlas.ingestRirAllocations(
      [
        {
          cidr: '198.51.100.0/24',
          registry: 'RIPE',
          countryCode: 'GB',
          organization: 'Example Edge Net Ltd',
          originAsn: 64512,
        },
        {
          cidr: '2001:db8:42::/48',
          registry: 'RIPE',
          countryCode: 'GB',
          organization: 'Example Edge Net Ltd',
          originAsn: 64512,
        },
      ],
      'fixture:rir'
    );

    await platform.atlas.ingestSubmarineCables(
      [
        {
          cableId: 'grace-hopper',
          name: 'Grace Hopper',
          rfsYear: 2022,
          lengthKm: 6250,
          capacityTbps: 352,
          landingPoints: [
            { facilityId: '34', name: 'Equinix LD8 / Bude', city: 'London', countryCode: 'GB' },
            { facilityId: 'ny-bellport', name: 'Bellport Landing', city: 'New York', countryCode: 'US' },
          ],
        },
      ],
      'fixture:telegeography'
    );

    const ripeSummary = await platform.atlas.ingestRipeAtlasMeasurements(
      [
        {
          measurementId: 9001,
          probeId: 50012,
          probeAsn: 64512,
          probeCountryCode: 'GB',
          targetRef: '198.51.100.200',
          targetNodeId: 'atlas:prefix:198.51.100.128/25',
          measurementKind: 'ping',
          reachable: true,
          avgRttMs: 4.2,
          packetLossPct: 0,
        },
      ],
      'fixture:ripe-atlas'
    );
    assert.equal(ripeSummary.observationsRecorded, 1);

    // IPv4 Longest-Prefix Match selects /25 over /24 for 198.51.100.200
    const v4Lookup = platform.atlas.lookupPrefix('198.51.100.200');
    assert.equal(v4Lookup.matchedPrefixes.length, 2);
    assert.equal(v4Lookup.longestPrefixMatch?.cidr, '198.51.100.128/25');
    assert.equal(v4Lookup.matchedPrefixes[0]?.originAsns[0]?.asn, 64513);
    assert.ok(v4Lookup.matchedPrefixes[0]?.upstreamProviders.includes(3356));
    assert.ok(v4Lookup.matchedPrefixes[0]?.peers.includes(64512));
    assert.equal(v4Lookup.matchedPrefixes[0]?.ixps[0]?.nodeId, ixpNodeId(18));
    assert.equal(v4Lookup.matchedPrefixes[0]?.recentObservations[0]?.trafficPayloadInspected, false);

    // IPv6 Longest-Prefix Match
    const v6Lookup = platform.atlas.lookupPrefix('2001:db8:42:1::10');
    assert.equal(v6Lookup.longestPrefixMatch?.cidr, '2001:db8:42::/48');
    assert.equal(v6Lookup.matchedPrefixes[0]?.originAsns[0]?.asn, 64512);

    // ASN lookup aggregates providers, peers, IXPs, facilities, prefixes
    const asn64512 = platform.atlas.lookupAsn(64512);
    assert.equal(asn64512.node?.nodeId, asnNodeId(64512));
    assert.ok(asn64512.providers.includes(3356));
    assert.ok(asn64512.peers.includes(64513));
    assert.ok(asn64512.ixps.some((i) => i.nodeId === ixpNodeId(18)));
    assert.ok(asn64512.facilities.some((f) => f.nodeId === facilityNodeId(34)));
    assert.ok(platform.atlas.getNode(cableNodeId('grace-hopper')));

    // Non-exclusive CRDT summary synced into canonical CrdtHlcConvergenceEngine
    const crdtOverview = platform.crdtHlc.getOverview();
    assert.ok(Number(crdtOverview.activeRegisters['atlas:summary:node_count']) >= 8);
  } finally {
    await platform.close();
  }
});

test('Atlas 2: Strict 5-tier epistemic boundary blocks public tier smuggling and separates public probes from participating relays', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    // 1. Public batch attempting to smuggle Tier 5 authorized_resource or isParticipatingRelay=true MUST be rejected
    const smuggleSummary = await platform.atlas.ingestPublicBatch({
      sourceKind: 'bgp_ris',
      sourceRef: 'untrusted-public-feed',
      nodes: [
        {
          nodeId: 'atlas:rogue:public_claiming_tier5',
          entityKind: 'gateway',
          label: 'Malicious Public Feed Node',
          epistemicTier: 'authorized_resource',
          mediaCapabilities: ['bgp_peering'],
          protocolIds: ['bgp4'],
          verifiedCapabilities: ['cap.atlas.relay'],
          isPublicMeasurementProbe: false,
          isParticipatingRelay: true,
          provenance: {
            sourceKind: 'bgp_ris',
            sourceRef: 'untrusted-public-feed',
            observedAt: new Date().toISOString(),
            ingestedAt: new Date().toISOString(),
            ttlSeconds: 3600,
            expiresAt: new Date(Date.now() + 3600_000).toISOString(),
            confidence: 0.9,
          },
          attributes: {},
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        },
      ],
      edges: [],
      observations: [],
      warnings: [],
    });
    assert.equal(smuggleSummary.nodesAddedOrUpdated, 0);
    assert.equal(smuggleSummary.protectedHigherTierSkips, 1);
    assert.equal(platform.atlas.getNode('atlas:rogue:public_claiming_tier5'), undefined);

    // 2. Public RIPE Atlas measurement probe can NEVER be registered as a participating relay
    await platform.atlas.ingestRipeAtlasMeasurements([
      {
        measurementId: 9002,
        probeId: 77701,
        probeAsn: 64512,
        targetRef: '198.51.100.1',
        reachable: true,
        avgRttMs: 6.5,
      },
    ]);
    const pNodeId = probeNodeId(77701);
    assert.equal(platform.atlas.getNode(pNodeId)?.isPublicMeasurementProbe, true);

    await platform.security.registerIdentity('sys.probe.spoof', 'Spoofed Probe', 'remote_network', 'verified');
    await grantRelayForward(platform, 'sys.probe.spoof');

    const probeReg = await platform.atlas.registerParticipatingRelay({
      nodeId: pNodeId,
      systemId: 'sys.probe.spoof',
      displayName: 'Attempted Probe Relay',
      actorId: 'op.atlas',
      allowedMedia: ['bgp_peering'],
    });
    assert.equal(probeReg.registered, false);
    assert.equal(probeReg.errorCode, 'PUBLIC_PROBE_CANNOT_BE_RELAY');

    // 3. Public BGP corridor is strictly advisory (executable=false) and produces authorizedExecutableCorridor=null
    await platform.atlas.ingestCaidaAsRelationships('3356|64512|-1|bgp\n3356|64599|-1|bgp');
    const plan = await platform.atlas.planCorridors({
      sourceNodeId: asnNodeId(64512),
      targetNodeId: asnNodeId(64599),
    });
    assert.ok(plan.publicMacroCorridor);
    assert.equal(plan.publicMacroCorridor.executable, false);
    assert.equal(plan.publicMacroCorridor.advisoryOnly, true);
    assert.equal(plan.authorizedExecutableCorridor, null);
  } finally {
    await platform.close();
  }
});

test('Atlas 3: Participating relay enforces SecurityEngine + URAL inseparability and immediate mid-session revocation while preserving Tier 1-3 map', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    // Seed Tier 1-3 public infrastructure that MUST survive relay revocation
    await platform.atlas.ingestRipeRisBgp([{ prefix: '203.0.113.0/24', originAsn: 64550 }]);

    // Build a 2-hop verified path: sosc.src -> relay.eu1 -> sosc.dst
    await platform.atlas.registerMediumSegment({
      fromNodeId: 'sosc.src',
      fromLabel: 'Local SoSC Edge',
      toNodeId: 'relay.eu1',
      toLabel: 'EU Relay Node',
      medium: 'vpn_tunnel',
      epistemicTier: 'verified_capability',
      latencyMs: 12,
    });
    await platform.atlas.registerMediumSegment({
      fromNodeId: 'relay.eu1',
      fromLabel: 'EU Relay Node',
      toNodeId: 'sosc.dst',
      toLabel: 'Remote Industrial Gateway',
      medium: 'wired_ethernet',
      epistemicTier: 'verified_capability',
      latencyMs: 8,
    });

    // Before relay authorization: publicMacroCorridor exists (advisory), authorizedExecutableCorridor MUST be null
    const beforePlan = await platform.atlas.planCorridors({
      sourceNodeId: 'sosc.src',
      targetNodeId: 'sosc.dst',
    });
    assert.ok(beforePlan.publicMacroCorridor);
    assert.equal(beforePlan.authorizedExecutableCorridor, null);

    // Register unverified identity -> MUST fail IDENTITY_NOT_VERIFIED
    await platform.security.registerIdentity('sys.relay.eu1', 'EU Relay System', 'remote_network', 'provisional');
    const unverifiedRes = await platform.atlas.registerParticipatingRelay({
      nodeId: 'relay.eu1',
      systemId: 'sys.relay.eu1',
      displayName: 'EU Relay Node',
      actorId: 'op.atlas',
      allowedMedia: ['vpn_tunnel', 'wired_ethernet'],
    });
    assert.equal(unverifiedRes.registered, false);
    assert.equal(unverifiedRes.errorCode, 'IDENTITY_NOT_VERIFIED');

    // Verify identity, still without relay:forward grant -> MUST fail PERMISSION_DENIED
    await platform.security.setTrustClassification('sys.relay.eu1', 'verified', 'op.atlas', 'Verified SDIM key');
    const ungrantedRes = await platform.atlas.registerParticipatingRelay({
      nodeId: 'relay.eu1',
      systemId: 'sys.relay.eu1',
      displayName: 'EU Relay Node',
      actorId: 'op.atlas',
      allowedMedia: ['vpn_tunnel', 'wired_ethernet'],
    });
    assert.equal(ungrantedRes.registered, false);
    assert.equal(ungrantedRes.errorCode, 'PERMISSION_DENIED');

    // Grant explicit relay:forward permission -> registration succeeds at Tier 5
    const relayGrantId = await grantRelayForward(platform, 'sys.relay.eu1');
    const regRes = await platform.atlas.registerParticipatingRelay({
      nodeId: 'relay.eu1',
      systemId: 'sys.relay.eu1',
      displayName: 'EU Relay Node',
      actorId: 'op.atlas',
      allowedMedia: ['vpn_tunnel', 'wired_ethernet'],
      maxConcurrentRelays: 2,
      asn: 64550,
    });
    assert.equal(regRes.registered, true);
    assert.equal(platform.atlas.getNode('relay.eu1')?.epistemicTier, 'authorized_resource');

    // Corridor planner now returns executable authorized corridor
    const activePlan = await platform.atlas.planCorridors({
      sourceNodeId: 'sosc.src',
      targetNodeId: 'sosc.dst',
    });
    assert.ok(activePlan.authorizedExecutableCorridor);
    assert.equal(activePlan.authorizedExecutableCorridor.executable, true);
    assert.deepEqual(activePlan.authorizedExecutableCorridor.intermediateRelayNodeIds, ['relay.eu1']);

    // Acquire live URAL lease on participating relay hop (inseparable SecurityEngine + URAL)
    const hopLease = await platform.atlas.relayRegistry.acquireRelayLeaseForHop({
      relayNodeId: 'relay.eu1',
      requesterActorId: 'op.atlas',
      correlationId: 'corr_atlas_1',
      purpose: 'Authorized multi-hop telemetry relay',
    });
    assert.equal(hopLease.authorized, true);
    assert.equal(hopLease.leased, true);
    const leaseId = hopLease.leaseDecision?.lease?.leaseId;
    assert.ok(leaseId);
    assert.equal(platform.arbitrator.isLeaseActive(leaseId), true);

    // CAB must have recorded atlas_relay coordination receipts
    const cabReceipts = platform.brain.listDecisions(50).filter((d) => d.sourcePath === 'atlas_relay');
    assert.ok(cabReceipts.length >= 2);

    // Revoke SecurityEngine relay grant mid-session -> immediate automatic propagation!
    await platform.security.revokeGrant(relayGrantId, 'op.atlas', 'Compromised relay key');

    // 1. Relay is revoked and downgraded from Tier 5
    assert.equal(platform.atlas.relayRegistry.getRelay('relay.eu1')?.status, 'revoked');
    assert.equal(platform.atlas.getNode('relay.eu1')?.epistemicTier, 'verified_capability');
    assert.equal(platform.atlas.getNode('relay.eu1')?.isParticipatingRelay, false);
    // 2. Active URAL lease was immediately reclaimed
    assert.equal(platform.arbitrator.isLeaseActive(leaseId), false);
    // 3. Subsequent corridor planning excludes revoked relay
    const postRevokePlan = await platform.atlas.planCorridors({
      sourceNodeId: 'sosc.src',
      targetNodeId: 'sosc.dst',
    });
    assert.equal(postRevokePlan.authorizedExecutableCorridor, null);
    assert.ok(postRevokePlan.rejectedRelayCandidates.some((r) => r.nodeId === 'relay.eu1'));
    // 4. Subsequent hop lease request is denied fail-closed
    const postRevokeLease = await platform.atlas.relayRegistry.acquireRelayLeaseForHop({
      relayNodeId: 'relay.eu1',
      requesterActorId: 'op.atlas',
      correlationId: 'corr_atlas_2',
      purpose: 'Must be denied after revocation',
    });
    assert.equal(postRevokeLease.authorized, false);
    assert.equal(postRevokeLease.leased, false);
    // 5. Tier 1-3 public internet infrastructure remains intact
    assert.equal(platform.atlas.lookupPrefix('203.0.113.55').longestPrefixMatch?.cidr, '203.0.113.0/24');
  } finally {
    await platform.close();
  }
});

test('Atlas 4: Medium-agnostic corridor planning spans internet backbone, cellular, satellite, BLE, serial industrial, and DTN', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    // Macro segment: ASN -> Facility -> Submarine Cable -> Remote Facility -> Satellite -> Remote Field PLC (Serial) + BLE Sensor
    await platform.atlas.ingestSubmarineCables([
      {
        cableId: 'pac-link',
        name: 'Pacific Link',
        lengthKm: 9000,
        landingPoints: [
          { facilityId: 'fac-tokyo', name: 'Tokyo Landing', countryCode: 'JP' },
          { facilityId: 'fac-sydney', name: 'Sydney Landing', countryCode: 'AU' },
        ],
      },
    ]);
    await platform.atlas.registerMediumSegment({
      fromNodeId: facilityNodeId('fac-sydney'),
      toNodeId: 'gateway.outback.sat',
      toLabel: 'Outback Satellite Gateway',
      medium: 'satellite',
      epistemicTier: 'observed_connectivity',
      latencyMs: 280,
      intermittentDtn: true,
    });
    await platform.atlas.registerMediumSegment({
      fromNodeId: 'gateway.outback.sat',
      toNodeId: 'plc.pump.serial0',
      toLabel: 'Modbus Pump PLC',
      medium: 'serial_industrial',
      epistemicTier: 'verified_capability',
      latencyMs: 5,
    });
    await platform.atlas.registerMediumSegment({
      fromNodeId: 'plc.pump.serial0',
      toNodeId: 'sensor.ble.01',
      toLabel: 'BLE Pressure Probe',
      medium: 'bluetooth_ble',
      epistemicTier: 'verified_capability',
      latencyMs: 12,
    });

    const fullCorridor = await platform.atlas.planCorridors({
      sourceNodeId: facilityNodeId('fac-tokyo'),
      targetNodeId: 'sensor.ble.01',
      allowDtnStoreAndForward: true,
      maxHops: 8,
    });
    assert.ok(fullCorridor.publicMacroCorridor);
    assert.equal(fullCorridor.publicMacroCorridor.requiresDtnStoreAndForward, true);
    assert.ok(fullCorridor.publicMacroCorridor.mediaUsed.includes('submarine_cable'));
    assert.ok(fullCorridor.publicMacroCorridor.mediaUsed.includes('satellite'));
    assert.ok(fullCorridor.publicMacroCorridor.mediaUsed.includes('serial_industrial'));
    assert.ok(fullCorridor.publicMacroCorridor.mediaUsed.includes('bluetooth_ble'));

    // Disallowing DTN blocks the intermittent satellite segment cleanly
    const noDtn = await platform.atlas.planCorridors({
      sourceNodeId: facilityNodeId('fac-tokyo'),
      targetNodeId: 'sensor.ble.01',
      allowDtnStoreAndForward: false,
      maxHops: 8,
    });
    assert.equal(noDtn.publicMacroCorridor, null);
  } finally {
    await platform.close();
  }
});

test('Atlas 5: Live public feed fetcher enforces disabled-by-default, SSRF guard, and approved host allowlist', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  try {
    // Disabled by default
    const disabled = await platform.atlas.fetchPublicFeedText('https://stat.ripe.net/data/test/data.json');
    assert.equal(disabled.ok, false);
    assert.match(disabled.error ?? '', /disabled/i);

    // Blocks RFC1918 / loopback / metadata even when enabled
    const ssrfLoopback = await platform.atlas.fetchPublicFeedText('http://127.0.0.1:8080/internal', {
      enabled: true,
    });
    assert.equal(ssrfLoopback.ok, false);
    assert.match(ssrfLoopback.error ?? '', /SSRF/i);

    const ssrfMeta = await platform.atlas.fetchPublicFeedText('http://169.254.169.254/latest/meta-data', {
      enabled: true,
    });
    assert.equal(ssrfMeta.ok, false);

    // Blocks non-allowlisted external host
    const unapproved = await platform.atlas.fetchPublicFeedText(
      'https://1.1.1.1/not-on-allowlist',
      { enabled: true }
    );
    assert.equal(unapproved.ok, false);
    assert.match(unapproved.error ?? '', /allowlist/i);
  } finally {
    await platform.close();
  }
});

test('Atlas 6: Authenticated /api/v1/atlas/* REST endpoints and full restart persistence', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-atlas-api-'));
  const dataDir = path.join(tempRoot, 'data');

  const platform1 = new SoSCPlatform({ storage: new FileSystemStorageAdapter(dataDir) });
  await platform1.initialize();

  const app = express();
  app.use(express.json());
  const { router, sessionGuard } = createApiRouter(platform1, { passcodeOverride: '' });
  await sessionGuard.hydrate();
  app.use('/api/v1', router);

  let server!: http.Server;
  let baseUrl = '';
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (addr && typeof addr === 'object') {
        baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
      }
      resolve();
    });
  });

  try {
    // Unauthenticated call must return 401
    const unauth = await fetch(`${baseUrl}/atlas/overview`);
    assert.equal(unauth.status, 401);

    // Claim operator session
    const claimRes = await fetch(`${baseUrl}/auth/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'operator.atlas_admin', password: 'StrongAtlasPassword#2026' }),
    });
    assert.equal(claimRes.status, 201);
    const { token } = (await claimRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    // Ingest BGP snapshot via API
    const ingestRes = await fetch(`${baseUrl}/atlas/ingest`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        sourceKind: 'bgp_ris',
        sourceRef: 'api-test-ris',
        entries: [{ prefix: '192.0.2.0/24', originAsn: 64580, asPath: [3356, 64580], rpkiStatus: 'valid' }],
      }),
    });
    assert.equal(ingestRes.status, 201);

    // Sync local verified platform capabilities via API
    const syncRes = await fetch(`${baseUrl}/atlas/sync/platform`, {
      method: 'POST',
      headers: authHeaders,
    });
    assert.equal(syncRes.status, 200);
    const syncBody = (await syncRes.json()) as { syncedNodes: number; verifiedProtocols: number };
    assert.ok(syncBody.syncedNodes >= 1);
    assert.ok(syncBody.verifiedProtocols >= 10);

    // Query prefix via API
    const lookupRes = await fetch(`${baseUrl}/atlas/prefix?ip=192.0.2.44`, { headers: authHeaders });
    assert.equal(lookupRes.status, 200);
    const lookupBody = (await lookupRes.json()) as { longestPrefixMatch?: { cidr?: string } };
    assert.equal(lookupBody.longestPrefixMatch?.cidr, '192.0.2.0/24');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await platform1.close();
  }

  // Restart platform on same FileSystemStorageAdapter and verify Atlas persistence
  const platform2 = new SoSCPlatform({ storage: new FileSystemStorageAdapter(dataDir) });
  await platform2.initialize();
  try {
    const persisted = platform2.atlas.lookupPrefix('192.0.2.44');
    assert.equal(persisted.longestPrefixMatch?.cidr, '192.0.2.0/24');
    assert.equal(platform2.atlas.lookupAsn(64580).node?.asn, 64580);
  } finally {
    await platform2.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});
