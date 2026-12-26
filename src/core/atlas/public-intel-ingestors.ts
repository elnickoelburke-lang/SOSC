import crypto from 'node:crypto';
import net from 'node:net';
import { sanitizeExternalText, validateDiscoveryUrl } from '../udide/security-sanitizer.js';
import type {
  AtlasEdge,
  AtlasLiveFetchPolicy,
  AtlasMeasurementObservation,
  AtlasMediumKind,
  AtlasNode,
  AtlasProvenanceRecord,
  AtlasSourceKind,
} from './types.js';

export const DEFAULT_ATLAS_PUBLIC_FEED_HOSTS: readonly string[] = [
  'stat.ripe.net',
  'atlas.ripe.net',
  'www.peeringdb.com',
  'api.peeringdb.com',
  'publicdata.caida.org',
  'www.submarinecablemap.com',
  'ftp.ripe.net',
  'ftp.arin.net',
  'ftp.apnic.net',
  'ftp.lacnic.net',
  'ftp.afrinic.net',
];

export const DEFAULT_ATLAS_LIVE_FETCH_POLICY: AtlasLiveFetchPolicy = {
  enabled: false,
  allowedHosts: [...DEFAULT_ATLAS_PUBLIC_FEED_HOSTS],
  maxResponseBytes: 512 * 1024,
  timeoutMs: 8000,
};

export interface ParsedAtlasBatch {
  sourceKind: AtlasSourceKind;
  sourceRef: string;
  nodes: AtlasNode[];
  edges: AtlasEdge[];
  observations: AtlasMeasurementObservation[];
  warnings: string[];
}

export function asnNodeId(asn: number): string {
  return `atlas:asn:${Math.trunc(asn)}`;
}

export function prefixNodeId(cidr: string): string {
  return `atlas:prefix:${cidr.trim().toLowerCase()}`;
}

export function ixpNodeId(ixpId: string | number): string {
  return `atlas:ixp:${String(ixpId).trim().toLowerCase()}`;
}

export function facilityNodeId(facId: string | number): string {
  return `atlas:fac:${String(facId).trim().toLowerCase()}`;
}

export function cableNodeId(cableId: string): string {
  return `atlas:cable:${cableId.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '_')}`;
}

export function probeNodeId(probeId: string | number): string {
  return `atlas:probe:${String(probeId).trim().toLowerCase()}`;
}

function makeProvenance(params: {
  sourceKind: AtlasSourceKind;
  sourceRef: string;
  observedAt?: string;
  ttlSeconds?: number;
  confidence?: number;
  note?: string;
}): AtlasProvenanceRecord {
  const nowMs = Date.now();
  const ingestedAt = new Date(nowMs).toISOString();
  const observedAt = params.observedAt ? new Date(params.observedAt).toISOString() : ingestedAt;
  const ttlSeconds = Math.max(60, Math.min(86400 * 365, Math.round(params.ttlSeconds ?? 86400 * 7)));
  return {
    sourceKind: params.sourceKind,
    sourceRef: sanitizeExternalText(params.sourceRef, 240).text || params.sourceKind,
    observedAt,
    ingestedAt,
    ttlSeconds,
    expiresAt: new Date(nowMs + ttlSeconds * 1000).toISOString(),
    confidence: Math.max(0.05, Math.min(1, params.confidence ?? 0.85)),
    note: params.note ? sanitizeExternalText(params.note, 300).text : undefined,
  };
}

function makeStubAsnNode(
  asn: number,
  provenance: AtlasProvenanceRecord,
  organization?: string,
  countryCode?: string
): AtlasNode {
  const now = provenance.ingestedAt;
  const cleanOrg = organization ? sanitizeExternalText(organization, 160).text : undefined;
  return {
    nodeId: asnNodeId(asn),
    entityKind: 'asn',
    label: cleanOrg ? `AS${asn} (${cleanOrg})` : `AS${asn}`,
    epistemicTier: 'known_infrastructure',
    asn,
    organization: cleanOrg,
    geo: countryCode ? { countryCode: countryCode.toUpperCase().slice(0, 2) } : undefined,
    mediaCapabilities: ['bgp_peering'],
    protocolIds: ['bgp4'],
    verifiedCapabilities: [],
    isPublicMeasurementProbe: false,
    isParticipatingRelay: false,
    provenance,
    attributes: { asn },
    createdAt: now,
    updatedAt: now,
  };
}

// ---------------------------------------------------------------------------
// Canonical IPv4 / IPv6 CIDR Parsing & Longest-Prefix Matching
// ---------------------------------------------------------------------------

export function parseIpv4ToBigInt(ip: string): bigint | null {
  const trimmed = ip.trim();
  if (!net.isIPv4(trimmed)) return null;
  const parts = trimmed.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return (
    (BigInt(parts[0]!) << 24n) |
    (BigInt(parts[1]!) << 16n) |
    (BigInt(parts[2]!) << 8n) |
    BigInt(parts[3]!)
  );
}

export function parseIpv6ToBigInt(rawIp: string): bigint | null {
  let trimmed = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!trimmed || trimmed.includes('%') || !net.isIPv6(trimmed)) return null;

  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon >= 0 && trimmed.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4ToBigInt(trimmed.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    trimmed = `${trimmed.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const sides = trimmed.split('::');
  if (sides.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (!segment) return [];
    const tokens = segment.split(':');
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(Number.parseInt(tok, 16));
    }
    return out;
  };

  let hextets: number[];
  if (sides.length === 1) {
    const full = parseGroups(sides[0]!);
    if (!full || full.length !== 8) return null;
    hextets = full;
  } else {
    const left = parseGroups(sides[0]!);
    const right = parseGroups(sides[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    hextets = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const h of hextets) {
    acc = (acc << 16n) | BigInt(h);
  }
  return acc;
}

export function parseCidr(
  rawCidr: string
): { cidr: string; ipVersion: 4 | 6; networkBits: bigint; prefixLength: number } | null {
  const trimmed = rawCidr.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx <= 0) return null;
  const ipPart = trimmed.slice(0, slashIdx).trim();
  const prefixLen = Number.parseInt(trimmed.slice(slashIdx + 1).trim(), 10);
  if (!Number.isInteger(prefixLen) || prefixLen < 0) return null;

  if (net.isIPv4(ipPart) && prefixLen <= 32) {
    const bits = parseIpv4ToBigInt(ipPart);
    if (bits === null) return null;
    const shift = BigInt(32 - prefixLen);
    const mask = prefixLen === 0 ? 0n : ((1n << 32n) - 1n) ^ ((1n << shift) - 1n);
    return {
      cidr: `${ipPart}/${prefixLen}`,
      ipVersion: 4,
      networkBits: bits & mask,
      prefixLength: prefixLen,
    };
  }

  if (net.isIPv6(ipPart) && prefixLen <= 128) {
    const bits = parseIpv6ToBigInt(ipPart);
    if (bits === null) return null;
    const shift = BigInt(128 - prefixLen);
    const mask = prefixLen === 0 ? 0n : ((1n << 128n) - 1n) ^ ((1n << shift) - 1n);
    return {
      cidr: `${ipPart.toLowerCase()}/${prefixLen}`,
      ipVersion: 6,
      networkBits: bits & mask,
      prefixLength: prefixLen,
    };
  }

  return null;
}

export function cidrContainsIp(cidr: string, rawIp: string): { matches: boolean; prefixLength: number } {
  const parsedCidr = parseCidr(cidr);
  if (!parsedCidr) return { matches: false, prefixLength: -1 };

  const ipCandidate = rawIp.includes('/') ? rawIp.slice(0, rawIp.indexOf('/')).trim() : rawIp.trim();
  if (parsedCidr.ipVersion === 4) {
    const ipBits = parseIpv4ToBigInt(ipCandidate);
    if (ipBits === null) return { matches: false, prefixLength: -1 };
    const shift = BigInt(32 - parsedCidr.prefixLength);
    const mask = parsedCidr.prefixLength === 0 ? 0n : ((1n << 32n) - 1n) ^ ((1n << shift) - 1n);
    return {
      matches: (ipBits & mask) === parsedCidr.networkBits,
      prefixLength: parsedCidr.prefixLength,
    };
  }

  const ipBits = parseIpv6ToBigInt(ipCandidate);
  if (ipBits === null) return { matches: false, prefixLength: -1 };
  const shift = BigInt(128 - parsedCidr.prefixLength);
  const mask = parsedCidr.prefixLength === 0 ? 0n : ((1n << 128n) - 1n) ^ ((1n << shift) - 1n);
  return {
    matches: (ipBits & mask) === parsedCidr.networkBits,
    prefixLength: parsedCidr.prefixLength,
  };
}

// ---------------------------------------------------------------------------
// 1. BGP / RIPE RIS / RouteViews Snapshot Parser
// ---------------------------------------------------------------------------

export interface RipeRisBgpEntryInput {
  prefix: string;
  originAsn: number;
  asPath?: number[];
  collector?: string;
  observedAt?: string;
  rpkiStatus?: 'valid' | 'invalid' | 'unknown';
}

export function parseRipeRisBgpSnapshot(
  entries: RipeRisBgpEntryInput[],
  sourceRef = 'ripe-ris:snapshot'
): ParsedAtlasBatch {
  const nodes = new Map<string, AtlasNode>();
  const edges = new Map<string, AtlasEdge>();
  const warnings: string[] = [];

  for (const entry of entries) {
    const parsedCidr = parseCidr(entry.prefix);
    if (!parsedCidr) {
      warnings.push(`Skipped invalid BGP prefix "${String(entry.prefix)}".`);
      continue;
    }
    const originAsn = Math.trunc(Number(entry.originAsn));
    if (!Number.isFinite(originAsn) || originAsn <= 0 || originAsn > 4294967295) {
      warnings.push(`Skipped invalid origin ASN "${String(entry.originAsn)}" for prefix ${parsedCidr.cidr}.`);
      continue;
    }

    const baseProv = makeProvenance({
      sourceKind: 'bgp_ris',
      sourceRef: entry.collector ? `${sourceRef}/${entry.collector}` : sourceRef,
      observedAt: entry.observedAt,
      ttlSeconds: 86400 * 3,
      confidence: entry.rpkiStatus === 'valid' ? 0.95 : entry.rpkiStatus === 'invalid' ? 0.35 : 0.85,
      note: entry.rpkiStatus ? `RPKI status=${entry.rpkiStatus}` : undefined,
    });

    const pId = prefixNodeId(parsedCidr.cidr);
    if (!nodes.has(pId)) {
      nodes.set(pId, {
        nodeId: pId,
        entityKind: 'ip_prefix',
        label: parsedCidr.cidr,
        epistemicTier: 'known_infrastructure',
        cidr: parsedCidr.cidr,
        ipVersion: parsedCidr.ipVersion,
        asn: originAsn,
        mediaCapabilities: ['bgp_peering'],
        protocolIds: ['bgp4', parsedCidr.ipVersion === 6 ? 'ipv6' : 'ipv4'],
        verifiedCapabilities: [],
        isPublicMeasurementProbe: false,
        isParticipatingRelay: false,
        provenance: baseProv,
        attributes: {
          prefixLength: parsedCidr.prefixLength,
          rpkiStatus: entry.rpkiStatus ?? 'unknown',
        },
        createdAt: baseProv.ingestedAt,
        updatedAt: baseProv.ingestedAt,
      });
    }

    const originId = asnNodeId(originAsn);
    if (!nodes.has(originId)) {
      nodes.set(originId, makeStubAsnNode(originAsn, baseProv));
    }

    const origEdgeId = `edge:orig:${pId}->${originId}`;
    edges.set(origEdgeId, {
      edgeId: origEdgeId,
      fromNodeId: pId,
      toNodeId: originId,
      relationshipKind: 'prefix_originated_by',
      epistemicTier: 'known_infrastructure',
      medium: 'bgp_peering',
      bidirectional: true,
      intermittentDtn: false,
      relayEligible: false,
      provenance: baseProv,
      attributes: { rpkiStatus: entry.rpkiStatus ?? 'unknown' },
      createdAt: baseProv.ingestedAt,
      updatedAt: baseProv.ingestedAt,
    });

    // Deduplicated AS-path hops -> Tier 2 inferred_relationship edges
    if (Array.isArray(entry.asPath) && entry.asPath.length >= 2) {
      const dedupedPath: number[] = [];
      for (const rawHop of entry.asPath) {
        const hop = Math.trunc(Number(rawHop));
        if (!Number.isFinite(hop) || hop <= 0) continue;
        if (dedupedPath[dedupedPath.length - 1] !== hop) {
          dedupedPath.push(hop);
        }
      }
      const inferredProv = makeProvenance({
        sourceKind: 'bgp_ris',
        sourceRef: entry.collector ? `${sourceRef}/${entry.collector}` : sourceRef,
        observedAt: entry.observedAt,
        ttlSeconds: 86400 * 3,
        confidence: 0.78,
        note: 'Derived from BGP AS_PATH adjacency',
      });
      for (let i = 0; i < dedupedPath.length; i++) {
        const a = dedupedPath[i]!;
        if (!nodes.has(asnNodeId(a))) {
          nodes.set(asnNodeId(a), makeStubAsnNode(a, baseProv));
        }
        if (i + 1 < dedupedPath.length) {
          const b = dedupedPath[i + 1]!;
          const lo = Math.min(a, b);
          const hi = Math.max(a, b);
          const adjEdgeId = `edge:bgp_adj:${lo}<->${hi}`;
          if (!edges.has(adjEdgeId)) {
            edges.set(adjEdgeId, {
              edgeId: adjEdgeId,
              fromNodeId: asnNodeId(lo),
              toNodeId: asnNodeId(hi),
              relationshipKind: 'bgp_as_path_adjacency',
              epistemicTier: 'inferred_relationship',
              medium: 'bgp_peering',
              bidirectional: true,
              intermittentDtn: false,
              relayEligible: false,
              provenance: inferredProv,
              attributes: { samplePrefix: parsedCidr.cidr },
              createdAt: inferredProv.ingestedAt,
              updatedAt: inferredProv.ingestedAt,
            });
          }
        }
      }
    }
  }

  return {
    sourceKind: 'bgp_ris',
    sourceRef,
    nodes: Array.from(nodes.values()),
    edges: Array.from(edges.values()),
    observations: [],
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 2. CAIDA AS-Relationships Parser (pipe-delimited text or structured entries)
//    Format: <provider-as>|<customer-as>|-1[|<source>] or <peer1>|<peer2>|0[|<source>]
// ---------------------------------------------------------------------------

export interface CaidaAsRelEntryInput {
  as1: number;
  as2: number;
  rel: -1 | 0 | 1; // -1: as1 is provider of as2; 0: peer-to-peer; 1: sibling
  source?: string;
}

export function parseCaidaAsRelationships(
  input: string | CaidaAsRelEntryInput[],
  sourceRef = 'caida:as-rel'
): ParsedAtlasBatch {
  const nodes = new Map<string, AtlasNode>();
  const edges = new Map<string, AtlasEdge>();
  const warnings: string[] = [];

  const parsedEntries: CaidaAsRelEntryInput[] = [];
  if (typeof input === 'string') {
    for (const rawLine of input.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const parts = line.split('|').map((s) => s.trim());
      if (parts.length < 3) {
        warnings.push(`Skipped malformed CAIDA AS-Rel line: "${line.slice(0, 60)}"`);
        continue;
      }
      const as1 = Number.parseInt(parts[0]!, 10);
      const as2 = Number.parseInt(parts[1]!, 10);
      const rel = Number.parseInt(parts[2]!, 10);
      if (!Number.isFinite(as1) || !Number.isFinite(as2) || (rel !== -1 && rel !== 0 && rel !== 1)) {
        warnings.push(`Skipped invalid CAIDA AS-Rel values: "${line.slice(0, 60)}"`);
        continue;
      }
      parsedEntries.push({ as1, as2, rel: rel as -1 | 0 | 1, source: parts[3] });
    }
  } else {
    parsedEntries.push(...input);
  }

  for (const row of parsedEntries) {
    if (row.as1 <= 0 || row.as2 <= 0 || row.as1 === row.as2) {
      warnings.push(`Skipped self/invalid ASN relationship (${row.as1}, ${row.as2}).`);
      continue;
    }
    const stubProv = makeProvenance({
      sourceKind: 'caida_as_rel',
      sourceRef: row.source ? `${sourceRef}:${row.source}` : sourceRef,
      ttlSeconds: 86400 * 30,
      confidence: 0.82,
    });
    const relProv = makeProvenance({
      sourceKind: 'caida_as_rel',
      sourceRef: row.source ? `${sourceRef}:${row.source}` : sourceRef,
      ttlSeconds: 86400 * 30,
      confidence: 0.84,
      note:
        row.rel === -1
          ? `Inferred provider (AS${row.as1}) -> customer (AS${row.as2})`
          : row.rel === 0
            ? `Inferred peer-to-peer (AS${row.as1} <-> AS${row.as2})`
            : `Inferred sibling ASes (AS${row.as1} <-> AS${row.as2})`,
    });

    const id1 = asnNodeId(row.as1);
    const id2 = asnNodeId(row.as2);
    if (!nodes.has(id1)) nodes.set(id1, makeStubAsnNode(row.as1, stubProv));
    if (!nodes.has(id2)) nodes.set(id2, makeStubAsnNode(row.as2, stubProv));

    const relationshipKind =
      row.rel === -1 ? 'bgp_customer_provider' : row.rel === 0 ? 'bgp_peer_to_peer' : 'bgp_sibling';
    const edgeId =
      row.rel === -1
        ? `edge:caida:p2c:${row.as1}->${row.as2}`
        : `edge:caida:${relationshipKind}:${Math.min(row.as1, row.as2)}<->${Math.max(row.as1, row.as2)}`;

    edges.set(edgeId, {
      edgeId,
      fromNodeId: row.rel === -1 ? id1 : asnNodeId(Math.min(row.as1, row.as2)),
      toNodeId: row.rel === -1 ? id2 : asnNodeId(Math.max(row.as1, row.as2)),
      relationshipKind,
      epistemicTier: 'inferred_relationship',
      medium: 'bgp_peering',
      bidirectional: true,
      intermittentDtn: false,
      relayEligible: false,
      provenance: relProv,
      attributes: {
        caidaRelCode: row.rel,
        providerAsn: row.rel === -1 ? row.as1 : 0,
        customerAsn: row.rel === -1 ? row.as2 : 0,
      },
      createdAt: relProv.ingestedAt,
      updatedAt: relProv.ingestedAt,
    });
  }

  return {
    sourceKind: 'caida_as_rel',
    sourceRef,
    nodes: Array.from(nodes.values()),
    edges: Array.from(edges.values()),
    observations: [],
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 3. PeeringDB IXP & Facility Directory Parser
// ---------------------------------------------------------------------------

export interface PeeringDbSnapshotInput {
  ixps?: Array<{
    id: string | number;
    name: string;
    city?: string;
    countryCode?: string;
    ipv4Prefix?: string;
    ipv6Prefix?: string;
  }>;
  facilities?: Array<{
    id: string | number;
    name: string;
    city?: string;
    countryCode?: string;
    operator?: string;
  }>;
  memberships?: Array<{
    asn: number;
    organization?: string;
    ixpId?: string | number;
    facilityId?: string | number;
    speedMbps?: number;
  }>;
}

export function parsePeeringDbSnapshot(
  snapshot: PeeringDbSnapshotInput,
  sourceRef = 'peeringdb:snapshot'
): ParsedAtlasBatch {
  const nodes = new Map<string, AtlasNode>();
  const edges = new Map<string, AtlasEdge>();
  const warnings: string[] = [];

  const prov = makeProvenance({
    sourceKind: 'peeringdb',
    sourceRef,
    ttlSeconds: 86400 * 14,
    confidence: 0.9,
  });

  for (const ix of snapshot.ixps ?? []) {
    const id = ixpNodeId(ix.id);
    const label = sanitizeExternalText(ix.name, 140).text || `IXP ${ix.id}`;
    nodes.set(id, {
      nodeId: id,
      entityKind: 'ixp',
      label,
      epistemicTier: 'known_infrastructure',
      geo: {
        city: ix.city ? sanitizeExternalText(ix.city, 80).text : undefined,
        countryCode: ix.countryCode?.toUpperCase().slice(0, 2),
      },
      mediaCapabilities: ['ixp_fabric', 'wired_ethernet'],
      protocolIds: ['bgp4', 'ethernet'],
      verifiedCapabilities: [],
      isPublicMeasurementProbe: false,
      isParticipatingRelay: false,
      provenance: prov,
      attributes: {
        peeringDbIxpId: String(ix.id),
        ...(ix.ipv4Prefix ? { ipv4Prefix: ix.ipv4Prefix } : {}),
        ...(ix.ipv6Prefix ? { ipv6Prefix: ix.ipv6Prefix } : {}),
      },
      createdAt: prov.ingestedAt,
      updatedAt: prov.ingestedAt,
    });
  }

  for (const fac of snapshot.facilities ?? []) {
    const id = facilityNodeId(fac.id);
    const label = sanitizeExternalText(fac.name, 140).text || `Facility ${fac.id}`;
    nodes.set(id, {
      nodeId: id,
      entityKind: 'facility',
      label,
      epistemicTier: 'known_infrastructure',
      organization: fac.operator ? sanitizeExternalText(fac.operator, 120).text : undefined,
      geo: {
        city: fac.city ? sanitizeExternalText(fac.city, 80).text : undefined,
        countryCode: fac.countryCode?.toUpperCase().slice(0, 2),
      },
      mediaCapabilities: ['optical_backbone', 'wired_ethernet'],
      protocolIds: ['ethernet'],
      verifiedCapabilities: [],
      isPublicMeasurementProbe: false,
      isParticipatingRelay: false,
      provenance: prov,
      attributes: { peeringDbFacId: String(fac.id) },
      createdAt: prov.ingestedAt,
      updatedAt: prov.ingestedAt,
    });
  }

  for (const mem of snapshot.memberships ?? []) {
    const asn = Math.trunc(Number(mem.asn));
    if (!Number.isFinite(asn) || asn <= 0) {
      warnings.push(`Skipped PeeringDB membership with invalid ASN "${String(mem.asn)}".`);
      continue;
    }
    const aId = asnNodeId(asn);
    if (!nodes.has(aId)) {
      nodes.set(aId, makeStubAsnNode(asn, prov, mem.organization));
    }

    if (mem.ixpId !== undefined) {
      const targetId = ixpNodeId(mem.ixpId);
      const edgeId = `edge:ixp_member:${aId}->${targetId}`;
      edges.set(edgeId, {
        edgeId,
        fromNodeId: aId,
        toNodeId: targetId,
        relationshipKind: 'ixp_member',
        epistemicTier: 'known_infrastructure',
        medium: 'ixp_fabric',
        bidirectional: true,
        bandwidthMbps: mem.speedMbps,
        intermittentDtn: false,
        relayEligible: false,
        provenance: prov,
        attributes: { asn, ixpId: String(mem.ixpId) },
        createdAt: prov.ingestedAt,
        updatedAt: prov.ingestedAt,
      });
    }

    if (mem.facilityId !== undefined) {
      const targetId = facilityNodeId(mem.facilityId);
      const edgeId = `edge:fac_present:${aId}->${targetId}`;
      edges.set(edgeId, {
        edgeId,
        fromNodeId: aId,
        toNodeId: targetId,
        relationshipKind: 'facility_present',
        epistemicTier: 'known_infrastructure',
        medium: 'optical_backbone',
        bidirectional: true,
        bandwidthMbps: mem.speedMbps,
        intermittentDtn: false,
        relayEligible: false,
        provenance: prov,
        attributes: { asn, facilityId: String(mem.facilityId) },
        createdAt: prov.ingestedAt,
        updatedAt: prov.ingestedAt,
      });
    }
  }

  return {
    sourceKind: 'peeringdb',
    sourceRef,
    nodes: Array.from(nodes.values()),
    edges: Array.from(edges.values()),
    observations: [],
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 4. RIR IP Prefix Ownership & Allocation Parser
// ---------------------------------------------------------------------------

export interface RirPrefixAllocationInput {
  cidr: string;
  registry: 'ARIN' | 'RIPE' | 'APNIC' | 'LACNIC' | 'AFRINIC' | string;
  countryCode?: string;
  organization?: string;
  originAsn?: number;
  allocatedAt?: string;
}

export function parseRirPrefixAllocations(
  allocations: RirPrefixAllocationInput[],
  sourceRef = 'rir:delegated'
): ParsedAtlasBatch {
  const nodes = new Map<string, AtlasNode>();
  const edges = new Map<string, AtlasEdge>();
  const warnings: string[] = [];

  for (const row of allocations) {
    const parsed = parseCidr(row.cidr);
    if (!parsed) {
      warnings.push(`Skipped invalid RIR prefix allocation "${String(row.cidr)}".`);
      continue;
    }
    const prov = makeProvenance({
      sourceKind: 'rir_allocation',
      sourceRef: `${sourceRef}:${String(row.registry || 'RIR').toUpperCase()}`,
      observedAt: row.allocatedAt,
      ttlSeconds: 86400 * 30,
      confidence: 0.94,
    });
    const cleanOrg = row.organization ? sanitizeExternalText(row.organization, 160).text : undefined;
    const pId = prefixNodeId(parsed.cidr);
    nodes.set(pId, {
      nodeId: pId,
      entityKind: 'ip_prefix',
      label: cleanOrg ? `${parsed.cidr} (${cleanOrg})` : parsed.cidr,
      epistemicTier: 'known_infrastructure',
      cidr: parsed.cidr,
      ipVersion: parsed.ipVersion,
      asn: row.originAsn && row.originAsn > 0 ? Math.trunc(row.originAsn) : undefined,
      organization: cleanOrg,
      geo: row.countryCode ? { countryCode: row.countryCode.toUpperCase().slice(0, 2) } : undefined,
      mediaCapabilities: ['bgp_peering'],
      protocolIds: [parsed.ipVersion === 6 ? 'ipv6' : 'ipv4'],
      verifiedCapabilities: [],
      isPublicMeasurementProbe: false,
      isParticipatingRelay: false,
      provenance: prov,
      attributes: {
        rirRegistry: String(row.registry || 'UNKNOWN').toUpperCase(),
        prefixLength: parsed.prefixLength,
      },
      createdAt: prov.ingestedAt,
      updatedAt: prov.ingestedAt,
    });

    if (row.originAsn && row.originAsn > 0) {
      const asn = Math.trunc(row.originAsn);
      const aId = asnNodeId(asn);
      if (!nodes.has(aId)) {
        nodes.set(aId, makeStubAsnNode(asn, prov, cleanOrg, row.countryCode));
      }
      edges.set(`edge:rir_orig:${pId}->${aId}`, {
        edgeId: `edge:rir_orig:${pId}->${aId}`,
        fromNodeId: pId,
        toNodeId: aId,
        relationshipKind: 'prefix_originated_by',
        epistemicTier: 'known_infrastructure',
        medium: 'bgp_peering',
        bidirectional: true,
        intermittentDtn: false,
        relayEligible: false,
        provenance: prov,
        attributes: { rirRegistry: String(row.registry || 'UNKNOWN').toUpperCase() },
        createdAt: prov.ingestedAt,
        updatedAt: prov.ingestedAt,
      });
    }
  }

  return {
    sourceKind: 'rir_allocation',
    sourceRef,
    nodes: Array.from(nodes.values()),
    edges: Array.from(edges.values()),
    observations: [],
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 5. Submarine Cable & Terrestrial Backbone Topology Parser
// ---------------------------------------------------------------------------

export interface SubmarineCableInput {
  cableId: string;
  name: string;
  rfsYear?: number;
  lengthKm?: number;
  capacityTbps?: number;
  medium?: 'submarine_cable' | 'optical_backbone';
  landingPoints: Array<{
    facilityId: string;
    name: string;
    city?: string;
    countryCode?: string;
    latitude?: number;
    longitude?: number;
  }>;
}

export function parseSubmarineCableTopology(
  cables: SubmarineCableInput[],
  sourceRef = 'telegeography:submarine-cables'
): ParsedAtlasBatch {
  const nodes = new Map<string, AtlasNode>();
  const edges = new Map<string, AtlasEdge>();
  const warnings: string[] = [];

  const prov = makeProvenance({
    sourceKind: 'submarine_cable_map',
    sourceRef,
    ttlSeconds: 86400 * 60,
    confidence: 0.9,
  });

  for (const cable of cables) {
    if (!cable.cableId || !Array.isArray(cable.landingPoints) || cable.landingPoints.length === 0) {
      warnings.push(`Skipped cable "${String(cable.name || cable.cableId)}" with no landing points.`);
      continue;
    }
    const medium: AtlasMediumKind = cable.medium === 'optical_backbone' ? 'optical_backbone' : 'submarine_cable';
    const cId = cableNodeId(cable.cableId);
    const cleanName = sanitizeExternalText(cable.name, 140).text || cable.cableId;

    nodes.set(cId, {
      nodeId: cId,
      entityKind: 'submarine_cable',
      label: cleanName,
      epistemicTier: 'known_infrastructure',
      mediaCapabilities: [medium],
      protocolIds: ['otn', 'ethernet'],
      verifiedCapabilities: [],
      isPublicMeasurementProbe: false,
      isParticipatingRelay: false,
      provenance: prov,
      attributes: {
        cableId: cable.cableId,
        ...(cable.rfsYear ? { rfsYear: cable.rfsYear } : {}),
        ...(cable.lengthKm ? { lengthKm: cable.lengthKm } : {}),
        ...(cable.capacityTbps ? { capacityTbps: cable.capacityTbps } : {}),
      },
      createdAt: prov.ingestedAt,
      updatedAt: prov.ingestedAt,
    });

    // Approximate propagation latency for optical fiber (~0.005 ms/km one-way)
    const approxLatencyMs = cable.lengthKm ? Math.max(1, Math.round(cable.lengthKm * 0.005)) : 25;

    for (const lp of cable.landingPoints) {
      const fId = facilityNodeId(lp.facilityId);
      if (!nodes.has(fId)) {
        nodes.set(fId, {
          nodeId: fId,
          entityKind: 'facility',
          label: sanitizeExternalText(lp.name, 140).text || lp.facilityId,
          epistemicTier: 'known_infrastructure',
          geo: {
            city: lp.city ? sanitizeExternalText(lp.city, 80).text : undefined,
            countryCode: lp.countryCode?.toUpperCase().slice(0, 2),
            latitude: lp.latitude,
            longitude: lp.longitude,
          },
          mediaCapabilities: [medium, 'optical_backbone'],
          protocolIds: ['ethernet'],
          verifiedCapabilities: [],
          isPublicMeasurementProbe: false,
          isParticipatingRelay: false,
          provenance: prov,
          attributes: { landingPointId: lp.facilityId },
          createdAt: prov.ingestedAt,
          updatedAt: prov.ingestedAt,
        });
      }

      const edgeId = `edge:landing:${cId}->${fId}`;
      edges.set(edgeId, {
        edgeId,
        fromNodeId: cId,
        toNodeId: fId,
        relationshipKind: 'submarine_landing',
        epistemicTier: 'known_infrastructure',
        medium,
        bidirectional: true,
        latencyMs: approxLatencyMs,
        bandwidthMbps: cable.capacityTbps ? Math.round(cable.capacityTbps * 1_000_000) : undefined,
        intermittentDtn: false,
        relayEligible: false,
        provenance: prov,
        attributes: { cableId: cable.cableId },
        createdAt: prov.ingestedAt,
        updatedAt: prov.ingestedAt,
      });
    }
  }

  return {
    sourceKind: 'submarine_cable_map',
    sourceRef,
    nodes: Array.from(nodes.values()),
    edges: Array.from(edges.values()),
    observations: [],
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 6. RIPE Atlas Active Measurement Observations Parser
//    STRICT INVARIANT:
//    - Public measurement probes are tagged `isPublicMeasurementProbe: true, isParticipatingRelay: false`.
//    - Records ONLY connectivity metadata (RTT/reachability/hop IPs), NEVER traffic payloads.
// ---------------------------------------------------------------------------

export interface RipeAtlasMeasurementInput {
  measurementId: string | number;
  probeId: string | number;
  probeAsn?: number;
  probeCountryCode?: string;
  targetRef: string;
  targetNodeId?: string;
  measurementKind?: 'ping' | 'traceroute' | 'dns' | 'reachability_probe';
  reachable: boolean;
  avgRttMs?: number;
  minRttMs?: number;
  maxRttMs?: number;
  packetLossPct?: number;
  hopAddresses?: string[];
  observedAt?: string;
  ttlSeconds?: number;
}

export function parseRipeAtlasMeasurements(
  measurements: RipeAtlasMeasurementInput[],
  sourceRef = 'ripe-atlas:measurements'
): ParsedAtlasBatch {
  const nodes = new Map<string, AtlasNode>();
  const edges = new Map<string, AtlasEdge>();
  const observations: AtlasMeasurementObservation[] = [];
  const warnings: string[] = [];

  for (const m of measurements) {
    if (!m.probeId || !m.targetRef) {
      warnings.push('Skipped RIPE Atlas measurement missing probeId or targetRef.');
      continue;
    }

    const prov = makeProvenance({
      sourceKind: 'ripe_atlas',
      sourceRef: `${sourceRef}#msm:${m.measurementId}`,
      observedAt: m.observedAt,
      ttlSeconds: m.ttlSeconds ?? 86400,
      confidence: m.reachable ? 0.9 : 0.75,
      note: 'Public connectivity measurement only (no payload inspection; probe is NOT a relay)',
    });

    const pId = probeNodeId(m.probeId);
    if (!nodes.has(pId)) {
      nodes.set(pId, {
        nodeId: pId,
        entityKind: 'measurement_probe',
        label: `RIPE Atlas Probe #${m.probeId}`,
        epistemicTier: 'observed_connectivity',
        asn: m.probeAsn && m.probeAsn > 0 ? Math.trunc(m.probeAsn) : undefined,
        geo: m.probeCountryCode ? { countryCode: m.probeCountryCode.toUpperCase().slice(0, 2) } : undefined,
        mediaCapabilities: ['bgp_peering'],
        protocolIds: ['icmp', 'udp'],
        verifiedCapabilities: [],
        isPublicMeasurementProbe: true,
        isParticipatingRelay: false,
        provenance: prov,
        attributes: {
          probeId: String(m.probeId),
          relayForbidden: true,
        },
        createdAt: prov.ingestedAt,
        updatedAt: prov.ingestedAt,
      });
    }

    if (m.probeAsn && m.probeAsn > 0) {
      const aId = asnNodeId(m.probeAsn);
      if (!nodes.has(aId)) {
        nodes.set(
          aId,
          makeStubAsnNode(
            m.probeAsn,
            makeProvenance({
              sourceKind: 'ripe_atlas',
              sourceRef,
              observedAt: m.observedAt,
              ttlSeconds: 86400 * 7,
              confidence: 0.85,
            }),
            undefined,
            m.probeCountryCode
          )
        );
      }
    }

    const obsId = `obs_${crypto
      .createHash('sha256')
      .update(`${m.measurementId}:${m.probeId}:${m.targetRef}:${prov.observedAt}`)
      .digest('hex')
      .slice(0, 14)}`;

    observations.push({
      observationId: obsId,
      measurementKind: m.measurementKind ?? 'ping',
      sourceNodeId: pId,
      targetRef: sanitizeExternalText(m.targetRef, 160).text,
      targetNodeId: m.targetNodeId,
      probeId: String(m.probeId),
      trafficPayloadInspected: false,
      reachable: Boolean(m.reachable),
      rttMs: typeof m.avgRttMs === 'number' && Number.isFinite(m.avgRttMs) ? m.avgRttMs : undefined,
      minRttMs: typeof m.minRttMs === 'number' && Number.isFinite(m.minRttMs) ? m.minRttMs : undefined,
      maxRttMs: typeof m.maxRttMs === 'number' && Number.isFinite(m.maxRttMs) ? m.maxRttMs : undefined,
      packetLossPct:
        typeof m.packetLossPct === 'number' && Number.isFinite(m.packetLossPct) ? m.packetLossPct : undefined,
      hopAddresses: Array.isArray(m.hopAddresses)
        ? m.hopAddresses.slice(0, 32).map((h) => sanitizeExternalText(h, 64).text)
        : undefined,
      medium: 'bgp_peering',
      observedAt: prov.observedAt,
      expiresAt: prov.expiresAt,
      sourceRef: prov.sourceRef,
    });

    if (m.targetNodeId && m.reachable) {
      const edgeId = `edge:obs:${pId}->${m.targetNodeId}`;
      edges.set(edgeId, {
        edgeId,
        fromNodeId: pId,
        toNodeId: m.targetNodeId,
        relationshipKind: 'observed_connectivity_hop',
        epistemicTier: 'observed_connectivity',
        medium: 'bgp_peering',
        bidirectional: false,
        latencyMs: m.avgRttMs,
        packetLossPct: m.packetLossPct,
        intermittentDtn: false,
        relayEligible: false,
        provenance: prov,
        attributes: {
          measurementId: String(m.measurementId),
          trafficPayloadInspected: false,
        },
        createdAt: prov.ingestedAt,
        updatedAt: prov.ingestedAt,
      });
    }
  }

  return {
    sourceKind: 'ripe_atlas',
    sourceRef,
    nodes: Array.from(nodes.values()),
    edges: Array.from(edges.values()),
    observations,
    warnings,
  };
}

// ---------------------------------------------------------------------------
// Optional SSRF-Guarded Live Public Feed Fetcher (Disabled by default)
// ---------------------------------------------------------------------------

export async function fetchPublicAtlasFeed(
  rawUrl: string,
  policy: AtlasLiveFetchPolicy = DEFAULT_ATLAS_LIVE_FETCH_POLICY,
  fetchImpl: typeof fetch = fetch
): Promise<{ ok: boolean; bodyText?: string; error?: string }> {
  if (!policy.enabled) {
    return {
      ok: false,
      error: 'Live public Atlas HTTP fetching is disabled by policy; supply offline dataset fixtures or enable live fetch explicitly.',
    };
  }

  const check = await validateDiscoveryUrl(rawUrl);
  if (!check.valid || !check.normalizedUrl) {
    return { ok: false, error: `SSRF guard blocked Atlas feed URL: ${check.reason ?? 'invalid URL'}` };
  }

  const parsed = new URL(check.normalizedUrl);
  const host = parsed.hostname.toLowerCase();
  if (!policy.allowedHosts.map((h) => h.toLowerCase()).includes(host)) {
    return {
      ok: false,
      error: `Host "${host}" is not on the approved public network intelligence feed allowlist.`,
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1000, policy.timeoutMs));
  try {
    const res = await fetchImpl(check.normalizedUrl, {
      method: 'GET',
      redirect: 'error',
      signal: controller.signal,
      headers: {
        Accept: 'application/json, text/plain',
        'User-Agent': 'SoSC-GlobalConnectivityAtlas/1.0 (read-only-infrastructure-metadata)',
      },
    });
    if (!res.ok) {
      return { ok: false, error: `Public feed returned HTTP ${res.status}.` };
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > policy.maxResponseBytes) {
      return {
        ok: false,
        error: `Public feed response (${buf.length}B) exceeds policy limit (${policy.maxResponseBytes}B).`,
      };
    }
    return { ok: true, bodyText: buf.toString('utf8') };
  } catch (err) {
    return { ok: false, error: `Public feed fetch failed: ${(err as Error).message}` };
  } finally {
    clearTimeout(timer);
  }
}
