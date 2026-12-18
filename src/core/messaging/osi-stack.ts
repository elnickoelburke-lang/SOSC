import fs from 'node:fs';
import os from 'node:os';
import tls from 'node:tls';
import { OsiLayerReport, TransportAdapterDescriptor } from './types.js';

function readSysfsText(filePath: string): string | undefined {
  try {
    return fs.readFileSync(filePath, 'utf8').trim();
  } catch {
    return undefined;
  }
}

/**
 * Live 7-Layer OSI Stack Inspector.
 * Reads genuine host network interfaces, Linux kernel link status (/sys/class/net),
 * IPv4/IPv6 network routing state, active Layer 4 TCP/UDP bindings, Layer 5 sessions,
 * Layer 6 TLS/encoding capabilities, and Layer 7 registered application transports.
 */
export function inspectOsiStack(context: {
  registeredTransports: TransportAdapterDescriptor[];
  activeSessionsCount: number;
  dedupKeysCount: number;
  tcpBindingsCount: number;
  udpBindingsCount: number;
  httpPort: number | null;
  wsPort: number | null;
}): OsiLayerReport[] {
  const ifaces = os.networkInterfaces();
  const ifaceNames = Object.keys(ifaces);

  const physicalLinks = ifaceNames.map((name) => {
    const operstate = readSysfsText(`/sys/class/net/${name}/operstate`) ?? 'not available';
    const carrier = readSysfsText(`/sys/class/net/${name}/carrier`);
    return { name, operstate, carrier: carrier === '1' ? 'up' : carrier === '0' ? 'down' : 'not available' };
  });

  const dataLinkEntries = ifaceNames.map((name) => {
    const first = (ifaces[name] ?? [])[0];
    const mtuRaw = readSysfsText(`/sys/class/net/${name}/mtu`);
    return {
      interface: name,
      mac: first?.mac ?? 'not available',
      mtu: mtuRaw ? Number(mtuRaw) : 'not available',
      internal: Boolean(first?.internal),
    };
  });

  const ipv4Addresses: string[] = [];
  const ipv6Addresses: string[] = [];
  for (const [name, entries] of Object.entries(ifaces)) {
    for (const entry of entries ?? []) {
      if (entry.family === 'IPv4') {
        ipv4Addresses.push(`${name}:${entry.cidr ?? entry.address}`);
      } else if (entry.family === 'IPv6') {
        ipv6Addresses.push(`${name}:${entry.cidr ?? entry.address}`);
      }
    }
  }

  const activeL4 = context.registeredTransports
    .filter((t) => t.osiLayer === 4 && t.status === 'active_bus_transport')
    .map((t) => t.protocol.toUpperCase());
  const activeL7 = context.registeredTransports
    .filter((t) => t.osiLayer === 7 && t.status === 'active_bus_transport')
    .map((t) => t.protocol.toUpperCase());

  return [
    {
      layer: 1,
      name: 'Physical',
      status: 'active_inspection',
      protocols: ['Host OS Network Interfaces', 'Linux sysfs link/carrier'],
      summary: `Live inspection of ${ifaceNames.length} host network link(s) via os.networkInterfaces() and /sys/class/net (raw PHY hardware access not available in container).`,
      liveTelemetry: {
        hostname: os.hostname(),
        platform: os.platform(),
        links: physicalLinks,
      },
    },
    {
      layer: 2,
      name: 'Data Link',
      status: 'active_inspection',
      protocols: ['Ethernet MAC', 'Interface MTU'],
      summary: `Live MAC and MTU inspection across ${dataLinkEntries.length} host interface(s); raw L2 frame injection not available without CAP_NET_RAW.`,
      liveTelemetry: {
        interfaces: dataLinkEntries,
      },
    },
    {
      layer: 3,
      name: 'Network',
      status: 'active_live',
      protocols: ['IPv4', 'IPv6', 'DNS A/AAAA + SSRF IP Blocklist'],
      summary: `Live IPv4 (${ipv4Addresses.length}) and IPv6 (${ipv6Addresses.length}) interface addresses with DNS-resolved SSRF IP blocking.`,
      liveTelemetry: {
        ipv4Count: ipv4Addresses.length,
        ipv6Count: ipv6Addresses.length,
        ipv4: ipv4Addresses.slice(0, 6),
        ipv6: ipv6Addresses.slice(0, 6),
        ssrfPolicy: 'DNS-resolved IPv4/IPv6 + manual redirect hop validation',
      },
    },
    {
      layer: 4,
      name: 'Transport',
      status: 'active_live',
      protocols: activeL4,
      summary: `Live node:net TCP (${context.tcpBindingsCount} bound endpoint(s)) and node:dgram UDP (${context.udpBindingsCount} bound endpoint(s)) sockets registered on CommunicationBus.`,
      liveTelemetry: {
        activeBusTransports: activeL4,
        tcpBoundEndpoints: context.tcpBindingsCount,
        udpBoundEndpoints: context.udpBindingsCount,
      },
    },
    {
      layer: 5,
      name: 'Session',
      status: 'active_live',
      protocols: ['Operator Bearer Sessions', 'HMAC System Sessions', 'Correlation & Idempotency'],
      summary: `Live session enforcement, correlation-ID tracking, retry/timeout handling, and idempotency deduplication (${context.dedupKeysCount} tracked key(s)).`,
      liveTelemetry: {
        activeSystemSessions: context.activeSessionsCount,
        trackedIdempotencyKeys: context.dedupKeysCount,
      },
    },
    {
      layer: 6,
      name: 'Presentation',
      status: 'active_live',
      protocols: ['JSON (UTF-8)', 'Gzip (zlib)', 'Base64', 'SHA-256', `TLS (${tls.DEFAULT_MAX_VERSION})`],
      summary: `Live JSON/Gzip payload framing, Draft-07 USIC JSON Schema validation, SHA-256 integrity, and OpenSSL TLS ${tls.DEFAULT_MIN_VERSION}–${tls.DEFAULT_MAX_VERSION}.`,
      liveTelemetry: {
        encodings: ['json', 'gzip+json'],
        tlsMinVersion: tls.DEFAULT_MIN_VERSION,
        tlsMaxVersion: tls.DEFAULT_MAX_VERSION,
        hashAlgorithm: 'SHA-256',
      },
    },
    {
      layer: 7,
      name: 'Application',
      status: 'active_live',
      protocols: [...activeL7, 'USIC v1.0'],
      summary: `Live node:http HTTP/REST (port: ${context.httpPort ?? 'not bound'}), RFC 6455 WebSocket (port: ${context.wsPort ?? 'not bound'}), and In-Process Bus registered on CommunicationBus.`,
      liveTelemetry: {
        activeBusTransports: activeL7,
        httpBusPort: context.httpPort ?? 'not bound',
        websocketBusPort: context.wsPort ?? 'not bound',
      },
    },
  ];
}
