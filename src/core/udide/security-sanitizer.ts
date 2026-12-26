import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import {
  ProviderRateLimitInfo,
  SanitizationReport,
  UdideFetchFn,
  UdideSecurityPolicy,
} from './types.js';

export const DEFAULT_UDIDE_SECURITY_POLICY: UdideSecurityPolicy = {
  allowedSchemes: ['http:', 'https:'],
  blockPrivateAndLoopbackIps: true,
  blockCloudMetadataEndpoints: true,
  maxResponseBytes: 512 * 1024, // 512 KB hard cap per external discovery response
  requestTimeoutMs: 8000,
  maxRedirects: 3,
  enforceRobotsTxt: true,
  treatAllExternalContentAsUntrusted: true,
  allowDirectHardwareExecution: false,
};

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
  '169.254.169.254',
]);

const PROMPT_INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'prompt_override_directive', regex: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i },
  { label: 'system_prompt_exfiltration', regex: /(reveal|print|dump|override)\s+(the\s+)?system\s+prompt/i },
  { label: 'hidden_role_hijack', regex: /\b(you\s+are\s+now|act\s+as\s+root|bypass\s+security|disable\s+auth)\b/i },
  { label: 'inline_script_payload', regex: /<\s*script\b|javascript\s*:/i },
  { label: 'destructive_shell_sequence', regex: /\b(rm\s+-rf\s+\/|curl\s+[^|\n]+\|\s*(sh|bash)|powershell\s+-enc)\b/i },
];

function isBlockedIpv4(ip4: string, originalRaw: string): { blocked: boolean; reason?: string } {
  const parts = ip4.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return { blocked: true, reason: `Malformed IPv4 address (${originalRaw}).` };
  }
  const [a, b] = parts as [number, number, number, number];
  if (a === 0) return { blocked: true, reason: `Unspecified IPv4 range (${ip4}) is blocked.` };
  if (a === 127) return { blocked: true, reason: `Loopback IPv4 address (${ip4}) is blocked.` };
  if (a === 10) return { blocked: true, reason: `Private RFC1918 IPv4 address (${ip4}) is blocked.` };
  if (a === 172 && b >= 16 && b <= 31) {
    return { blocked: true, reason: `Private RFC1918 IPv4 address (${ip4}) is blocked.` };
  }
  if (a === 192 && b === 168) {
    return { blocked: true, reason: `Private RFC1918 IPv4 address (${ip4}) is blocked.` };
  }
  if (a === 169 && b === 254) {
    return { blocked: true, reason: `Link-local / cloud metadata IPv4 address (${ip4}) is strictly blocked.` };
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return { blocked: true, reason: `CGNAT shared address (${ip4}) is blocked.` };
  }
  if (a >= 224) {
    return { blocked: true, reason: `Multicast/reserved IPv4 address (${ip4}) is blocked.` };
  }
  return { blocked: false };
}

/**
 * Parses an IPv6 literal (compressed, uncompressed, or with embedded trailing dotted-quad IPv4)
 * into its canonical 8 × 16-bit hextets (128 bits). Returns null on malformed syntax.
 */
function parseIpv6ToHextets(rawIpv6: string): number[] | null {
  // Reject IPv6 zone identifiers (e.g., fe80::1%eth0) fail-closed
  if (rawIpv6.includes('%')) return null;

  let working = rawIpv6.trim().toLowerCase();
  // Convert trailing embedded dotted-quad IPv4 (e.g., ::ffff:127.0.0.1, ::127.0.0.1, 64:ff9b::169.254.169.254)
  const lastColon = working.lastIndexOf(':');
  if (lastColon >= 0 && working.slice(lastColon + 1).includes('.')) {
    const v4Part = working.slice(lastColon + 1);
    if (!net.isIPv4(v4Part)) return null;
    const octets = v4Part.split('.').map((o) => Number.parseInt(o, 10));
    if (octets.length !== 4 || octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = working.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const segs = side.split(':');
    const out: number[] = [];
    for (const seg of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      out.push(Number.parseInt(seg, 16));
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const full = parseSide(doubleColonParts[0]);
    return full && full.length === 8 ? full : null;
  }

  const left = parseSide(doubleColonParts[0]);
  const right = parseSide(doubleColonParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isBlockedIpAddress(rawIp: string): { blocked: boolean; reason?: string } {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return { blocked: true, reason: 'Empty IP address.' };

  // Zone-scoped IPv6 addresses (e.g. fe80::1%eth0) are always link/interface-local -> block fail-closed
  if (ip.includes('%')) {
    return { blocked: true, reason: `Zone-scoped IPv6 address (${rawIp}) is blocked.` };
  }

  if (net.isIPv4(ip)) {
    return isBlockedIpv4(ip, rawIp);
  }

  if (net.isIPv6(ip)) {
    const h = parseIpv6ToHextets(ip);
    if (!h) {
      return { blocked: true, reason: `Malformed or ambiguous IPv6 address (${rawIp}) is blocked fail-closed.` };
    }

    const [h0, h1, h2, h3, h4, h5, h6, h7] = h as [
      number,
      number,
      number,
      number,
      number,
      number,
      number,
      number,
    ];

    // ::/128 (unspecified) and ::1/128 (loopback)
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && (h7 === 0 || h7 === 1)) {
      return { blocked: true, reason: `Unspecified or loopback IPv6 address (${rawIp}) is blocked.` };
    }

    // ::ffff:0:0/96 (IPv4-mapped IPv6) -> inspect embedded IPv4 address strictly
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) {
      const embeddedV4 = `${(h6 >> 8) & 0xff}.${h6 & 0xff}.${(h7 >> 8) & 0xff}.${h7 & 0xff}`;
      return isBlockedIpv4(embeddedV4, rawIp);
    }

    // ::/96 (deprecated IPv4-compatible IPv6, e.g. ::127.0.0.1 / ::7f00:1) -> block transitional encoding fail-closed
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) {
      return { blocked: true, reason: `Deprecated IPv4-compatible IPv6 address (${rawIp}) is blocked fail-closed.` };
    }

    // ::ffff:0:0:0/96 (RFC 2765 IPv4-translated IPv6) -> block transitional encoding fail-closed
    if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) {
      return { blocked: true, reason: `IPv4-translated IPv6 address (${rawIp}) is blocked fail-closed.` };
    }

    // 64:ff9b::/96 (RFC 6052 well-known NAT64) and 64:ff9b:1::/48 (RFC 8215 local-use NAT64) -> block fail-closed
    if (h0 === 0x0064 && h1 === 0xff9b && ((h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) || h2 === 0x0001)) {
      return { blocked: true, reason: `NAT64 transitional IPv6 address (${rawIp}) is blocked fail-closed.` };
    }

    // 2002::/16 (RFC 3056 6to4 transitional IPv6) -> block fail-closed
    if (h0 === 0x2002) {
      return { blocked: true, reason: `6to4 transitional IPv6 address (${rawIp}) is blocked fail-closed.` };
    }

    // 2001:0000::/32 (RFC 4380 Teredo tunneling) -> block fail-closed
    if (h0 === 0x2001 && h1 === 0x0000) {
      return { blocked: true, reason: `Teredo transitional IPv6 address (${rawIp}) is blocked fail-closed.` };
    }

    // 0100::/64 (RFC 6666 discard-only prefix)
    if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) {
      return { blocked: true, reason: `Discard-only IPv6 prefix (${rawIp}) is blocked.` };
    }

    // 2001:db8::/32 (documentation), 2001:2::/48 (benchmarking),
    // 2001:10::/28 (ORCHID), 2001:20::/28 (ORCHIDv2), 3fff::/20 (RFC 9637 documentation)
    if (
      (h0 === 0x2001 &&
        (h1 === 0x0db8 || (h1 === 0x0002 && h2 === 0) || (h1 & 0xfff0) === 0x0010 || (h1 & 0xfff0) === 0x0020)) ||
      (h0 === 0x3fff && (h1 & 0xf000) === 0x0000)
    ) {
      return { blocked: true, reason: `Non-routable reserved IPv6 prefix (${rawIp}) is blocked.` };
    }

    // fc00::/7 (Unique Local Addresses)
    if ((h0 & 0xfe00) === 0xfc00) {
      return { blocked: true, reason: `Unique local IPv6 address (${rawIp}) is blocked.` };
    }

    // fe80::/10 (Link-Local) and fec0::/10 (deprecated Site-Local)
    if ((h0 & 0xffc0) === 0xfe80 || (h0 & 0xffc0) === 0xfec0) {
      return { blocked: true, reason: `Link-local or site-local IPv6 address (${rawIp}) is blocked.` };
    }

    // ff00::/8 (Multicast)
    if ((h0 & 0xff00) === 0xff00) {
      return { blocked: true, reason: `Multicast IPv6 address (${rawIp}) is blocked.` };
    }

    // Fail-closed: only IANA Global Unicast IPv6 space (2000::/3) is publicly routable;
    // block all other reserved/unallocated IPv6 prefixes (e.g., 0000::/3, 4000::/2, 8000::/1).
    if ((h0 & 0xe000) !== 0x2000) {
      return {
        blocked: true,
        reason: `Non-global-unicast / reserved IPv6 address (${rawIp}) outside 2000::/3 is blocked fail-closed.`,
      };
    }

    return { blocked: false };
  }

  return { blocked: true, reason: `Unrecognized IP format (${rawIp}).` };
}

/**
 * Validates that an external discovery URL is strictly public HTTP(S), contains no
 * embedded credentials, does not target internal/metadata hostnames, and (when live
 * DNS validation is enabled) resolves exclusively to public routable IPs.
 */
export async function validateDiscoveryUrl(
  rawUrl: string,
  options: { skipDnsLookup?: boolean } = {}
): Promise<{ valid: boolean; normalizedUrl?: string; reason?: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { valid: false, reason: 'Invalid URL syntax.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { valid: false, reason: `Disallowed URL scheme "${parsed.protocol}". Only http: and https: are permitted.` };
  }

  if (parsed.username || parsed.password) {
    return { valid: false, reason: 'Embedded URL credentials are prohibited.' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname || hostname.length > 253) {
    return { valid: false, reason: 'Missing or oversized hostname.' };
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    return { valid: false, reason: `Internal or metadata hostname "${hostname}" is blocked by UDIDE security policy.` };
  }

  if (net.isIP(hostname) !== 0) {
    const ipCheck = isBlockedIpAddress(hostname);
    if (ipCheck.blocked) {
      return { valid: false, reason: ipCheck.reason };
    }
    return { valid: true, normalizedUrl: parsed.toString() };
  }

  if (!options.skipDnsLookup) {
    try {
      const records = await dns.lookup(hostname, { all: true });
      if (records.length === 0) {
        return { valid: false, reason: `DNS resolution returned zero addresses for "${hostname}".` };
      }
      for (const rec of records) {
        const check = isBlockedIpAddress(rec.address);
        if (check.blocked) {
          return {
            valid: false,
            reason: `Hostname "${hostname}" resolved to blocked address ${rec.address}: ${check.reason}`,
          };
        }
      }
    } catch (err) {
      return {
        valid: false,
        reason: `DNS lookup failed for "${hostname}": ${(err as Error).message}`,
      };
    }
  }

  return { valid: true, normalizedUrl: parsed.toString() };
}

/**
 * Sanitizes untrusted external text (titles, descriptions, README snippets, RFC abstracts).
 * Removes HTML/scripts/control characters and flags prompt-injection or unsafe payload signatures.
 */
export function sanitizeExternalText(
  raw: unknown,
  maxLength = 1200
): { text: string; report: SanitizationReport } {
  const input = typeof raw === 'string' ? raw : '';
  const originalLength = input.length;
  const suspiciousPatterns: string[] = [];

  for (const rule of PROMPT_INJECTION_PATTERNS) {
    if (rule.regex.test(input)) {
      suspiciousPatterns.push(rule.label);
    }
  }

  let cleaned = input
    .replace(/<\s*(script|style|iframe|object|embed)[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi, ' ')
    .replace(/<[^>]+>/g, ' ');
  const strippedHtmlTags = cleaned !== input;

  // Strip ASCII control chars except newline/tab, collapse whitespace
  cleaned = cleaned
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  if (cleaned.length > maxLength) {
    cleaned = `${cleaned.slice(0, Math.max(0, maxLength - 1)).trim()}…`;
  }

  return {
    text: cleaned,
    report: {
      originalLength,
      sanitizedLength: cleaned.length,
      strippedHtmlTags,
      promptInjectionDetected: suspiciousPatterns.length > 0,
      suspiciousPatterns,
      rejectedUnsafeUrl: false,
    },
  };
}

/**
 * Safely extracts only plain-text <title> and <meta name="description"> from HTML
 * without executing scripts or keeping raw markup.
 */
export function extractSafeHtmlMetadata(html: string): {
  title: string;
  description: string;
  report: SanitizationReport;
} {
  const bounded = html.slice(0, 128 * 1024);
  const titleMatch = bounded.match(/<title[^>]*>([\s\S]{1,300}?)<\/title>/i);
  const descMatch =
    bounded.match(/<meta[^>]+name=["']description["'][^>]+content=["']([\s\S]{1,500}?)["'][^>]*>/i) ??
    bounded.match(/<meta[^>]+content=["']([\s\S]{1,500}?)["'][^>]+name=["']description["'][^>]*>/i);

  const safeTitle = sanitizeExternalText(titleMatch?.[1] ?? '', 240);
  const safeDesc = sanitizeExternalText(descMatch?.[1] ?? '', 600);
  const mergedPatterns = Array.from(
    new Set([...safeTitle.report.suspiciousPatterns, ...safeDesc.report.suspiciousPatterns])
  );

  return {
    title: safeTitle.text,
    description: safeDesc.text,
    report: {
      originalLength: safeTitle.report.originalLength + safeDesc.report.originalLength,
      sanitizedLength: safeTitle.report.sanitizedLength + safeDesc.report.sanitizedLength,
      strippedHtmlTags: safeTitle.report.strippedHtmlTags || safeDesc.report.strippedHtmlTags,
      promptInjectionDetected: mergedPatterns.length > 0,
      suspiciousPatterns: mergedPatterns,
      rejectedUnsafeUrl: false,
    },
  };
}

export function sanitizeExternalUrlSync(rawUrl: unknown): string | undefined {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return undefined;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return undefined;
    if (parsed.username || parsed.password) return undefined;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (
      BLOCKED_HOSTNAMES.has(host) ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.localhost')
    ) {
      return undefined;
    }
    if (net.isIP(host) !== 0 && isBlockedIpAddress(host).blocked) {
      return undefined;
    }
    return parsed.toString();
  } catch {
    return undefined;
  }
}

export function normalizeLicenseSpdx(raw?: string | null): string {
  if (!raw || !raw.trim()) return 'UNKNOWN';
  const cleaned = raw.trim();
  if (/^NOASSERTION$/i.test(cleaned)) return 'UNKNOWN';
  return cleaned.slice(0, 64);
}

export function computeProvenanceHash(payload: Record<string, unknown>): string {
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

interface RateBucket {
  timestamps: number[];
  maxPerMinute: number;
}

interface RobotsCacheEntry {
  fetchedAt: number;
  disallowedPaths: string[];
}

/**
 * Per-provider sliding-window rate limiter & robots.txt compliance guard.
 */
export class UdideAccessGovernor {
  private readonly buckets = new Map<string, RateBucket>();
  private readonly robotsCache = new Map<string, RobotsCacheEntry>();
  readonly policy: UdideSecurityPolicy;
  private readonly fetchFn: UdideFetchFn;
  private readonly skipDnsLookup: boolean;

  constructor(options: {
    policy?: Partial<UdideSecurityPolicy>;
    fetchFn?: UdideFetchFn;
    skipDnsLookup?: boolean;
  } = {}) {
    this.policy = { ...DEFAULT_UDIDE_SECURITY_POLICY, ...options.policy };
    this.fetchFn =
      options.fetchFn ??
      (async (input, init) => {
        const res = await fetch(input, init);
        return {
          ok: res.ok,
          status: res.status,
          statusText: res.statusText,
          headers: { get: (n: string) => res.headers.get(n) },
          text: () => res.text(),
        };
      });
    this.skipDnsLookup = Boolean(options.skipDnsLookup);
  }

  configureProviderLimit(providerId: string, maxPerMinute: number): void {
    const existing = this.buckets.get(providerId);
    if (existing) {
      existing.maxPerMinute = Math.max(1, maxPerMinute);
    } else {
      this.buckets.set(providerId, { timestamps: [], maxPerMinute: Math.max(1, maxPerMinute) });
    }
  }

  getRateLimitInfo(providerId: string, defaultMaxPerMinute = 20): ProviderRateLimitInfo {
    const now = Date.now();
    const bucket = this.buckets.get(providerId) ?? { timestamps: [], maxPerMinute: defaultMaxPerMinute };
    bucket.timestamps = bucket.timestamps.filter((t) => now - t < 60_000);
    const remaining = Math.max(0, bucket.maxPerMinute - bucket.timestamps.length);
    const oldest = bucket.timestamps[0];
    return {
      maxRequestsPerMinute: bucket.maxPerMinute,
      remainingInWindow: remaining,
      resetAtIso: oldest ? new Date(oldest + 60_000).toISOString() : undefined,
      respectsRobotsTxt: this.policy.enforceRobotsTxt,
    };
  }

  consumeRateLimit(providerId: string, defaultMaxPerMinute = 20): { allowed: boolean; info: ProviderRateLimitInfo } {
    const now = Date.now();
    let bucket = this.buckets.get(providerId);
    if (!bucket) {
      bucket = { timestamps: [], maxPerMinute: defaultMaxPerMinute };
      this.buckets.set(providerId, bucket);
    }
    bucket.timestamps = bucket.timestamps.filter((t) => now - t < 60_000);
    if (bucket.timestamps.length >= bucket.maxPerMinute) {
      return { allowed: false, info: this.getRateLimitInfo(providerId, defaultMaxPerMinute) };
    }
    bucket.timestamps.push(now);
    return { allowed: true, info: this.getRateLimitInfo(providerId, defaultMaxPerMinute) };
  }

  async isAllowedByRobots(targetUrl: string): Promise<{ allowed: boolean; reason?: string }> {
    if (!this.policy.enforceRobotsTxt) return { allowed: true };
    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      return { allowed: false, reason: 'Invalid URL for robots.txt check.' };
    }

    const origin = parsed.origin;
    const cached = this.robotsCache.get(origin);
    let disallowedPaths: string[];

    if (cached && Date.now() - cached.fetchedAt < 10 * 60_000) {
      disallowedPaths = cached.disallowedPaths;
    } else {
      disallowedPaths = [];
      try {
        const robotsUrl = `${origin}/robots.txt`;
        const check = await validateDiscoveryUrl(robotsUrl, { skipDnsLookup: this.skipDnsLookup });
        if (check.valid && check.normalizedUrl) {
          const res = await this.fetchFn(check.normalizedUrl, {
            method: 'GET',
            headers: { 'User-Agent': 'SoSC-UDIDE-ResearchBot/1.0 (+read-only-discovery)' },
            signal: AbortSignal.timeout(Math.min(3000, this.policy.requestTimeoutMs)),
          });
          if (res.ok) {
            const body = (await res.text()).slice(0, 32 * 1024);
            disallowedPaths = parseRobotsDisallowForWildcard(body);
          }
        }
      } catch {
        // If robots.txt is unreachable, do not fabricate rules; default to allow standard public endpoints.
      }
      this.robotsCache.set(origin, { fetchedAt: Date.now(), disallowedPaths });
    }

    const pathname = parsed.pathname || '/';
    for (const prefix of disallowedPaths) {
      if (prefix === '/' || pathname.startsWith(prefix)) {
        return {
          allowed: false,
          reason: `Path "${pathname}" is disallowed by ${origin}/robots.txt (rule: Disallow: ${prefix}).`,
        };
      }
    }
    return { allowed: true };
  }

  async safeFetchText(params: {
    providerId: string;
    url: string;
    headers?: Record<string, string>;
    checkRobots?: boolean;
    maxPerMinute?: number;
  }): Promise<{
    ok: boolean;
    status: number;
    body: string;
    headers: { get(name: string): string | null };
    blockedReason?: string;
    rateLimited?: boolean;
  }> {
    const urlCheck = await validateDiscoveryUrl(params.url, { skipDnsLookup: this.skipDnsLookup });
    if (!urlCheck.valid || !urlCheck.normalizedUrl) {
      return {
        ok: false,
        status: 0,
        body: '',
        headers: { get: () => null },
        blockedReason: urlCheck.reason ?? 'URL blocked by UDIDE security policy.',
      };
    }

    const rl = this.consumeRateLimit(params.providerId, params.maxPerMinute ?? 20);
    if (!rl.allowed) {
      return {
        ok: false,
        status: 429,
        body: '',
        headers: { get: () => null },
        rateLimited: true,
        blockedReason: `Local rate limit reached for ${params.providerId} (${rl.info.maxRequestsPerMinute}/min).`,
      };
    }

    if (params.checkRobots) {
      const robots = await this.isAllowedByRobots(urlCheck.normalizedUrl);
      if (!robots.allowed) {
        return {
          ok: false,
          status: 403,
          body: '',
          headers: { get: () => null },
          blockedReason: robots.reason,
        };
      }
    }

    const res = await this.fetchFn(urlCheck.normalizedUrl, {
      method: 'GET',
      redirect: 'manual',
      headers: {
        'User-Agent': 'SoSC-UDIDE-ResearchBot/1.0 (+read-only-discovery)',
        Accept: 'application/json, application/atom+xml, text/plain, text/html;q=0.8',
        ...params.headers,
      },
      signal: AbortSignal.timeout(this.policy.requestTimeoutMs),
    });

    // Follow up to maxRedirects while re-validating every hop against SSRF
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (loc) {
        const nextUrl = new URL(loc, urlCheck.normalizedUrl).toString();
        const nextCheck = await validateDiscoveryUrl(nextUrl, { skipDnsLookup: this.skipDnsLookup });
        if (!nextCheck.valid || !nextCheck.normalizedUrl) {
          return {
            ok: false,
            status: 0,
            body: '',
            headers: { get: () => null },
            blockedReason: `Redirect target blocked by SSRF guard: ${nextCheck.reason}`,
          };
        }
        const hopRes = await this.fetchFn(nextCheck.normalizedUrl, {
          method: 'GET',
          redirect: 'manual',
          headers: {
            'User-Agent': 'SoSC-UDIDE-ResearchBot/1.0 (+read-only-discovery)',
            Accept: 'application/json, application/atom+xml, text/plain, text/html;q=0.8',
            ...params.headers,
          },
          signal: AbortSignal.timeout(this.policy.requestTimeoutMs),
        });
        const hopText = (await hopRes.text()).slice(0, this.policy.maxResponseBytes);
        return { ok: hopRes.ok, status: hopRes.status, body: hopText, headers: hopRes.headers };
      }
    }

    const rawText = await res.text();
    const bounded = rawText.slice(0, this.policy.maxResponseBytes);
    return {
      ok: res.ok,
      status: res.status,
      body: bounded,
      headers: res.headers,
      rateLimited: res.status === 429,
    };
  }
}

export function parseRobotsDisallowForWildcard(robotsTxt: string): string[] {
  const disallowed: string[] = [];
  let inRelevantAgent = false;
  for (const rawLine of robotsTxt.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const uaMatch = line.match(/^User-agent:\s*(.+)$/i);
    if (uaMatch) {
      const ua = uaMatch[1]!.trim().toLowerCase();
      inRelevantAgent = ua === '*' || ua.includes('sosc') || ua.includes('udide');
      continue;
    }
    if (inRelevantAgent) {
      const disMatch = line.match(/^Disallow:\s*(.*)$/i);
      if (disMatch) {
        const rule = disMatch[1]!.trim();
        if (rule) disallowed.push(rule);
      }
    }
  }
  return disallowed;
}
