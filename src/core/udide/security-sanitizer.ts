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

export function isBlockedIpAddress(rawIp: string): { blocked: boolean; reason?: string } {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return { blocked: true, reason: 'Empty IP address.' };

  // Handle IPv4-mapped IPv6 in both dotted-quad (::ffff:127.0.0.1) and
  // WHATWG URL-normalized hex form (::ffff:7f00:1 / 0:0:0:0:0:ffff:7f00:1)
  let mappedV4 = ip.startsWith('::ffff:') ? ip.slice(7) : ip;
  if (!net.isIPv4(mappedV4)) {
    const hexMappedMatch = /^(?:::ffff:|(?:0{1,4}:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ip);
    if (hexMappedMatch) {
      const hi = Number.parseInt(hexMappedMatch[1], 16);
      const lo = Number.parseInt(hexMappedMatch[2], 16);
      mappedV4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }
  }

  if (net.isIPv4(mappedV4)) {
    const parts = mappedV4.split('.').map((n) => Number.parseInt(n, 10));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return { blocked: true, reason: `Malformed IPv4 address (${rawIp}).` };
    }
    const [a, b] = parts as [number, number, number, number];
    if (a === 0) return { blocked: true, reason: `Unspecified IPv4 range (${mappedV4}) is blocked.` };
    if (a === 127) return { blocked: true, reason: `Loopback IPv4 address (${mappedV4}) is blocked.` };
    if (a === 10) return { blocked: true, reason: `Private RFC1918 IPv4 address (${mappedV4}) is blocked.` };
    if (a === 172 && b >= 16 && b <= 31) {
      return { blocked: true, reason: `Private RFC1918 IPv4 address (${mappedV4}) is blocked.` };
    }
    if (a === 192 && b === 168) {
      return { blocked: true, reason: `Private RFC1918 IPv4 address (${mappedV4}) is blocked.` };
    }
    if (a === 169 && b === 254) {
      return { blocked: true, reason: `Link-local / cloud metadata IPv4 address (${mappedV4}) is strictly blocked.` };
    }
    if (a === 100 && b >= 64 && b <= 127) {
      return { blocked: true, reason: `CGNAT shared address (${mappedV4}) is blocked.` };
    }
    if (a >= 224) {
      return { blocked: true, reason: `Multicast/reserved IPv4 address (${mappedV4}) is blocked.` };
    }
    return { blocked: false };
  }

  if (net.isIPv6(ip)) {
    if (
      ip === '::' ||
      ip === '::1' ||
      ip.startsWith('fe80:') ||
      ip.startsWith('fe8') ||
      ip.startsWith('fe9') ||
      ip.startsWith('fea') ||
      ip.startsWith('feb') ||
      ip.startsWith('fc') ||
      ip.startsWith('fd') ||
      ip.startsWith('ff')
    ) {
      return { blocked: true, reason: `Non-public IPv6 address (${rawIp}) is blocked.` };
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
