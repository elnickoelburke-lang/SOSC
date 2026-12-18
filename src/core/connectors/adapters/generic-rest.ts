import dns from 'node:dns';
import net from 'node:net';
import { createGenericRestServiceContract } from '../../usic/examples.js';
import { USICContract } from '../../usic/types.js';
import { BaseConnector } from '../base-connector.js';
import { ConnectorCategory, ConnectorOperationRequest } from '../types.js';

export type DnsLookupFn = (
  hostname: string
) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  const records = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => ({ address: r.address, family: r.family }));
};

/**
 * Checks whether a literal IPv4 or IPv6 address belongs to a loopback, private,
 * link-local, metadata, carrier-grade NAT, multicast, or unspecified range.
 */
export function isBlockedIpAddress(rawIp: string): { blocked: boolean; reason?: string } {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const version = net.isIP(ip);
  if (version === 0) {
    return { blocked: true, reason: `Invalid IP address "${rawIp}".` };
  }

  if (version === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b, c] = parts;
    if (
      a === 0 || // 0.0.0.0/8 unspecified
      a === 10 || // 10.0.0.0/8 RFC1918
      a === 127 || // 127.0.0.0/8 loopback
      (a === 100 && b >= 64 && b <= 127) || // 100.64.0.0/10 CGNAT
      (a === 169 && b === 254) || // 169.254.0.0/16 link-local / cloud metadata
      (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12 RFC1918
      (a === 192 && b === 0 && c === 0) || // 192.0.0.0/24 IETF protocol
      (a === 192 && b === 168) || // 192.168.0.0/16 RFC1918
      (a === 198 && (b === 18 || b === 19)) || // 198.18.0.0/15 benchmarking
      a >= 224 // multicast & reserved
    ) {
      return { blocked: true, reason: `IPv4 address "${ip}" is in a blocked private, loopback, or reserved range.` };
    }
    return { blocked: false };
  }

  // IPv6 checks (including IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (ip === '::' || ip === '::1') {
    return { blocked: true, reason: `IPv6 address "${ip}" is a blocked unspecified or loopback address.` };
  }

  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice('::ffff:'.length);
    if (net.isIPv4(mapped)) {
      return isBlockedIpAddress(mapped);
    }
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(mapped);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isBlockedIpAddress(v4);
    }
    return { blocked: true, reason: `Unrecognized IPv4-mapped IPv6 address "${ip}".` };
  }

  const firstHextet = parseInt(ip.split(':')[0] || '0', 16);
  if (
    (firstHextet & 0xfe00) === 0xfc00 || // fc00::/7 unique local
    (firstHextet & 0xffc0) === 0xfe80 || // fe80::/10 link-local
    (firstHextet & 0xff00) === 0xff00 || // ff00::/8 multicast
    ip.startsWith('100::') // discard-only
  ) {
    return { blocked: true, reason: `IPv6 address "${ip}" is in a blocked local, link-local, or multicast range.` };
  }

  return { blocked: false };
}

/**
 * Synchronous lexical validation: ensures URL is strictly http:/https:, has no credentials,
 * and is not a blocked hostname or literal private/loopback IP.
 */
export function validateSafeOutboundUrl(rawUrl: string): { safe: boolean; reason?: string; parsed?: URL } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { safe: false, reason: 'Malformed URL.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { safe: false, reason: `Unsupported protocol "${parsed.protocol}". Only http: and https: are permitted.` };
  }

  if (parsed.username || parsed.password) {
    return { safe: false, reason: 'Embedded URL credentials are not permitted.' };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal' ||
    host === 'metadata'
  ) {
    return { safe: false, reason: `Host "${host}" is a blocked local or internal address.` };
  }

  if (net.isIP(host) !== 0) {
    const ipCheck = isBlockedIpAddress(host);
    if (ipCheck.blocked) {
      return { safe: false, reason: ipCheck.reason };
    }
  }

  return { safe: true, parsed };
}

/**
 * Asynchronous DNS-resolving SSRF validator:
 * Resolves all A/AAAA DNS records for the target hostname and rejects the request
 * if ANY resolved IP address falls inside a blocked private, loopback, or metadata range.
 */
export async function resolveAndValidateOutboundUrl(
  rawUrl: string,
  dnsLookup: DnsLookupFn = defaultDnsLookup
): Promise<{ safe: boolean; reason?: string; parsed?: URL; resolvedAddresses?: string[] }> {
  const lexical = validateSafeOutboundUrl(rawUrl);
  if (!lexical.safe || !lexical.parsed) {
    return lexical;
  }

  const host = lexical.parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host) !== 0) {
    return { safe: true, parsed: lexical.parsed, resolvedAddresses: [host] };
  }

  try {
    const records = await dnsLookup(host);
    if (!records || records.length === 0) {
      return { safe: false, reason: `DNS lookup returned no addresses for "${host}".` };
    }
    const resolvedAddresses: string[] = [];
    for (const rec of records) {
      const check = isBlockedIpAddress(rec.address);
      if (check.blocked) {
        return {
          safe: false,
          reason: `Host "${host}" resolved to blocked IP ${rec.address}: ${check.reason}`,
        };
      }
      resolvedAddresses.push(rec.address);
    }
    return { safe: true, parsed: lexical.parsed, resolvedAddresses };
  } catch (err) {
    return { safe: false, reason: `DNS resolution failed for "${host}": ${(err as Error).message}` };
  }
}

export interface SafeFetchOptions {
  timeoutMs?: number;
  maxRedirects?: number;
  headers?: Record<string, string>;
  dnsLookup?: DnsLookupFn;
  fetchImpl?: typeof fetch;
}

/**
 * Executes an outbound HTTP GET request with strict hop-by-hop SSRF enforcement:
 * - Disables automatic redirects (`redirect: 'manual'`).
 * - Resolves and validates DNS records before EVERY request and EVERY redirect hop.
 * - Rejects redirect loops or hops exceeding `maxRedirects`.
 */
export async function safeOutboundFetch(
  rawUrl: string,
  options: SafeFetchOptions = {}
): Promise<{
  response: Response;
  finalUrl: string;
  redirectCount: number;
  resolvedAddresses: string[];
}> {
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxRedirects = options.maxRedirects ?? 5;
  const dnsLookup = options.dnsLookup ?? defaultDnsLookup;
  const fetchImpl = options.fetchImpl ?? fetch;

  let currentUrl = rawUrl;
  let redirectCount = 0;
  let lastResolved: string[] = [];

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    while (true) {
      const check = await resolveAndValidateOutboundUrl(currentUrl, dnsLookup);
      if (!check.safe || !check.parsed) {
        const err = new Error(`Outbound request blocked by SSRF policy: ${check.reason}`) as Error & {
          code: string;
          retryable: boolean;
        };
        err.code = 'SSRF_BLOCKED';
        err.retryable = false;
        throw err;
      }

      lastResolved = check.resolvedAddresses ?? [];
      const response = await fetchImpl(check.parsed.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          Accept: 'application/json, text/plain, */*',
          'User-Agent': 'SoSC-UIF/1.0',
          ...(options.headers ?? {}),
        },
      });

      const isRedirect = response.status >= 300 && response.status < 400;
      const location = response.headers.get('location');
      if (isRedirect && location) {
        if (redirectCount >= maxRedirects) {
          const err = new Error(`Outbound request exceeded maximum redirect limit (${maxRedirects}).`) as Error & {
            code: string;
            retryable: boolean;
          };
          err.code = 'TOO_MANY_REDIRECTS';
          err.retryable = false;
          throw err;
        }
        // Resolve relative redirect URL against current hop URL and revalidate on next loop iteration
        currentUrl = new URL(location, check.parsed).toString();
        redirectCount += 1;
        continue;
      }

      return {
        response,
        finalUrl: check.parsed.toString(),
        redirectCount,
        resolvedAddresses: lastResolved,
      };
    }
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Genuine Generic HTTP/REST Connector.
 * Executes real outbound HTTP GET probes with DNS-resolving & redirect-by-redirect SSRF protection.
 */
export class GenericRestConnector extends BaseConnector {
  readonly connectorId: string;
  readonly category: ConnectorCategory = 'rest_service';
  readonly origin = 'remote_network' as const;
  readonly version = '1.0.0';

  private readonly systemId: string;
  private baseUrl: string;

  constructor(
    systemId = 'sys.rest.external-http-01',
    baseUrl = 'https://httpbin.org',
    connectorId = 'conn.rest.http-01'
  ) {
    super();
    const check = validateSafeOutboundUrl(baseUrl);
    if (!check.safe) {
      throw new Error(`Invalid REST endpoint URI: ${check.reason}`);
    }
    this.systemId = systemId;
    this.baseUrl = baseUrl;
    this.connectorId = connectorId;
    this.config = { endpointUri: baseUrl, timeoutMs: 8000, retryLimit: 1 };
  }

  updateConfig(
    patch: Partial<{ endpointUri?: string; timeoutMs?: number; retryLimit?: number; metadata?: Record<string, unknown> }>
  ): void {
    if (patch.endpointUri) {
      const check = validateSafeOutboundUrl(patch.endpointUri);
      if (!check.safe) {
        throw new Error(`Invalid REST endpoint URI: ${check.reason}`);
      }
      this.baseUrl = patch.endpointUri;
    }
    super.updateConfig(patch);
  }

  protected buildContract(): USICContract {
    return createGenericRestServiceContract(this.systemId, this.baseUrl);
  }

  protected async executeNativeOperation(
    operationId: string,
    input: Record<string, unknown>,
    _request: ConnectorOperationRequest
  ): Promise<Record<string, unknown>> {
    if (operationId !== 'op.rest.get') {
      throw new Error(`Unsupported REST operation: ${operationId}`);
    }

    const subPath = typeof input.path === 'string' && input.path.trim() ? input.path : '/';
    const targetUrl = new URL(subPath, this.baseUrl).toString();

    const started = Date.now();
    try {
      const { response, finalUrl, redirectCount } = await safeOutboundFetch(targetUrl, {
        timeoutMs: this.config.timeoutMs ?? 8000,
      });
      const buf = Buffer.from(await response.arrayBuffer());
      return {
        statusCode: response.status,
        ok: response.ok,
        latencyMs: Math.max(1, Date.now() - started),
        url: finalUrl,
        redirectCount,
        contentType: response.headers.get('content-type') ?? 'unknown',
        byteLength: buf.byteLength,
      };
    } catch (err) {
      const typed = err as Error & { code?: string; retryable?: boolean };
      if (typed.code === 'SSRF_BLOCKED' || typed.code === 'TOO_MANY_REDIRECTS') {
        throw typed;
      }
      const netErr = new Error(`Live HTTP request to ${targetUrl} failed: ${typed.message}`) as Error & {
        code: string;
        retryable: boolean;
      };
      netErr.code = 'HTTP_NETWORK_ERROR';
      netErr.retryable = true;
      throw netErr;
    }
  }
}
