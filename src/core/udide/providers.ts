import crypto from 'node:crypto';
import { ManufacturerCapabilityRegistry, OEM_USB_PROFILE_REGISTRY, UniversalDeviceCapabilityRegistry } from '../discovery/index.js';
import { OperationalIntelligenceCoordinator } from '../operations/index.js';
import { UniversalProtocolFabric } from '../upf/index.js';
import {
  computeProvenanceHash,
  extractSafeHtmlMetadata,
  normalizeLicenseSpdx,
  sanitizeExternalText,
  sanitizeExternalUrlSync,
  UdideAccessGovernor,
} from './security-sanitizer.js';
import {
  DiscoveryProviderDescriptor,
  DiscoveryQuery,
  ProviderQueryOutcome,
  RawDiscoveryItem,
  ResearchDimension,
} from './types.js';

export interface UdideDiscoveryProvider {
  readonly providerId: string;
  getDescriptor(): DiscoveryProviderDescriptor;
  search(query: DiscoveryQuery): Promise<{
    outcome: ProviderQueryOutcome;
    items: RawDiscoveryItem[];
  }>;
}

export interface InternalSoSCReferences {
  udcr: UniversalDeviceCapabilityRegistry;
  ecosystemRegistry: ManufacturerCapabilityRegistry;
  upf: UniversalProtocolFabric;
  operations?: OperationalIntelligenceCoordinator;
}

function makeItemId(providerId: string, seed: string): string {
  return `item_${crypto.createHash('sha256').update(`${providerId}:${seed}`).digest('hex').slice(0, 12)}`;
}

function buildSearchTermString(query: DiscoveryQuery): string {
  return [
    query.query,
    query.manufacturer,
    query.model,
    query.chipset,
    query.usbVendorId ? `VID ${query.usbVendorId}` : '',
    query.usbProductId ? `PID ${query.usbProductId}` : '',
    query.protocolHint,
  ]
    .map((s) => s?.trim())
    .filter(Boolean)
    .join(' ')
    .trim();
}

function extractInlineTechnicalHints(text: string): RawDiscoveryItem['extractedMetadata'] {
  const protocols = new Set<string>();
  const interfaces = new Set<string>();
  const isaMatches = text.match(/\b(ARM64|AArch64|ARMv[678]|Cortex-[AMR]\d+|RISC-V|RV32I|RV64|x86_64|x86-64|Xtensa|MIPS|AVR|MSP430)\b/i);
  const protoPatterns = [
    'USB', 'USB-HID', 'Bluetooth', 'BLE', 'GATT', 'Wi-Fi', 'MQTT', 'CoAP', 'Modbus',
    'OPC-UA', 'BACnet', 'CAN', 'CANopen', 'J1939', 'I2C', 'SPI', 'UART', 'RS-485',
    'JTAG', 'SWD', 'ADB', 'Fastboot', 'MTP', 'MIDI', 'Matter', 'Zigbee', 'Thread',
    'LoRaWAN', 'NFC', 'ISO-14443', 'HTTP', 'REST', 'gRPC', 'WebSocket', 'SNMP', 'mDNS',
  ];
  for (const p of protoPatterns) {
    if (new RegExp(`\\b${p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(text)) {
      if (['USB', 'I2C', 'SPI', 'UART', 'RS-485', 'JTAG', 'SWD', 'Bluetooth', 'BLE', 'Wi-Fi', 'NFC'].includes(p)) {
        interfaces.add(p);
      } else {
        protocols.add(p);
      }
    }
  }
  const vidMatch = text.match(/\b(?:vid|vendor[_\s]?id)[:=\s]+(0x[0-9a-f]{4}|[0-9a-f]{4})\b/i);
  const pidMatch = text.match(/\b(?:pid|product[_\s]?id)[:=\s]+(0x[0-9a-f]{4}|[0-9a-f]{4})\b/i);

  return {
    architectureIsa: isaMatches?.[1],
    interfaces: Array.from(interfaces),
    protocols: Array.from(protocols),
    usbVendorId: vidMatch?.[1]?.toLowerCase(),
    usbProductId: pidMatch?.[1]?.toLowerCase(),
  };
}

/**
 * 1. Internal SoSC Knowledge Provider (UDCR, MHCR, OEM USB Registry, UPF/UPHIC, UOIC)
 */
export class InternalSoSCKnowledgeProvider implements UdideDiscoveryProvider {
  readonly providerId = 'provider.internal_sosc';
  private readonly refs: InternalSoSCReferences;

  constructor(refs: InternalSoSCReferences) {
    this.refs = refs;
  }

  getDescriptor(): DiscoveryProviderDescriptor {
    return {
      providerId: this.providerId,
      displayName: 'SoSC Internal Registries (UDCR · MHCR · UPF · UOIC)',
      channelKind: 'internal_sosc',
      description: 'Searches existing local SoSC live sightings, manufacturer ecosystem profiles, OEM USB VID/PID registry, 7-layer UPF/UPHIC protocols, and UOIC catalogue.',
      status: 'available',
      requiresCredentials: false,
      requiredEnvVars: [],
      credentialsConfigured: true,
      supportedDimensions: ['identity', 'interfaces', 'protocols', 'drivers_libraries', 'sdk_apis'],
      coverageNotes: 'Local SoSC registries only; always available offline with zero external dependencies.',
      rateLimit: { maxRequestsPerMinute: 600, remainingInWindow: 600, respectsRobotsTxt: false },
      externalNetwork: false,
    };
  }

  async search(query: DiscoveryQuery): Promise<{ outcome: ProviderQueryOutcome; items: RawDiscoveryItem[] }> {
    const started = Date.now();
    const terms = buildSearchTermString(query).toLowerCase();
    const tokens = terms.split(/\s+/).filter((t) => t.length >= 2);
    const maxItems = Math.min(25, query.maxResultsPerProvider ?? 12);
    const now = new Date().toISOString();
    const items: RawDiscoveryItem[] = [];

    const matchesTokens = (haystack: string): boolean => {
      if (tokens.length === 0) return true;
      const lower = haystack.toLowerCase();
      return tokens.some((tok) => lower.includes(tok));
    };

    // Search UDCR live device sightings
    for (const dev of this.refs.udcr.listDevices()) {
      const vid = dev.hardwareIdentifiers.usbVendorIdHex ?? '';
      const pid = dev.hardwareIdentifiers.usbProductIdHex ?? '';
      const hay = `${dev.deviceId} ${dev.displayName} ${dev.manufacturer} ${dev.model} ${vid} ${pid} ${dev.availableInterfaces.join(' ')} ${dev.supportedProtocols.join(' ')}`;
      if (!matchesTokens(hay)) continue;
      const summary = sanitizeExternalText(
        `Live UDCR device (${dev.availableInterfaces.join(', ') || 'unknown'}, highest verified stage: ${dev.highestVerifiedStage}, compatibility: ${dev.compatibilityStatus}). Protocols: ${dev.supportedProtocols.join(', ') || 'none recorded'}.`
      );
      items.push({
        itemId: makeItemId(this.providerId, `udcr:${dev.deviceId}`),
        providerId: this.providerId,
        providerName: 'SoSC Internal Registries',
        channelKind: 'internal_sosc',
        dimension: 'identity',
        title: `${dev.displayName} (${dev.deviceId})`,
        summary: summary.text,
        sourceDomain: 'sosc.internal.udcr',
        retrievedAt: now,
        license: 'Internal SoSC Runtime Record',
        authorOrOrg: dev.manufacturer || 'UDCR',
        sourceAuthority: 'internal_sosc',
        extractedMetadata: {
          manufacturer: dev.manufacturer,
          model: dev.model,
          usbVendorId: vid || undefined,
          usbProductId: pid || undefined,
          interfaces: [...dev.availableInterfaces],
          protocols: [...dev.supportedProtocols],
        },
        provenanceHash: computeProvenanceHash({ src: 'udcr', id: dev.deviceId, updated: dev.lastSeenAt }),
        sanitization: summary.report,
      });
    }

    // Search MHCR Manufacturer Capability Registry
    for (const mfg of this.refs.ecosystemRegistry.listReferences()) {
      const sdkNames = mfg.sdkCatalogue.map((s) => s.name);
      const protoNames = mfg.protocolCatalogue.map((p) => p.protocolName);
      const hay = `${mfg.manufacturerId} ${mfg.name} ${mfg.sector} ${mfg.usbVendorIds.join(' ')} ${protoNames.join(' ')} ${sdkNames.join(' ')} ${mfg.capabilityCatalogue.join(' ')}`;
      if (!matchesTokens(hay)) continue;
      const summary = sanitizeExternalText(
        `${mfg.name} (${mfg.sector}). USB VIDs: ${mfg.usbVendorIds.join(', ') || 'none'}. Protocols: ${protoNames.join(', ')}. SDKs: ${sdkNames.join(', ')}.`
      );
      const safeUrl = sanitizeExternalUrlSync(mfg.sdkCatalogue[0]?.portalUrl);
      items.push({
        itemId: makeItemId(this.providerId, `mhcr:${mfg.manufacturerId}`),
        providerId: this.providerId,
        providerName: 'SoSC Internal Registries',
        channelKind: 'internal_sosc',
        dimension: 'sdk_apis',
        title: `${mfg.name} — Manufacturer Ecosystem Reference`,
        summary: summary.text,
        url: safeUrl,
        sourceDomain: safeUrl ? new URL(safeUrl).hostname : 'sosc.internal.mhcr',
        retrievedAt: now,
        license: 'Reference Metadata',
        authorOrOrg: mfg.name,
        sourceAuthority: 'manufacturer',
        extractedMetadata: {
          manufacturer: mfg.name,
          usbVendorId: mfg.usbVendorIds[0],
          protocols: protoNames,
          sdksOrDrivers: sdkNames,
        },
        provenanceHash: computeProvenanceHash({ src: 'mhcr', id: mfg.manufacturerId }),
        sanitization: summary.report,
      });
    }

    // Search OEM USB VID/PID registry
    for (const oem of Object.values(OEM_USB_PROFILE_REGISTRY)) {
      const prodModels = Object.entries(oem.productMap)
        .map(([pid, p]) => `${pid}:${p.model}`)
        .join(' ');
      const hay = `${oem.vendorIdHex} ${oem.manufacturer} ${oem.oemFamily} ${prodModels} ${oem.defaultProtocols.join(' ')} ${oem.defaultDrivers.join(' ')}`;
      if (!matchesTokens(hay)) continue;
      const summary = sanitizeExternalText(
        `USB VID 0x${oem.vendorIdHex} (${oem.manufacturer} — ${oem.oemFamily}). Protocols: ${oem.defaultProtocols.join(', ')}. Drivers: ${oem.defaultDrivers.join(', ')}.`
      );
      items.push({
        itemId: makeItemId(this.providerId, `oem:${oem.vendorIdHex}:${oem.oemFamily}`),
        providerId: this.providerId,
        providerName: 'SoSC Internal Registries',
        channelKind: 'internal_sosc',
        dimension: 'interfaces',
        title: `USB VID 0x${oem.vendorIdHex} — ${oem.manufacturer} (${oem.oemFamily})`,
        summary: summary.text,
        sourceDomain: 'sosc.internal.oem_usb',
        retrievedAt: now,
        license: 'Internal SoSC USB Reference',
        authorOrOrg: oem.manufacturer,
        sourceAuthority: 'internal_sosc',
        extractedMetadata: {
          manufacturer: oem.manufacturer,
          usbVendorId: oem.vendorIdHex,
          interfaces: ['USB'],
          protocols: oem.defaultProtocols,
          sdksOrDrivers: oem.defaultDrivers,
        },
        provenanceHash: computeProvenanceHash({ src: 'oem_usb', vid: oem.vendorIdHex, family: oem.oemFamily }),
        sanitization: summary.report,
      });
    }

    // Search UPF / UPHIC protocols
    for (const proto of this.refs.upf.listAdapters()) {
      const hay = `${proto.protocolId} ${proto.name} ${proto.osiLayerName} ${proto.declaredCapabilities.join(' ')} ${proto.hardwareRequirementNote ?? ''}`;
      if (!matchesTokens(hay)) continue;
      const summary = sanitizeExternalText(
        `UPF Layer ${proto.osiLayer} (${proto.osiLayerName}) adapter (${proto.protocolId}, encode=${proto.supportsEncode}). ${proto.hardwareRequirementNote ?? ''}`
      );
      items.push({
        itemId: makeItemId(this.providerId, `upf:${proto.protocolId}`),
        providerId: this.providerId,
        providerName: 'SoSC Internal Registries',
        channelKind: 'internal_sosc',
        dimension: 'protocols',
        title: `UPF Protocol: ${proto.name} (${proto.protocolId})`,
        summary: summary.text,
        sourceDomain: 'sosc.internal.upf',
        retrievedAt: now,
        license: 'SoSC Internal Protocol Adapter',
        authorOrOrg: 'SoSC UPF',
        sourceAuthority: 'internal_sosc',
        extractedMetadata: {
          protocols: [proto.protocolId, proto.name],
        },
        provenanceHash: computeProvenanceHash({ src: 'upf', id: proto.protocolId }),
        sanitization: summary.report,
      });
    }

    const bounded = items.slice(0, maxItems);
    return {
      outcome: {
        providerId: this.providerId,
        providerName: 'SoSC Internal Registries',
        channelKind: 'internal_sosc',
        status: 'succeeded',
        itemCount: bounded.length,
        latencyMs: Math.max(1, Date.now() - started),
        message: `Queried UDCR, MHCR, OEM USB Registry, and UPF locally (${bounded.length} match(es)).`,
        honestCoverageNote: 'Covers locally registered SoSC knowledge only; external sources provide broader public coverage.',
      },
      items: bounded,
    };
  }
}

/**
 * 2. GitHub Public Repositories, Drivers & Protocol Decoders Provider
 */
export class GitHubRepositoryProvider implements UdideDiscoveryProvider {
  readonly providerId = 'provider.github_repos';
  private readonly governor: UdideAccessGovernor;

  constructor(governor: UdideAccessGovernor) {
    this.governor = governor;
    const hasToken = Boolean(process.env.GITHUB_TOKEN?.trim());
    this.governor.configureProviderLimit(this.providerId, hasToken ? 28 : 9);
  }

  getDescriptor(): DiscoveryProviderDescriptor {
    const configured = Boolean(process.env.GITHUB_TOKEN?.trim());
    return {
      providerId: this.providerId,
      displayName: 'GitHub Repositories, Drivers & Protocol Decoders',
      channelKind: 'code_repository',
      description: 'Searches open-source GitHub repositories for device drivers, protocol decoders, emulators, hardware specs, and SDK implementations.',
      status: 'available',
      requiresCredentials: false,
      requiredEnvVars: ['GITHUB_TOKEN'],
      credentialsConfigured: configured,
      supportedDimensions: ['drivers_libraries', 'protocols', 'sdk_apis', 'binary_registers', 'chipset_isa'],
      coverageNotes: configured
        ? 'Authenticated GitHub REST API (up to 30 search req/min).'
        : 'Public unauthenticated GitHub REST API (limited to 10 search req/min; set GITHUB_TOKEN for higher throughput).',
      rateLimit: this.governor.getRateLimitInfo(this.providerId, configured ? 28 : 9),
      externalNetwork: true,
    };
  }

  async search(query: DiscoveryQuery): Promise<{ outcome: ProviderQueryOutcome; items: RawDiscoveryItem[] }> {
    const started = Date.now();
    const term = buildSearchTermString(query);
    if (!term) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'GitHub Repositories',
          channelKind: 'code_repository',
          status: 'skipped',
          itemCount: 0,
          latencyMs: 0,
          message: 'Skipped: empty query.',
          honestCoverageNote: 'Provide a device, chipset, VID/PID, or protocol query.',
        },
        items: [],
      };
    }

    const perPage = Math.min(10, Math.max(1, query.maxResultsPerProvider ?? 6));
    const url = `https://api.github.com/search/repositories?q=${encodeURIComponent(term)}&sort=stars&order=desc&per_page=${perPage}`;
    const token = process.env.GITHUB_TOKEN?.trim();
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    };

    try {
      const res = await this.governor.safeFetchText({
        providerId: this.providerId,
        url,
        headers,
        checkRobots: false,
        maxPerMinute: token ? 28 : 9,
      });

      const remainingHeader = res.headers.get('x-ratelimit-remaining');
      const remaining = remainingHeader !== null ? Number.parseInt(remainingHeader, 10) : undefined;

      if (res.rateLimited || res.status === 429 || (res.status === 403 && remaining === 0)) {
        return {
          outcome: {
            providerId: this.providerId,
            providerName: 'GitHub Repositories',
            channelKind: 'code_repository',
            status: 'rate_limited',
            itemCount: 0,
            latencyMs: Date.now() - started,
            rateLimitRemaining: 0,
            message: res.blockedReason || 'GitHub API rate limit reached.',
            honestCoverageNote: 'GitHub search throttled; configure GITHUB_TOKEN or retry after window reset.',
          },
          items: [],
        };
      }

      if (!res.ok) {
        return {
          outcome: {
            providerId: this.providerId,
            providerName: 'GitHub Repositories',
            channelKind: 'code_repository',
            status: 'error',
            itemCount: 0,
            latencyMs: Date.now() - started,
            message: res.blockedReason || `GitHub API returned HTTP ${res.status}.`,
            honestCoverageNote: 'External GitHub repository coverage unavailable for this request.',
          },
          items: [],
        };
      }

      const parsed = JSON.parse(res.body) as {
        items?: Array<{
          id?: number;
          full_name?: string;
          description?: string;
          html_url?: string;
          pushed_at?: string;
          stargazers_count?: number;
          language?: string;
          topics?: string[];
          license?: { spdx_id?: string };
          owner?: { login?: string };
        }>;
      };

      const now = new Date().toISOString();
      const items: RawDiscoveryItem[] = [];
      for (const repo of parsed.items ?? []) {
        const safeTitle = sanitizeExternalText(repo.full_name ?? 'github-repository', 160);
        const rawSummary = [
          repo.description ?? '',
          repo.language ? `Language: ${repo.language}.` : '',
          typeof repo.stargazers_count === 'number' ? `Stars: ${repo.stargazers_count}.` : '',
          Array.isArray(repo.topics) && repo.topics.length > 0 ? `Topics: ${repo.topics.slice(0, 8).join(', ')}.` : '',
        ]
          .filter(Boolean)
          .join(' ');
        const safeSummary = sanitizeExternalText(rawSummary, 800);
        const safeUrl = sanitizeExternalUrlSync(repo.html_url);
        const hints = extractInlineTechnicalHints(`${safeTitle.text} ${safeSummary.text}`);

        items.push({
          itemId: makeItemId(this.providerId, String(repo.id ?? safeTitle.text)),
          providerId: this.providerId,
          providerName: 'GitHub Repositories',
          channelKind: 'code_repository',
          dimension: 'drivers_libraries',
          title: safeTitle.text,
          summary: safeSummary.text || 'Open-source repository indexed from GitHub.',
          url: safeUrl,
          sourceDomain: 'github.com',
          publishedAt: repo.pushed_at,
          retrievedAt: now,
          license: normalizeLicenseSpdx(repo.license?.spdx_id),
          authorOrOrg: repo.owner?.login,
          sourceAuthority: 'open_source',
          extractedMetadata: {
            ...hints,
            sdksOrDrivers: [safeTitle.text],
            starsOrCitations: repo.stargazers_count,
          },
          provenanceHash: computeProvenanceHash({ src: 'github', fullName: safeTitle.text, pushedAt: repo.pushed_at }),
          sanitization: {
            ...safeSummary.report,
            promptInjectionDetected:
              safeTitle.report.promptInjectionDetected || safeSummary.report.promptInjectionDetected,
            suspiciousPatterns: Array.from(
              new Set([...safeTitle.report.suspiciousPatterns, ...safeSummary.report.suspiciousPatterns])
            ),
            rejectedUnsafeUrl: Boolean(repo.html_url && !safeUrl),
          },
        });
      }

      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'GitHub Repositories',
          channelKind: 'code_repository',
          status: 'succeeded',
          itemCount: items.length,
          latencyMs: Math.max(1, Date.now() - started),
          rateLimitRemaining: Number.isFinite(remaining) ? remaining : undefined,
          message: `Retrieved ${items.length} repository match(es) from GitHub REST API.`,
          honestCoverageNote: token
            ? 'Authenticated GitHub public repository search.'
            : 'Public unauthenticated GitHub search (top repositories by stars).',
        },
        items,
      };
    } catch (err) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'GitHub Repositories',
          channelKind: 'code_repository',
          status: 'error',
          itemCount: 0,
          latencyMs: Date.now() - started,
          message: `GitHub request failed: ${(err as Error).message}`,
          honestCoverageNote: 'Network or API failure; GitHub results omitted.',
        },
        items: [],
      };
    }
  }
}

/**
 * 3. Linux Kernel & AOSP Hardware Driver / Devicetree Source Provider
 */
export class LinuxKernelAospProvider implements UdideDiscoveryProvider {
  readonly providerId = 'provider.linux_aosp';
  private readonly governor: UdideAccessGovernor;

  constructor(governor: UdideAccessGovernor) {
    this.governor = governor;
    const hasToken = Boolean(process.env.GITHUB_TOKEN?.trim());
    this.governor.configureProviderLimit(this.providerId, hasToken ? 20 : 8);
  }

  getDescriptor(): DiscoveryProviderDescriptor {
    const configured = Boolean(process.env.GITHUB_TOKEN?.trim());
    return {
      providerId: this.providerId,
      displayName: 'Linux Kernel & AOSP Hardware Source Index',
      channelKind: 'kernel_os_source',
      description: 'Searches Linux kernel driver repositories, devicetree bindings, and Android Open Source Project (AOSP) hardware HALs.',
      status: 'available',
      requiresCredentials: false,
      requiredEnvVars: ['GITHUB_TOKEN'],
      credentialsConfigured: configured,
      supportedDimensions: ['drivers_libraries', 'chipset_isa', 'interfaces', 'binary_registers'],
      coverageNotes: 'Queries GitHub-hosted Linux/AOSP driver & devicetree repositories; shares GitHub API rate limits.',
      rateLimit: this.governor.getRateLimitInfo(this.providerId, configured ? 20 : 8),
      externalNetwork: true,
    };
  }

  async search(query: DiscoveryQuery): Promise<{ outcome: ProviderQueryOutcome; items: RawDiscoveryItem[] }> {
    const started = Date.now();
    const base = buildSearchTermString(query);
    if (!base) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Linux Kernel & AOSP Sources',
          channelKind: 'kernel_os_source',
          status: 'skipped',
          itemCount: 0,
          latencyMs: 0,
          message: 'Skipped: empty query.',
          honestCoverageNote: 'Provide hardware/chipset/driver search terms.',
        },
        items: [],
      };
    }

    const scopedQuery = `${base} (linux driver OR devicetree OR aosp hal)`;
    const perPage = Math.min(8, Math.max(1, query.maxResultsPerProvider ?? 5));
    const url = `https://api.github.com/search/repositories?q=${encodeURIComponent(scopedQuery)}&sort=stars&order=desc&per_page=${perPage}`;
    const token = process.env.GITHUB_TOKEN?.trim();

    try {
      const res = await this.governor.safeFetchText({
        providerId: this.providerId,
        url,
        headers: {
          Accept: 'application/vnd.github+json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        checkRobots: false,
        maxPerMinute: token ? 20 : 8,
      });

      if (res.rateLimited || res.status === 429 || res.status === 403) {
        return {
          outcome: {
            providerId: this.providerId,
            providerName: 'Linux Kernel & AOSP Sources',
            channelKind: 'kernel_os_source',
            status: 'rate_limited',
            itemCount: 0,
            latencyMs: Date.now() - started,
            message: res.blockedReason || `GitHub kernel/AOSP search throttled (HTTP ${res.status}).`,
            honestCoverageNote: 'Kernel/AOSP source index rate-limited; set GITHUB_TOKEN to raise limits.',
          },
          items: [],
        };
      }

      if (!res.ok) {
        return {
          outcome: {
            providerId: this.providerId,
            providerName: 'Linux Kernel & AOSP Sources',
            channelKind: 'kernel_os_source',
            status: 'error',
            itemCount: 0,
            latencyMs: Date.now() - started,
            message: `Linux/AOSP search returned HTTP ${res.status}.`,
            honestCoverageNote: 'Unable to reach kernel/AOSP repository index.',
          },
          items: [],
        };
      }

      const parsed = JSON.parse(res.body) as {
        items?: Array<{
          id?: number;
          full_name?: string;
          description?: string;
          html_url?: string;
          pushed_at?: string;
          license?: { spdx_id?: string };
          owner?: { login?: string };
        }>;
      };
      const now = new Date().toISOString();
      const items: RawDiscoveryItem[] = (parsed.items ?? []).map((repo) => {
        const title = sanitizeExternalText(repo.full_name ?? 'kernel-aosp-source', 160);
        const summary = sanitizeExternalText(
          repo.description || 'Linux kernel / AOSP hardware driver or devicetree repository.',
          700
        );
        const safeUrl = sanitizeExternalUrlSync(repo.html_url);
        const hints = extractInlineTechnicalHints(`${title.text} ${summary.text}`);
        return {
          itemId: makeItemId(this.providerId, String(repo.id ?? title.text)),
          providerId: this.providerId,
          providerName: 'Linux Kernel & AOSP Sources',
          channelKind: 'kernel_os_source',
          dimension: 'drivers_libraries',
          title: title.text,
          summary: summary.text,
          url: safeUrl,
          sourceDomain: 'github.com',
          publishedAt: repo.pushed_at,
          retrievedAt: now,
          license: normalizeLicenseSpdx(repo.license?.spdx_id),
          authorOrOrg: repo.owner?.login,
          sourceAuthority: 'open_source',
          extractedMetadata: {
            ...hints,
            osPlatforms: ['Linux', 'Android/AOSP'],
            sdksOrDrivers: [title.text],
          },
          provenanceHash: computeProvenanceHash({ src: 'linux_aosp', fullName: title.text }),
          sanitization: summary.report,
        };
      });

      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Linux Kernel & AOSP Sources',
          channelKind: 'kernel_os_source',
          status: 'succeeded',
          itemCount: items.length,
          latencyMs: Math.max(1, Date.now() - started),
          message: `Retrieved ${items.length} Linux/AOSP driver & HAL match(es).`,
          honestCoverageNote: 'Covers GitHub-indexed Linux kernel, devicetree, and AOSP repositories.',
        },
        items,
      };
    } catch (err) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Linux Kernel & AOSP Sources',
          channelKind: 'kernel_os_source',
          status: 'error',
          itemCount: 0,
          latencyMs: Date.now() - started,
          message: `Linux/AOSP search failed: ${(err as Error).message}`,
          honestCoverageNote: 'Network error contacting GitHub kernel/AOSP search.',
        },
        items: [],
      };
    }
  }
}

/**
 * 4. International Standards & Protocol Registries (Live IETF Datatracker API + Open Standards Index)
 */
const CURATED_STANDARDS_INDEX: Array<{
  id: string;
  body: string;
  title: string;
  summary: string;
  url: string;
  keywords: string[];
  protocols: string[];
  interfaces: string[];
  license: string;
}> = [
  {
    id: 'usb-if-usb3',
    body: 'USB-IF',
    title: 'USB 3.2 / USB 2.0 Core & HID Class Specifications',
    summary: 'Defines USB device descriptors (VID/PID/bcdDevice), control/bulk/interrupt/isochronous endpoints, and HID report descriptors.',
    url: 'https://www.usb.org/documents',
    keywords: ['usb', 'vid', 'pid', 'hid', 'descriptor', 'cdc', 'acm', 'mass storage'],
    protocols: ['USB-HID', 'USB-CDC'],
    interfaces: ['USB'],
    license: 'USB-IF Adopters Agreement',
  },
  {
    id: 'bt-sig-core',
    body: 'Bluetooth SIG',
    title: 'Bluetooth Core Specification (BR/EDR & BLE GATT/ATT)',
    summary: 'Defines HCI transport, L2CAP framing, GAP advertising, and Attribute Protocol (ATT) / Generic Attribute Profile (GATT) UUID services.',
    url: 'https://www.bluetooth.com/specifications/specs/',
    keywords: ['bluetooth', 'ble', 'gatt', 'att', 'hci', 'l2cap', 'rfcomm', 'wireless'],
    protocols: ['BLE', 'GATT'],
    interfaces: ['Bluetooth', 'BLE'],
    license: 'Bluetooth SIG Specification License',
  },
  {
    id: 'ieee-802-11',
    body: 'IEEE',
    title: 'IEEE 802.11 Wireless LAN MAC & PHY Specification (Index Reference)',
    summary: 'Standards index reference for Wi-Fi 802.11 physical and MAC framing. Full IEEE text may require IEEE Xplore access.',
    url: 'https://standards.ieee.org/ieee/802.11/7028/',
    keywords: ['wifi', 'wi-fi', '802.11', 'wlan', 'wireless', 'mac', 'phy'],
    protocols: ['Wi-Fi'],
    interfaces: ['Wi-Fi'],
    license: 'IEEE Standards (Index Only)',
  },
  {
    id: 'oasis-mqtt-5',
    body: 'OASIS',
    title: 'OASIS MQTT Version 5.0 / 3.1.1 Binary Protocol Specification',
    summary: 'Lightweight publish/subscribe binary messaging protocol over TCP/TLS with variable-length remaining length encoding.',
    url: 'https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html',
    keywords: ['mqtt', 'iot', 'broker', 'pubsub', 'telemetry'],
    protocols: ['MQTT'],
    interfaces: ['TCP'],
    license: 'OASIS Open Standard',
  },
  {
    id: 'iso-11898-can',
    body: 'ISO',
    title: 'ISO 11898 Controller Area Network (CAN / CAN-FD) (Index Reference)',
    summary: 'Automotive & industrial serial bus framing (11-bit / 29-bit arbitration IDs, up to 8/64 byte payloads). Full ISO text is paywalled.',
    url: 'https://www.iso.org/standard/63648.html',
    keywords: ['can', 'canbus', 'can-fd', 'obd', 'automotive', 'j1939', 'canopen'],
    protocols: ['CAN', 'CANopen', 'J1939'],
    interfaces: ['CAN'],
    license: 'ISO Standard (Index Only)',
  },
];

export class StandardsAndRfcProvider implements UdideDiscoveryProvider {
  readonly providerId = 'provider.standards_rfc';
  private readonly governor: UdideAccessGovernor;

  constructor(governor: UdideAccessGovernor) {
    this.governor = governor;
    this.governor.configureProviderLimit(this.providerId, 20);
  }

  getDescriptor(): DiscoveryProviderDescriptor {
    return {
      providerId: this.providerId,
      displayName: 'International Standards & IETF RFC Registry',
      channelKind: 'standards_registry',
      description: 'Queries the live IETF Datatracker API for open RFCs alongside an honest reference index for USB-IF, Bluetooth SIG, IEEE, OASIS, and ISO standards.',
      status: 'available',
      requiresCredentials: false,
      requiredEnvVars: [],
      credentialsConfigured: true,
      supportedDimensions: ['protocols', 'interfaces', 'binary_registers'],
      coverageNotes: 'Live IETF RFC metadata via datatracker.ietf.org plus index references for USB-IF/Bluetooth/IEEE/ISO (paywalled standards are never scraped).',
      rateLimit: this.governor.getRateLimitInfo(this.providerId, 20),
      externalNetwork: true,
    };
  }

  async search(query: DiscoveryQuery): Promise<{ outcome: ProviderQueryOutcome; items: RawDiscoveryItem[] }> {
    const started = Date.now();
    const rawTerm = buildSearchTermString(query);
    const lower = rawTerm.toLowerCase();
    const now = new Date().toISOString();
    const items: RawDiscoveryItem[] = [];

    // 1. Match curated open standards index
    for (const std of CURATED_STANDARDS_INDEX) {
      if (std.keywords.some((k) => lower.includes(k)) || std.title.toLowerCase().includes(lower)) {
        const safeSummary = sanitizeExternalText(std.summary, 600);
        items.push({
          itemId: makeItemId(this.providerId, std.id),
          providerId: this.providerId,
          providerName: 'International Standards & IETF RFCs',
          channelKind: 'standards_registry',
          dimension: 'protocols',
          title: `${std.body}: ${std.title}`,
          summary: safeSummary.text,
          url: std.url,
          sourceDomain: new URL(std.url).hostname,
          retrievedAt: now,
          license: std.license,
          authorOrOrg: std.body,
          sourceAuthority: 'standards_body',
          extractedMetadata: {
            protocols: std.protocols,
            interfaces: std.interfaces,
          },
          provenanceHash: computeProvenanceHash({ src: 'std_index', id: std.id }),
          sanitization: safeSummary.report,
        });
      }
    }

    // 2. Live query IETF Datatracker public REST API
    const searchKeyword = (query.protocolHint || query.query || '').trim().split(/\s+/)[0] ?? '';
    let ietfNote = 'Matched standards index.';
    if (searchKeyword.length >= 2) {
      const limit = Math.min(6, query.maxResultsPerProvider ?? 5);
      const url = `https://datatracker.ietf.org/api/v1/doc/document/?title__icontains=${encodeURIComponent(searchKeyword)}&type=rfc&limit=${limit}&format=json`;
      try {
        const res = await this.governor.safeFetchText({
          providerId: this.providerId,
          url,
          checkRobots: false,
          maxPerMinute: 20,
        });
        if (res.ok) {
          const parsed = JSON.parse(res.body) as {
            objects?: Array<{
              name?: string;
              title?: string;
              abstract?: string;
              time?: string;
              rfc?: string;
            }>;
          };
          for (const doc of parsed.objects ?? []) {
            const name = sanitizeExternalText(doc.name ?? 'rfc', 80).text;
            const title = sanitizeExternalText(doc.title ?? name, 200);
            const abs = sanitizeExternalText(doc.abstract || `IETF RFC document (${name}).`, 600);
            const docUrl = `https://datatracker.ietf.org/doc/html/${encodeURIComponent(name)}`;
            items.push({
              itemId: makeItemId(this.providerId, `ietf:${name}`),
              providerId: this.providerId,
              providerName: 'International Standards & IETF RFCs',
              channelKind: 'standards_registry',
              dimension: 'protocols',
              title: `${name.toUpperCase()} — ${title.text}`,
              summary: abs.text,
              url: docUrl,
              sourceDomain: 'datatracker.ietf.org',
              publishedAt: doc.time,
              retrievedAt: now,
              license: 'IETF Trust',
              authorOrOrg: 'IETF',
              sourceAuthority: 'standards_body',
              extractedMetadata: extractInlineTechnicalHints(`${title.text} ${abs.text}`),
              provenanceHash: computeProvenanceHash({ src: 'ietf', name, time: doc.time }),
              sanitization: abs.report,
            });
          }
          ietfNote = `Queried live IETF Datatracker API + open standards index (${items.length} match(es)).`;
        } else {
          ietfNote = `IETF Datatracker returned HTTP ${res.status}; returned ${items.length} local standards index match(es).`;
        }
      } catch (err) {
        ietfNote = `IETF Datatracker unreachable (${(err as Error).message}); returned ${items.length} local standards index match(es).`;
      }
    }

    return {
      outcome: {
        providerId: this.providerId,
        providerName: 'International Standards & IETF RFCs',
        channelKind: 'standards_registry',
        status: 'succeeded',
        itemCount: items.length,
        latencyMs: Math.max(1, Date.now() - started),
        message: ietfNote,
        honestCoverageNote: 'Open IETF RFCs fetched live; paywalled IEEE/ISO documents are referenced by index metadata only.',
      },
      items,
    };
  }
}

/**
 * 5. Academic & Engineering Research Provider (Live arXiv Atom API)
 */
export class AcademicArxivProvider implements UdideDiscoveryProvider {
  readonly providerId = 'provider.academic_arxiv';
  private readonly governor: UdideAccessGovernor;

  constructor(governor: UdideAccessGovernor) {
    this.governor = governor;
    this.governor.configureProviderLimit(this.providerId, 15);
  }

  getDescriptor(): DiscoveryProviderDescriptor {
    return {
      providerId: this.providerId,
      displayName: 'Academic & Engineering Papers (arXiv)',
      channelKind: 'academic_research',
      description: 'Searches open-access computer architecture, embedded hardware, firmware security, and protocol engineering preprints via arXiv.',
      status: 'available',
      requiresCredentials: false,
      requiredEnvVars: [],
      credentialsConfigured: true,
      supportedDimensions: ['chipset_isa', 'protocols', 'binary_registers', 'identity'],
      coverageNotes: 'Covers open-access arXiv preprints only; paywalled ACM/IEEE journals are outside unauthenticated scope.',
      rateLimit: this.governor.getRateLimitInfo(this.providerId, 15),
      externalNetwork: true,
    };
  }

  async search(query: DiscoveryQuery): Promise<{ outcome: ProviderQueryOutcome; items: RawDiscoveryItem[] }> {
    const started = Date.now();
    const term = buildSearchTermString(query);
    if (!term) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Academic Papers (arXiv)',
          channelKind: 'academic_research',
          status: 'skipped',
          itemCount: 0,
          latencyMs: 0,
          message: 'Skipped: empty query.',
          honestCoverageNote: 'Provide hardware/protocol/chipset terms.',
        },
        items: [],
      };
    }

    const maxResults = Math.min(6, Math.max(1, query.maxResultsPerProvider ?? 4));
    const url = `https://export.arxiv.org/api/query?search_query=all:${encodeURIComponent(term)}&start=0&max_results=${maxResults}`;

    try {
      const res = await this.governor.safeFetchText({
        providerId: this.providerId,
        url,
        headers: { Accept: 'application/atom+xml, application/xml' },
        checkRobots: false,
        maxPerMinute: 15,
      });

      if (!res.ok) {
        return {
          outcome: {
            providerId: this.providerId,
            providerName: 'Academic Papers (arXiv)',
            channelKind: 'academic_research',
            status: res.rateLimited ? 'rate_limited' : 'error',
            itemCount: 0,
            latencyMs: Date.now() - started,
            message: res.blockedReason || `arXiv API returned HTTP ${res.status}.`,
            honestCoverageNote: 'arXiv open-access search unavailable for this request.',
          },
          items: [],
        };
      }

      const now = new Date().toISOString();
      const entries = res.body.match(/<entry>[\s\S]*?<\/entry>/gi) ?? [];
      const items: RawDiscoveryItem[] = [];

      for (const entry of entries) {
        const idRaw = entry.match(/<id>([\s\S]*?)<\/id>/i)?.[1]?.trim();
        const titleRaw = entry.match(/<title>([\s\S]*?)<\/title>/i)?.[1] ?? '';
        const summaryRaw = entry.match(/<summary>([\s\S]*?)<\/summary>/i)?.[1] ?? '';
        const published = entry.match(/<published>([\s\S]*?)<\/published>/i)?.[1]?.trim();
        const author = entry.match(/<author>\s*<name>([\s\S]*?)<\/name>/i)?.[1]?.trim();

        const safeTitle = sanitizeExternalText(titleRaw, 220);
        const safeSummary = sanitizeExternalText(summaryRaw, 700);
        const safeUrl = sanitizeExternalUrlSync(idRaw);
        if (!safeTitle.text) continue;

        items.push({
          itemId: makeItemId(this.providerId, safeUrl ?? safeTitle.text),
          providerId: this.providerId,
          providerName: 'Academic Papers (arXiv)',
          channelKind: 'academic_research',
          dimension: 'chipset_isa',
          title: safeTitle.text,
          summary: safeSummary.text,
          url: safeUrl,
          sourceDomain: 'arxiv.org',
          publishedAt: published,
          retrievedAt: now,
          license: 'arXiv Open Access',
          authorOrOrg: author ? sanitizeExternalText(author, 80).text : 'arXiv',
          sourceAuthority: 'academic',
          extractedMetadata: extractInlineTechnicalHints(`${safeTitle.text} ${safeSummary.text}`),
          provenanceHash: computeProvenanceHash({ src: 'arxiv', id: safeUrl ?? safeTitle.text }),
          sanitization: safeSummary.report,
        });
      }

      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Academic Papers (arXiv)',
          channelKind: 'academic_research',
          status: 'succeeded',
          itemCount: items.length,
          latencyMs: Math.max(1, Date.now() - started),
          message: `Retrieved ${items.length} engineering preprint(s) from arXiv.`,
          honestCoverageNote: 'Covers open-access arXiv publications only.',
        },
        items,
      };
    } catch (err) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Academic Papers (arXiv)',
          channelKind: 'academic_research',
          status: 'error',
          itemCount: 0,
          latencyMs: Date.now() - started,
          message: `arXiv request failed: ${(err as Error).message}`,
          honestCoverageNote: 'Unable to reach arXiv export API.',
        },
        items: [],
      };
    }
  }
}

/**
 * 6. Historical & Archived Technical Documentation Provider (Wayback Machine CDX API)
 */
export class ArchiveWaybackProvider implements UdideDiscoveryProvider {
  readonly providerId = 'provider.archive_wayback';
  private readonly governor: UdideAccessGovernor;

  constructor(governor: UdideAccessGovernor) {
    this.governor = governor;
    this.governor.configureProviderLimit(this.providerId, 12);
  }

  getDescriptor(): DiscoveryProviderDescriptor {
    return {
      providerId: this.providerId,
      displayName: 'Archived Technical Docs (Internet Archive Wayback)',
      channelKind: 'web_archive',
      description: 'Searches historical hardware documentation, legacy manuals, and archived vendor URLs via Internet Archive CDX API.',
      status: 'available',
      requiresCredentials: false,
      requiredEnvVars: [],
      credentialsConfigured: true,
      supportedDimensions: ['archived_docs', 'identity', 'sdk_apis'],
      coverageNotes: 'Searches Wayback CDX snapshots for manufacturer/technical domains matching the query.',
      rateLimit: this.governor.getRateLimitInfo(this.providerId, 12),
      externalNetwork: true,
    };
  }

  async search(query: DiscoveryQuery): Promise<{ outcome: ProviderQueryOutcome; items: RawDiscoveryItem[] }> {
    const started = Date.now();
    const rawTerm = (query.manufacturer || query.model || query.query || '').trim();
    const domainToken = rawTerm.toLowerCase().replace(/[^a-z0-9.-]/g, '').slice(0, 40);
    if (domainToken.length < 3) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Wayback Technical Archive',
          channelKind: 'web_archive',
          status: 'skipped',
          itemCount: 0,
          latencyMs: 0,
          message: 'Skipped: insufficient domain/vendor token for archive lookup.',
          honestCoverageNote: 'Requires a manufacturer, model, or domain keyword.',
        },
        items: [],
      };
    }

    const pattern = domainToken.includes('.') ? `${domainToken}/*` : `*${domainToken}*/*manual*`;
    const limit = Math.min(5, Math.max(1, query.maxResultsPerProvider ?? 4));
    const url = `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(pattern)}&output=json&filter=statuscode:200&collapse=urlkey&limit=${limit}`;

    try {
      const res = await this.governor.safeFetchText({
        providerId: this.providerId,
        url,
        checkRobots: false,
        maxPerMinute: 12,
      });

      if (!res.ok) {
        return {
          outcome: {
            providerId: this.providerId,
            providerName: 'Wayback Technical Archive',
            channelKind: 'web_archive',
            status: res.rateLimited ? 'rate_limited' : 'error',
            itemCount: 0,
            latencyMs: Date.now() - started,
            message: res.blockedReason || `Wayback CDX returned HTTP ${res.status}.`,
            honestCoverageNote: 'Historical archive unavailable for this request.',
          },
          items: [],
        };
      }

      const rows = JSON.parse(res.body) as string[][];
      const now = new Date().toISOString();
      const items: RawDiscoveryItem[] = [];
      for (const row of rows.slice(1)) {
        const [, timestamp, originalUrl, mimeType] = row;
        if (!timestamp || !originalUrl) continue;
        const archiveUrl = sanitizeExternalUrlSync(`https://web.archive.org/web/${timestamp}/${originalUrl}`);
        const safeOrig = sanitizeExternalText(originalUrl, 200);
        const safeSummary = sanitizeExternalText(
          `Archived snapshot (${timestamp}, ${mimeType ?? 'unknown MIME'}) of ${safeOrig.text}.`,
          500
        );
        items.push({
          itemId: makeItemId(this.providerId, `${timestamp}:${originalUrl}`),
          providerId: this.providerId,
          providerName: 'Wayback Technical Archive',
          channelKind: 'web_archive',
          dimension: 'archived_docs',
          title: `Archived Resource: ${safeOrig.text}`,
          summary: safeSummary.text,
          url: archiveUrl,
          sourceDomain: 'web.archive.org',
          publishedAt: timestamp,
          retrievedAt: now,
          license: 'Original Publisher Copyright (Archived Snapshot)',
          authorOrOrg: 'Internet Archive Wayback Machine',
          sourceAuthority: 'archive',
          extractedMetadata: extractInlineTechnicalHints(safeOrig.text),
          provenanceHash: computeProvenanceHash({ src: 'wayback', timestamp, originalUrl }),
          sanitization: safeSummary.report,
        });
      }

      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Wayback Technical Archive',
          channelKind: 'web_archive',
          status: 'succeeded',
          itemCount: items.length,
          latencyMs: Math.max(1, Date.now() - started),
          message: `Retrieved ${items.length} historical archive snapshot(s).`,
          honestCoverageNote: 'Indexes publicly archived snapshots in Internet Archive CDX.',
        },
        items,
      };
    } catch (err) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Wayback Technical Archive',
          channelKind: 'web_archive',
          status: 'error',
          itemCount: 0,
          latencyMs: Date.now() - started,
          message: `Wayback CDX failed: ${(err as Error).message}`,
          honestCoverageNote: 'Wayback CDX unreachable or timed out.',
        },
        items: [],
      };
    }
  }
}

/**
 * 7. Manufacturer Documentation Portal Metadata Probe (Robots & SSRF governed)
 */
export class ManufacturerDocsProvider implements UdideDiscoveryProvider {
  readonly providerId = 'provider.manufacturer_portals';
  private readonly governor: UdideAccessGovernor;
  private readonly ecosystemRegistry: ManufacturerCapabilityRegistry;

  constructor(governor: UdideAccessGovernor, ecosystemRegistry: ManufacturerCapabilityRegistry) {
    this.governor = governor;
    this.ecosystemRegistry = ecosystemRegistry;
    this.governor.configureProviderLimit(this.providerId, 12);
  }

  getDescriptor(): DiscoveryProviderDescriptor {
    return {
      providerId: this.providerId,
      displayName: 'Manufacturer Developer Portals (Safe Metadata Probe)',
      channelKind: 'manufacturer_portal',
      description: 'Inspects publicly accessible manufacturer developer documentation portals referenced by MHCR under strict robots.txt, SSRF, and sanitization guards.',
      status: 'available',
      requiresCredentials: false,
      requiredEnvVars: [],
      credentialsConfigured: true,
      supportedDimensions: ['identity', 'sdk_apis', 'interfaces'],
      coverageNotes: 'Metadata-only inspection of public vendor portals; login-walled or robots-disallowed portals are skipped honestly.',
      rateLimit: this.governor.getRateLimitInfo(this.providerId, 12),
      externalNetwork: true,
    };
  }

  async search(query: DiscoveryQuery): Promise<{ outcome: ProviderQueryOutcome; items: RawDiscoveryItem[] }> {
    const started = Date.now();
    const term = buildSearchTermString(query).toLowerCase();
    const matchedMfgs = this.ecosystemRegistry
      .listReferences()
      .filter((m) => {
        if (!m.sdkCatalogue.some((s) => Boolean(s.portalUrl))) return false;
        const protoNames = m.protocolCatalogue.map((p) => p.protocolName);
        const hay = `${m.name} ${m.sector} ${m.usbVendorIds.join(' ')} ${protoNames.join(' ')}`.toLowerCase();
        return term.split(/\s+/).some((tok) => tok.length >= 2 && hay.includes(tok));
      })
      .slice(0, 3);

    if (matchedMfgs.length === 0) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Manufacturer Developer Portals',
          channelKind: 'manufacturer_portal',
          status: 'succeeded',
          itemCount: 0,
          latencyMs: Math.max(1, Date.now() - started),
          message: 'No indexed manufacturer portal URL matched the query.',
          honestCoverageNote: 'Probes known vendor developer portals only when matched to query terms.',
        },
        items: [],
      };
    }

    const now = new Date().toISOString();
    const items: RawDiscoveryItem[] = [];
    const blockedNotes: string[] = [];

    for (const mfg of matchedMfgs) {
      const portalUrl = mfg.sdkCatalogue.find((s) => Boolean(s.portalUrl))?.portalUrl;
      const safeDocUrl = sanitizeExternalUrlSync(portalUrl);
      if (!safeDocUrl) continue;
      const sdkNames = mfg.sdkCatalogue.map((s) => s.name);
      const protoNames = mfg.protocolCatalogue.map((p) => p.protocolName);
      try {
        const res = await this.governor.safeFetchText({
          providerId: this.providerId,
          url: safeDocUrl,
          checkRobots: true,
          maxPerMinute: 12,
        });
        if (!res.ok) {
          blockedNotes.push(`${mfg.name}: ${res.blockedReason || `HTTP ${res.status}`}`);
          continue;
        }
        const meta = extractSafeHtmlMetadata(res.body);
        items.push({
          itemId: makeItemId(this.providerId, safeDocUrl),
          providerId: this.providerId,
          providerName: 'Manufacturer Developer Portals',
          channelKind: 'manufacturer_portal',
          dimension: 'sdk_apis',
          title: meta.title || `${mfg.name} Developer Portal`,
          summary: meta.description || `Public manufacturer portal verified reachable for ${mfg.name} (${sdkNames.join(', ')}).`,
          url: safeDocUrl,
          sourceDomain: new URL(safeDocUrl).hostname,
          retrievedAt: now,
          license: 'Manufacturer Documentation Terms',
          authorOrOrg: mfg.name,
          sourceAuthority: 'manufacturer',
          extractedMetadata: {
            manufacturer: mfg.name,
            protocols: protoNames,
            sdksOrDrivers: sdkNames,
          },
          provenanceHash: computeProvenanceHash({ src: 'mfg_portal', url: safeDocUrl, title: meta.title }),
          sanitization: meta.report,
        });
      } catch (err) {
        blockedNotes.push(`${mfg.name}: ${(err as Error).message}`);
      }
    }

    return {
      outcome: {
        providerId: this.providerId,
        providerName: 'Manufacturer Developer Portals',
        channelKind: 'manufacturer_portal',
        status: 'succeeded',
        itemCount: items.length,
        latencyMs: Math.max(1, Date.now() - started),
        message:
          blockedNotes.length > 0
            ? `Inspected ${items.length} portal(s); skipped/blocked: ${blockedNotes.join('; ')}.`
            : `Safely retrieved sanitized metadata from ${items.length} manufacturer portal(s).`,
        honestCoverageNote: 'Metadata-only inspection obeying robots.txt and SSRF policy.',
      },
      items,
    };
  }
}

/**
 * 8. General Web Search Provider (Google Custom Search JSON API — Optional Credentials)
 * Strictly honest: never fabricates web search results when credentials are unconfigured.
 */
export class GoogleWebSearchProvider implements UdideDiscoveryProvider {
  readonly providerId = 'provider.google_web_search';
  private readonly governor: UdideAccessGovernor;

  constructor(governor: UdideAccessGovernor) {
    this.governor = governor;
    this.governor.configureProviderLimit(this.providerId, 15);
  }

  private getCredentials(): { apiKey?: string; cx?: string } {
    const apiKey = process.env.GOOGLE_CSE_API_KEY?.trim();
    const cx = process.env.GOOGLE_CSE_CX?.trim();
    return { apiKey: apiKey || undefined, cx: cx || undefined };
  }

  getDescriptor(): DiscoveryProviderDescriptor {
    const { apiKey, cx } = this.getCredentials();
    const configured = Boolean(apiKey && cx);
    return {
      providerId: this.providerId,
      displayName: 'Google Web Search (Custom Search JSON API)',
      channelKind: 'web_search',
      description: 'Searches the broader public web for datasheets, hardware forums, manufacturer manuals, and protocol specs when Google CSE credentials are configured.',
      status: configured ? 'available' : 'unconfigured_credentials',
      requiresCredentials: true,
      requiredEnvVars: ['GOOGLE_CSE_API_KEY', 'GOOGLE_CSE_CX'],
      credentialsConfigured: configured,
      supportedDimensions: ['identity', 'chipset_isa', 'interfaces', 'protocols', 'drivers_libraries', 'sdk_apis', 'binary_registers'],
      coverageNotes: configured
        ? 'Live Google Custom Search JSON API configured via server environment.'
        : 'UNAVAILABLE: Set server-side GOOGLE_CSE_API_KEY and GOOGLE_CSE_CX to enable broad web search. Never fabricates results.',
      rateLimit: this.governor.getRateLimitInfo(this.providerId, 15),
      externalNetwork: true,
    };
  }

  async search(query: DiscoveryQuery): Promise<{ outcome: ProviderQueryOutcome; items: RawDiscoveryItem[] }> {
    const started = Date.now();
    const { apiKey, cx } = this.getCredentials();
    if (!apiKey || !cx) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Google Web Search',
          channelKind: 'web_search',
          status: 'unconfigured_credentials',
          itemCount: 0,
          latencyMs: 0,
          message: 'Skipped: GOOGLE_CSE_API_KEY and GOOGLE_CSE_CX are not configured on the server.',
          honestCoverageNote: 'Broad web search requires server-side Google Custom Search credentials; 0 web results returned.',
        },
        items: [],
      };
    }

    const term = buildSearchTermString(query);
    const num = Math.min(8, Math.max(1, query.maxResultsPerProvider ?? 5));
    const url = `https://www.googleapis.com/customsearch/v1?key=${encodeURIComponent(apiKey)}&cx=${encodeURIComponent(cx)}&q=${encodeURIComponent(term)}&num=${num}`;

    try {
      const res = await this.governor.safeFetchText({
        providerId: this.providerId,
        url,
        checkRobots: false,
        maxPerMinute: 15,
      });

      if (!res.ok) {
        return {
          outcome: {
            providerId: this.providerId,
            providerName: 'Google Web Search',
            channelKind: 'web_search',
            status: res.rateLimited ? 'rate_limited' : 'error',
            itemCount: 0,
            latencyMs: Date.now() - started,
            message: res.blockedReason || `Google CSE API returned HTTP ${res.status}.`,
            honestCoverageNote: 'Google Web Search call did not succeed.',
          },
          items: [],
        };
      }

      const parsed = JSON.parse(res.body) as {
        items?: Array<{ title?: string; snippet?: string; link?: string; displayLink?: string }>;
      };
      const now = new Date().toISOString();
      const items: RawDiscoveryItem[] = (parsed.items ?? []).map((entry) => {
        const title = sanitizeExternalText(entry.title ?? 'Web Result', 200);
        const summary = sanitizeExternalText(entry.snippet ?? '', 600);
        const safeUrl = sanitizeExternalUrlSync(entry.link);
        return {
          itemId: makeItemId(this.providerId, safeUrl ?? title.text),
          providerId: this.providerId,
          providerName: 'Google Web Search',
          channelKind: 'web_search',
          dimension: 'identity',
          title: title.text,
          summary: summary.text,
          url: safeUrl,
          sourceDomain: entry.displayLink,
          retrievedAt: now,
          license: 'External Web Content',
          sourceAuthority: 'community',
          extractedMetadata: extractInlineTechnicalHints(`${title.text} ${summary.text}`),
          provenanceHash: computeProvenanceHash({ src: 'google_cse', url: safeUrl, title: title.text }),
          sanitization: {
            ...summary.report,
            rejectedUnsafeUrl: Boolean(entry.link && !safeUrl),
          },
        };
      });

      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Google Web Search',
          channelKind: 'web_search',
          status: 'succeeded',
          itemCount: items.length,
          latencyMs: Math.max(1, Date.now() - started),
          message: `Retrieved ${items.length} public web result(s) via Google Custom Search API.`,
          honestCoverageNote: 'Subject to configured Google Custom Search Engine scope and daily API quota.',
        },
        items,
      };
    } catch (err) {
      return {
        outcome: {
          providerId: this.providerId,
          providerName: 'Google Web Search',
          channelKind: 'web_search',
          status: 'error',
          itemCount: 0,
          latencyMs: Date.now() - started,
          message: `Google Web Search error: ${(err as Error).message}`,
          honestCoverageNote: 'Network failure contacting Google Custom Search API.',
        },
        items: [],
      };
    }
  }
}

/**
 * Extensible Provider Registry
 */
export class DiscoveryProviderRegistry {
  private readonly providers = new Map<string, UdideDiscoveryProvider>();

  register(provider: UdideDiscoveryProvider): void {
    this.providers.set(provider.providerId, provider);
  }

  unregister(providerId: string): boolean {
    return this.providers.delete(providerId);
  }

  get(providerId: string): UdideDiscoveryProvider | undefined {
    return this.providers.get(providerId);
  }

  listDescriptors(): DiscoveryProviderDescriptor[] {
    return Array.from(this.providers.values()).map((p) => p.getDescriptor());
  }

  selectProviders(filter?: {
    providerIds?: string[];
    dimensions?: ResearchDimension[];
  }): UdideDiscoveryProvider[] {
    let selected = Array.from(this.providers.values());
    if (filter?.providerIds && filter.providerIds.length > 0) {
      const allowed = new Set(filter.providerIds);
      selected = selected.filter((p) => allowed.has(p.providerId));
    }
    if (filter?.dimensions && filter.dimensions.length > 0) {
      const wanted = new Set(filter.dimensions);
      selected = selected.filter((p) => {
        const desc = p.getDescriptor();
        return desc.supportedDimensions.some((d) => wanted.has(d));
      });
    }
    return selected;
  }
}
