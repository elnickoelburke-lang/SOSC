import crypto from 'node:crypto';
import { StorageAdapter } from '../storage/storage.js';
import { computeProvenanceHash } from './security-sanitizer.js';
import {
  BinaryProtocolSpec,
  EvidenceCitation,
  EvidenceState,
  KnowledgeEntity,
  KnowledgeEntityType,
  KnowledgeRelation,
  KnowledgeRelationType,
  OsiLayerNumber,
} from './types.js';

const ENTITIES_NS = 'udide_knowledge_entities';
const RELATIONS_NS = 'udide_knowledge_relations';
const BINARY_SPECS_NS = 'udide_binary_specs';

const OSI_LAYER_NAMES: Record<OsiLayerNumber, string> = {
  1: 'Physical',
  2: 'Data Link',
  3: 'Network',
  4: 'Transport',
  5: 'Session',
  6: 'Presentation',
  7: 'Application',
};

function makeCanonicalKey(type: KnowledgeEntityType, name: string): string {
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 72);
  return `${type}:${slug || 'unnamed'}`;
}

/**
 * Curated open-standard reference specifications (strictly DOCUMENTED, never VERIFIED
 * for any live hardware device). Gives operators immediate binary framing references
 * across OSI layers while remaining cleanly separated from execution authority.
 */
function buildStandardReferenceBinarySpecs(nowIso: string): BinaryProtocolSpec[] {
  return [
    {
      specId: 'bspec_usb_device_descriptor',
      name: 'USB 2.0/3.x Standard Device Descriptor',
      protocolId: 'usb-descriptor',
      osiLayer: 2,
      osiLayerName: OSI_LAYER_NAMES[2],
      endianness: 'little',
      encoding: 'Fixed-width little-endian binary descriptor (18 bytes)',
      framingDescription: 'Returned via Control Pipe EP0 GET_DESCRIPTOR (bmRequestType=0x80, bRequest=0x06, wValue=0x0100).',
      checksumOrIntegrity: 'USB Link CRC-16 on data packets (hardware layer)',
      bitByteLayout: [
        { name: 'bLength', bitOffset: 0, bitLength: 8, dataType: 'uint', endianness: 'none', description: 'Size of descriptor in bytes (18 / 0x12).' },
        { name: 'bDescriptorType', bitOffset: 8, bitLength: 8, dataType: 'uint', endianness: 'none', description: 'DEVICE descriptor type constant (0x01).' },
        { name: 'bcdUSB', bitOffset: 16, bitLength: 16, dataType: 'uint', endianness: 'little', description: 'USB specification release number in BCD.' },
        { name: 'bDeviceClass', bitOffset: 32, bitLength: 8, dataType: 'uint', endianness: 'none', description: 'USB-IF class code (0x00 = defined at interface level).' },
        { name: 'idVendor', bitOffset: 64, bitLength: 16, dataType: 'uint', endianness: 'little', description: 'USB-IF assigned 16-bit Vendor ID (VID).' },
        { name: 'idProduct', bitOffset: 80, bitLength: 16, dataType: 'uint', endianness: 'little', description: 'Manufacturer assigned 16-bit Product ID (PID).' },
        { name: 'bcdDevice', bitOffset: 96, bitLength: 16, dataType: 'uint', endianness: 'little', description: 'Device release / hardware revision number in BCD.' },
      ],
      stateMachine: [
        { fromState: 'Attached', event: 'VBUS_POWERED', toState: 'Powered' },
        { fromState: 'Powered', event: 'USB_RESET', toState: 'Default' },
        { fromState: 'Default', event: 'SET_ADDRESS', toState: 'Address' },
        { fromState: 'Address', event: 'SET_CONFIGURATION', toState: 'Configured' },
      ],
      registerMap: [
        { addressHex: '0x00', name: 'EP0_SETUP_BMREQUESTTYPE', widthBits: 8, access: 'WO', description: 'Setup packet request characteristics bitmap.' },
        { addressHex: '0x01', name: 'EP0_SETUP_BREQUEST', widthBits: 8, access: 'WO', description: 'Standard/class/vendor request opcode.' },
      ],
      instructionSetFamily: 'USB Control Transfer Requests',
      commandSet: [
        { opcodeHex: '0x06', name: 'GET_DESCRIPTOR', direction: 'host_to_device', description: 'Reads read-only standard device/configuration/string descriptors.' },
        { opcodeHex: '0x08', name: 'GET_CONFIGURATION', direction: 'host_to_device', description: 'Queries active USB configuration value.' },
      ],
      decoderAndEmulationRefs: [
        { name: 'libusb', url: 'https://github.com/libusb/libusb', license: 'LGPL-2.1', language: 'C' },
        { name: 'Linux usbcore (drivers/usb/core)', url: 'https://github.com/torvalds/linux/tree/master/drivers/usb/core', license: 'GPL-2.0', language: 'C' },
      ],
      layerSeparation: {
        reception: 'Host controller / OS USB stack (libusb, WebUSB, Linux usbcore).',
        framing: 'NRZI / 8b10b USB packet framing with CRC-5 / CRC-16.',
        interpretation: '18-byte little-endian descriptor field decoding.',
        applicationCommands: 'Read-only descriptor enumeration and class driver matching.',
        executionAuthority: 'external_sosc_only',
      },
      evidenceState: 'DOCUMENTED',
      linkedUpfProtocolId: 'usb-hid',
      citations: [
        {
          citationId: 'cit_std_usb2',
          providerId: 'provider.standards_rfc',
          providerName: 'Standards & RFC Registry',
          channelKind: 'standards_registry',
          sourceAuthority: 'standards_body',
          title: 'USB 2.0 Specification — Chapter 9: USB Device Framework',
          url: 'https://www.usb.org/documents',
          license: 'USB-IF Adopters Agreement',
          retrievedAt: nowIso,
          provenanceHash: computeProvenanceHash({ spec: 'usb-2.0-ch9' }),
          excerpt: 'Defines standard 18-byte little-endian USB device descriptor layout including idVendor and idProduct.',
        },
      ],
      version: 1,
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      specId: 'bspec_modbus_tcp_mbap',
      name: 'Modbus TCP (MBAP Header + PDU)',
      protocolId: 'modbus-tcp',
      osiLayer: 7,
      osiLayerName: OSI_LAYER_NAMES[7],
      endianness: 'big',
      encoding: 'Big-endian 7-byte MBAP header + Function Code + Data PDU',
      framingDescription: 'TCP port 502; 7-byte MBAP header specifies length of trailing Unit ID + PDU.',
      checksumOrIntegrity: 'Relies on TCP checksum (no RTU CRC-16 in MBAP framing)',
      bitByteLayout: [
        { name: 'TransactionId', bitOffset: 0, bitLength: 16, dataType: 'uint', endianness: 'big', description: 'Client-assigned request/response correlation ID.' },
        { name: 'ProtocolId', bitOffset: 16, bitLength: 16, dataType: 'uint', endianness: 'big', description: 'Must be 0x0000 for Modbus.' },
        { name: 'Length', bitOffset: 32, bitLength: 16, dataType: 'uint', endianness: 'big', description: 'Byte count of UnitId + FunctionCode + Data.' },
        { name: 'UnitId', bitOffset: 48, bitLength: 8, dataType: 'uint', endianness: 'none', description: 'Slave/unit identifier for serial bridge routing.' },
        { name: 'FunctionCode', bitOffset: 56, bitLength: 8, dataType: 'uint', endianness: 'none', description: 'Modbus function opcode (bit 7 set = exception).' },
      ],
      stateMachine: [
        { fromState: 'Idle', event: 'SEND_MBAP_REQUEST', toState: 'AwaitingResponse' },
        { fromState: 'AwaitingResponse', event: 'RECV_MATCHING_TXID', toState: 'Completed' },
        { fromState: 'AwaitingResponse', event: 'RECV_EXCEPTION_FLAG_0x80', toState: 'Exception' },
      ],
      registerMap: [
        { addressHex: '0x0000-0xFFFF', name: 'HoldingRegisters (4x)', widthBits: 16, access: 'RW', description: '16-bit read/write holding register address space.' },
        { addressHex: '0x0000-0xFFFF', name: 'InputRegisters (3x)', widthBits: 16, access: 'RO', description: '16-bit read-only sensor/telemetry registers.' },
      ],
      commandSet: [
        { opcodeHex: '0x03', name: 'Read Holding Registers', direction: 'host_to_device', description: 'Reads contiguous block of 16-bit holding registers.' },
        { opcodeHex: '0x04', name: 'Read Input Registers', direction: 'host_to_device', description: 'Reads contiguous block of 16-bit input registers.' },
        { opcodeHex: '0x06', name: 'Write Single Register', direction: 'host_to_device', description: 'Writes one 16-bit register (requires explicit authorization in SoSC).' },
      ],
      decoderAndEmulationRefs: [
        { name: 'libmodbus', url: 'https://github.com/stephane/libmodbus', license: 'LGPL-2.1', language: 'C' },
        { name: 'SoSC UPF Industrial Modbus Codec', license: 'Internal', language: 'TypeScript' },
      ],
      layerSeparation: {
        reception: 'TCP socket transport (Layer 4, default port 502).',
        framing: '7-byte big-endian MBAP header framing.',
        interpretation: 'Function code & register payload unpacking.',
        applicationCommands: 'Register telemetry reads and authorized set-point writes.',
        executionAuthority: 'external_sosc_only',
      },
      evidenceState: 'DOCUMENTED',
      linkedUpfProtocolId: 'modbus-tcp',
      citations: [
        {
          citationId: 'cit_std_modbus',
          providerId: 'provider.standards_rfc',
          providerName: 'Standards & RFC Registry',
          channelKind: 'standards_registry',
          sourceAuthority: 'standards_body',
          title: 'Modbus Messaging on TCP/IP Implementation Guide V1.0b',
          url: 'https://modbus.org/specs.php',
          license: 'Modbus Organization Open Specification',
          retrievedAt: nowIso,
          provenanceHash: computeProvenanceHash({ spec: 'modbus-tcp-v1.0b' }),
          excerpt: 'Specifies big-endian MBAP header framing and standard function codes for Modbus TCP.',
        },
      ],
      version: 1,
      createdAt: nowIso,
      updatedAt: nowIso,
    },
    {
      specId: 'bspec_coap_rfc7252',
      name: 'CoAP (RFC 7252) Binary Message Header',
      protocolId: 'coap',
      osiLayer: 7,
      osiLayerName: OSI_LAYER_NAMES[7],
      endianness: 'big',
      encoding: 'Compact 4-byte binary header + optional Token + Delta-encoded Options + 0xFF Payload Marker',
      framingDescription: 'Carried over UDP (port 5683) or DTLS (port 5684); message boundary equals UDP datagram.',
      checksumOrIntegrity: 'UDP checksum / DTLS AEAD when encrypted',
      bitByteLayout: [
        { name: 'Ver', bitOffset: 0, bitLength: 2, dataType: 'uint', endianness: 'none', description: 'CoAP version number (0b01 = v1).' },
        { name: 'Type', bitOffset: 2, bitLength: 2, dataType: 'uint', endianness: 'none', description: '0=CON, 1=NON, 2=ACK, 3=RST.' },
        { name: 'TKL', bitOffset: 4, bitLength: 4, dataType: 'uint', endianness: 'none', description: 'Token length in bytes (0..8).' },
        { name: 'Code', bitOffset: 8, bitLength: 8, dataType: 'uint', endianness: 'none', description: '3-bit class + 5-bit detail (e.g. 0.01 GET, 2.05 Content).' },
        { name: 'MessageId', bitOffset: 16, bitLength: 16, dataType: 'uint', endianness: 'big', description: '16-bit deduplication and ACK matching ID.' },
      ],
      stateMachine: [
        { fromState: 'Idle', event: 'TX_CON', toState: 'AwaitingAck' },
        { fromState: 'AwaitingAck', event: 'RX_ACK', toState: 'Delivered' },
        { fromState: 'AwaitingAck', event: 'RETRANSMIT_EXHAUSTED', toState: 'TimedOut' },
      ],
      registerMap: [],
      commandSet: [
        { opcodeHex: '0x01', name: 'GET (0.01)', direction: 'host_to_device', description: 'Safe read-only resource retrieval (e.g. /.well-known/core).' },
        { opcodeHex: '0x02', name: 'POST (0.02)', direction: 'host_to_device', description: 'Process representation on target resource.' },
      ],
      decoderAndEmulationRefs: [
        { name: 'libcoap', url: 'https://github.com/obgm/libcoap', license: 'BSD-2-Clause', language: 'C' },
      ],
      layerSeparation: {
        reception: 'UDP / DTLS datagram socket (Layer 4).',
        framing: 'Single-datagram 4-byte binary header + 0xFF payload separator.',
        interpretation: 'Option delta decoding and token/MID correlation.',
        applicationCommands: 'RESTful CoAP resource observation and discovery (/.well-known/core).',
        executionAuthority: 'external_sosc_only',
      },
      evidenceState: 'DOCUMENTED',
      linkedUpfProtocolId: 'coap',
      citations: [
        {
          citationId: 'cit_std_rfc7252',
          providerId: 'provider.standards_rfc',
          providerName: 'Standards & RFC Registry',
          channelKind: 'standards_registry',
          sourceAuthority: 'standards_body',
          title: 'RFC 7252 — The Constrained Application Protocol (CoAP)',
          url: 'https://datatracker.ietf.org/doc/html/rfc7252',
          license: 'IETF Trust',
          retrievedAt: nowIso,
          provenanceHash: computeProvenanceHash({ spec: 'rfc-7252' }),
          excerpt: 'Standardizes compact 4-byte binary framing for constrained IoT devices over UDP/DTLS.',
        },
      ],
      version: 1,
      createdAt: nowIso,
      updatedAt: nowIso,
    },
  ];
}

/**
 * Universal Technical Knowledge Index (UTKI)
 *
 * Persistent, searchable, relational, versioned technical knowledge repository
 * linking devices, chipsets, interfaces, protocols, binary specs, register maps,
 * instruction sets, drivers, decoders, SDKs, and provenance citations.
 */
export class UniversalTechnicalKnowledgeIndex {
  private readonly storage: StorageAdapter;
  private readonly entities = new Map<string, KnowledgeEntity>();
  private readonly relations = new Map<string, KnowledgeRelation>();
  private readonly binarySpecs = new Map<string, BinaryProtocolSpec>();

  constructor(storage: StorageAdapter) {
    this.storage = storage;
  }

  async hydrate(): Promise<void> {
    const [savedEntities, savedRelations, savedSpecs] = await Promise.all([
      this.storage.list<KnowledgeEntity>(ENTITIES_NS),
      this.storage.list<KnowledgeRelation>(RELATIONS_NS),
      this.storage.list<BinaryProtocolSpec>(BINARY_SPECS_NS),
    ]);

    this.entities.clear();
    for (const e of savedEntities) {
      if (e?.entityId) this.entities.set(e.entityId, e);
    }

    this.relations.clear();
    for (const r of savedRelations) {
      if (r?.relationId) this.relations.set(r.relationId, r);
    }

    this.binarySpecs.clear();
    for (const s of savedSpecs) {
      if (s?.specId) this.binarySpecs.set(s.specId, s);
    }

    // Populate open-standard reference binary specs on first boot (DOCUMENTED only, never VERIFIED)
    if (this.binarySpecs.size === 0) {
      const defaults = buildStandardReferenceBinarySpecs(new Date().toISOString());
      for (const spec of defaults) {
        this.binarySpecs.set(spec.specId, spec);
        await this.storage.set(BINARY_SPECS_NS, spec.specId, spec);
      }
    }
  }

  getEntity(entityId: string): KnowledgeEntity | undefined {
    return this.entities.get(entityId);
  }

  findByCanonicalKey(canonicalKey: string): KnowledgeEntity | undefined {
    return Array.from(this.entities.values()).find((e) => e.canonicalKey === canonicalKey);
  }

  listEntities(filters?: {
    query?: string;
    type?: KnowledgeEntityType;
    evidenceState?: EvidenceState;
    manufacturer?: string;
    chipset?: string;
    protocol?: string;
  }): KnowledgeEntity[] {
    let list = Array.from(this.entities.values());
    if (filters?.type) {
      list = list.filter((e) => e.type === filters.type);
    }
    if (filters?.evidenceState) {
      list = list.filter((e) => e.evidenceState === filters.evidenceState);
    }
    if (filters?.manufacturer) {
      const m = filters.manufacturer.toLowerCase();
      list = list.filter((e) => (e.manufacturer ?? '').toLowerCase().includes(m));
    }
    if (filters?.chipset) {
      const c = filters.chipset.toLowerCase();
      list = list.filter((e) => (e.chipset ?? '').toLowerCase().includes(c) || e.name.toLowerCase().includes(c));
    }
    if (filters?.protocol) {
      const p = filters.protocol.toLowerCase();
      list = list.filter((e) => e.protocols.some((pr) => pr.toLowerCase().includes(p)));
    }
    if (filters?.query) {
      const q = filters.query.toLowerCase().trim();
      list = list.filter((e) => {
        const haystack = [
          e.name,
          e.summary,
          e.manufacturer,
          e.model,
          e.productId,
          e.chipset,
          e.architectureIsa,
          e.osName,
          e.usbVendorId,
          e.usbProductId,
          ...e.physicalInterfaces,
          ...e.wirelessInterfaces,
          ...e.diagnosticInterfaces,
          ...e.protocols,
          ...e.sdksAndApis,
          ...e.driversAndLibraries,
          ...e.tags,
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        return haystack.includes(q);
      });
    }
    return list.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  async upsertEntity(input: {
    entityId?: string;
    type: KnowledgeEntityType;
    name: string;
    summary?: string;
    manufacturer?: string;
    model?: string;
    productId?: string;
    hardwareRevision?: string;
    chipset?: string;
    architectureIsa?: string;
    osName?: string;
    osVersion?: string;
    firmwareVersion?: string;
    bootloader?: string;
    usbVendorId?: string;
    usbProductId?: string;
    physicalInterfaces?: string[];
    wirelessInterfaces?: string[];
    diagnosticInterfaces?: string[];
    protocols?: string[];
    sdksAndApis?: string[];
    driversAndLibraries?: string[];
    tags?: string[];
    license?: string;
    evidenceState?: Exclude<EvidenceState, 'VERIFIED'>;
    citations?: EvidenceCitation[];
    linkedSoSCIds?: KnowledgeEntity['linkedSoSCIds'];
    attributes?: Record<string, unknown>;
    actorId?: string;
    changeSummary?: string;
  }): Promise<{ entity: KnowledgeEntity; created: boolean }> {
    const cleanName = input.name.trim();
    if (!cleanName) throw new Error('KnowledgeEntity requires a non-empty name.');

    const canonicalKey = makeCanonicalKey(input.type, cleanName);
    const existing =
      (input.entityId ? this.entities.get(input.entityId) : undefined) ?? this.findByCanonicalKey(canonicalKey);
    const now = new Date().toISOString();
    const actorId = input.actorId?.trim() || 'udide.engine';

    const mergeStrings = (a: string[] = [], b: string[] = []): string[] =>
      Array.from(new Set([...a, ...b.map((s) => s.trim()).filter(Boolean)]));

    if (!existing) {
      const entityId = input.entityId?.trim() || `utki_${input.type}_${crypto.randomBytes(5).toString('hex')}`;
      const safeState: EvidenceState = input.evidenceState ?? 'DISCOVERED';
      const entity: KnowledgeEntity = {
        entityId,
        type: input.type,
        name: cleanName,
        canonicalKey,
        summary: input.summary?.trim() || `${input.type} technical profile for ${cleanName}.`,
        manufacturer: input.manufacturer?.trim() || undefined,
        model: input.model?.trim() || undefined,
        productId: input.productId?.trim() || undefined,
        hardwareRevision: input.hardwareRevision?.trim() || undefined,
        chipset: input.chipset?.trim() || undefined,
        architectureIsa: input.architectureIsa?.trim() || undefined,
        osName: input.osName?.trim() || undefined,
        osVersion: input.osVersion?.trim() || undefined,
        firmwareVersion: input.firmwareVersion?.trim() || undefined,
        bootloader: input.bootloader?.trim() || undefined,
        usbVendorId: input.usbVendorId?.trim() || undefined,
        usbProductId: input.usbProductId?.trim() || undefined,
        physicalInterfaces: mergeStrings([], input.physicalInterfaces),
        wirelessInterfaces: mergeStrings([], input.wirelessInterfaces),
        diagnosticInterfaces: mergeStrings([], input.diagnosticInterfaces),
        protocols: mergeStrings([], input.protocols),
        sdksAndApis: mergeStrings([], input.sdksAndApis),
        driversAndLibraries: mergeStrings([], input.driversAndLibraries),
        tags: mergeStrings([], input.tags),
        license: input.license?.trim() || undefined,
        evidenceState: safeState,
        version: 1,
        citations: input.citations ? [...input.citations] : [],
        linkedSoSCIds: { ...(input.linkedSoSCIds ?? {}) },
        attributes: { ...(input.attributes ?? {}) },
        createdAt: now,
        updatedAt: now,
        revisionHistory: [
          {
            version: 1,
            timestamp: now,
            actorId,
            changeSummary: input.changeSummary?.trim() || 'Initial UTKI record created.',
            evidenceState: safeState,
            changedFields: ['initial_create'],
          },
        ],
      };

      this.entities.set(entity.entityId, entity);
      await this.storage.set(ENTITIES_NS, entity.entityId, entity);
      return { entity, created: true };
    }

    const changedFields: string[] = [];
    const pick = <T>(field: string, prev: T | undefined, next: T | undefined): T | undefined => {
      if (next !== undefined && next !== '' && next !== prev) {
        changedFields.push(field);
        return next;
      }
      return prev;
    };

    const existingCitHashes = new Set(existing.citations.map((c) => `${c.providerId}:${c.provenanceHash}`));
    const mergedCitations = [...existing.citations];
    for (const c of input.citations ?? []) {
      const k = `${c.providerId}:${c.provenanceHash}`;
      if (!existingCitHashes.has(k)) {
        existingCitHashes.add(k);
        mergedCitations.push(c);
        changedFields.push('citations');
      }
    }

    const nextVersion = existing.version + 1;
    // Never overwrite a verified state downward via automated discovery unless explicitly resolved
    const nextState: EvidenceState =
      existing.evidenceState === 'VERIFIED'
        ? 'VERIFIED'
        : input.evidenceState ?? existing.evidenceState;

    const updated: KnowledgeEntity = {
      ...existing,
      summary: pick('summary', existing.summary, input.summary?.trim()) ?? existing.summary,
      manufacturer: pick('manufacturer', existing.manufacturer, input.manufacturer?.trim()),
      model: pick('model', existing.model, input.model?.trim()),
      productId: pick('productId', existing.productId, input.productId?.trim()),
      hardwareRevision: pick('hardwareRevision', existing.hardwareRevision, input.hardwareRevision?.trim()),
      chipset: pick('chipset', existing.chipset, input.chipset?.trim()),
      architectureIsa: pick('architectureIsa', existing.architectureIsa, input.architectureIsa?.trim()),
      osName: pick('osName', existing.osName, input.osName?.trim()),
      osVersion: pick('osVersion', existing.osVersion, input.osVersion?.trim()),
      firmwareVersion: pick('firmwareVersion', existing.firmwareVersion, input.firmwareVersion?.trim()),
      bootloader: pick('bootloader', existing.bootloader, input.bootloader?.trim()),
      usbVendorId: pick('usbVendorId', existing.usbVendorId, input.usbVendorId?.trim()),
      usbProductId: pick('usbProductId', existing.usbProductId, input.usbProductId?.trim()),
      physicalInterfaces: mergeStrings(existing.physicalInterfaces, input.physicalInterfaces),
      wirelessInterfaces: mergeStrings(existing.wirelessInterfaces, input.wirelessInterfaces),
      diagnosticInterfaces: mergeStrings(existing.diagnosticInterfaces, input.diagnosticInterfaces),
      protocols: mergeStrings(existing.protocols, input.protocols),
      sdksAndApis: mergeStrings(existing.sdksAndApis, input.sdksAndApis),
      driversAndLibraries: mergeStrings(existing.driversAndLibraries, input.driversAndLibraries),
      tags: mergeStrings(existing.tags, input.tags),
      license: pick('license', existing.license, input.license?.trim()),
      evidenceState: nextState,
      version: nextVersion,
      citations: mergedCitations,
      linkedSoSCIds: {
        ...existing.linkedSoSCIds,
        ...(input.linkedSoSCIds ?? {}),
        uoicOperationIds: mergeStrings(
          existing.linkedSoSCIds.uoicOperationIds,
          input.linkedSoSCIds?.uoicOperationIds
        ),
      },
      attributes: {
        ...existing.attributes,
        ...(input.attributes ?? {}),
      },
      updatedAt: now,
      revisionHistory: [
        {
          version: nextVersion,
          timestamp: now,
          actorId,
          changeSummary: input.changeSummary?.trim() || 'Updated with new technical findings.',
          evidenceState: nextState,
          changedFields: Array.from(new Set(changedFields.length > 0 ? changedFields : ['metadata_refresh'])),
        },
        ...existing.revisionHistory.slice(0, 49),
      ],
    };

    this.entities.set(updated.entityId, updated);
    await this.storage.set(ENTITIES_NS, updated.entityId, updated);
    return { entity: updated, created: false };
  }

  async syncEntityEvidenceState(entityId: string, state: EvidenceState, actorId = 'udide.evidence'): Promise<KnowledgeEntity | undefined> {
    const existing = this.entities.get(entityId);
    if (!existing || existing.evidenceState === state) return existing;
    const now = new Date().toISOString();
    const updated: KnowledgeEntity = {
      ...existing,
      evidenceState: state,
      version: existing.version + 1,
      updatedAt: now,
      revisionHistory: [
        {
          version: existing.version + 1,
          timestamp: now,
          actorId,
          changeSummary: `Evidence state updated from ${existing.evidenceState} to ${state}.`,
          evidenceState: state,
          changedFields: ['evidenceState'],
        },
        ...existing.revisionHistory.slice(0, 49),
      ],
    };
    this.entities.set(entityId, updated);
    await this.storage.set(ENTITIES_NS, entityId, updated);
    return updated;
  }

  async deleteEntity(entityId: string): Promise<boolean> {
    if (!this.entities.has(entityId)) return false;
    this.entities.delete(entityId);
    await this.storage.delete(ENTITIES_NS, entityId);
    for (const rel of Array.from(this.relations.values())) {
      if (rel.fromEntityId === entityId || rel.toEntityId === entityId) {
        this.relations.delete(rel.relationId);
        await this.storage.delete(RELATIONS_NS, rel.relationId);
      }
    }
    return true;
  }

  async linkEntities(params: {
    fromEntityId: string;
    toEntityId: string;
    relationType: KnowledgeRelationType;
    evidenceState?: Exclude<EvidenceState, 'VERIFIED'>;
    inheritedHypothesis?: boolean;
    rationale: string;
    citations?: EvidenceCitation[];
  }): Promise<KnowledgeRelation> {
    if (!this.entities.has(params.fromEntityId) || !this.entities.has(params.toEntityId)) {
      throw new Error('Both fromEntityId and toEntityId must exist in UTKI before linking.');
    }
    const existing = Array.from(this.relations.values()).find(
      (r) =>
        r.fromEntityId === params.fromEntityId &&
        r.toEntityId === params.toEntityId &&
        r.relationType === params.relationType
    );
    const now = new Date().toISOString();
    if (existing) {
      const updated: KnowledgeRelation = {
        ...existing,
        rationale: params.rationale || existing.rationale,
        citations: params.citations ? [...existing.citations, ...params.citations] : existing.citations,
        updatedAt: now,
      };
      this.relations.set(updated.relationId, updated);
      await this.storage.set(RELATIONS_NS, updated.relationId, updated);
      return updated;
    }

    // Inherited cross-device hypotheses are strictly capped at DISCOVERED
    const state: EvidenceState = params.inheritedHypothesis
      ? 'DISCOVERED'
      : params.evidenceState ?? 'DISCOVERED';

    const relation: KnowledgeRelation = {
      relationId: `rel_${crypto.randomBytes(6).toString('hex')}`,
      fromEntityId: params.fromEntityId,
      toEntityId: params.toEntityId,
      relationType: params.relationType,
      evidenceState: state,
      inheritedHypothesis: Boolean(params.inheritedHypothesis),
      rationale: params.rationale.trim(),
      citations: params.citations ? [...params.citations] : [],
      createdAt: now,
      updatedAt: now,
    };
    this.relations.set(relation.relationId, relation);
    await this.storage.set(RELATIONS_NS, relation.relationId, relation);
    return relation;
  }

  listRelations(entityId?: string): KnowledgeRelation[] {
    const all = Array.from(this.relations.values());
    if (!entityId) return all;
    return all.filter((r) => r.fromEntityId === entityId || r.toEntityId === entityId);
  }

  /**
   * Finds cross-device reusable knowledge (shared chipset, USB Vendor ID, or protocol family)
   * while explicitly marking every match as a non-verified hypothesis rather than assuming
   * identical device firmware or verified capabilities.
   */
  findSharedComponentMatches(probe: {
    excludeEntityId?: string;
    chipset?: string;
    usbVendorId?: string;
    protocols?: string[];
    manufacturer?: string;
  }): Array<{
    entity: KnowledgeEntity;
    sharedOn: string;
    inheritedHypothesisNote: string;
  }> {
    const matches: Array<{ entity: KnowledgeEntity; sharedOn: string; inheritedHypothesisNote: string }> = [];
    const targetChip = probe.chipset?.toLowerCase().trim();
    const targetVid = probe.usbVendorId?.toLowerCase().trim();
    const targetProtos = new Set((probe.protocols ?? []).map((p) => p.toLowerCase().trim()).filter(Boolean));

    for (const entity of this.entities.values()) {
      if (probe.excludeEntityId && entity.entityId === probe.excludeEntityId) continue;

      if (targetChip && entity.chipset && entity.chipset.toLowerCase() === targetChip) {
        matches.push({
          entity,
          sharedOn: `chipset:${entity.chipset}`,
          inheritedHypothesisNote: `Shares chipset "${entity.chipset}" with ${entity.name}; hardware/protocol similarities are DISCOVERED hypotheses only and require independent firmware verification.`,
        });
        continue;
      }

      if (targetVid && entity.usbVendorId && entity.usbVendorId.toLowerCase() === targetVid) {
        matches.push({
          entity,
          sharedOn: `usb_vid:${entity.usbVendorId}`,
          inheritedHypothesisNote: `Shares USB Vendor ID ${entity.usbVendorId} with ${entity.name}; driver/protocol compatibility must be verified per PID and revision.`,
        });
        continue;
      }

      if (targetProtos.size > 0) {
        const sharedProto = entity.protocols.find((p) => targetProtos.has(p.toLowerCase()));
        if (sharedProto) {
          matches.push({
            entity,
            sharedOn: `protocol:${sharedProto}`,
            inheritedHypothesisNote: `Shares protocol reference "${sharedProto}" with ${entity.name}; command sets may vary across firmware versions.`,
          });
        }
      }
    }

    return matches;
  }

  listBinarySpecs(filters?: { query?: string; osiLayer?: OsiLayerNumber; evidenceState?: EvidenceState }): BinaryProtocolSpec[] {
    let specs = Array.from(this.binarySpecs.values());
    if (filters?.osiLayer) {
      specs = specs.filter((s) => s.osiLayer === filters.osiLayer);
    }
    if (filters?.evidenceState) {
      specs = specs.filter((s) => s.evidenceState === filters.evidenceState);
    }
    if (filters?.query) {
      const q = filters.query.toLowerCase().trim();
      specs = specs.filter((s) =>
        [
          s.name,
          s.protocolId,
          s.encoding,
          s.framingDescription,
          s.instructionSetFamily,
          ...s.bitByteLayout.map((b) => `${b.name} ${b.description}`),
          ...s.registerMap.map((r) => `${r.name} ${r.addressHex}`),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
          .includes(q)
      );
    }
    return specs.sort((a, b) => a.osiLayer - b.osiLayer || a.name.localeCompare(b.name));
  }

  getBinarySpec(specId: string): BinaryProtocolSpec | undefined {
    return this.binarySpecs.get(specId);
  }

  async saveBinarySpec(input: {
    specId?: string;
    name: string;
    protocolId: string;
    osiLayer: OsiLayerNumber;
    endianness: BinaryProtocolSpec['endianness'];
    encoding: string;
    framingDescription: string;
    checksumOrIntegrity?: string;
    bitByteLayout?: BinaryProtocolSpec['bitByteLayout'];
    stateMachine?: BinaryProtocolSpec['stateMachine'];
    registerMap?: BinaryProtocolSpec['registerMap'];
    instructionSetFamily?: string;
    commandSet?: BinaryProtocolSpec['commandSet'];
    decoderAndEmulationRefs?: BinaryProtocolSpec['decoderAndEmulationRefs'];
    reception?: string;
    framing?: string;
    interpretation?: string;
    applicationCommands?: string;
    evidenceState?: Exclude<EvidenceState, 'VERIFIED'>;
    linkedUpfProtocolId?: string;
    citations?: EvidenceCitation[];
  }): Promise<BinaryProtocolSpec> {
    if (!input.name?.trim() || !input.protocolId?.trim()) {
      throw new Error('BinaryProtocolSpec requires name and protocolId.');
    }
    const now = new Date().toISOString();
    const existing = input.specId ? this.binarySpecs.get(input.specId) : undefined;
    const specId = existing?.specId ?? input.specId?.trim() ?? `bspec_${crypto.randomBytes(5).toString('hex')}`;

    const spec: BinaryProtocolSpec = {
      specId,
      name: input.name.trim(),
      protocolId: input.protocolId.trim().toLowerCase(),
      osiLayer: input.osiLayer,
      osiLayerName: OSI_LAYER_NAMES[input.osiLayer],
      endianness: input.endianness,
      encoding: input.encoding.trim(),
      framingDescription: input.framingDescription.trim(),
      checksumOrIntegrity: input.checksumOrIntegrity?.trim() || undefined,
      bitByteLayout: input.bitByteLayout ?? existing?.bitByteLayout ?? [],
      stateMachine: input.stateMachine ?? existing?.stateMachine ?? [],
      registerMap: input.registerMap ?? existing?.registerMap ?? [],
      instructionSetFamily: input.instructionSetFamily?.trim() || undefined,
      commandSet: input.commandSet ?? existing?.commandSet ?? [],
      decoderAndEmulationRefs: input.decoderAndEmulationRefs ?? existing?.decoderAndEmulationRefs ?? [],
      layerSeparation: {
        reception: input.reception?.trim() || 'Physical/transport media reception (managed by OS/UPF driver).',
        framing: input.framing?.trim() || input.framingDescription.trim(),
        interpretation: input.interpretation?.trim() || input.encoding.trim(),
        applicationCommands: input.applicationCommands?.trim() || 'Mapped to typed protocol operations (read-only research index).',
        executionAuthority: 'external_sosc_only',
      },
      evidenceState: existing?.evidenceState === 'VERIFIED' ? 'VERIFIED' : input.evidenceState ?? 'DOCUMENTED',
      linkedUpfProtocolId: input.linkedUpfProtocolId?.trim() || existing?.linkedUpfProtocolId,
      citations: input.citations ?? existing?.citations ?? [],
      version: (existing?.version ?? 0) + 1,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };

    this.binarySpecs.set(spec.specId, spec);
    await this.storage.set(BINARY_SPECS_NS, spec.specId, spec);
    return spec;
  }

  /**
   * Multi-hop knowledge relationship traversal across devices, chipsets, protocols,
   * interfaces, drivers, SDKs, and binary specs. Strictly preserves inheritedHypothesis flags.
   */
  traverseGraph(
    startEntityId: string,
    maxDepth = 2
  ): {
    rootEntity: KnowledgeEntity;
    maxDepth: number;
    nodes: Array<{ entity: KnowledgeEntity; depth: number; viaRelationType?: string; inheritedHypothesis: boolean }>;
    edges: KnowledgeRelation[];
    matchedBinarySpecs: BinaryProtocolSpec[];
  } {
    const root = this.entities.get(startEntityId);
    if (!root) {
      throw new Error(`UTKI entity "${startEntityId}" not found.`);
    }
    const clampedDepth = Math.max(1, Math.min(4, Math.floor(maxDepth)));
    const visited = new Map<string, { entity: KnowledgeEntity; depth: number; viaRelationType?: string; inheritedHypothesis: boolean }>();
    visited.set(root.entityId, { entity: root, depth: 0, inheritedHypothesis: false });
    const collectedEdges = new Map<string, KnowledgeRelation>();

    const queue: Array<{ entityId: string; depth: number; inherited: boolean }> = [
      { entityId: root.entityId, depth: 0, inherited: false },
    ];

    const allRelations = Array.from(this.relations.values());
    while (queue.length > 0) {
      const current = queue.shift()!;
      if (current.depth >= clampedDepth) continue;
      for (const rel of allRelations) {
        let neighborId: string | null = null;
        if (rel.fromEntityId === current.entityId) neighborId = rel.toEntityId;
        else if (rel.toEntityId === current.entityId) neighborId = rel.fromEntityId;
        if (!neighborId) continue;

        collectedEdges.set(rel.relationId, rel);
        const neighbor = this.entities.get(neighborId);
        if (!neighbor) continue;

        if (!visited.has(neighborId)) {
          const inherited = current.inherited || rel.inheritedHypothesis;
          visited.set(neighborId, {
            entity: neighbor,
            depth: current.depth + 1,
            viaRelationType: rel.relationType,
            inheritedHypothesis: inherited,
          });
          queue.push({ entityId: neighborId, depth: current.depth + 1, inherited });
        }
      }
    }

    const protoTokens = new Set<string>();
    for (const node of visited.values()) {
      for (const p of node.entity.protocols) {
        protoTokens.add(p.toLowerCase());
      }
    }
    const matchedBinarySpecs = this.listBinarySpecs().filter((spec) => {
      const pid = spec.protocolId.toLowerCase();
      for (const tok of protoTokens) {
        if (pid.includes(tok) || tok.includes(pid)) return true;
      }
      return false;
    });

    return {
      rootEntity: root,
      maxDepth: clampedDepth,
      nodes: Array.from(visited.values()).sort((a, b) => a.depth - b.depth),
      edges: Array.from(collectedEdges.values()),
      matchedBinarySpecs,
    };
  }

  /**
   * Non-authoritative knowledge refinement triggered by real authorized execution outcomes.
   * Updates observed operational reliability counters and revalidation flags without
   * ever auto-promoting evidenceState to VERIFIED or granting future permissions.
   */
  async recordOperationalRefinement(
    entityId: string,
    outcome: {
      operation: string;
      executionPath: string;
      succeeded: boolean;
      failureCategory?: string;
      evidenceSummary: string;
      hardwareRevision?: string;
      firmwareVersion?: string;
    }
  ): Promise<KnowledgeEntity | undefined> {
    const entity = this.entities.get(entityId);
    if (!entity) return undefined;

    const now = new Date().toISOString();
    const prev = (entity.attributes.operationalLearning as Record<string, unknown> | undefined) ?? {};
    const prevSuccess = typeof prev.observedSuccessCount === 'number' ? prev.observedSuccessCount : 0;
    const prevFailure = typeof prev.observedFailureCount === 'number' ? prev.observedFailureCount : 0;
    const observedSuccessCount = outcome.succeeded ? prevSuccess + 1 : prevSuccess;
    const observedFailureCount = outcome.succeeded ? prevFailure : prevFailure + 1;
    const successfulPaths = Array.isArray(prev.observedSuccessfulPaths)
      ? Array.from(new Set([...(prev.observedSuccessfulPaths as string[]), ...(outcome.succeeded ? [outcome.executionPath] : [])]))
      : outcome.succeeded
        ? [outcome.executionPath]
        : [];
    const failedPaths = Array.isArray(prev.observedFailedPaths)
      ? Array.from(new Set([...(prev.observedFailedPaths as string[]), ...(!outcome.succeeded ? [outcome.executionPath] : [])]))
      : !outcome.succeeded
        ? [outcome.executionPath]
        : [];

    const revisionDrift =
      Boolean(outcome.hardwareRevision && entity.hardwareRevision && outcome.hardwareRevision !== entity.hardwareRevision) ||
      Boolean(outcome.firmwareVersion && entity.firmwareVersion && outcome.firmwareVersion !== entity.firmwareVersion);

    const updated: KnowledgeEntity = {
      ...entity,
      version: entity.version + 1,
      updatedAt: now,
      attributes: {
        ...entity.attributes,
        operationalLearning: {
          observedSuccessCount,
          observedFailureCount,
          observedSuccessfulPaths: successfulPaths.slice(0, 12),
          observedFailedPaths: failedPaths.slice(0, 12),
          lastOperation: outcome.operation,
          lastExecutionPath: outcome.executionPath,
          lastOutcome: outcome.succeeded ? 'succeeded' : 'failed',
          lastFailureCategory: outcome.failureCategory,
          lastObservedAt: now,
          needsRevalidation: revisionDrift || (!outcome.succeeded && observedFailureCount >= 2),
          grantsFutureAuthority: false,
        },
      },
      revisionHistory: [
        ...entity.revisionHistory,
        {
          version: entity.version + 1,
          timestamp: now,
          actorId: 'sosc.operational_feedback',
          changeSummary: `Operational outcome refinement (${outcome.operation}: ${outcome.succeeded ? 'succeeded' : 'failed'} via ${outcome.executionPath}). ${outcome.evidenceSummary}`.slice(0, 280),
          evidenceState: entity.evidenceState,
          changedFields: ['attributes.operationalLearning'],
        },
      ].slice(-40),
    };

    this.entities.set(updated.entityId, updated);
    await this.storage.set(ENTITIES_NS, updated.entityId, updated);
    return updated;
  }

  exportSnapshot(): {
    exportedAt: string;
    entityCount: number;
    relationCount: number;
    binarySpecCount: number;
    entities: KnowledgeEntity[];
    relations: KnowledgeRelation[];
    binarySpecs: BinaryProtocolSpec[];
  } {
    const entities = this.listEntities();
    const relations = this.listRelations();
    const binarySpecs = this.listBinarySpecs();
    return {
      exportedAt: new Date().toISOString(),
      entityCount: entities.length,
      relationCount: relations.length,
      binarySpecCount: binarySpecs.length,
      entities,
      relations,
      binarySpecs,
    };
  }
}
