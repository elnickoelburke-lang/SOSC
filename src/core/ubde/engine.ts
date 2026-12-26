import crypto from 'node:crypto';
import type { StorageAdapter } from '../storage/storage.js';
import { BUILT_IN_UBDE_CODECS } from './codecs.js';
import { parseModbusRtuFrames } from './extended-codecs.js';
import { FrameDisassembler, StreamingCodecPipeline } from './framing.js';
import { BinaryIntegrityVerifier, ChecksumValidator } from './integrity.js';
import { ExhaustiveMathematicalAnalyzer } from './math-analyzer.js';
import { UbdeBoundsError } from './primitives.js';
import { BinaryFormatRecognizer, BinarySchemaRegistry } from './recognizer-registry.js';
import { BinaryReverseEngineeringLab, ReverseEngineeringLabReport } from './reverse-engineering-lab.js';
import {
  buildPluginFromProvisionalCandidate,
  SemanticRepresentationCompressionEngine,
} from './semantic-engine.js';
import { SemanticRegistryCompressionService } from './srce-registry.js';
import type { ProvisionalCodecCandidate, SemanticCompressRequest } from './semantic-types.js';
import type { DifferentialSampleInput, ExhaustiveAnalysisBudget } from './math-types.js';
import {
  DEFAULT_UBDE_SECURITY_LIMITS,
  Endianness,
  UbdeBinarySchema,
  UbdeCodecPlugin,
  UbdeDecodeOptions,
  UbdeDecodeResult,
  UbdeEncodeOptions,
  UbdeEncodeResult,
  UbdeFormatId,
  UbdeFormatRecognitionResult,
  UbdeFramingConfig,
  UbdeIntermediateRepresentation,
  UbdeSecurityLimits,
  UbdeStreamMonitorSnapshot,
  UbdeTranslationRecord,
  UbdeTranslationRequest,
} from './types.js';

const UBDE_TRANSLATIONS_NS = 'ubde_translations';
const UBDE_TRANSLATIONS_KEY = 'recent_translations';
const MAX_TRANSLATION_HISTORY = 100;

export interface UbdeTransmissionOutcome {
  authorized: boolean;
  arbitrated: boolean;
  targetSystemId: string;
  operationId: string;
  leaseId?: string;
  verified: boolean;
  detail: string;
  denialReason?: string;
  denialStage?: 'authorization' | 'arbitration' | 'execution';
}

export interface UbdeCoordinationHooks {
  /**
   * Enforces SecurityEngine.authorize() + URAL arbitration + connector execution
   * whenever UBDE is asked to transmit translated binary output to a target system.
   */
  authorizeAndTransmit?: (params: {
    actorId: string;
    targetSystemId: string;
    operationId: string;
    sourceFormat: UbdeFormatId;
    targetFormat: UbdeFormatId;
    payloadHex: string;
    payloadBase64: string;
    byteLength: number;
    sha256: string;
  }) => Promise<UbdeTransmissionOutcome>;

  publishEvent?: (event: {
    severity: 'info' | 'warning' | 'critical';
    subjectId?: string;
    summary: string;
    payload: Record<string, unknown>;
  }) => void;
}

export interface UbdeHardwareProfileHint {
  deviceId?: string;
  architecture?: string;
  endianness?: Endianness;
  ramMb?: number;
  maxPayloadBytes?: number;
  supportedFormats?: UbdeFormatId[];
}

export interface UbdeHardwareEncodingRecommendation {
  recommendedFormat: UbdeFormatId;
  endianness: Endianness;
  maxFrameBytes: number;
  framingMode: UbdeFramingConfig['mode'];
  rationale: string;
}

/**
 * BinaryDecoder interprets incoming raw binary buffers using explicit or auto-recognized
 * UBDE codecs into a Normalized Intermediate Representation (IR), enforcing strict
 * bounds, integrity validation, and zero execution of embedded payload bytes.
 */
export class BinaryDecoder {
  constructor(
    private readonly getCodec: (format: UbdeFormatId) => UbdeCodecPlugin | undefined,
    private readonly listAllCodecs: () => UbdeCodecPlugin[],
    private readonly recognizer: BinaryFormatRecognizer,
    private readonly schemaRegistry: BinarySchemaRegistry,
    private readonly defaultLimits: UbdeSecurityLimits
  ) {}

  decode(buf: Buffer, options: UbdeDecodeOptions = {}): UbdeDecodeResult {
    const startMs = performance.now();
    const limits: UbdeSecurityLimits = { ...this.defaultLimits, ...options.limits };

    if (buf.byteLength > limits.maxInputBytes) {
      const integrity = BinaryIntegrityVerifier.verify(Buffer.alloc(0));
      return {
        ok: false,
        format: options.format ?? 'unknown',
        integrity: {
          ...integrity,
          byteLength: buf.byteLength,
          verified: false,
          issues: [`Input (${buf.byteLength} bytes) exceeds maxInputBytes (${limits.maxInputBytes}).`],
        },
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: {
          code: 'UBDE_INPUT_TOO_LARGE',
          message: `Input (${buf.byteLength} bytes) exceeds maxInputBytes (${limits.maxInputBytes}).`,
        },
      };
    }

    // Optional checksum verification before codec decode
    let workingBuf = buf;
    const integrity = BinaryIntegrityVerifier.verify(buf, {
      checksumAlgorithm: options.verifyChecksum?.algorithm,
      expectedChecksumHex: options.verifyChecksum?.expectedHex,
      trailingChecksum: options.verifyChecksum ? !options.verifyChecksum.expectedHex : false,
      endianness: options.endianness ?? 'BE',
    });

    if (options.verifyChecksum && !integrity.verified) {
      return {
        ok: false,
        format: options.format ?? 'unknown',
        integrity,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: {
          code: 'UBDE_CHECKSUM_FAILED',
          message: integrity.issues.join('; '),
        },
      };
    }

    if (options.verifyChecksum && !options.verifyChecksum.expectedHex) {
      const stripped = ChecksumValidator.verifyTrailingChecksum(
        buf,
        options.verifyChecksum.algorithm,
        options.endianness ?? 'BE'
      );
      workingBuf = stripped.payload;
    }

    let targetFormat = options.format;
    let recognition: UbdeFormatRecognitionResult | undefined;

    if (!targetFormat) {
      recognition = this.recognizer.recognize(workingBuf, this.listAllCodecs(), {
        sourceDeviceId: options.sourceDeviceId,
        limits,
      });
      targetFormat = recognition.detectedFormat;
    }

    if (targetFormat === 'unknown') {
      return {
        ok: false,
        format: 'unknown',
        recognition,
        integrity,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: {
          code: 'UBDE_UNKNOWN_FORMAT',
          message:
            'Format could not be safely identified. Returning structural profile only without speculative decoding.',
        },
      };
    }

    if (targetFormat === 'executable_header') {
      const rec =
        recognition ??
        this.recognizer.recognize(workingBuf, this.listAllCodecs(), {
          sourceDeviceId: options.sourceDeviceId,
          limits,
        });
      const header = rec.executableHeader;
      const ir: UbdeIntermediateRepresentation = {
        irVersion: '1.0.0',
        irId: `ir_${crypto.randomBytes(6).toString('hex')}`,
        root: {
          kind: 'map',
          entries: [
            { key: 'detectedFormat', value: { kind: 'string', value: header?.detectedFormat ?? 'unknown' } },
            { key: 'endianness', value: { kind: 'string', value: header?.endianness ?? 'unknown' } },
            { key: 'wordSizeBits', value: { kind: 'string', value: String(header?.wordSizeBits ?? 'unknown') } },
            {
              key: 'detectedArchitectures',
              value: {
                kind: 'array',
                items: (header?.detectedArchitectures ?? []).map((a) => ({ kind: 'string', value: a })),
              },
            },
          ],
        },
        plainValue: header ?? null,
        provenance: {
          sourceFormat: 'executable_header',
          sourceProtocol: header?.detectedFormat,
          sourceDeviceId: options.sourceDeviceId,
          sourceSha256: integrity.sha256,
          sourceByteLength: workingBuf.byteLength,
          decodedAt: new Date().toISOString(),
          lossless: false,
          warnings: ['Executable headers are read-only metadata; UBDE never executes embedded binary instructions.'],
        },
        integrity,
      };
      return {
        ok: true,
        format: 'executable_header',
        ir,
        recognition: rec,
        integrity,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
      };
    }

    const codec = this.getCodec(targetFormat);
    if (!codec || !codec.supportsDecode) {
      return {
        ok: false,
        format: targetFormat,
        recognition,
        integrity,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: {
          code: 'UBDE_UNSUPPORTED_FORMAT',
          message: `No registered decoder for format "${targetFormat}".`,
        },
      };
    }

    const resolvedSchema = options.schema ?? (options.schemaId ? this.schemaRegistry.getSchema(options.schemaId) : undefined);

    try {
      const decoded = codec.decode(workingBuf, { ...options, schema: resolvedSchema }, limits);
      const ir: UbdeIntermediateRepresentation = {
        irVersion: '1.0.0',
        irId: `ir_${crypto.randomBytes(6).toString('hex')}`,
        root: decoded.root,
        plainValue: decoded.plainValue,
        provenance: {
          sourceFormat: targetFormat,
          sourceProtocol: decoded.protocolHint ?? options.sourceProtocol,
          sourceDeviceId: options.sourceDeviceId,
          sourceSha256: integrity.sha256,
          sourceByteLength: workingBuf.byteLength,
          decodedAt: new Date().toISOString(),
          schemaId: resolvedSchema?.schemaId,
          endianness: options.endianness ?? resolvedSchema?.endianness,
          lossless: decoded.lossless,
          warnings: decoded.warnings,
        },
        integrity,
      };
      return {
        ok: true,
        format: targetFormat,
        ir,
        recognition,
        integrity,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
      };
    } catch (err) {
      const code = err instanceof UbdeBoundsError ? err.code : 'UBDE_DECODE_ERROR';
      return {
        ok: false,
        format: targetFormat,
        recognition,
        integrity,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: { code, message: (err as Error).message },
      };
    }
  }
}

/**
 * BinaryEncoder constructs valid, bounds-checked wire payloads from Normalized IR
 * or structured JavaScript objects for any registered target UBDE format.
 */
export class BinaryEncoder {
  constructor(
    private readonly getCodec: (format: UbdeFormatId) => UbdeCodecPlugin | undefined,
    private readonly schemaRegistry: BinarySchemaRegistry,
    private readonly defaultLimits: UbdeSecurityLimits
  ) {}

  encode(input: UbdeIntermediateRepresentation | unknown, options: UbdeEncodeOptions): UbdeEncodeResult {
    const startMs = performance.now();
    const limits: UbdeSecurityLimits = { ...this.defaultLimits, ...options.limits };
    const codec = this.getCodec(options.format);
    if (!codec || !codec.supportsEncode) {
      return {
        ok: false,
        format: options.format,
        byteLength: 0,
        warnings: [],
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: {
          code: 'UBDE_UNSUPPORTED_FORMAT',
          message: `No registered encoder for format "${options.format}".`,
        },
      };
    }

    const resolvedSchema = options.schema ?? (options.schemaId ? this.schemaRegistry.getSchema(options.schemaId) : undefined);

    try {
      const encoded = codec.encode(input, { ...options, schema: resolvedSchema }, limits);
      let finalBuf = encoded.buffer;
      if (options.appendChecksum) {
        finalBuf = ChecksumValidator.appendChecksum(finalBuf, options.appendChecksum, options.endianness ?? 'BE');
      }
      if (finalBuf.byteLength > limits.maxOutputBytes) {
        throw new UbdeBoundsError(
          'UBDE_OUTPUT_TOO_LARGE',
          `Encoded output (${finalBuf.byteLength} bytes) exceeds maxOutputBytes (${limits.maxOutputBytes}).`
        );
      }

      const integrity = BinaryIntegrityVerifier.verify(finalBuf, {
        checksumAlgorithm: options.appendChecksum,
        trailingChecksum: Boolean(options.appendChecksum),
        endianness: options.endianness ?? 'BE',
      });

      return {
        ok: true,
        format: options.format,
        buffer: finalBuf,
        hex: finalBuf.toString('hex'),
        base64: finalBuf.toString('base64'),
        byteLength: finalBuf.byteLength,
        integrity,
        warnings: encoded.warnings,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
      };
    } catch (err) {
      const code = err instanceof UbdeBoundsError ? err.code : 'UBDE_ENCODE_ERROR';
      return {
        ok: false,
        format: options.format,
        byteLength: 0,
        warnings: [],
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: { code, message: (err as Error).message },
      };
    }
  }
}

/**
 * ProtocolTranslator runs the full Universal Translation Pipeline:
 * Raw Source -> Decode -> Normalized IR -> Safety/Unknown Gate -> Target Encode
 * -> Integrity Validation -> Optional Authorized SoSC Connector Transmission.
 */
export class ProtocolTranslator {
  constructor(
    private readonly decoder: BinaryDecoder,
    private readonly encoder: BinaryEncoder,
    private readonly hooks: UbdeCoordinationHooks,
    private readonly recordTranslation: (record: UbdeTranslationRecord) => Promise<void>
  ) {}

  async translate(req: UbdeTranslationRequest): Promise<UbdeTranslationRecord> {
    const startMs = performance.now();
    const translationId = `ubde_tx_${crypto.randomBytes(6).toString('hex')}`;
    const createdAt = new Date().toISOString();
    const sourceSha256 = BinaryIntegrityVerifier.sha256Hex(req.rawBuffer);

    const decoded = this.decoder.decode(req.rawBuffer, {
      format: req.sourceFormat,
      schemaId: req.sourceSchemaId,
      sourceDeviceId: req.sourceDeviceId,
      endianness: req.endianness,
      verifyChecksum: req.verifyChecksum,
      limits: req.limits,
    });

    if (!decoded.ok || !decoded.ir) {
      const isUnknown = decoded.format === 'unknown' || decoded.error?.code === 'UBDE_UNKNOWN_FORMAT';
      const record: UbdeTranslationRecord = {
        translationId,
        createdAt,
        sourceFormat: decoded.format,
        targetFormat: req.targetFormat,
        sourceBytes: req.rawBuffer.byteLength,
        targetBytes: 0,
        sourceSha256,
        status: isUnknown ? 'rejected_unknown_source' : 'rejected_validation',
        lossless: false,
        warnings: decoded.integrity.issues,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: decoded.error ?? { code: 'UBDE_DECODE_FAILED', message: 'Source decode failed.' },
      };
      await this.recordTranslation(record);
      return record;
    }

    // Never allow translating executable headers into arbitrary executable/control payloads
    if (decoded.format === 'executable_header' && req.targetFormat !== 'json' && req.targetFormat !== 'cbor') {
      const record: UbdeTranslationRecord = {
        translationId,
        createdAt,
        sourceFormat: decoded.format,
        targetFormat: req.targetFormat,
        sourceBytes: req.rawBuffer.byteLength,
        targetBytes: 0,
        sourceSha256,
        status: 'rejected_validation',
        lossless: false,
        warnings: ['Executable binary headers may only be exported to metadata formats (json/cbor).'],
        ir: decoded.ir,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: {
          code: 'UBDE_EXECUTABLE_TRANSLATION_BLOCKED',
          message: 'Executable headers cannot be translated into wire command protocols.',
        },
      };
      await this.recordTranslation(record);
      return record;
    }

    const encoded = this.encoder.encode(decoded.ir, {
      format: req.targetFormat,
      schemaId: req.targetSchemaId,
      endianness: req.targetEndianness ?? req.endianness,
      appendChecksum: req.appendChecksum,
      limits: req.limits,
    });

    if (!encoded.ok || !encoded.buffer || !encoded.integrity) {
      const record: UbdeTranslationRecord = {
        translationId,
        createdAt,
        sourceFormat: decoded.format,
        targetFormat: req.targetFormat,
        sourceBytes: req.rawBuffer.byteLength,
        targetBytes: 0,
        sourceSha256,
        status: 'failed',
        lossless: false,
        warnings: [...decoded.ir.provenance.warnings, ...encoded.warnings],
        ir: decoded.ir,
        durationMs: Number((performance.now() - startMs).toFixed(3)),
        error: encoded.error ?? { code: 'UBDE_ENCODE_FAILED', message: 'Target encode failed.' },
      };
      await this.recordTranslation(record);
      return record;
    }

    const combinedWarnings = [...decoded.ir.provenance.warnings, ...encoded.warnings];
    const lossless = decoded.ir.provenance.lossless && encoded.warnings.length === 0;

    let status: UbdeTranslationRecord['status'] = 'translated';
    let transmissionResult: UbdeTranslationRecord['transmissionResult'];
    let error: UbdeTranslationRecord['error'];

    if (req.transmit) {
      if (!req.targetSystemId) {
        status = 'rejected_validation';
        error = { code: 'UBDE_MISSING_TARGET_SYSTEM', message: 'targetSystemId is required when transmit=true.' };
      } else if (!this.hooks.authorizeAndTransmit) {
        status = 'rejected_authorization';
        error = {
          code: 'UBDE_NO_AUTHORIZATION_HOOK',
          message: 'Transmission denied fail-closed: SoSC authorization & arbitration hooks are not configured.',
        };
      } else {
        const tx = await this.hooks.authorizeAndTransmit({
          actorId: req.actorId ?? 'operator',
          targetSystemId: req.targetSystemId,
          operationId: req.targetOperationId ?? 'device.send_binary',
          sourceFormat: decoded.format,
          targetFormat: req.targetFormat,
          payloadHex: encoded.hex!,
          payloadBase64: encoded.base64!,
          byteLength: encoded.byteLength,
          sha256: encoded.integrity.sha256,
        });

        if (!tx.authorized) {
          status = 'rejected_authorization';
          error = { code: 'UBDE_AUTHORIZATION_DENIED', message: tx.denialReason ?? 'SecurityEngine denied transmission.' };
        } else if (!tx.arbitrated) {
          status = 'rejected_arbitration';
          error = { code: 'UBDE_ARBITRATION_DENIED', message: tx.denialReason ?? 'URAL arbitration denied transmission.' };
        } else if (!tx.verified) {
          status = 'failed';
          error = { code: 'UBDE_TRANSMISSION_FAILED', message: tx.detail };
        } else {
          status = 'translated_and_transmitted';
        }

        transmissionResult = {
          targetSystemId: tx.targetSystemId,
          operationId: tx.operationId,
          leaseId: tx.leaseId,
          verified: tx.verified,
          detail: tx.detail,
        };
      }
    }

    const record: UbdeTranslationRecord = {
      translationId,
      createdAt,
      sourceFormat: decoded.format,
      targetFormat: req.targetFormat,
      sourceBytes: req.rawBuffer.byteLength,
      targetBytes: encoded.byteLength,
      sourceSha256,
      targetSha256: encoded.integrity.sha256,
      status,
      lossless,
      warnings: combinedWarnings,
      ir: decoded.ir,
      outputHex: encoded.hex,
      outputBase64: encoded.base64,
      outputIntegrity: encoded.integrity,
      transmissionResult,
      durationMs: Number((performance.now() - startMs).toFixed(3)),
      error,
    };

    await this.recordTranslation(record);

    this.hooks.publishEvent?.({
      severity: status.startsWith('rejected') || status === 'failed' ? 'warning' : 'info',
      subjectId: req.targetSystemId ?? req.sourceDeviceId,
      summary: `UBDE ${decoded.format} -> ${req.targetFormat} (${status}, ${req.rawBuffer.byteLength}B -> ${encoded.byteLength}B)`,
      payload: {
        translationId,
        sourceFormat: decoded.format,
        targetFormat: req.targetFormat,
        status,
        lossless,
        sourceBytes: req.rawBuffer.byteLength,
        targetBytes: encoded.byteLength,
      },
    });

    return record;
  }
}

/**
 * Universal Binary Decoding & Encoding Engine (UBDE)
 * First-class core subsystem of SoSC enabling safe binary inspection, decoding, encoding,
 * cross-protocol translation via Normalized IR, bounded streaming, hardware-aware framing,
 * plugin codec extensibility, and authorized cross-device transmission.
 */
export class UniversalBinaryEngine {
  readonly recognizer = new BinaryFormatRecognizer();
  readonly schemaRegistry: BinarySchemaRegistry;
  readonly decoder: BinaryDecoder;
  readonly encoder: BinaryEncoder;
  readonly translator: ProtocolTranslator;
  readonly semantic: SemanticRepresentationCompressionEngine;
  readonly math: ExhaustiveMathematicalAnalyzer;
  readonly lab: BinaryReverseEngineeringLab;
  readonly srce: SemanticRegistryCompressionService;
  readonly securityLimits: UbdeSecurityLimits;

  private readonly codecs = new Map<UbdeFormatId, UbdeCodecPlugin>();
  private readonly streams = new Map<string, StreamingCodecPipeline>();
  private translationHistory: UbdeTranslationRecord[] = [];
  private readonly storage?: StorageAdapter;
  private readonly hooks: UbdeCoordinationHooks;

  constructor(options: {
    storage?: StorageAdapter;
    limits?: Partial<UbdeSecurityLimits>;
    hooks?: UbdeCoordinationHooks;
  } = {}) {
    this.storage = options.storage;
    this.hooks = options.hooks ?? {};
    this.securityLimits = { ...DEFAULT_UBDE_SECURITY_LIMITS, ...options.limits };
    this.schemaRegistry = new BinarySchemaRegistry(this.storage);

    for (const codec of BUILT_IN_UBDE_CODECS) {
      this.codecs.set(codec.formatId, codec);
    }

    this.decoder = new BinaryDecoder(
      (format) => this.codecs.get(format),
      () => Array.from(this.codecs.values()),
      this.recognizer,
      this.schemaRegistry,
      this.securityLimits
    );

    this.encoder = new BinaryEncoder(
      (format) => this.codecs.get(format),
      this.schemaRegistry,
      this.securityLimits
    );

    this.translator = new ProtocolTranslator(
      this.decoder,
      this.encoder,
      this.hooks,
      (record) => this.appendTranslationRecord(record)
    );

    this.semantic = new SemanticRepresentationCompressionEngine(
      this.schemaRegistry,
      this.storage,
      this.securityLimits
    );

    this.math = new ExhaustiveMathematicalAnalyzer(
      (buf) => this.decode(buf),
      this.storage
    );

    this.lab = new BinaryReverseEngineeringLab(
      (buf, opts) => this.decode(buf, opts),
      (input, opts) => this.encode(input, opts),
      this.math,
      this.storage
    );

    this.srce = new SemanticRegistryCompressionService(this.storage, this.securityLimits);
  }

  async hydrate(): Promise<void> {
    await this.schemaRegistry.hydrate();
    await this.semantic.hydrate();
    await this.math.hydrate();
    await this.lab.hydrate();
    await this.srce.hydrate();
    // Re-register any previously verified provisional codecs into active codec map
    for (const cand of this.semantic.listProvisionalCandidates()) {
      if (cand.status === 'verified' && !this.codecs.has(cand.formatId)) {
        this.registerCodec(buildPluginFromProvisionalCandidate(cand));
      }
    }
    if (!this.storage) return;
    const saved = await this.storage.get<UbdeTranslationRecord[]>(UBDE_TRANSLATIONS_NS, UBDE_TRANSLATIONS_KEY);
    if (Array.isArray(saved)) {
      this.translationHistory = saved.slice(0, MAX_TRANSLATION_HISTORY);
    }
  }

  private async appendTranslationRecord(record: UbdeTranslationRecord): Promise<void> {
    this.translationHistory.unshift(record);
    if (this.translationHistory.length > MAX_TRANSLATION_HISTORY) {
      this.translationHistory.length = MAX_TRANSLATION_HISTORY;
    }
    if (this.storage) {
      // Persist compact record (strip large full IR trees if >16KB to keep storage fast)
      const compact = this.translationHistory.map((item) => ({
        ...item,
        ir: item.sourceBytes <= 4096 ? item.ir : undefined,
      }));
      await this.storage.set(UBDE_TRANSLATIONS_NS, UBDE_TRANSLATIONS_KEY, compact);
    }
  }

  /**
   * Plugin architecture: register custom binary codecs at runtime without editing core UBDE.
   */
  registerCodec(plugin: UbdeCodecPlugin): void {
    if (!plugin.formatId || !/^[a-z0-9._-]{2,64}$/i.test(plugin.formatId)) {
      throw new UbdeBoundsError('UBDE_INVALID_CODEC_ID', `Invalid codec formatId: "${plugin.formatId}".`);
    }
    this.codecs.set(plugin.formatId, { ...plugin, builtIn: false });
  }

  getCodec(formatId: UbdeFormatId): UbdeCodecPlugin | undefined {
    return this.codecs.get(formatId);
  }

  listCodecs(): Array<{
    formatId: UbdeFormatId;
    name: string;
    spec: string;
    supportsEncode: boolean;
    supportsDecode: boolean;
    supportsStreaming: boolean;
    builtIn: boolean;
  }> {
    return Array.from(this.codecs.values()).map((c) => ({
      formatId: c.formatId,
      name: c.name,
      spec: c.spec,
      supportsEncode: c.supportsEncode,
      supportsDecode: c.supportsDecode,
      supportsStreaming: Boolean(c.supportsStreaming),
      builtIn: Boolean(c.builtIn),
    }));
  }

  async registerSchema(
    schema: Omit<UbdeBinarySchema, 'registeredAt'> & { registeredAt?: string }
  ): Promise<UbdeBinarySchema> {
    return this.schemaRegistry.registerSchema(schema);
  }

  listSchemas(format?: UbdeFormatId): UbdeBinarySchema[] {
    return this.schemaRegistry.listSchemas(format);
  }

  inspect(
    buf: Buffer,
    options: { sourceDeviceId?: string; verifyChecksum?: UbdeDecodeOptions['verifyChecksum']; endianness?: Endianness } = {}
  ): {
    recognition: UbdeFormatRecognitionResult;
    integrity: ReturnType<typeof BinaryIntegrityVerifier.verify>;
    hexPreview: string;
  } {
    const recognition = this.recognizer.recognize(buf, Array.from(this.codecs.values()), {
      sourceDeviceId: options.sourceDeviceId,
      limits: this.securityLimits,
    });
    const integrity = BinaryIntegrityVerifier.verify(buf, {
      includeSha512: true,
      checksumAlgorithm: options.verifyChecksum?.algorithm,
      expectedChecksumHex: options.verifyChecksum?.expectedHex,
      trailingChecksum: options.verifyChecksum ? !options.verifyChecksum.expectedHex : false,
      endianness: options.endianness ?? 'BE',
    });
    const hexPreview = buf.subarray(0, Math.min(256, buf.byteLength)).toString('hex');
    return { recognition, integrity, hexPreview };
  }

  decode(buf: Buffer, options: UbdeDecodeOptions = {}): UbdeDecodeResult {
    return this.decoder.decode(buf, options);
  }

  encode(input: UbdeIntermediateRepresentation | unknown, options: UbdeEncodeOptions): UbdeEncodeResult {
    return this.encoder.encode(input, options);
  }

  async translate(req: UbdeTranslationRequest): Promise<UbdeTranslationRecord> {
    return this.translator.translate(req);
  }

  /**
   * Hardware-aware binary adaptation: selects wire format, byte order, and framing
   * based on destination device memory, CPU endianness, and transport MTU limits.
   */
  recommendEncodingForTarget(profile: UbdeHardwareProfileHint): UbdeHardwareEncodingRecommendation {
    const endianness: Endianness =
      profile.endianness ?? (profile.architecture === 'mips' ? 'BE' : 'LE');
    const maxFrameBytes = Math.min(
      this.securityLimits.maxOutputBytes,
      Math.max(64, profile.maxPayloadBytes ?? (profile.ramMb && profile.ramMb < 64 ? 1024 : 65536))
    );
    const supported = profile.supportedFormats ?? [];

    if (profile.ramMb !== undefined && profile.ramMb < 64) {
      const format = supported.includes('tlv')
        ? 'tlv'
        : supported.includes('cbor')
          ? 'cbor'
          : 'cbor';
      return {
        recommendedFormat: format,
        endianness,
        maxFrameBytes,
        framingMode: maxFrameBytes <= 1024 ? 'cobs' : 'length_prefix_u16be',
        rationale: `Constrained device (${profile.ramMb} MB RAM) adapted to compact ${format.toUpperCase()} with bounded ${maxFrameBytes}B framing.`,
      };
    }

    const preferred: UbdeFormatId =
      supported.find((f) => ['cbor', 'protobuf', 'msgpack', 'json'].includes(f)) ?? 'cbor';

    return {
      recommendedFormat: preferred,
      endianness,
      maxFrameBytes,
      framingMode: 'length_prefix_u32be',
      rationale: `Selected ${preferred.toUpperCase()} (${endianness}) with 32-bit length-prefixed framing for ${profile.architecture ?? 'general'} target.`,
    };
  }

  framePayload(payload: Buffer, config: UbdeFramingConfig): Buffer {
    return new FrameDisassembler(config, this.securityLimits).frame(payload);
  }

  createStreamSession(params: {
    streamId?: string;
    framing: UbdeFramingConfig;
    decodeOptions?: UbdeDecodeOptions;
  }): UbdeStreamMonitorSnapshot {
    const streamId = params.streamId ?? `stream_${crypto.randomBytes(5).toString('hex')}`;
    if (this.streams.size >= 64 && !this.streams.has(streamId)) {
      throw new UbdeBoundsError('UBDE_STREAM_LIMIT', 'Maximum concurrent UBDE stream sessions (64) reached.');
    }
    const pipeline = new StreamingCodecPipeline({
      streamId,
      framing: params.framing,
      decodeOptions: params.decodeOptions,
      limits: this.securityLimits,
      decodeFn: (frame, opts) => this.decode(frame, opts),
    });
    this.streams.set(streamId, pipeline);
    return pipeline.getSnapshot();
  }

  ingestStreamChunk(
    streamId: string,
    chunk: Buffer
  ): { frames: Buffer[]; decoded: UbdeDecodeResult[]; snapshot: UbdeStreamMonitorSnapshot } {
    const pipeline = this.streams.get(streamId);
    if (!pipeline) {
      throw new UbdeBoundsError('UBDE_STREAM_NOT_FOUND', `UBDE stream session "${streamId}" not found.`);
    }
    return pipeline.ingest(chunk);
  }

  closeStreamSession(streamId: string): boolean {
    return this.streams.delete(streamId);
  }

  listStreamSessions(): UbdeStreamMonitorSnapshot[] {
    return Array.from(this.streams.values()).map((s) => s.getSnapshot());
  }

  listTranslations(limit = 50): UbdeTranslationRecord[] {
    return this.translationHistory.slice(0, Math.max(1, Math.min(limit, MAX_TRANSLATION_HISTORY)));
  }

  async compressSemantic(req: SemanticCompressRequest) {
    const res = await this.semantic.compress(req);
    if (res.ok) {
      this.hooks.publishEvent?.({
        severity: 'info',
        summary: `UBDE semantic ${res.strategyUsed} (${res.metrics.originalBytes}B -> ${res.metrics.compressedBytes}B, ${res.metrics.spaceSavingsPct}% saved)`,
        payload: {
          packetId: res.packetId,
          strategy: res.strategyUsed,
          fidelity: res.effectiveFidelity,
          compressionRatio: res.metrics.compressionRatio,
        },
      });
    }
    return res;
  }

  decompressSemantic(buf: Buffer) {
    return this.semantic.decompress(buf);
  }

  async analyzeMathematically(
    buf: Buffer,
    options?: { budget?: Partial<ExhaustiveAnalysisBudget>; sourceLabel?: string; recordUnsolvedResearch?: boolean }
  ) {
    const report = await this.math.analyzeExhaustively(buf, options);
    if (report.generatedProvisionalCandidate) {
      await this.semantic.registerProvisionalCandidate(report.generatedProvisionalCandidate);
    }
    return report;
  }

  async analyzeDifferential(samples: DifferentialSampleInput[]) {
    const report = this.math.analyzeDifferentialSamples(samples);
    if (report.provisionalCandidate) {
      await this.semantic.registerProvisionalCandidate(report.provisionalCandidate);
    }
    return report;
  }

  async verifyProvisionalCodec(
    candidateId: string,
    additionalTestVectors: Array<{ rawHex: string; expectedDecoded: Record<string, unknown> }> = []
  ): Promise<ProvisionalCodecCandidate> {
    const updated = await this.semantic.verifyAndPromoteProvisionalCandidate(
      candidateId,
      (plugin) => this.registerCodec(plugin),
      additionalTestVectors
    );
    this.hooks.publishEvent?.({
      severity: updated.status === 'verified' ? 'info' : 'warning',
      summary: `UBDE provisional codec "${updated.formatId}" ${updated.status} (${updated.conformanceReport?.vectorsPassed ?? 0}/${updated.conformanceReport?.vectorsTotal ?? 0} vectors).`,
      payload: { candidateId, formatId: updated.formatId, status: updated.status },
    });
    return updated;
  }

  async investigateInLab(
    samples: DifferentialSampleInput[],
    options?: { sourceLabel?: string; maxTimeMs?: number }
  ): Promise<ReverseEngineeringLabReport> {
    const report = await this.lab.investigate(samples, options);
    if (report.differentialAnalysis?.provisionalCandidate) {
      await this.semantic.registerProvisionalCandidate(report.differentialAnalysis.provisionalCandidate);
    }
    if (report.mathematicalAnalysis.generatedProvisionalCandidate) {
      await this.semantic.registerProvisionalCandidate(report.mathematicalAnalysis.generatedProvisionalCandidate);
    }
    // Index binary discovery into the shared 5-layer SRCE registry (preserving raw sample losslessly at Layer 4!)
    await this.srce.registerKnowledge({
      entryId: `srce:discovery:${report.reportId}`,
      title: options?.sourceLabel || `Lab Discovery ${report.reportId}`,
      domain: 'binary_discovery',
      sourceRef: report.reportId,
      tags: [report.epistemologicalCategory, report.statisticalEntropy.classification],
      rawBytes: samples[0]!.rawBuffer,
      specification: {
        epistemologicalCategory: report.epistemologicalCategory,
        sampleCount: report.sampleCount,
        endianness: report.structuralIntelligence.endianness.recommendedEndianness,
        bestHypothesis: report.bestSupportedHypothesis?.label,
        inferredFieldCount: report.differentialAnalysis?.inferredFields.length ?? 0,
      },
      hints: {
        endianness:
          report.structuralIntelligence.endianness.recommendedEndianness === 'ambiguous'
            ? undefined
            : report.structuralIntelligence.endianness.recommendedEndianness,
        checksumAlgorithms: (report.differentialAnalysis?.inferredFields ?? [])
          .map((f) => f.verifiedChecksumAlgorithm)
          .filter((v): v is NonNullable<typeof v> => Boolean(v)),
      },
    });
    this.hooks.publishEvent?.({
      severity: 'info',
      summary: `UBDE Reverse-Engineering Lab ${report.reportId}: ${report.epistemologicalCategory} (${report.competingHypotheses.length} hypotheses).`,
      payload: {
        reportId: report.reportId,
        epistemologicalCategory: report.epistemologicalCategory,
        sampleCount: report.sampleCount,
      },
    });
    return report;
  }

  parseModbusRtu(buf: Buffer) {
    return parseModbusRtuFrames(buf);
  }

  getOverview() {
    const semSummary = this.semantic.getSummary();
    const mathSummary = this.math.getSummary();
    const srceSummary = this.srce.getOverview();
    const labReports = this.lab.listReports();
    return {
      engine: 'UBDE',
      version: '1.2.0',
      codecs: this.listCodecs(),
      schemas: this.listSchemas(),
      activeStreams: this.listStreamSessions(),
      recentTranslations: this.listTranslations(25),
      securityLimits: this.securityLimits,
      semantic: semSummary,
      math: mathSummary,
      srce: srceSummary,
      recentLabReports: labReports.slice(0, 10).map((r) => ({
        reportId: r.reportId,
        createdAt: r.createdAt,
        sourceLabel: r.sourceLabel,
        sampleCount: r.sampleCount,
        epistemologicalCategory: r.epistemologicalCategory,
        bestHypothesis: r.bestSupportedHypothesis?.label,
        totalDurationMs: r.reproducibility.totalDurationMs,
      })),
      stats: {
        codecCount: this.codecs.size,
        schemaCount: this.schemaRegistry.listSchemas().length,
        activeStreamCount: this.streams.size,
        totalTranslationsRecorded: this.translationHistory.length,
        successfulTranslations: this.translationHistory.filter(
          (t) => t.status === 'translated' || t.status === 'translated_and_transmitted'
        ).length,
        rejectedTranslations: this.translationHistory.filter((t) => t.status.startsWith('rejected')).length,
        semanticContexts: semSummary.activeContexts,
        provisionalCodecs: semSummary.provisionalCandidates.length,
        learnedMathPatterns: mathSummary.learnedPatternCount,
        openResearchRecords: mathSummary.openResearchCount,
        labReportsCount: labReports.length,
        srceEntryCount: srceSummary.entryCount,
        srceSharedConcepts: srceSummary.sharedConceptCount,
      },
    };
  }
}
