import {
  Activity,
  ArrowRightLeft,
  Binary,
  CheckCircle2,
  Database,
  FlaskConical,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useState } from 'react';
import { soscApi } from '../api';

type UbdeSubTab = 'workspace' | 'translate' | 'semantic' | 'math' | 'lab_srce' | 'streams' | 'registry' | 'history';

interface UbdeViewProps {
  data: any;
  systems: any[];
  onRefresh: () => Promise<void>;
}

const SAMPLE_PRESETS: Array<{ label: string; formatHint: string; hex: string; note: string }> = [
  {
    label: 'CBOR Telemetry',
    formatHint: 'cbor',
    hex: 'a3666465766963656973656e736f722d30316474656d70fb4037800000000000626f6bf5',
    note: 'RFC 8949 CBOR map {"device":"sensor-01","temp":23.5,"ok":true}',
  },
  {
    label: 'Modbus RTU (CRC-16)',
    formatHint: 'industrial_modbus',
    hex: '010300000002c40b',
    note: 'Modbus RTU Read Holding Registers unit=1 fc=3 with valid CRC-16/MODBUS (0x0bc4)',
  },
  {
    label: 'ASN.1 DER Sequence',
    formatHint: 'asn1_der',
    hex: '301206092a864886f70d010101020201000101ff',
    note: 'ITU-T X.690 DER SEQUENCE [OID 1.2.840.113549.1.1.1, INT 256, BOOL true]',
  },
  {
    label: 'ELF64 Header (Read-Only)',
    formatHint: 'executable_header',
    hex: '7f454c4602010100000000000000000002003e0001000000',
    note: 'ELF64 x86_64 LE header (safely inspected without execution)',
  },
  {
    label: 'Unknown Binary',
    formatHint: '',
    hex: 'deadbeef99f1c37700112233aa55ff10',
    note: 'Unrecognized raw binary — triggers fail-closed UPF structural profiling',
  },
];

export function UbdeView({ data, systems, onRefresh }: UbdeViewProps) {
  const [subTab, setSubTab] = useState<UbdeSubTab>('workspace');
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Inspect / Decode state
  const [inputHex, setInputHex] = useState(SAMPLE_PRESETS[0]!.hex);
  const [decodeFormat, setDecodeFormat] = useState('');
  const [decodeSchemaId, setDecodeSchemaId] = useState('');
  const [decodeEndianness, setDecodeEndianness] = useState<'BE' | 'LE'>('BE');
  const [inspectResult, setInspectResult] = useState<any>(null);
  const [decodeResult, setDecodeResult] = useState<any>(null);

  // Encode state
  const [encodeJson, setEncodeJson] = useState(
    JSON.stringify(
      { deviceId: 'node-alpha-01', timestampMs: 1735100000, temperatureC: 24.75, batteryPct: 88, healthy: true },
      null,
      2
    )
  );
  const [encodeFormat, setEncodeFormat] = useState('cbor');
  const [encodeSchemaId, setEncodeSchemaId] = useState('');
  const [encodeChecksum, setEncodeChecksum] = useState('');
  const [encodeResult, setEncodeResult] = useState<any>(null);

  // Translate state
  const [txHex, setTxHex] = useState(SAMPLE_PRESETS[0]!.hex);
  const [txSourceFormat, setTxSourceFormat] = useState('');
  const [txTargetFormat, setTxTargetFormat] = useState('msgpack');
  const [txAppendChecksum, setTxAppendChecksum] = useState('');
  const [txTransmit, setTxTransmit] = useState(false);
  const [txTargetSystemId, setTxTargetSystemId] = useState('');
  const [txResult, setTxResult] = useState<any>(null);

  // Stream Monitor state
  const [streamFraming, setStreamFraming] = useState('length_prefix_u16be');
  const [streamFormat, setStreamFormat] = useState('cbor');
  const [activeStreamId, setActiveStreamId] = useState('');
  const [streamChunkHex, setStreamChunkHex] = useState('');
  const [streamIngestLog, setStreamIngestLog] = useState<any[]>([]);

  // New Schema form
  const [newSchemaId, setNewSchemaId] = useState('custom.telemetry.v1');
  const [newSchemaName, setNewSchemaName] = useState('Custom Telemetry Protobuf');
  const [newSchemaFormat, setNewSchemaFormat] = useState('protobuf');
  const [newSchemaFieldsJson, setNewSchemaFieldsJson] = useState(
    JSON.stringify(
      [
        { name: 'unit', fieldId: 1, type: 'string', required: true },
        { name: 'reading', fieldId: 2, type: 'float64' },
      ],
      null,
      2
    )
  );

  // Semantic Compression Lab state
  const [semJson, setSemJson] = useState(
    JSON.stringify(
      [
        { facility: 'Lab-North', sensorType: 'temperature', unit: 'degC', device: 'A', reading: 24.0 },
        { facility: 'Lab-North', sensorType: 'temperature', unit: 'degC', device: 'B', reading: 24.1 },
        { facility: 'Lab-North', sensorType: 'temperature', unit: 'degC', device: 'C', reading: 23.9 },
      ],
      null,
      2
    )
  );
  const [semFidelity, setSemFidelity] = useState<'lossless' | 'semantically_lossless' | 'controlled_lossy'>('semantically_lossless');
  const [semHops, setSemHops] = useState(3);
  const [semResult, setSemResult] = useState<any>(null);
  const [semDecompResult, setSemDecompResult] = useState<any>(null);

  // Exhaustive Math & Research Lab state
  const [mathHex, setMathHex] = useState('39686e6f6b647d676f682f396a69666e647d2f3b3b3b2f3f');
  const [mathResult, setMathResult] = useState<any>(null);

  // Automated Reverse-Engineering Lab & 5-Layer SRCE state
  const [labSamplesJson, setLabSamplesJson] = useState(
    JSON.stringify(
      [{ sampleId: 'ieee754_quarter', hex: '0000803e' }],
      null,
      2
    )
  );
  const [labLabel, setLabLabel] = useState('IEEE 754 Ambiguity Probe (00 00 80 3E)');
  const [labResult, setLabResult] = useState<any>(null);
  const [srceBench, setSrceBench] = useState<any>(null);
  const [srceRetrieved, setSrceRetrieved] = useState<any>(null);

  const codecs: any[] = data?.codecs ?? [];
  const schemas: any[] = data?.schemas ?? [];
  const activeStreams: any[] = data?.activeStreams ?? [];
  const recentTranslations: any[] = data?.recentTranslations ?? [];
  const provisionalCodecs: any[] = data?.semantic?.provisionalCandidates ?? [];
  const researchRecords: any[] = data?.math?.researchRecords ?? [];
  const srceOverview = data?.srce ?? null;
  const limits = data?.securityLimits ?? {};
  const stats = data?.stats ?? {};

  async function runInspect() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await soscApi.ubdeInspect({ hex: inputHex, endianness: decodeEndianness });
      setInspectResult(res);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runDecode() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await soscApi.ubdeDecode({
        hex: inputHex,
        format: decodeFormat || undefined,
        schemaId: decodeSchemaId || undefined,
        endianness: decodeEndianness,
      });
      setDecodeResult(res);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runEncode() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const parsed = JSON.parse(encodeJson);
      const res = await soscApi.ubdeEncode({
        data: parsed,
        format: encodeFormat,
        schemaId: encodeSchemaId || undefined,
        appendChecksum: encodeChecksum || undefined,
      });
      setEncodeResult(res);
      if (res?.hex) {
        setInputHex(res.hex);
      }
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runTranslate() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await soscApi.ubdeTranslate({
        hex: txHex,
        sourceFormat: txSourceFormat || undefined,
        targetFormat: txTargetFormat,
        appendChecksum: txAppendChecksum || undefined,
        transmit: txTransmit,
        targetSystemId: txTransmit ? txTargetSystemId || undefined : undefined,
      });
      setTxResult(res);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateStream() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await soscApi.ubdeCreateStream({
        framingMode: streamFraming,
        format: streamFormat || undefined,
      });
      if (res?.stream?.streamId) {
        setActiveStreamId(res.stream.streamId);
      }
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleIngestChunk() {
    if (!activeStreamId || !streamChunkHex.trim()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await soscApi.ubdeIngestStream(activeStreamId, { hex: streamChunkHex });
      setStreamIngestLog((prev) => [{ timestamp: new Date().toISOString(), ...res }, ...prev].slice(0, 15));
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRegisterSchema() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const fields = JSON.parse(newSchemaFieldsJson);
      await soscApi.ubdeRegisterSchema({
        schemaId: newSchemaId,
        name: newSchemaName,
        version: '1.0.0',
        format: newSchemaFormat,
        endianness: 'BE',
        description: 'Operator-registered UBDE schema',
        fields,
      });
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runSemanticCompress() {
    setBusy(true);
    setErrorMsg(null);
    setSemDecompResult(null);
    try {
      const parsed = JSON.parse(semJson);
      const res = await soscApi.ubdeSemanticCompress({
        input: parsed,
        fidelityMode: semFidelity,
        lossyPolicyAuthorized: semFidelity === 'controlled_lossy',
        errorTolerance: semFidelity === 'controlled_lossy' ? { quantizeDecimals: 1, maxNumericAbsError: 0.1 } : undefined,
        adaptiveContext: { hopCount: semHops, bandwidthKbps: 256, transportReliability: 'reliable_tcp' },
      });
      setSemResult(res);
      if (res?.compressedHex) {
        const dec = await soscApi.ubdeSemanticDecompress({ hex: res.compressedHex });
        setSemDecompResult(dec);
      }
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runMathAnalyze() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await soscApi.ubdeMathAnalyze({ hex: mathHex, sourceLabel: 'operator_console_sample' });
      setMathResult(res);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyProvisional(candidateId: string) {
    setBusy(true);
    setErrorMsg(null);
    try {
      await soscApi.ubdeVerifyProvisional(candidateId);
      await onRefresh();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      {/* Header Metrics Row */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="rounded-xl bg-white border border-[#DCE4F2] p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Registered Codecs</div>
          <div className="mt-1 text-2xl font-bold text-slate-900 tabular-nums">{stats.codecCount ?? codecs.length}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">CBOR, Protobuf, ASN.1, TLV, Modbus, IPv4</div>
        </div>
        <div className="rounded-xl bg-white border border-[#DCE4F2] p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Binary Schemas</div>
          <div className="mt-1 text-2xl font-bold text-slate-900 tabular-nums">{stats.schemaCount ?? schemas.length}</div>
          <div className="text-[11px] text-slate-500 mt-0.5">Persisted across restarts</div>
        </div>
        <div className="rounded-xl bg-white border border-[#DCE4F2] p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Active Streams</div>
          <div className="mt-1 text-2xl font-bold text-cobalt-700 tabular-nums">
            {stats.activeStreamCount ?? activeStreams.length}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Bounded frame assemblers</div>
        </div>
        <div className="rounded-xl bg-white border border-[#DCE4F2] p-3.5">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Translations</div>
          <div className="mt-1 text-2xl font-bold text-emerald-700 tabular-nums">
            {stats.successfulTranslations ?? 0}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            {stats.rejectedTranslations ?? 0} fail-closed rejected
          </div>
        </div>
        <div className="rounded-xl bg-white border border-[#DCE4F2] p-3.5 col-span-2 lg:col-span-1">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">Safety Boundary</div>
          <div className="mt-1 flex items-center gap-1.5 text-sm font-bold text-emerald-700">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>Fail-Closed IR</span>
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Depth ≤ {limits.maxNestingDepth ?? 32} · Max {Math.round((limits.maxInputBytes ?? 4194304) / 1048576)} MiB
          </div>
        </div>
      </div>

      {/* Inner Workspace Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-[#DCE4F2] rounded-xl p-2">
        <div className="flex flex-wrap gap-1">
          {(
            [
              { id: 'workspace', label: 'Inspect, Decode & Encode', icon: Binary },
              { id: 'translate', label: 'Protocol Translation', icon: ArrowRightLeft },
              { id: 'semantic', label: 'Semantic Compression', icon: Sparkles },
              { id: 'math', label: 'Math Analysis & Research', icon: FlaskConical },
              { id: 'lab_srce', label: 'Reverse-Eng Lab & SRCE', icon: Search },
              { id: 'streams', label: 'Stream Monitor', icon: Radio },
              { id: 'registry', label: 'Formats & Schemas', icon: Database },
              { id: 'history', label: 'Translation History', icon: Activity },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = subTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSubTab(item.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-colors ${
                  active
                    ? 'sosc-cobalt-header text-white shadow-xs'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
        <button
          type="button"
          onClick={() => void onRefresh()}
          className="px-2.5 py-1.5 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 flex items-center gap-1.5"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${busy ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {errorMsg ? (
        <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-900 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0 text-red-600" />
          <span>{errorMsg}</span>
        </div>
      ) : null}

      {/* TAB 1: INSPECT, DECODE & ENCODE WORKSPACE */}
      {subTab === 'workspace' ? (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {/* Binary Inspector & Decoder */}
          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-slate-900">Binary Inspector & Decoder</h3>
                <p className="text-xs text-slate-500">
                  Auto-recognize format, verify checksums/hashes, and decode into Normalized IR without executing payloads.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {SAMPLE_PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  title={preset.note}
                  onClick={() => {
                    setInputHex(preset.hex);
                    setDecodeFormat(preset.formatHint);
                  }}
                  className="px-2.5 py-1 rounded-md border border-[#DCE4F2] bg-[#F6F9FF] hover:bg-cobalt-50 text-[11px] font-semibold text-cobalt-700"
                >
                  {preset.label}
                </button>
              ))}
            </div>

            <div>
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Raw Binary Payload (Hex)</label>
              <textarea
                value={inputHex}
                onChange={(e) => setInputHex(e.target.value)}
                rows={3}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-cobalt-500 focus:outline-none"
                placeholder="Paste hexadecimal bytes..."
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Format</label>
                <select
                  value={decodeFormat}
                  onChange={(e) => setDecodeFormat(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                >
                  <option value="">Auto-Detect</option>
                  {codecs.map((c) => (
                    <option key={c.formatId} value={c.formatId}>
                      {c.name}
                    </option>
                  ))}
                  <option value="executable_header">Executable Header (UECTE)</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Schema (Optional)</label>
                <select
                  value={decodeSchemaId}
                  onChange={(e) => setDecodeSchemaId(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                >
                  <option value="">None / Schemaless</option>
                  {schemas.map((s) => (
                    <option key={s.schemaId} value={s.schemaId}>
                      {s.schemaId}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Endianness</label>
                <select
                  value={decodeEndianness}
                  onChange={(e) => setDecodeEndianness(e.target.value as 'BE' | 'LE')}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                >
                  <option value="BE">Big-Endian (BE)</option>
                  <option value="LE">Little-Endian (LE)</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => void runInspect()}
                className="px-3.5 py-2 rounded-lg border border-[#C5D8F8] bg-[#EDF3FC] hover:bg-cobalt-100 text-cobalt-800 text-xs font-semibold flex items-center gap-1.5"
              >
                <Search className="h-3.5 w-3.5" />
                <span>Inspect & Validate</span>
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void runDecode()}
                className="px-3.5 py-2 rounded-lg sosc-cobalt-btn text-white text-xs font-semibold flex items-center gap-1.5"
              >
                <Play className="h-3.5 w-3.5" />
                <span>Decode to Normalized IR</span>
              </button>
            </div>

            {inspectResult ? (
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-bold text-slate-900">
                    Detected: <span className="font-mono text-cobalt-700">{inspectResult.recognition?.detectedFormat}</span>
                  </span>
                  <span className="font-mono text-slate-600">
                    Confidence: {Math.round((inspectResult.recognition?.confidence ?? 0) * 100)}% ·{' '}
                    {inspectResult.integrity?.byteLength ?? 0} B
                  </span>
                </div>
                <div className="font-mono text-[11px] text-slate-600 break-all">
                  SHA-256: {inspectResult.integrity?.sha256}
                </div>
                <div className="text-[11px] text-slate-700">{inspectResult.recognition?.safetyNote}</div>
                {inspectResult.recognition?.unknownProfile ? (
                  <pre className="text-[11px] font-mono bg-white border border-slate-200 rounded p-2 overflow-x-auto max-h-40">
                    {JSON.stringify(inspectResult.recognition.unknownProfile, null, 2)}
                  </pre>
                ) : null}
              </div>
            ) : null}

            {decodeResult ? (
              <div className="rounded-lg border border-slate-200 bg-slate-900 text-slate-100 p-3 space-y-1.5">
                <div className="flex items-center justify-between text-[11px]">
                  <span className={decodeResult.ok ? 'text-emerald-400 font-semibold' : 'text-amber-400 font-semibold'}>
                    {decodeResult.ok
                      ? `Decoded (${decodeResult.format}) in ${decodeResult.durationMs}ms`
                      : `Rejected (${decodeResult.error?.code})`}
                  </span>
                  <span className="text-slate-400 font-mono">
                    {decodeResult.ir?.provenance?.lossless ? 'lossless' : 'warnings/metadata'}
                  </span>
                </div>
                <pre className="text-[11px] font-mono overflow-x-auto max-h-60 text-slate-200">
                  {JSON.stringify(decodeResult.ok ? decodeResult.ir : decodeResult.error, null, 2)}
                </pre>
              </div>
            ) : null}
          </div>

          {/* Binary Encoder */}
          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Structured Binary Encoder</h3>
              <p className="text-xs text-slate-500">
                Construct bounds-checked wire payloads for any target protocol format with optional integrity checksums.
              </p>
            </div>

            <div>
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Structured Input (JSON / IR)</label>
              <textarea
                value={encodeJson}
                onChange={(e) => setEncodeJson(e.target.value)}
                rows={6}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900 focus:border-cobalt-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Target Format</label>
                <select
                  value={encodeFormat}
                  onChange={(e) => setEncodeFormat(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                >
                  {codecs
                    .filter((c) => c.supportsEncode)
                    .map((c) => (
                      <option key={c.formatId} value={c.formatId}>
                        {c.name}
                      </option>
                    ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Schema</label>
                <select
                  value={encodeSchemaId}
                  onChange={(e) => setEncodeSchemaId(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                >
                  <option value="">None</option>
                  {schemas.map((s) => (
                    <option key={s.schemaId} value={s.schemaId}>
                      {s.schemaId}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Append Checksum</label>
                <select
                  value={encodeChecksum}
                  onChange={(e) => setEncodeChecksum(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800"
                >
                  <option value="">None</option>
                  <option value="crc8">CRC-8</option>
                  <option value="crc16_modbus">CRC-16/MODBUS</option>
                  <option value="crc16_ccitt">CRC-16/CCITT</option>
                  <option value="crc32">IEEE CRC-32</option>
                  <option value="adler32">Adler-32</option>
                  <option value="xor8">XOR-8 (HART)</option>
                </select>
              </div>
            </div>

            <button
              type="button"
              disabled={busy}
              onClick={() => void runEncode()}
              className="px-4 py-2 rounded-lg sosc-cobalt-btn text-white text-xs font-semibold flex items-center gap-1.5"
            >
              <Binary className="h-3.5 w-3.5" />
              <span>Encode Binary Payload</span>
            </button>

            {encodeResult ? (
              <div className="rounded-lg border border-slate-200 bg-slate-900 text-slate-100 p-3 space-y-2">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-emerald-400 font-semibold">
                    Encoded {encodeResult.byteLength} bytes ({encodeResult.format}) in {encodeResult.durationMs}ms
                  </span>
                  <span className="text-slate-400 font-mono">SHA-256: {encodeResult.integrity?.sha256?.slice(0, 16)}…</span>
                </div>
                <div className="space-y-1">
                  <div className="text-[10px] uppercase tracking-wide text-slate-400">Wire Hex</div>
                  <div className="font-mono text-xs text-sky-300 break-all bg-slate-950 p-2 rounded">
                    {encodeResult.hex}
                  </div>
                </div>
                <div className="space-y-1">
                  <div className="text-[10px] uppercase tracking-wide text-slate-400">Base64</div>
                  <div className="font-mono text-[11px] text-slate-300 break-all">{encodeResult.base64}</div>
                </div>
                {encodeResult.warnings?.length > 0 ? (
                  <div className="text-[11px] text-amber-300">Warnings: {encodeResult.warnings.join('; ')}</div>
                ) : null}
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* TAB 2: PROTOCOL TRANSLATION & AUTHORIZED TRANSMISSION */}
      {subTab === 'translate' ? (
        <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-900">Universal Protocol Translation Pipeline</h3>
            <p className="text-xs text-slate-500">
              Source Binary → Normalized Intermediate Representation (IR) → Target Format → Integrity Validation → Optional Authorized Device Transmission (enforces SecurityEngine + URAL).
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="space-y-3">
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Source Payload (Hex)</label>
                <textarea
                  value={txHex}
                  onChange={(e) => setTxHex(e.target.value)}
                  rows={4}
                  className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900"
                />
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="block text-[11px] font-semibold text-slate-600 mb-1">Source Format</label>
                  <select
                    value={txSourceFormat}
                    onChange={(e) => setTxSourceFormat(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                  >
                    <option value="">Auto-Recognize</option>
                    {codecs.map((c) => (
                      <option key={c.formatId} value={c.formatId}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-600 mb-1">Target Format</label>
                  <select
                    value={txTargetFormat}
                    onChange={(e) => setTxTargetFormat(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                  >
                    {codecs
                      .filter((c) => c.supportsEncode)
                      .map((c) => (
                        <option key={c.formatId} value={c.formatId}>
                          {c.name}
                        </option>
                      ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] font-semibold text-slate-600 mb-1">Output Checksum</label>
                  <select
                    value={txAppendChecksum}
                    onChange={(e) => setTxAppendChecksum(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                  >
                    <option value="">None</option>
                    <option value="crc16_modbus">CRC-16/MODBUS</option>
                    <option value="crc32">IEEE CRC-32</option>
                    <option value="crc16_ccitt">CRC-16/CCITT</option>
                  </select>
                </div>
              </div>

              <div className="rounded-lg border border-[#DCE4F2] bg-[#F6F9FF] p-3 space-y-2">
                <label className="flex items-center gap-2 text-xs font-semibold text-slate-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={txTransmit}
                    onChange={(e) => setTxTransmit(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Transmit translated frame to connected device (SecurityEngine + URAL enforced)</span>
                </label>
                {txTransmit ? (
                  <select
                    value={txTargetSystemId}
                    onChange={(e) => setTxTargetSystemId(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                  >
                    <option value="">Select connected target system...</option>
                    {systems.map((s) => (
                      <option key={s.systemId} value={s.systemId}>
                        {s.name} ({s.systemId})
                      </option>
                    ))}
                  </select>
                ) : null}
              </div>

              <button
                type="button"
                disabled={busy}
                onClick={() => void runTranslate()}
                className="px-4 py-2 rounded-lg sosc-cobalt-btn text-white text-xs font-semibold flex items-center gap-1.5"
              >
                {txTransmit ? <Send className="h-3.5 w-3.5" /> : <ArrowRightLeft className="h-3.5 w-3.5" />}
                <span>{txTransmit ? 'Translate & Transmit (Authorized)' : 'Run Protocol Translation'}</span>
              </button>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-900 text-slate-100 p-3 space-y-2">
              <div className="text-xs font-semibold text-slate-300">Translation Output & Integrity Report</div>
              {txResult ? (
                <pre className="text-[11px] font-mono overflow-x-auto max-h-80 text-slate-200">
                  {JSON.stringify(txResult, null, 2)}
                </pre>
              ) : (
                <div className="text-xs text-slate-400 py-8 text-center">
                  Run a translation to inspect Normalized IR, converted bytes, integrity digests, and transport verification.
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}

      {/* TAB 2B: SEMANTIC REPRESENTATION & COMPRESSION LAB */}
      {subTab === 'semantic' ? (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Semantic Representation (UIR) & Compression</h3>
              <p className="text-xs text-slate-500">
                Deduplicates shared context across devices, applies delta/dictionary/schema packing, and strictly blocks lossy transforms on integrity-critical data.
              </p>
            </div>
            <div>
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Payload or Multi-Device Batch (JSON)</label>
              <textarea
                value={semJson}
                onChange={(e) => setSemJson(e.target.value)}
                rows={7}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-900"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Fidelity Mode</label>
                <select
                  value={semFidelity}
                  onChange={(e) => setSemFidelity(e.target.value as any)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="lossless">Lossless (Exact)</option>
                  <option value="semantically_lossless">Semantically Lossless</option>
                  <option value="controlled_lossy">Controlled Lossy (Authorized Telemetry)</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Multi-Hop Count</label>
                <input
                  type="number"
                  min={1}
                  max={12}
                  value={semHops}
                  onChange={(e) => setSemHops(Number(e.target.value) || 1)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void runSemanticCompress()}
              className="px-4 py-2 rounded-lg sosc-cobalt-btn text-white text-xs font-semibold flex items-center gap-1.5"
            >
              <Sparkles className="h-3.5 w-3.5" />
              <span>Compress & Verify Reconstruction</span>
            </button>
          </div>

          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Measured Compression & Reconstruction Report</h3>
            {semResult ? (
              <div className="space-y-2.5">
                <div className="grid grid-cols-3 gap-2 text-xs">
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-2.5">
                    <div className="text-[10px] uppercase text-slate-500">Size Reduction</div>
                    <div className="font-mono font-bold text-slate-900">
                      {semResult.metrics?.originalBytes}B → {semResult.metrics?.compressedBytes}B
                    </div>
                  </div>
                  <div className="rounded-lg bg-emerald-50 border border-emerald-200 p-2.5">
                    <div className="text-[10px] uppercase text-emerald-700">Space Saved</div>
                    <div className="font-mono font-bold text-emerald-800">
                      {semResult.metrics?.spaceSavingsPct}% ({semResult.metrics?.compressionRatio}x)
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-2.5">
                    <div className="text-[10px] uppercase text-slate-500">Reconstruction</div>
                    <div className="font-mono font-bold text-cobalt-700">
                      {semResult.metrics?.reconstructionVerified ? 'VERIFIED' : 'CHECK'}
                    </div>
                  </div>
                </div>
                <pre className="text-[11px] font-mono bg-slate-900 text-slate-200 rounded-lg p-3 overflow-x-auto max-h-64">
                  {JSON.stringify({ strategy: semResult.strategyUsed, fidelity: semResult.effectiveFidelity, adaptiveDecision: semResult.adaptiveDecision, decompressed: semDecompResult?.reconstructed }, null, 2)}
                </pre>
              </div>
            ) : (
              <div className="text-xs text-slate-500 py-8 text-center">
                Run semantic compression to measure real byte savings, strategy rationale, and round-trip reconstruction accuracy.
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* TAB 2C: EXHAUSTIVE MATHEMATICAL ANALYSIS & UNSOLVED RESEARCH */}
      {subTab === 'math' ? (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <div>
              <h3 className="text-sm font-bold text-slate-900">Exhaustive Mathematical Binary Analyzer</h3>
              <p className="text-xs text-slate-500">
                Fingerprints entropy/periodicity, runs bounded XOR/modular/bitwise/CRC/sequence/compression hypothesis search, and honestly classifies unknown vs encrypted data.
              </p>
            </div>
            <div>
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Unknown Binary Sample (Hex)</label>
              <textarea
                value={mathHex}
                onChange={(e) => setMathHex(e.target.value)}
                rows={3}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-2 font-mono text-xs"
              />
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void runMathAnalyze()}
              className="px-4 py-2 rounded-lg sosc-cobalt-btn text-white text-xs font-semibold flex items-center gap-1.5"
            >
              <FlaskConical className="h-3.5 w-3.5" />
              <span>Run Bounded Exhaustive Analysis</span>
            </button>

            {mathResult ? (
              <pre className="text-[11px] font-mono bg-slate-900 text-slate-200 rounded-lg p-3 overflow-x-auto max-h-72">
                {JSON.stringify(
                  {
                    overallConfidence: mathResult.overallConfidence,
                    nature: mathResult.natureAssessment,
                    hypothesesEvaluated: mathResult.hypothesesEvaluated,
                    elapsedMs: mathResult.searchSpaceCoverage?.elapsedMs,
                    topCandidates: (mathResult.topCandidates ?? []).slice(0, 3),
                    researchRecordId: mathResult.researchRecordId,
                  },
                  null,
                  2
                )}
              </pre>
            ) : null}
          </div>

          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-4">
            <div className="space-y-2">
              <h3 className="text-sm font-bold text-slate-900">
                Provisional Discovered Codecs ({provisionalCodecs.length})
              </h3>
              {provisionalCodecs.length === 0 ? (
                <div className="text-xs text-slate-500">No provisional codecs awaiting conformance promotion.</div>
              ) : (
                <div className="space-y-2">
                  {provisionalCodecs.map((cand) => (
                    <div key={cand.candidateId} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs flex items-center justify-between gap-2">
                      <div>
                        <div className="font-mono font-semibold text-slate-900">{cand.formatId}</div>
                        <div className="text-[11px] text-slate-600">
                          Status: <span className="font-semibold">{cand.status}</span> · {cand.verificationNote}
                        </div>
                      </div>
                      {cand.status === 'provisional_inferred' ? (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void handleVerifyProvisional(cand.candidateId)}
                          className="px-2.5 py-1.5 rounded-md sosc-cobalt-btn text-white text-[11px] font-semibold shrink-0"
                        >
                          Verify & Promote
                        </button>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="pt-3 border-t border-slate-200 space-y-2">
              <h3 className="text-sm font-bold text-slate-900">
                Unsolved Representation Research ({researchRecords.length})
              </h3>
              {researchRecords.length === 0 ? (
                <div className="text-xs text-slate-500">
                  No open unsolved binary research records yet. Analyzing undecodable samples retains structured research records here.
                </div>
              ) : (
                <div className="space-y-2 max-h-56 overflow-y-auto">
                  {researchRecords.map((rec) => (
                    <div key={rec.researchId} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs">
                      <div className="flex items-center justify-between font-mono font-semibold text-slate-900">
                        <span>{rec.researchId}</span>
                        <span className="text-amber-700">{rec.status}</span>
                      </div>
                      <div className="text-[11px] text-slate-600 mt-0.5">
                        Nature: {rec.natureAssessment?.classification} · H={rec.latestFingerprint?.shannonEntropyBits} bits
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        Next: {(rec.recommendedExperiments ?? [])[0] ?? 'Collect more samples'}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}

      {/* TAB 3: STREAM MONITOR */}
      {subTab === 'streams' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Bounded Streaming Codec Pipeline</h3>
            <p className="text-xs text-slate-500">
              Create a stateful frame assembler to ingest fragmented chunks without loading full streams into memory.
            </p>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Framing Mode</label>
                <select
                  value={streamFraming}
                  onChange={(e) => setStreamFraming(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="length_prefix_u16be">Length Prefix (u16 BE)</option>
                  <option value="length_prefix_u32be">Length Prefix (u32 BE)</option>
                  <option value="length_prefix_varint">Length Prefix (Varint)</option>
                  <option value="delimiter">Delimiter (0x0A)</option>
                  <option value="hdlc_7e">HDLC (0x7E Byte Stuffing)</option>
                  <option value="cobs">COBS (0x00 Delimited)</option>
                  <option value="fixed_size">Fixed Size</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] font-semibold text-slate-600 mb-1">Frame Format</label>
                <select
                  value={streamFormat}
                  onChange={(e) => setStreamFormat(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="">Auto-Detect</option>
                  {codecs
                    .filter((c) => c.supportsStreaming)
                    .map((c) => (
                      <option key={c.formatId} value={c.formatId}>
                        {c.name}
                      </option>
                    ))}
                </select>
              </div>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleCreateStream()}
              className="px-3.5 py-2 rounded-lg sosc-cobalt-btn text-white text-xs font-semibold flex items-center gap-1.5"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Create Stream Session</span>
            </button>

            <div className="pt-2 border-t border-slate-200 space-y-2">
              <div className="text-xs font-bold text-slate-800">Ingest Fragmented Chunk</div>
              <select
                value={activeStreamId}
                onChange={(e) => setActiveStreamId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">Select active stream...</option>
                {activeStreams.map((s) => (
                  <option key={s.streamId} value={s.streamId}>
                    {s.streamId} ({s.framingMode} · {s.framesDecoded} decoded)
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={streamChunkHex}
                onChange={(e) => setStreamChunkHex(e.target.value)}
                placeholder="Chunk bytes in hex (e.g. 0004a1616101)"
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 font-mono text-xs"
              />
              <button
                type="button"
                disabled={busy || !activeStreamId}
                onClick={() => void handleIngestChunk()}
                className="px-3.5 py-1.5 rounded-lg border border-[#C5D8F8] bg-[#EDF3FC] text-cobalt-800 text-xs font-semibold"
              >
                Push Chunk to Stream
              </button>
            </div>
          </div>

          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Active Stream Sessions ({activeStreams.length})</h3>
            {activeStreams.length === 0 ? (
              <div className="text-xs text-slate-500 py-6 text-center">No active binary stream sessions.</div>
            ) : (
              <div className="space-y-2">
                {activeStreams.map((s) => (
                  <div key={s.streamId} className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs">
                    <div className="flex items-center justify-between font-mono font-semibold text-slate-900">
                      <span>{s.streamId}</span>
                      <span className="text-cobalt-700">{s.framingMode}</span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-600">
                      Ingested: {s.bytesIngested}B · Assembled: {s.framesAssembled} · Decoded: {s.framesDecoded} ·
                      Buffered: {s.bufferedBytes}B
                    </div>
                  </div>
                ))}
              </div>
            )}
            {streamIngestLog.length > 0 ? (
              <pre className="text-[11px] font-mono bg-slate-900 text-slate-200 rounded-lg p-3 overflow-x-auto max-h-56">
                {JSON.stringify(streamIngestLog[0], null, 2)}
              </pre>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* TAB 4: FORMAT & SCHEMA REGISTRY */}
      {subTab === 'registry' ? (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Registered Codec Plugins ({codecs.length})</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-[11px] text-slate-500">
                    <th className="py-2 pr-2">Format ID</th>
                    <th className="py-2 pr-2">Specification</th>
                    <th className="py-2">Capabilities</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {codecs.map((c) => (
                    <tr key={c.formatId}>
                      <td className="py-2 pr-2 font-mono font-semibold text-cobalt-700">{c.formatId}</td>
                      <td className="py-2 pr-2 text-slate-700">{c.spec}</td>
                      <td className="py-2 text-[11px] text-slate-600">
                        {[
                          c.supportsDecode ? 'Decode' : null,
                          c.supportsEncode ? 'Encode' : null,
                          c.supportsStreaming ? 'Stream' : null,
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Binary Schema Registry ({schemas.length})</h3>
            <div className="space-y-2 max-h-56 overflow-y-auto">
              {schemas.map((s) => (
                <div key={s.schemaId} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-slate-900">{s.schemaId}</span>
                    <span className="font-mono text-[11px] text-cobalt-700">
                      {s.format} ({s.endianness})
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-600 mt-0.5">{s.description}</div>
                  <div className="text-[11px] text-slate-500 mt-1 font-mono">
                    Fields: {(s.fields ?? []).map((f: any) => `${f.name}:${f.type}`).join(', ')}
                  </div>
                </div>
              ))}
            </div>

            <div className="pt-2 border-t border-slate-200 space-y-2">
              <div className="text-xs font-bold text-slate-800">Register Custom Schema</div>
              <div className="grid grid-cols-3 gap-2">
                <input
                  value={newSchemaId}
                  onChange={(e) => setNewSchemaId(e.target.value)}
                  className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                  placeholder="schemaId"
                />
                <input
                  value={newSchemaName}
                  onChange={(e) => setNewSchemaName(e.target.value)}
                  className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs"
                  placeholder="Name"
                />
                <select
                  value={newSchemaFormat}
                  onChange={(e) => setNewSchemaFormat(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="protobuf">protobuf</option>
                  <option value="tlv">tlv</option>
                  <option value="cbor">cbor</option>
                </select>
              </div>
              <textarea
                value={newSchemaFieldsJson}
                onChange={(e) => setNewSchemaFieldsJson(e.target.value)}
                rows={3}
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px]"
              />
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRegisterSchema()}
                className="px-3.5 py-1.5 rounded-lg sosc-cobalt-btn text-white text-xs font-semibold"
              >
                Save Schema to Registry
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {/* TAB 5: TRANSLATION HISTORY */}
      {subTab === 'history' ? (
        <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
          <h3 className="text-sm font-bold text-slate-900">
            Persisted Translation & Verification Ledger ({recentTranslations.length})
          </h3>
          {recentTranslations.length === 0 ? (
            <div className="text-xs text-slate-500 py-8 text-center">
              No binary translations recorded yet. Run a protocol translation to populate the ledger.
            </div>
          ) : (
            <div className="space-y-2">
              {recentTranslations.map((tx) => {
                const ok = tx.status === 'translated' || tx.status === 'translated_and_transmitted';
                return (
                  <div key={tx.translationId} className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 font-mono font-semibold text-slate-900">
                        {ok ? (
                          <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
                        ) : (
                          <ShieldAlert className="h-3.5 w-3.5 text-amber-600" />
                        )}
                        <span>
                          {tx.sourceFormat} → {tx.targetFormat}
                        </span>
                        <span className="text-slate-500 font-normal">
                          ({tx.sourceBytes}B → {tx.targetBytes}B · {tx.durationMs}ms)
                        </span>
                      </div>
                      <span
                        className={`font-mono text-[11px] font-semibold ${
                          ok ? 'text-emerald-700' : 'text-amber-700'
                        }`}
                      >
                        {tx.status}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[11px] text-slate-500">
                      ID: {tx.translationId} · Source SHA-256: {tx.sourceSha256?.slice(0, 16)}…
                      {tx.targetSha256 ? ` · Output SHA-256: ${tx.targetSha256.slice(0, 16)}…` : ''}
                    </div>
                    {tx.transmissionResult ? (
                      <div className="mt-1 text-[11px] text-cobalt-700 font-medium">
                        Transport: {tx.transmissionResult.detail}
                      </div>
                    ) : null}
                    {tx.error ? (
                      <div className="mt-1 text-[11px] text-red-700">
                        {tx.error.code}: {tx.error.message}
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      ) : null}

      {subTab === 'lab_srce' ? (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {/* 5-Stage Automated Binary Reverse-Engineering Lab */}
          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-slate-900">Automated Binary Reverse-Engineering Lab</h3>
                <p className="text-xs text-slate-500">
                  5-stage structural &amp; multi-metric entropy investigation with A–E epistemological classification
                </p>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  setErrorMsg(null);
                  try {
                    const parsed = JSON.parse(labSamplesJson);
                    const res = await soscApi.ubdeLabInvestigate({
                      samples: Array.isArray(parsed) ? parsed : [parsed],
                      sourceLabel: labLabel,
                    });
                    setLabResult(res);
                    await onRefresh();
                  } catch (err) {
                    setErrorMsg((err as Error).message);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="px-3 py-1.5 rounded-lg text-xs font-semibold sosc-cobalt-header text-white hover:opacity-95 disabled:opacity-50"
              >
                Run 5-Stage Investigation
              </button>
            </div>
            <input
              type="text"
              value={labLabel}
              onChange={(e) => setLabLabel(e.target.value)}
              placeholder="Investigation label"
              className="w-full rounded-lg border border-slate-200 px-3 py-1.5 text-xs text-slate-900"
            />
            <textarea
              rows={5}
              value={labSamplesJson}
              onChange={(e) => setLabSamplesJson(e.target.value)}
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs text-slate-800"
            />
            {labResult ? (
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 space-y-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-bold text-cobalt-700">{labResult.epistemologicalCategory}</span>
                  <span className="font-mono text-slate-500">{labResult.reproducibility?.totalDurationMs}ms</span>
                </div>
                <p className="text-slate-700">{labResult.epistemologicalExplanation}</p>
                <div className="font-mono text-[11px] text-slate-600">
                  Entropy: {labResult.statisticalEntropy?.shannonEntropyBits} b/B · Classification:{' '}
                  {labResult.statisticalEntropy?.classification} · Endian:{' '}
                  {labResult.structuralIntelligence?.endianness?.recommendedEndianness}
                </div>
                <div className="space-y-1">
                  <div className="font-semibold text-slate-700">
                    Competing Hypotheses ({labResult.competingHypotheses?.length ?? 0}):
                  </div>
                  {(labResult.competingHypotheses ?? []).slice(0, 5).map((h: any) => (
                    <div key={h.hypothesisId} className="rounded bg-white border border-slate-200 px-2.5 py-1.5 font-mono text-[11px]">
                      {h.label} · conf={h.confidence} · rt={String(h.roundTripVerified)}
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>

          {/* 5-Layer SRCE & Universal Language & Encoding Registry */}
          <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-slate-900">SRCE · Shared 5-Layer Language &amp; Encoding Registry</h3>
                <p className="text-xs text-slate-500">
                  {srceOverview?.entryCount ?? 0} entries · {srceOverview?.sharedConceptCount ?? 0} shared concepts ·{' '}
                  {srceOverview?.totalConceptReferences ?? 0} deduplicated concept links
                </p>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  setErrorMsg(null);
                  try {
                    const b = await soscApi.ubdeSrceBenchmark();
                    setSrceBench(b);
                  } catch (err) {
                    setErrorMsg((err as Error).message);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-900 text-white hover:bg-slate-800 disabled:opacity-50"
              >
                Benchmark SRCE
              </button>
            </div>

            {srceBench ? (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-xs space-y-1">
                <div className="font-semibold text-emerald-900">
                  SRCE Benchmark ({srceBench.entryCount} entries · 100% SHA-256 accuracy:{' '}
                  {srceBench.reconstructionAccuracy?.sha256VerifiedExactCount}/{srceBench.reconstructionAccuracy?.entriesTested})
                </div>
                <div className="font-mono text-[11px] text-emerald-800">
                  Raw: {srceBench.storageComparison?.uncompressedRawBytes}B · Gzip:{' '}
                  {srceBench.storageComparison?.conventionalGzipBytes}B · SRCE L1 Index:{' '}
                  {srceBench.storageComparison?.srceLevel1IndexBytes}B ({srceBench.storageComparison?.srceLevel1VsUncompressedRatio}x)
                </div>
                <div className="font-mono text-[11px] text-emerald-800">
                  Latency avg: L1={srceBench.retrievalLatencyMs?.level1AvgMs}ms · L2={srceBench.retrievalLatencyMs?.level2AvgMs}ms · L4 Lossless={srceBench.retrievalLatencyMs?.level4LosslessAvgMs}ms
                </div>
              </div>
            ) : null}

            <div className="space-y-1.5 max-h-64 overflow-y-auto">
              {(srceOverview?.recentEntries ?? []).map((entry: any) => (
                <div key={entry.entryId} className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs flex items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-slate-900">{entry.title}</div>
                    <div className="font-mono text-[11px] text-slate-500">
                      {entry.domain} · {entry.conceptCount} concepts · {entry.rawBytes}B → {entry.storedBytes}B ({entry.compressionRatio}x)
                    </div>
                  </div>
                  <div className="flex gap-1">
                    {([1, 2, 3, 4] as const).map((lvl) => (
                      <button
                        key={lvl}
                        type="button"
                        onClick={async () => {
                          try {
                            const r = await soscApi.ubdeSrceRetrieve(entry.entryId, lvl);
                            setSrceRetrieved(r);
                          } catch (err) {
                            setErrorMsg((err as Error).message);
                          }
                        }}
                        className="px-2 py-1 rounded border border-slate-300 bg-white text-[10px] font-mono font-semibold text-slate-700 hover:bg-slate-100"
                      >
                        L{lvl}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>

            {srceRetrieved ? (
              <pre className="rounded-lg border border-slate-200 bg-slate-900 text-slate-100 p-2.5 text-[11px] font-mono overflow-x-auto max-h-48">
                {JSON.stringify(srceRetrieved, null, 2)}
              </pre>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}
