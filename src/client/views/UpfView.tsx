import { ArrowRightLeft, Cpu, Layers, Plus, Radio, Search, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { soscApi } from '../api';

interface UpfViewProps {
  upfData: any;
  udcrData: any;
  ecosystemData: any;
  onRefresh: () => Promise<void>;
}

const SAMPLE_FRAMES: Array<{ label: string; hex?: string; utf8?: string; note: string }> = [
  {
    label: 'Modbus TCP (MBAP)',
    hex: '000100000006010300000002',
    note: 'Layer 7 industrial Ethernet frame (TxID=1, Unit=1, FC=03 Read Holding Registers)',
  },
  {
    label: 'Modbus-RTU (CRC-16)',
    hex: '010300000002c40b',
    note: 'Layer 2 industrial serial frame with valid CRC-16/MODBUS (slave=1, func=3)',
  },
  {
    label: 'OPC UA Binary HEL',
    hex: '48454c463b00000000000000000001000000010000000000000000001b0000006f70632e7463703a2f2f3132372e302e302e313a343834302f736f7363',
    note: 'Layer 7 IEC 62541-6 OPC UA HEL handshake targeting opc.tcp://127.0.0.1:4840/sosc',
  },
  {
    label: 'CANopen SDO Read',
    hex: '43414e4600000605084000100000000000',
    note: 'Layer 7 CiA 301 CANopen SDO Upload Request (Node=5, Index=0x1000:00)',
  },
  {
    label: 'PROFINET DCP (0x8892)',
    hex: '010ecf00000002534f5343018892fefe0500000000010001000e0202000a736f73632d706c633031',
    note: 'Layer 2 EtherType 0x8892 PROFINET DCP Identify Request (Station=sosc-plc01)',
  },
  {
    label: 'EtherCAT BRD (0x88A4)',
    hex: 'ffffffffffff02534f53430188a40e100701000030010200000000000000',
    note: 'Layer 2 EtherType 0x88A4 EtherCAT Broadcast Read AL Status (0x0130)',
  },
  {
    label: 'PROFIBUS DP (SD2)',
    hex: '6805056885825d3c3e7e16',
    note: 'Layer 2 IEC 61158 PROFIBUS DP Variable Frame with verified FCS (0x7E) & ED (0x16)',
  },
  {
    label: 'HART Cmd 1 Request',
    hex: 'ffffffffff0280010083',
    note: 'Layer 2 FieldComm HART Short-Address Read Primary Variable with verified XOR-8 (0x83)',
  },
  {
    label: 'MQTT v3.1.1 PUBLISH',
    hex: '3017000c73656e736f72732f74656d7074656d703d32332e34',
    note: 'Layer 7 binary IoT telemetry frame (topic=sensors/temp, payload=temp=23.4)',
  },
  {
    label: 'ISO 7816-4 UICC APDU',
    hex: '00a4040009a0000008534f534301',
    note: 'Layer 2 SIM/UICC SELECT AID command for SoSC Java Card Applet',
  },
  {
    label: 'Unknown Binary Frame',
    hex: 'f9e8d7c6b5a4938271605f4e3d2c1b0a',
    note: 'Strictly classified as unknown with structural profiling (never guessed)',
  },
];

const STATUS_STYLE: Record<string, string> = {
  implemented_active: 'bg-emerald-50 text-emerald-800 border-emerald-200',
  decoder_encoder_ready: 'bg-blue-50 text-blue-800 border-blue-200',
  android_native_adapter: 'bg-indigo-50 text-indigo-800 border-indigo-200',
  hardware_driver_required: 'bg-amber-50 text-amber-800 border-amber-200',
  missing: 'bg-slate-100 text-slate-600 border-slate-200',
};

const STATUS_LABEL: Record<string, string> = {
  implemented_active: 'Implemented & Active',
  decoder_encoder_ready: 'Codec Ready',
  android_native_adapter: 'Android Native',
  hardware_driver_required: 'Hardware / Driver Req.',
  missing: 'Not Implemented',
};

export function UpfView({ upfData, udcrData, ecosystemData, onRefresh }: UpfViewProps) {
  const [tab, setTab] = useState<'matrix' | 'industrial' | 'decoder' | 'ecosystem' | 'privileges'>('matrix');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  // Decoder & Translator state
  const [frameHex, setFrameHex] = useState(SAMPLE_FRAMES[0]!.hex ?? '');
  const [sourceDeviceId, setSourceDeviceId] = useState('dev.field.plc-01');
  const [targetProtocolId, setTargetProtocolId] = useState('opc_ua_binary');
  const [decodeOutcome, setDecodeOutcome] = useState<any>(null);
  const [translateOutcome, setTranslateOutcome] = useState<any>(null);

  // Industrial Command Builder state
  const [indProto, setIndProto] = useState('modbus_tcp');
  const [indOp, setIndOp] = useState('read_holding_registers');
  const [indBuilt, setIndBuilt] = useState<any>(null);

  // Hardware Privilege Assessment & Unified Intelligence state
  const [privAssessment, setPrivAssessment] = useState<any>(null);
  const [unifiedIntel, setUnifiedIntel] = useState<any>(null);
  const [privExecResult, setPrivExecResult] = useState<any>(null);

  // Custom binary protocol spec state
  const [customId, setCustomId] = useState('custom_telemetry_v1');
  const [customName, setCustomName] = useState('Custom Industrial Sensor Frame');
  const [customMagic, setCustomMagic] = useState('CAFE');

  // Ecosystem Integration Resolver state
  const [resolveQuery, setResolveQuery] = useState('Siemens');
  const [resolveVid, setResolveVid] = useState('');
  const [resolveResult, setResolveResult] = useState<any>(null);

  async function handleDecode() {
    setBusy(true);
    setNotice(null);
    try {
      const res = await soscApi.receiveUpfFrame({ frameHex, sourceDeviceId });
      setDecodeOutcome(res);
      await onRefresh();
      setNotice({
        tone: 'ok',
        text: res.identified
          ? `Identified ${res.decoded.protocolName} (OSI Layer ${res.decoded.osiLayer}, confidence ${Math.round(res.decoded.confidence * 100)}%).`
          : `Classified as unknown binary (${res.unknownProfile?.byteLength ?? 0}B, entropy ${res.unknownProfile?.shannonEntropyBits ?? 0} bits/byte). Semantics were not guessed.`,
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleTranslate() {
    setBusy(true);
    setNotice(null);
    try {
      const res = await soscApi.translateUpfFrame({
        frameHex,
        sourceDeviceId,
        targetProtocolId,
      });
      setTranslateOutcome(res);
      await onRefresh();
      setNotice({
        tone: 'ok',
        text: `Translated ${res.sourceProtocolId} -> ${res.targetProtocolId} (${res.encodedByteLength} bytes, 7-layer OSI trace recorded).`,
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleRegisterCustomSpec() {
    setBusy(true);
    setNotice(null);
    try {
      await soscApi.registerCustomUpfProtocol({
        protocolId: customId,
        name: customName,
        version: '1.0.0',
        osiLayer: 2,
        magicHex: customMagic,
        minLength: 6,
        checksum: 'none',
        fields: [
          { name: 'deviceCode', offset: 2, length: 2, type: 'uint16be' },
          { name: 'reading', offset: 4, length: 2, type: 'uint16be' },
        ],
      });
      await onRefresh();
      setNotice({
        tone: 'ok',
        text: `Registered validated custom binary protocol "${customId}" at runtime (magic 0x${customMagic.toUpperCase()}).`,
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleBuildIndustrialCommand() {
    setBusy(true);
    setNotice(null);
    try {
      const built = await soscApi.buildIndustrialCommand({
        protocolId: indProto,
        operation: indOp,
        parameters: { slaveAddress: 1, unitId: 1, startRegister: 0, registerCount: 4, nodeId: 5, objectIndex: 0x1000 },
      });
      setIndBuilt(built);
      setFrameHex(built.frameHex);
      setNotice({
        tone: 'ok',
        text: `Constructed specification-verified ${built.protocolId} frame (${built.byteLength} bytes) and loaded it into the Multi-Receiver Decoder.`,
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleRunHardwarePrivilegeAssessment() {
    setBusy(true);
    setNotice(null);
    try {
      const [res, intel] = await Promise.all([
        soscApi.getHardwarePrivilegeAssessment(),
        soscApi.getCabUnifiedIntelligence(),
      ]);
      setPrivAssessment(res);
      setUnifiedIntel(intel);
      setNotice({ tone: 'ok', text: res.honestSummary });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleRunSafePrivilegeOp(operationKey: string) {
    setBusy(true);
    setNotice(null);
    try {
      const res = await soscApi.executePrivilegePathway({ operationKey });
      setPrivExecResult(res);
      setNotice({ tone: res.succeeded ? 'ok' : 'err', text: res.summary });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleResolveEcosystem() {
    setBusy(true);
    setNotice(null);
    try {
      const res = await soscApi.resolveEcosystemIntegration({
        manufacturerQuery: resolveQuery.trim() || undefined,
        usbVendorId: resolveVid.trim() || undefined,
      });
      setResolveResult(res);
      setNotice({ tone: 'ok', text: res.honestSummary });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  const matrix = upfData?.coverageMatrix;
  const adapters: any[] = upfData?.adapters ?? [];
  const encodeAdapters = adapters.filter((a) => a.supportsEncode);
  const refs: any[] = ecosystemData?.references ?? [];
  const udcrDevices: any[] = udcrData?.devices ?? [];
  const oemAdapters: any[] = udcrData?.manufacturerAdapters ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            7-Layer Universal Protocol Fabric & Hardware Ecosystem
          </h1>
          <p className="mt-1 text-sm text-slate-500">
            Live audited OSI Layer 1–7 protocol coverage, simultaneous multi-receiver binary decoding, cross-protocol
            translation, and hybrid Manufacturer & Hardware Capability Registry (MHCR).
          </p>
        </div>

        <div className="inline-flex flex-wrap rounded-md border border-slate-200 bg-slate-50 p-1 self-start gap-0.5">
          {(
            [
              { id: 'matrix', label: '7-Layer OSI Matrix' },
              { id: 'industrial', label: 'Industrial Protocols (8)' },
              { id: 'decoder', label: 'Binary Decoder & Bridge' },
              { id: 'ecosystem', label: 'Hardware Ecosystem' },
              { id: 'privileges', label: 'Hardware Privileges' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setTab(item.id);
                if (item.id === 'privileges' && !privAssessment) {
                  void handleRunHardwarePrivilegeAssessment();
                }
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors ${
                tab === item.id ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {notice ? (
        <div
          className={`px-4 py-3 rounded-md border text-sm ${
            notice.tone === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      {/* Summary KPI strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">OSI Protocols Tracked</div>
          <div className="mt-1 text-2xl font-semibold font-mono text-slate-900">
            {matrix?.totalProtocolsTracked ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {matrix?.summaryByStatus?.implemented_active ?? 0} active ·{' '}
            {matrix?.summaryByStatus?.decoder_encoder_ready ?? 0} codec-ready
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Multi-Receiver Codecs</div>
          <div className="mt-1 text-2xl font-semibold font-mono text-slate-900">{adapters.length}</div>
          <div className="mt-1 text-xs text-slate-500">
            {upfData?.customSpecs?.length ?? 0} runtime custom spec(s)
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">Global Ecosystem Catalogue</div>
          <div className="mt-1 text-2xl font-semibold font-mono text-slate-900">
            {ecosystemData?.totalManufacturers ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {ecosystemData?.sdkFreeCapableCount ?? 0} support SDK-free open protocols
          </div>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <div className="text-xs text-slate-500">UDCR Devices (5-Stage)</div>
          <div className="mt-1 text-2xl font-semibold font-mono text-slate-900">{udcrDevices.length}</div>
          <div className="mt-1 text-xs text-slate-500">
            {udcrData?.stageCounts?.operational ?? 0} operational · {udcrData?.stageCounts?.detected ?? 0} detected only
          </div>
        </div>
      </div>

      {/* TAB 1: 7-LAYER OSI COVERAGE MATRIX */}
      {tab === 'matrix' ? (
        <div className="space-y-4">
          {(matrix?.layers ?? []).map((layerBlock: any) => (
            <section key={layerBlock.layer} className="bg-white border border-slate-200 rounded-lg overflow-hidden">
              <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
                <div className="flex items-center gap-2.5">
                  <span className="px-2 py-0.5 text-xs font-mono font-semibold bg-blue-700 text-white rounded">
                    L{layerBlock.layer}
                  </span>
                  <h2 className="text-sm font-semibold text-slate-900">{layerBlock.layerName} Layer</h2>
                </div>
                <span className="text-xs text-slate-500">
                  {layerBlock.protocols.length} protocol(s) audited
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 bg-white">
                      <th className="py-2.5 px-4 font-medium">Protocol</th>
                      <th className="py-2.5 px-4 font-medium">Audited Status</th>
                      <th className="py-2.5 px-4 font-medium">Rx / Tx / Translate</th>
                      <th className="py-2.5 px-4 font-medium">Evidence & Platform Boundary</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {layerBlock.protocols.map((p: any) => (
                      <tr key={p.protocolId} className="hover:bg-slate-50/70">
                        <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                          {p.name}
                          <div className="text-[11px] font-mono text-slate-400">{p.protocolId}</div>
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span
                            className={`inline-block px-2 py-0.5 rounded border text-[11px] font-medium ${
                              STATUS_STYLE[p.status] ?? 'bg-slate-100 text-slate-700 border-slate-200'
                            }`}
                          >
                            {STATUS_LABEL[p.status] ?? p.status}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">
                          {p.canReceive ? 'RX' : '—'} / {p.canTransmit ? 'TX' : '—'} / {p.canTranslate ? 'XLAT' : '—'}
                        </td>
                        <td className="py-2.5 px-4 text-slate-600">
                          <div>{p.evidenceSource}</div>
                          {p.limitations ? <div className="text-[11px] text-slate-400 mt-0.5">{p.limitations}</div> : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ))}
        </div>
      ) : null}

      {/* TAB 2: MULTI-RECEIVER BINARY INTELLIGENCE & CROSS-PROTOCOL TRANSLATOR */}
      {tab === 'decoder' ? (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          <div className="xl:col-span-2 space-y-5">
            <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
              <div className="flex items-center gap-2">
                <Radio className="h-4 w-4 text-blue-700" />
                <h2 className="text-sm font-semibold text-slate-900">
                  Simultaneous Multi-Receiver Decoder & Cross-Protocol Bridge
                </h2>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {SAMPLE_FRAMES.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => setFrameHex(sample.hex ?? '')}
                    className="px-2.5 py-1 text-xs rounded border border-slate-200 bg-slate-50 hover:bg-blue-50 hover:border-blue-200 text-slate-700 transition-colors"
                    title={sample.note}
                  >
                    {sample.label}
                  </button>
                ))}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Source Device ID</label>
                  <input
                    type="text"
                    value={sourceDeviceId}
                    onChange={(e) => setSourceDeviceId(e.target.value)}
                    className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Target Translation Protocol</label>
                  <select
                    value={targetProtocolId}
                    onChange={(e) => setTargetProtocolId(e.target.value)}
                    className="w-full px-3 py-2 text-xs border border-slate-300 rounded-md bg-white"
                  >
                    {encodeAdapters.map((a) => (
                      <option key={a.protocolId} value={a.protocolId}>
                        L{a.osiLayer} · {a.name} ({a.protocolId})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Inbound Raw Frame (Hex)</label>
                <textarea
                  rows={3}
                  value={frameHex}
                  onChange={(e) => setFrameHex(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-md"
                  placeholder="Enter raw hexadecimal bytes..."
                />
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDecode()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                >
                  <Layers className="h-3.5 w-3.5" />
                  <span>Run All Receivers</span>
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleTranslate()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
                >
                  <ArrowRightLeft className="h-3.5 w-3.5" />
                  <span>Decode & Translate to {targetProtocolId}</span>
                </button>
              </div>

              {decodeOutcome ? (
                <div className="border border-slate-200 rounded-md bg-slate-50 p-3.5 space-y-2 text-xs">
                  <div className="flex items-center justify-between font-medium text-slate-900">
                    <span>
                      {decodeOutcome.identified
                        ? `Matched: ${decodeOutcome.decoded.protocolName} (L${decodeOutcome.decoded.osiLayer})`
                        : 'Classification: UNKNOWN BINARY PROTOCOL'}
                    </span>
                    <span className="font-mono text-slate-600">
                      conf={Math.round((decodeOutcome.decoded?.confidence ?? 0) * 100)}%
                    </span>
                  </div>
                  <pre className="p-2.5 bg-white border border-slate-200 rounded font-mono text-[11px] overflow-x-auto">
                    {JSON.stringify(
                      decodeOutcome.identified ? decodeOutcome.decoded.fields : decodeOutcome.unknownProfile,
                      null,
                      2
                    )}
                  </pre>
                </div>
              ) : null}

              {translateOutcome ? (
                <div className="border border-blue-200 rounded-md bg-blue-50/40 p-3.5 space-y-2.5 text-xs">
                  <div className="font-semibold text-slate-900">
                    Translation: {translateOutcome.sourceProtocolId} → {translateOutcome.targetProtocolId} (
                    {translateOutcome.encodedByteLength} bytes)
                  </div>
                  <div className="font-mono text-[11px] break-all bg-white border border-slate-200 rounded p-2">
                    HEX: {translateOutcome.encodedTargetHex}
                  </div>
                  {translateOutcome.encodedTargetUtf8Preview ? (
                    <div className="font-mono text-[11px] bg-white border border-slate-200 rounded p-2">
                      UTF-8: {translateOutcome.encodedTargetUtf8Preview}
                    </div>
                  ) : null}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 pt-1">
                    {(translateOutcome.crossLayerPathway ?? []).map((step: any) => (
                      <div key={step.layer} className="px-2.5 py-1.5 bg-white border border-slate-200 rounded">
                        <span className="font-mono font-semibold text-blue-700">L{step.layer}</span>{' '}
                        <span className="font-medium text-slate-800">{step.layerName}:</span>{' '}
                        <span className="font-mono text-slate-600">{step.protocol}</span>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}
            </section>
          </div>

          {/* Right column: Runtime Custom Protocol Registration */}
          <div className="space-y-5">
            <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Plus className="h-4 w-4 text-blue-700" />
                <h2 className="text-sm font-semibold text-slate-900">Register Custom Binary Protocol Spec</h2>
              </div>
              <p className="text-xs text-slate-500">
                SoSC never guesses unknown binary semantics automatically. Register a validated binary header/field
                specification at runtime to teach SoSC a new protocol safely without rebuilding.
              </p>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Protocol ID</label>
                <input
                  type="text"
                  value={customId}
                  onChange={(e) => setCustomId(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Display Name</label>
                <input
                  type="text"
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Header Magic Prefix (Hex)</label>
                <input
                  type="text"
                  value={customMagic}
                  onChange={(e) => setCustomMagic(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs font-mono border border-slate-300 rounded-md"
                />
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRegisterCustomSpec()}
                className="w-full px-3 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md disabled:opacity-50"
              >
                Register Validated Binary Spec
              </button>
            </section>
          </div>
        </div>
      ) : null}

      {/* TAB 3: GLOBAL MANUFACTURER & HARDWARE CAPABILITY REGISTRY (MHCR) + UDCR */}
      {tab === 'ecosystem' ? (
        <div className="space-y-6">
          {/* Interactive Integration Resolver */}
          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Search className="h-4 w-4 text-blue-700" />
              <h2 className="text-sm font-semibold text-slate-900">
                Hybrid Integration Resolver (Reference Registry → Open Protocol → Verified Package → Native)
              </h2>
            </div>
            <p className="text-xs text-slate-500">
              Resolves manufacturer SDK references, SDK-free UPF open protocols, cryptographically signed integration
              packages, and native OS/permission requirements without bundling proprietary SDKs inside the SoSC APK.
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <input
                type="text"
                value={resolveQuery}
                onChange={(e) => setResolveQuery(e.target.value)}
                placeholder="Manufacturer or sector (e.g. Siemens, ABB, Yaskawa, LG, Qualcomm)"
                className="sm:col-span-2 px-3 py-2 text-xs border border-slate-300 rounded-md"
              />
              <input
                type="text"
                value={resolveVid}
                onChange={(e) => setResolveVid(e.target.value)}
                placeholder="Optional USB VID (e.g. 0x04e8, 0x05e0)"
                className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-md"
              />
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleResolveEcosystem()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              <Cpu className="h-3.5 w-3.5" />
              <span>Resolve Compatible Integration Pathway</span>
            </button>

            {resolveResult ? (
              <div className="p-4 rounded-md border border-slate-200 bg-slate-50 space-y-2 text-xs">
                <div className="font-semibold text-slate-900">
                  Recommended Pathway:{' '}
                  <span className="font-mono text-blue-700">{resolveResult.recommendedPathway}</span>
                </div>
                <div className="text-slate-600">{resolveResult.honestSummary}</div>
                {resolveResult.openProtocolRoutes?.length > 0 ? (
                  <div className="pt-1">
                    <div className="font-medium text-slate-800 mb-1">Open-Protocol Routes (Zero Proprietary SDK):</div>
                    <div className="flex flex-wrap gap-1.5">
                      {resolveResult.openProtocolRoutes.map((r: any, idx: number) => (
                        <span
                          key={idx}
                          className="px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-800 font-mono text-[11px]"
                        >
                          L{r.osiLayer} {r.protocolName} ({r.readyInUpf ? 'UPF Ready' : 'Reference'})
                        </span>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}
          </section>

          {/* Enterprise / Mobile OEM Adapter Readiness */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-slate-700" />
              <h2 className="text-sm font-semibold text-slate-900">
                Enterprise & Mobile OEM Adapter Readiness (Honest Status)
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2.5 px-4 font-medium">Vendor</th>
                    <th className="py-2.5 px-4 font-medium">USB VID</th>
                    <th className="py-2.5 px-4 font-medium">Integration Level</th>
                    <th className="py-2.5 px-4 font-medium">Live Verified</th>
                    <th className="py-2.5 px-4 font-medium">Boundary & Requirements</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {oemAdapters.map((a: any) => (
                    <tr key={a.vendor}>
                      <td className="py-2.5 px-4 font-medium text-slate-900">{a.displayName}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-600">{a.usbVendorIds.join(', ')}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-700">{a.integrationLevel}</td>
                      <td className="py-2.5 px-4 font-mono text-amber-700">
                        {a.liveVerified ? 'Verified' : 'Not Verified'}
                      </td>
                      <td className="py-2.5 px-4 text-slate-600">{a.honestBoundaryNote}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Global 9-Sector Manufacturer Reference Catalogue */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200">
              <h2 className="text-sm font-semibold text-slate-900">
                Global Manufacturer & Hardware Capability Reference Catalogue ({refs.length} Ecosystems)
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2.5 px-4 font-medium">Manufacturer Ecosystem</th>
                    <th className="py-2.5 px-4 font-medium">Sector</th>
                    <th className="py-2.5 px-4 font-medium">SDK-Free Open Protocols</th>
                    <th className="py-2.5 px-4 font-medium">SDK / Deployment Tier</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {refs.map((ref: any) => (
                    <tr key={ref.manufacturerId}>
                      <td className="py-2.5 px-4 font-medium text-slate-900">{ref.name}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-600">{ref.sector}</td>
                      <td className="py-2.5 px-4 text-slate-700">
                        {(ref.protocolCatalogue ?? []).map((p: any) => p.protocolName).join(', ')}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-600">
                        {ref.sdkCatalogue?.[0]?.deploymentTier ?? 'reference_only'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Expandable 10-Domain Universal Protocol & Hardware Interface Catalogue (UPHIC) */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Universal Protocol & Hardware Interface Catalogue ({upfData?.universalCatalogue?.totalEntries ?? 0} Entries Across 10 Domains)
                </h2>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  Every entry declares an explicit 6-stage engineering verification status (identified → documented →
                  partially implemented → implemented → tested → hardware-verified) and Discover / Understand /
                  Translate / Execute flags.
                </p>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2.5 px-4 font-medium">Protocol / Interface</th>
                    <th className="py-2.5 px-4 font-medium">Domain</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                    <th className="py-2.5 px-4 font-medium">D / U / T / E</th>
                    <th className="py-2.5 px-4 font-medium">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {(upfData?.universalCatalogue?.entries ?? []).map((entry: any) => (
                    <tr key={entry.entryId}>
                      <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                        {entry.name}
                        <div className="text-[11px] font-mono text-slate-400">{entry.standardReference}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">{entry.domain}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">
                        {entry.implementationStatus}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                        {entry.capabilities?.discover ? 'D' : '—'}/{entry.capabilities?.understand ? 'U' : '—'}/
                        {entry.capabilities?.translate ? 'T' : '—'}/{entry.capabilities?.execute ? 'E' : '—'}
                      </td>
                      <td className="py-2.5 px-4 text-slate-600">{entry.evidenceNote}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      ) : null}

      {/* TAB: NATIVE INDUSTRIAL PROTOCOL SUPPORT LAYER (8 PROTOCOLS) */}
      {tab === 'industrial' ? (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Native Industrial Protocol Engine & Command Frame Builder
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Construct specification-verified outgoing binary frames across all 8 native industrial protocols, with
                  explicit real-time timing and physical transport boundaries.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <select
                value={indProto}
                onChange={(e) => setIndProto(e.target.value)}
                className="px-3 py-2 text-xs border border-slate-300 rounded-md bg-white"
              >
                <option value="modbus_tcp">Modbus TCP (MBAP)</option>
                <option value="serial_modbus_rtu">Modbus RTU (CRC-16)</option>
                <option value="profinet_dcp_rt">PROFINET (0x8892 DCP/RT)</option>
                <option value="ethercat_ecat">EtherCAT (0x88A4)</option>
                <option value="canopen_cia301">CANopen (CiA 301)</option>
                <option value="profibus_dp">PROFIBUS DP (FDL SD2)</option>
                <option value="opc_ua_binary">OPC UA Binary (opc.tcp)</option>
                <option value="hart_fieldcomm">HART (FieldComm FSK)</option>
              </select>
              <select
                value={indOp}
                onChange={(e) => setIndOp(e.target.value)}
                className="px-3 py-2 text-xs border border-slate-300 rounded-md bg-white"
              >
                <option value="read_holding_registers">Read Holding Registers / Default Query</option>
                <option value="write_single_register">Write Single Register / Value</option>
                <option value="hello_handshake">OPC UA HEL Handshake</option>
                <option value="sdo_read">CANopen SDO Read (0x1000:00)</option>
                <option value="nmt_start">CANopen NMT Start Remote Node</option>
                <option value="rt_cyclic_io">PROFINET RT Class 1 Cyclic I/O</option>
                <option value="brd_status">EtherCAT BRD AL Status</option>
                <option value="read_primary_variable">HART Cmd 1 Read Primary Variable</option>
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleBuildIndustrialCommand()}
                className="px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                Build & Self-Verify Frame
              </button>
            </div>

            {indBuilt ? (
              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-md text-xs space-y-2">
                <div className="font-semibold text-slate-900">
                  Built {indBuilt.protocolId} ({indBuilt.byteLength} bytes) — Self-Verified via Native Decoder
                </div>
                <div className="font-mono text-[11px] bg-white border border-slate-200 rounded p-2 break-all">
                  HEX: {indBuilt.frameHex}
                </div>
                <pre className="font-mono text-[11px] bg-white border border-slate-200 rounded p-2 overflow-x-auto">
                  {JSON.stringify(indBuilt.verifiedSelfDecode?.fields, null, 2)}
                </pre>
              </div>
            ) : null}
          </section>

          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200">
              <h2 className="text-sm font-semibold text-slate-900">
                8 Native Industrial Protocol Engines & Hardware Timing Boundaries
              </h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2.5 px-4 font-medium">Protocol</th>
                    <th className="py-2.5 px-4 font-medium">Timing Class</th>
                    <th className="py-2.5 px-4 font-medium">Transports</th>
                    <th className="py-2.5 px-4 font-medium">Honest Hardware & Real-Time Boundary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {(upfData?.industrial?.protocols ?? []).map((p: any) => (
                    <tr key={p.protocolId}>
                      <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                        {p.name}
                        <div className="text-[11px] font-mono text-slate-400">{p.standardSpec}</div>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">{p.timingClass}</td>
                      <td className="py-2.5 px-4 font-mono text-slate-600">{(p.supportedTransports ?? []).join(', ')}</td>
                      <td className="py-2.5 px-4 text-slate-600">{p.honestHardwareBoundary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-4 py-3 bg-slate-50 border-b border-slate-200">
              <h2 className="text-sm font-semibold text-slate-900">Host Industrial Transport Adapters (Live Audit)</h2>
            </div>
            <div className="divide-y divide-slate-100 text-xs">
              {(upfData?.industrial?.transports ?? []).map((t: any) => (
                <div key={t.transportId} className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <div className="font-medium text-slate-900">{t.name}</div>
                    <div className="text-slate-500 mt-0.5">{t.honestStatusNote}</div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded border font-mono text-[11px] self-start ${
                      t.availableOnHost
                        ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                        : 'bg-amber-50 text-amber-800 border-amber-200'
                    }`}
                  >
                    {t.availableOnHost ? 'Available on Host' : 'Hardware Required'}
                  </span>
                </div>
              ))}
            </div>
          </section>
        </div>
      ) : null}

      {/* TAB: HARDWARE PRIVILEGE ASSESSMENT & LINUX/ANDROID EXECUTION PATHWAYS */}
      {tab === 'privileges' ? (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  SoSC 7-Tier Hardware Privilege Assessment & Non-Implication Execution Router
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Distinguishes source-level support from runtime-verified grants across Linux (standard, sudo, root,
                  ADB) and Android (app, Device Owner, ADB shell, Knox, system app, native service, root). No privilege
                  ever implies another.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRunHardwarePrivilegeAssessment()}
                  className="px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                >
                  Refresh Live Assessment
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRunSafePrivilegeOp('linux.inspect.identity')}
                  className="px-3 py-1.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
                >
                  Test Standard Linux Pathway
                </button>
              </div>
            </div>

            {privExecResult ? (
              <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-md text-xs space-y-1.5">
                <div className="font-semibold text-slate-900">{privExecResult.summary}</div>
                {privExecResult.stdout ? (
                  <div className="font-mono text-[11px] bg-white border border-slate-200 rounded p-2">
                    stdout: {privExecResult.stdout}
                  </div>
                ) : null}
              </div>
            ) : null}

            {privAssessment ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2.5 px-3 font-medium">Tier</th>
                      <th className="py-2.5 px-3 font-medium">Access Level</th>
                      <th className="py-2.5 px-3 font-medium">In Source</th>
                      <th className="py-2.5 px-3 font-medium">Verified at Runtime</th>
                      <th className="py-2.5 px-3 font-medium">Honest Scope & Evidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {(privAssessment.accessHierarchy ?? []).map((tier: any) => (
                      <tr key={tier.levelId}>
                        <td className="py-2.5 px-3 font-mono font-semibold text-slate-700">T{tier.tier}</td>
                        <td className="py-2.5 px-3 font-medium text-slate-900 whitespace-nowrap">{tier.name}</td>
                        <td className="py-2.5 px-3 font-mono text-slate-600">{tier.foundInSource ? 'Yes' : 'No'}</td>
                        <td className="py-2.5 px-3">
                          <span
                            className={`px-2 py-0.5 rounded border font-mono text-[11px] ${
                              tier.verifiedAtRuntime
                                ? 'bg-emerald-50 text-emerald-800 border-emerald-200'
                                : 'bg-slate-100 text-slate-600 border-slate-200'
                            }`}
                          >
                            {tier.verifiedAtRuntime ? 'Verified' : 'Not Verified'}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 text-slate-600">{tier.scopeNote}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </section>

          {unifiedIntel ? (
            <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Centralised Operational Intelligence &amp; Resource Coordination (CAB + URAL)
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Live cross-platform synthesis across connected hardware, protocol support, verified privileges,
                  occupied URAL interfaces, competing workloads, and architectural principle enforcement.
                </p>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="p-3 bg-slate-50 border border-slate-200 rounded-md">
                  <div className="text-slate-500">Occupied Interfaces</div>
                  <div className="text-base font-semibold text-slate-900 font-mono">
                    {unifiedIntel.occupiedInterfaces?.length ?? 0}
                  </div>
                </div>
                <div className="p-3 bg-slate-50 border border-slate-200 rounded-md">
                  <div className="text-slate-500">Competing Waiters</div>
                  <div className="text-base font-semibold text-slate-900 font-mono">
                    {unifiedIntel.competingOperations?.waitingQueueDepth ?? 0}
                  </div>
                </div>
                <div className="p-3 bg-slate-50 border border-slate-200 rounded-md">
                  <div className="text-slate-500">Verified Pathways</div>
                  <div className="text-base font-semibold text-emerald-700 font-mono">
                    {unifiedIntel.availablePermissions?.verifiedPathways?.length ?? 0}
                  </div>
                </div>
                <div className="p-3 bg-slate-50 border border-slate-200 rounded-md">
                  <div className="text-slate-500">UPF Adapters / Industrial</div>
                  <div className="text-base font-semibold text-slate-900 font-mono">
                    {unifiedIntel.protocolSupport?.activeUpfAdapters ?? 0} /{' '}
                    {unifiedIntel.protocolSupport?.nativeIndustrialProtocols?.length ?? 0}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="border border-slate-200 rounded-md p-3.5 space-y-1.5">
                  <div className="font-semibold text-slate-900">Automatic Coordination (CAB + URAL)</div>
                  <ul className="list-disc pl-4 text-slate-600 space-y-1">
                    {(unifiedIntel.coordinationPolicy?.automaticCoordination ?? []).map((item: string, idx: number) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                </div>
                <div className="border border-slate-200 rounded-md p-3.5 space-y-1.5">
                  <div className="font-semibold text-slate-900">Requires Additional Authorization / Hardware</div>
                  <ul className="list-disc pl-4 text-slate-600 space-y-1">
                    {(unifiedIntel.coordinationPolicy?.requiresAdditionalAuthorization ?? []).map(
                      (item: string, idx: number) => (
                        <li key={idx}>{item}</li>
                      )
                    )}
                  </ul>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2 px-3 font-medium">Architectural Principle</th>
                      <th className="py-2 px-3 font-medium">Status</th>
                      <th className="py-2 px-3 font-medium">Live Evidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {(unifiedIntel.architecturalPrinciples ?? []).map((p: any) => (
                      <tr key={p.principle}>
                        <td className="py-2 px-3 font-mono font-medium text-slate-900">{p.principle}</td>
                        <td className="py-2 px-3">
                          <span className="px-2 py-0.5 rounded border font-mono text-[11px] bg-emerald-50 text-emerald-800 border-emerald-200">
                            {p.enforced ? 'Enforced' : 'Review'}
                          </span>
                        </td>
                        <td className="py-2 px-3 text-slate-600">{p.evidence}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
