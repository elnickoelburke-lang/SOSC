import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Cpu,
  Database,
  Download,
  ExternalLink,
  FileCode2,
  Globe,
  History,
  Layers,
  Microscope,
  Play,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { Compass } from 'lucide-react';
import React, { useMemo, useState } from 'react';
import { soscApi } from '../api';
import { GeneralIntelligenceTab } from './GeneralIntelligenceTab';
import { Stage2KnowledgeAndConnectionsPanel } from './Stage2KnowledgeAndConnectionsPanel';

type WorkspaceTab =
  | 'general_intelligence'
  | 'knowledge_graph_connections'
  | 'collective_ai'
  | 'discovery'
  | 'knowledge'
  | 'protocols'
  | 'evidence'
  | 'memory'
  | 'adaptive'
  | 'governance';

interface IntelligenceWorkspaceViewProps {
  udideData: any;
  intelligenceData: any;
  gilData: any;
  udcrData: any;
  onRefresh: () => Promise<void>;
}

const EVIDENCE_STATES = [
  'ALL',
  'VERIFIED',
  'CORROBORATED',
  'DOCUMENTED',
  'PARTIALLY_VERIFIED',
  'DISCOVERED',
  'DISPUTED',
  'CONFLICTING',
  'OUTDATED',
  'UNKNOWN',
  'UNAVAILABLE',
] as const;

const MODE_OPTIONS = [
  { id: 'auto', label: 'Automatic Mode Recommendation' },
  { id: 'single_intelligence', label: '1. Single Intelligence Mode' },
  { id: 'independent_research', label: '2. Independent Multi-Model Research' },
  { id: 'collaborative_council', label: '3. Collaborative Discussion / Council' },
  { id: 'evidence_verification', label: '4. Evidence Verification Mode' },
  { id: 'technical_design', label: '5. Technical Design & Translation' },
  { id: 'continuous_knowledge', label: '6. Continuous Knowledge Enrichment' },
];

function safeExternalUrl(raw?: string): string | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function evidenceStateTextClass(state?: string): string {
  switch (state) {
    case 'VERIFIED':
      return 'text-emerald-700 font-semibold';
    case 'CORROBORATED':
    case 'DOCUMENTED':
      return 'text-blue-700 font-medium';
    case 'PARTIALLY_VERIFIED':
    case 'OUTDATED':
      return 'text-amber-700 font-medium';
    case 'CONFLICTING':
    case 'DISPUTED':
      return 'text-red-700 font-semibold';
    case 'UNAVAILABLE':
    case 'UNKNOWN':
    default:
      return 'text-slate-600';
  }
}

function classificationTextClass(cls?: string): string {
  switch (cls) {
    case 'independently_corroborated':
    case 'primary_documentation':
      return 'text-emerald-700 font-medium';
    case 'multiple_secondary_sources':
      return 'text-blue-700 font-medium';
    case 'single_source_echo':
    case 'outdated':
    case 'requires_practical_validation':
      return 'text-amber-700 font-medium';
    case 'conflicting':
    case 'unsupported':
      return 'text-red-700 font-semibold';
    default:
      return 'text-slate-600';
  }
}

function formatIsoShort(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function IntelligenceWorkspaceView({
  udideData,
  intelligenceData,
  gilData,
  udcrData,
  onRefresh,
}: IntelligenceWorkspaceViewProps) {
  const [tab, setTab] = useState<WorkspaceTab>('general_intelligence');
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: 'info' | 'error' | 'success'; text: string } | null>(null);

  // Collective AI state
  const [aiPrompt, setAiPrompt] = useState('');
  const [aiMode, setAiMode] = useState('auto');
  const [selectedAiProviders, setSelectedAiProviders] = useState<string[]>([]);
  const [aiDeviceRef, setAiDeviceRef] = useState('');
  const [aiIncludeUdide, setAiIncludeUdide] = useState(true);
  const [aiMaxRounds, setAiMaxRounds] = useState(2);
  const [aiBudgetUsd, setAiBudgetUsd] = useState(0.5);
  const [aiDataSharing, setAiDataSharing] = useState<'local_only' | 'redacted_technical' | 'full_non_secret'>(
    'redacted_technical'
  );
  const [activeAiSessionId, setActiveAiSessionId] = useState<string | null>(null);
  const [showIndividualRounds, setShowIndividualRounds] = useState(true);
  const [arbCapabilityId, setArbCapabilityId] = useState('');
  const [arbOperationId, setArbOperationId] = useState('');
  const [arbVerdict, setArbVerdict] = useState<any>(null);

  // Discovery & Research state
  const [searchQuery, setSearchQuery] = useState('');
  const [searchManufacturer, setSearchManufacturer] = useState('');
  const [searchModel, setSearchModel] = useState('');
  const [searchVid, setSearchVid] = useState('');
  const [searchPid, setSearchPid] = useState('');
  const [searchChipset, setSearchChipset] = useState('');
  const [searchFirmware, setSearchFirmware] = useState('');
  const [searchProtocol, setSearchProtocol] = useState('');
  const [selectedUdcrId, setSelectedUdcrId] = useState('');
  const [lastSearchSession, setLastSearchSession] = useState<any>(null);

  // Knowledge Explorer state
  const [entityFilter, setEntityFilter] = useState('');
  const [entityTypeFilter, setEntityTypeFilter] = useState('ALL');
  const [selectedEntityId, setSelectedEntityId] = useState<string | null>(null);
  const [compatibilityReport, setCompatibilityReport] = useState<any>(null);
  const [graphReport, setGraphReport] = useState<any>(null);
  const [gapResearchReport, setGapResearchReport] = useState<any>(null);
  const [newEntityName, setNewEntityName] = useState('');
  const [newEntityType, setNewEntityType] = useState<'device' | 'chipset' | 'protocol' | 'sdk' | 'driver'>('device');
  const [newEntityManufacturer, setNewEntityManufacturer] = useState('');
  const [newEntityModel, setNewEntityModel] = useState('');
  const [newEntityChipset, setNewEntityChipset] = useState('');
  const [newEntityProtocols, setNewEntityProtocols] = useState('');

  // Binary Spec state
  const [osiFilter, setOsiFilter] = useState<string>('ALL');
  const [specName, setSpecName] = useState('');
  const [specProtocolId, setSpecProtocolId] = useState('');
  const [specLayer, setSpecLayer] = useState(7);
  const [specEndianness, setSpecEndianness] = useState<'big_endian' | 'little_endian' | 'mixed' | 'not_applicable'>(
    'big_endian'
  );
  const [specSummary, setSpecSummary] = useState('');

  // Evidence Verification state
  const [claimStateFilter, setClaimStateFilter] = useState<string>('ALL');
  const [verifyingClaimId, setVerifyingClaimId] = useState<string | null>(null);
  const [verifyOutcome, setVerifyOutcome] = useState<'passed' | 'failed' | 'inconclusive'>('passed');
  const [verifyMethod, setVerifyMethod] = useState<
    'physical_hardware_test' | 'protocol_capture_validation' | 'isolated_decoder_test' | 'driver_conformance'
  >('physical_hardware_test');
  const [verifyHwRev, setVerifyHwRev] = useState('');
  const [verifyFwVer, setVerifyFwVer] = useState('');
  const [verifyConditions, setVerifyConditions] = useState('');
  const [verifyNotes, setVerifyNotes] = useState('');

  // Operational Memory & Consultation state
  const [consultDeviceRef, setConsultDeviceRef] = useState('');
  const [consultHwRev, setConsultHwRev] = useState('');
  const [consultFwVer, setConsultFwVer] = useState('');
  const [consultationResult, setConsultationResult] = useState<any>(null);
  const [connDeviceRef, setConnDeviceRef] = useState('');
  const [connMethod, setConnMethod] = useState('usb_bulk_cdc');
  const [connTransport, setConnTransport] = useState('usb');
  const [connHwRev, setConnHwRev] = useState('');
  const [connFwVer, setConnFwVer] = useState('');
  const [connResult, setConnResult] = useState<'succeeded' | 'failed' | 'degraded'>('succeeded');
  const [opName, setOpName] = useState('');
  const [opDeviceRef, setOpDeviceRef] = useState('');
  const [opPath, setOpPath] = useState('uecl.validated_adapter');
  const [opOutcome, setOpOutcome] = useState<'succeeded' | 'failed' | 'partially_succeeded' | 'aborted'>('succeeded');
  const [opEvidence, setOpEvidence] = useState('');

  // Adaptive Workbench state
  const [adaptiveLabel, setAdaptiveLabel] = useState('');
  const [adaptiveVid, setAdaptiveVid] = useState('');
  const [adaptivePid, setAdaptivePid] = useState('');
  const [adaptiveChipset, setAdaptiveChipset] = useState('');
  const [adaptiveInterface, setAdaptiveInterface] = useState('');
  const [adaptiveHex, setAdaptiveHex] = useState('');
  const [adaptiveUtf8, setAdaptiveUtf8] = useState('');
  const [adaptiveResult, setAdaptiveResult] = useState<any>(null);

  // Governance form state
  const [govEdits, setGovEdits] = useState<Record<string, any>>({});

  const entities: any[] = udideData?.entities ?? [];
  const relations: any[] = udideData?.relations ?? [];
  const binarySpecs: any[] = udideData?.binarySpecs ?? [];
  const claims: any[] = udideData?.claims ?? [];
  const researchSessions: any[] = udideData?.recentSessions ?? [];
  const udideProviders: any[] = udideData?.providers ?? [];
  const connections: any[] = udideData?.operationalMemory?.connections ?? [];
  const operations: any[] = udideData?.operationalMemory?.operations ?? [];
  const authorityLogs: any[] = udideData?.operationalMemory?.authorityReferences ?? [];
  const udcrDevices: any[] = udcrData?.devices ?? [];

  const aiProviders: any[] = intelligenceData?.providers ?? [];
  const aiSessions: any[] = intelligenceData?.recentSessions ?? [];
  const governance: any = intelligenceData?.governance ?? {};

  const activeAiSession = useMemo(() => {
    if (activeAiSessionId) {
      return aiSessions.find((s) => s.sessionId === activeAiSessionId) ?? aiSessions[0] ?? null;
    }
    return aiSessions[0] ?? null;
  }, [activeAiSessionId, aiSessions]);

  const filteredEntities = useMemo(() => {
    const q = entityFilter.trim().toLowerCase();
    return entities.filter((e) => {
      if (entityTypeFilter !== 'ALL' && e.type !== entityTypeFilter) return false;
      if (!q) return true;
      return (
        String(e.name ?? '').toLowerCase().includes(q) ||
        String(e.manufacturer ?? '').toLowerCase().includes(q) ||
        String(e.model ?? '').toLowerCase().includes(q) ||
        String(e.chipset ?? '').toLowerCase().includes(q) ||
        (e.protocols ?? []).some((p: string) => p.toLowerCase().includes(q))
      );
    });
  }, [entities, entityFilter, entityTypeFilter]);

  const selectedEntity = useMemo(() => {
    if (!selectedEntityId) return filteredEntities[0] ?? null;
    return entities.find((e) => e.entityId === selectedEntityId) ?? filteredEntities[0] ?? null;
  }, [entities, filteredEntities, selectedEntityId]);

  const filteredSpecs = useMemo(() => {
    if (osiFilter === 'ALL') return binarySpecs;
    return binarySpecs.filter((s) => String(s.osiLayer) === osiFilter);
  }, [binarySpecs, osiFilter]);

  const filteredClaims = useMemo(() => {
    if (claimStateFilter === 'ALL') return claims;
    return claims.filter((c) => c.state === claimStateFilter);
  }, [claims, claimStateFilter]);

  async function runAction(label: string, fn: () => Promise<void>) {
    setBusyAction(label);
    setBanner(null);
    try {
      await fn();
    } catch (err) {
      setBanner({ kind: 'error', text: (err as Error).message });
    } finally {
      setBusyAction(null);
    }
  }

  function toggleProviderSelection(providerId: string) {
    setSelectedAiProviders((prev) =>
      prev.includes(providerId) ? prev.filter((id) => id !== providerId) : [...prev, providerId]
    );
  }

  async function handleRunAiSession(e: React.FormEvent) {
    e.preventDefault();
    if (!aiPrompt.trim()) return;
    await runAction('ai_session', async () => {
      const session = await soscApi.runIntelligenceSession({
        prompt: aiPrompt.trim(),
        mode: aiMode,
        providerIds: selectedAiProviders.length > 0 ? selectedAiProviders : undefined,
        deviceRef: aiDeviceRef.trim() || undefined,
        includeUdideResearch: aiIncludeUdide,
        maxDiscussionRounds: aiMaxRounds,
        budgetLimitUsd: aiBudgetUsd,
        dataSharingOverride: aiDataSharing,
      });
      setActiveAiSessionId(session.sessionId);
      setBanner({
        kind: 'success',
        text: `Collaborative session ${session.sessionId} completed in mode "${session.mode}" (${session.participatingProviderIds.length} provider(s)).`,
      });
      await onRefresh();
    });
  }

  async function handleUniversalSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!searchQuery.trim() && !searchManufacturer.trim() && !searchModel.trim() && !searchVid.trim()) return;
    await runAction('udide_search', async () => {
      const session = await soscApi.udideSearch({
        query: searchQuery.trim() || [searchManufacturer, searchModel, searchChipset].filter(Boolean).join(' '),
        manufacturer: searchManufacturer.trim() || undefined,
        model: searchModel.trim() || undefined,
        usbVendorId: searchVid.trim() || undefined,
        usbProductId: searchPid.trim() || undefined,
        chipset: searchChipset.trim() || undefined,
        protocolHint: searchProtocol.trim() || undefined,
      });
      setLastSearchSession(session);
      setBanner({
        kind: 'success',
        text: `Universal discovery returned ${session.deduplicatedItems?.length ?? 0} deduplicated technical result(s) across ${session.providerOutcomes?.length ?? 0} provider(s).`,
      });
      await onRefresh();
    });
  }

  async function handleResearchDevice() {
    await runAction('udide_research', async () => {
      const result = await soscApi.udideResearchDevice({
        udcrDeviceId: selectedUdcrId || undefined,
        query: searchQuery.trim() || undefined,
        manufacturer: searchManufacturer.trim() || undefined,
        model: searchModel.trim() || undefined,
        usbVendorId: searchVid.trim() || undefined,
        usbProductId: searchPid.trim() || undefined,
        chipset: searchChipset.trim() || undefined,
        firmwareVersion: searchFirmware.trim() || undefined,
        protocolHint: searchProtocol.trim() || undefined,
      });
      setLastSearchSession(result.session);
      if (result.entity?.entityId) {
        setSelectedEntityId(result.entity.entityId);
      }
      setCompatibilityReport(result.compatibility ?? null);
      setBanner({
        kind: 'success',
        text: `Device research persisted profile "${result.entity?.name}" (${result.entity?.evidenceState}) with ${result.session?.createdClaimIds?.length ?? 0} tracked claim(s).`,
      });
      await onRefresh();
    });
  }

  async function handleLoadCompatibility(entityId: string) {
    await runAction('compatibility', async () => {
      const report = await soscApi.udideGetCompatibility(entityId);
      setCompatibilityReport(report);
    });
  }

  async function handleTraverseGraph(entityId: string) {
    await runAction('traverse_graph', async () => {
      const report = await soscApi.udideGetKnowledgeGraph(entityId, 2);
      setGraphReport(report);
    });
  }

  async function handleFillKnowledgeGaps(entityId: string) {
    await runAction('fill_gaps', async () => {
      const report = await soscApi.udideFillKnowledgeGaps(entityId);
      setGapResearchReport(report);
      setBanner({
        kind: 'success',
        text: report.researchExecuted
          ? `Adaptive gap discovery researched ${report.gapsDetected?.length ?? 0} missing dimension(s) and indexed ${report.deduplicatedResultsCount ?? 0} item(s).`
          : report.note || 'No missing knowledge dimensions detected.',
      });
      await onRefresh();
    });
  }

  async function handleArbitrateSession(sessionId: string) {
    await runAction('arbitrate_ai', async () => {
      const verdict = await soscApi.arbitrateIntelligenceSession(sessionId, {
        capabilityId: arbCapabilityId.trim() || undefined,
        operationId: arbOperationId.trim() || undefined,
      });
      setArbVerdict(verdict);
      setBanner({
        kind: verdict.verdict === 'eligible_for_operator_approval' ? 'success' : 'info',
        text: `CAB arbitration completed (${verdict.verdict}; executed: false).`,
      });
    });
  }

  async function handleCreateEntity(e: React.FormEvent) {
    e.preventDefault();
    if (!newEntityName.trim()) return;
    await runAction('upsert_entity', async () => {
      const saved = await soscApi.udideUpsertEntity({
        type: newEntityType,
        name: newEntityName.trim(),
        manufacturer: newEntityManufacturer.trim() || undefined,
        model: newEntityModel.trim() || undefined,
        chipset: newEntityChipset.trim() || undefined,
        protocols: newEntityProtocols
          .split(',')
          .map((p) => p.trim())
          .filter(Boolean),
        evidenceState: 'DOCUMENTED',
      });
      setSelectedEntityId(saved.entity?.entityId ?? null);
      setNewEntityName('');
      setNewEntityManufacturer('');
      setNewEntityModel('');
      setNewEntityChipset('');
      setNewEntityProtocols('');
      setBanner({ kind: 'success', text: `Saved UTKI entity "${saved.entity?.name}" (state: ${saved.entity?.evidenceState}).` });
      await onRefresh();
    });
  }

  async function handleExportSnapshot() {
    await runAction('export_snapshot', async () => {
      const snapshot = await soscApi.udideExportSnapshot();
      const blob = new Blob([JSON.stringify(snapshot, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `sosc-utki-knowledge-snapshot-${new Date().toISOString().slice(0, 10)}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      setBanner({ kind: 'success', text: 'Exported UTKI, Operational Memory, Evidence, and AI Sessions JSON snapshot.' });
    });
  }

  async function handleSaveBinarySpec(e: React.FormEvent) {
    e.preventDefault();
    if (!specName.trim() || !specProtocolId.trim()) return;
    await runAction('save_spec', async () => {
      await soscApi.udideSaveBinarySpec({
        name: specName.trim(),
        protocolId: specProtocolId.trim(),
        osiLayer: specLayer,
        endianness: specEndianness,
        description: specSummary.trim() || 'Documented binary protocol specification.',
        evidenceState: 'DOCUMENTED',
        fields: [],
      });
      setSpecName('');
      setSpecProtocolId('');
      setSpecSummary('');
      setBanner({ kind: 'success', text: 'Saved protocol/binary specification (state: DOCUMENTED — requires verification).' });
      await onRefresh();
    });
  }

  async function handleVerifyClaimSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!verifyingClaimId || !verifyConditions.trim()) return;
    await runAction('verify_claim', async () => {
      const updated = await soscApi.udideVerifyClaim(verifyingClaimId, {
        outcome: verifyOutcome,
        method: verifyMethod,
        hardwareRevision: verifyHwRev.trim() || undefined,
        firmwareVersion: verifyFwVer.trim() || undefined,
        testConditions: verifyConditions.trim(),
        notes: verifyNotes.trim() || undefined,
      });
      setVerifyingClaimId(null);
      setVerifyConditions('');
      setVerifyNotes('');
      setBanner({
        kind: 'success',
        text: `Recorded operator verification for claim ${updated.claimId} -> state "${updated.state}".`,
      });
      await onRefresh();
    });
  }

  async function handleConsultDevice(e: React.FormEvent) {
    e.preventDefault();
    if (!consultDeviceRef.trim()) return;
    await runAction('consult', async () => {
      const result = await soscApi.udideConsultDevice({
        deviceRef: consultDeviceRef.trim(),
        hardwareRevision: consultHwRev.trim() || undefined,
        firmwareVersion: consultFwVer.trim() || undefined,
      });
      setConsultationResult(result);
    });
  }

  async function handleRecordConnection(e: React.FormEvent) {
    e.preventDefault();
    if (!connDeviceRef.trim()) return;
    await runAction('record_conn', async () => {
      const res = await soscApi.udideRecordConnection({
        deviceIdentityRef: connDeviceRef.trim(),
        connectionMethod: connMethod.trim() || 'usb_cdc',
        transport: connTransport.trim() || 'usb',
        hardwareRevision: connHwRev.trim() || undefined,
        firmwareVersion: connFwVer.trim() || undefined,
        establishmentResult: connResult,
      });
      setConnDeviceRef('');
      setBanner({
        kind: 'success',
        text: `Recorded non-secret connection intelligence (${res.record?.recordId}).${
          res.revisionDriftDetected ? ' Hardware/firmware revision drift flagged for revalidation.' : ''
        }`,
      });
      await onRefresh();
    });
  }

  async function handleRecordOperation(e: React.FormEvent) {
    e.preventDefault();
    if (!opName.trim() || !opDeviceRef.trim()) return;
    await runAction('record_op', async () => {
      await soscApi.udideRecordOperation({
        requestedOperation: opName.trim(),
        deviceOrSubsystemRef: opDeviceRef.trim(),
        approvedExecutionPath: opPath.trim() || 'manual_operator_verification',
        outcome: opOutcome,
        evidenceSummary: opEvidence.trim() || 'Operator-recorded operational outcome.',
      });
      setOpName('');
      setOpEvidence('');
      setBanner({
        kind: 'success',
        text: 'Recorded operational intelligence entry (advisory only — grantsFutureAuthority: false).',
      });
      await onRefresh();
    });
  }

  async function handleAdaptiveAnalyze(e: React.FormEvent) {
    e.preventDefault();
    if (!adaptiveLabel.trim() && !adaptiveHex.trim() && !adaptiveUtf8.trim()) return;
    await runAction('adaptive', async () => {
      const res = await soscApi.udideAdaptiveAnalyze({
        deviceLabel: adaptiveLabel.trim() || 'Unknown Electronic Device',
        usbVendorId: adaptiveVid.trim() || undefined,
        usbProductId: adaptivePid.trim() || undefined,
        chipsetHint: adaptiveChipset.trim() || undefined,
        interfaceHint: adaptiveInterface.trim() || undefined,
        sampleFrameHex: adaptiveHex.trim() || undefined,
        sampleFrameUtf8: adaptiveUtf8.trim() || undefined,
      });
      setAdaptiveResult(res);
      setBanner({
        kind: 'success',
        text: `Offline adaptive analysis finished (${res.isolatedValidationStatus}; 0 live hardware commands sent).`,
      });
      await onRefresh();
    });
  }

  async function handleToggleAiProvider(provider: any) {
    await runAction(`toggle_${provider.providerId}`, async () => {
      await soscApi.updateAiProviderConfig(provider.providerId, { enabled: !provider.enabled });
      await onRefresh();
    });
  }

  async function handleUpdateAiProviderPolicy(
    providerId: string,
    dataSharingPolicy: 'local_only' | 'redacted_technical' | 'full_non_secret'
  ) {
    await runAction(`policy_${providerId}`, async () => {
      await soscApi.updateAiProviderConfig(providerId, { dataSharingPolicy });
      await onRefresh();
    });
  }

  async function handleSaveGovernance(e: React.FormEvent) {
    e.preventDefault();
    await runAction('save_gov', async () => {
      await soscApi.updateIntelligenceGovernance(govEdits);
      setGovEdits({});
      setBanner({ kind: 'success', text: 'Updated collaborative intelligence governance policy.' });
      await onRefresh();
    });
  }

  const tabs: Array<{ id: WorkspaceTab; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'general_intelligence', label: 'General Intelligence', icon: Compass },
    { id: 'knowledge_graph_connections', label: 'Knowledge Graph & Connections', icon: Layers },
    { id: 'collective_ai', label: 'Collective AI', icon: BookOpen },
    { id: 'discovery', label: 'Universal Discovery', icon: Globe },
    { id: 'knowledge', label: 'Knowledge Index (UTKI)', icon: Database },
    { id: 'protocols', label: 'Protocols & Binary', icon: FileCode2 },
    { id: 'evidence', label: 'Evidence & Verification', icon: ShieldCheck },
    { id: 'memory', label: 'Operational Memory', icon: History },
    { id: 'adaptive', label: 'Adaptive Workbench', icon: Microscope },
    { id: 'governance', label: 'Providers & Governance', icon: Settings2 },
  ];

  const verifiedClaimCount = udideData?.summary?.evidenceCounts?.VERIFIED ?? 0;
  const totalClaims = claims.length;
  const configuredAiCount = aiProviders.filter((p) => p.credentialsConfigured && p.enabled).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            Universal Device Intelligence &amp; Collaborative AI
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Multi-channel device discovery (UDIDE), persistent technical &amp; operational memory (UTKI), and
            evidence-disciplined multi-model collaboration. Strictly read-only — cannot execute hardware commands or
            grant permissions.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void handleExportSnapshot()}
            disabled={busyAction !== null}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export Snapshot</span>
          </button>
        </div>
      </div>

      {/* KPI Strip — single hairline surface, tabular-nums */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 bg-white">
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Knowledge Entities (UTKI)</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">{entities.length}</span>
            <span className="text-xs text-slate-500 tabular-nums">
              {relations.length} links · {binarySpecs.length} specs
            </span>
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Evidence &amp; Verification</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">{verifiedClaimCount}</span>
            <span className="text-xs text-slate-500 tabular-nums">
              verified of {totalClaims} claims
            </span>
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Operational Memory</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {connections.length + operations.length}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              {connections.length} conn · {operations.length} ops · {authorityLogs.length} auth logs
            </span>
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Collaborative AI Providers</div>
          <div className="mt-1 flex items-baseline gap-2">
            <span className="text-2xl font-semibold text-slate-900 tabular-nums">
              {configuredAiCount}/{aiProviders.length}
            </span>
            <span className="text-xs text-slate-500 tabular-nums">
              active · {aiSessions.length} sessions
            </span>
          </div>
        </div>
      </div>

      {banner ? (
        <div
          className={`px-4 py-3 rounded-md border text-sm flex items-center justify-between gap-3 ${
            banner.kind === 'error'
              ? 'border-red-200 bg-red-50 text-red-900'
              : banner.kind === 'success'
                ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                : 'border-slate-200 bg-slate-50 text-slate-800'
          }`}
        >
          <span>{banner.text}</span>
          <button
            type="button"
            onClick={() => setBanner(null)}
            className="text-xs underline underline-offset-2 shrink-0"
          >
            Dismiss
          </button>
        </div>
      ) : null}

      {/* Workspace Tabs */}
      <div className="border-b border-slate-200 overflow-x-auto">
        <nav className="flex gap-1 -mb-px min-w-max" aria-label="Intelligence workspace tabs">
          {tabs.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-2 px-3.5 py-2.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
                  active
                    ? 'border-blue-700 text-blue-700'
                    : 'border-transparent text-slate-600 hover:text-slate-900 hover:border-slate-300'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* TAB 0: GENERAL INTELLIGENCE LAYER */}
      {tab === 'general_intelligence' ? (
        <GeneralIntelligenceTab gilData={gilData} onRefresh={onRefresh} onBanner={setBanner} />
      ) : null}

      {/* TAB 0B: STAGE 2 UNIFIED KNOWLEDGE GRAPH & CONNECTION INTELLIGENCE */}
      {tab === 'knowledge_graph_connections' ? <Stage2KnowledgeAndConnectionsPanel /> : null}

      {/* TAB 1: COLLECTIVE AI CHAT & COUNCIL */}
      {tab === 'collective_ai' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 space-y-4">
            <form onSubmit={handleRunAiSession} className="border border-slate-200 rounded-lg p-4 space-y-4 bg-white">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900">Start Collaborative Intelligence Session</h2>
                <span className="text-xs text-slate-500 font-mono">Zero Execution Authority</span>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Technical Question or Research Brief</label>
                <textarea
                  rows={4}
                  value={aiPrompt}
                  onChange={(e) => setAiPrompt(e.target.value)}
                  placeholder="Example: Analyze USB CDC / Modbus RTU communication compatibility and register verification steps for STM32F407 industrial telemetry controllers."
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700/20 focus:border-blue-700"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Operating Mode</label>
                  <select
                    value={aiMode}
                    onChange={(e) => setAiMode(e.target.value)}
                    className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs text-slate-900 bg-white"
                  >
                    {MODE_OPTIONS.map((m) => (
                      <option key={m.id} value={m.id}>
                        {m.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Data-Sharing Boundary</label>
                  <select
                    value={aiDataSharing}
                    onChange={(e) => setAiDataSharing(e.target.value as any)}
                    className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs text-slate-900 bg-white"
                  >
                    <option value="local_only">Local Only (No External AI)</option>
                    <option value="redacted_technical">Redacted Technical (Strip IPs/Secrets)</option>
                    <option value="full_non_secret">Full Non-Secret Context</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Device Ref (Optional)</label>
                  <input
                    type="text"
                    value={aiDeviceRef}
                    onChange={(e) => setAiDeviceRef(e.target.value)}
                    placeholder="Entity or UDCR ID"
                    className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Max Rounds</label>
                  <input
                    type="number"
                    min={0}
                    max={4}
                    value={aiMaxRounds}
                    onChange={(e) => setAiMaxRounds(Number(e.target.value))}
                    className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs tabular-nums"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Budget (USD)</label>
                  <input
                    type="number"
                    step={0.05}
                    min={0.05}
                    max={10}
                    value={aiBudgetUsd}
                    onChange={(e) => setAiBudgetUsd(Number(e.target.value))}
                    className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs tabular-nums"
                  />
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-slate-700 mb-1.5">
                  Participating Intelligence Providers (leave unchecked for automatic selection)
                </div>
                <div className="divide-y divide-slate-100 border border-slate-200 rounded-md">
                  {aiProviders.map((p) => {
                    const checked = selectedAiProviders.includes(p.providerId);
                    return (
                      <label
                        key={p.providerId}
                        className="flex items-center justify-between px-3 py-2 text-xs cursor-pointer hover:bg-slate-50"
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleProviderSelection(p.providerId)}
                            className="rounded border-slate-300"
                          />
                          <span className="font-medium text-slate-800 truncate">{p.displayName}</span>
                          <span className="font-mono text-slate-400 truncate">{p.modelId}</span>
                        </div>
                        <span
                          className={`text-xs shrink-0 ${
                            p.credentialsConfigured && p.enabled
                              ? 'text-emerald-700 font-medium'
                              : !p.enabled
                                ? 'text-slate-400'
                                : 'text-amber-700'
                          }`}
                        >
                          {p.credentialsConfigured ? (p.enabled ? 'Ready' : 'Disabled') : 'Env Unconfigured'}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-700">
                <input
                  type="checkbox"
                  checked={aiIncludeUdide}
                  onChange={(e) => setAiIncludeUdide(e.target.checked)}
                  className="rounded border-slate-300"
                />
                <span>Ground session with UDIDE persistent UTKI knowledge &amp; device consultation</span>
              </label>

              <button
                type="submit"
                disabled={busyAction !== null || !aiPrompt.trim()}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                <span>{busyAction === 'ai_session' ? 'Running Collaborative Intelligence…' : 'Run Intelligence Session'}</span>
              </button>
            </form>

            {/* Session History */}
            <div className="border border-slate-200 rounded-lg bg-white">
              <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
                <h3 className="text-xs font-semibold text-slate-900">Recent Sessions</h3>
                <span className="text-xs text-slate-500 tabular-nums">{aiSessions.length} stored</span>
              </div>
              <div className="divide-y divide-slate-100 max-h-72 overflow-y-auto">
                {aiSessions.length === 0 ? (
                  <div className="p-4 text-xs text-slate-500">
                    No collaborative intelligence sessions recorded yet.
                  </div>
                ) : (
                  aiSessions.map((s) => (
                    <div
                      key={s.sessionId}
                      className={`px-4 py-2.5 flex items-start justify-between gap-2 cursor-pointer hover:bg-slate-50 ${
                        activeAiSession?.sessionId === s.sessionId ? 'bg-blue-50/50' : ''
                      }`}
                      onClick={() => setActiveAiSessionId(s.sessionId)}
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-slate-900 truncate">{s.prompt}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5 font-mono">
                          {s.mode} · {s.stoppedReason} · {formatIsoShort(s.createdAt)}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          void runAction('del_session', async () => {
                            await soscApi.deleteIntelligenceSession(s.sessionId);
                            await onRefresh();
                          });
                        }}
                        aria-label="Delete session"
                        className="p-1 text-slate-400 hover:text-red-700"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Right Panel: 8-Part Consolidated Response + Evidence Reconciliation + Individual Rounds */}
          <div className="lg:col-span-7 space-y-4">
            {activeAiSession ? (
              <div className="border border-slate-200 rounded-lg bg-white divide-y divide-slate-200">
                <div className="p-4 flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="text-xs font-mono text-slate-500">
                      {activeAiSession.sessionId} · mode: {activeAiSession.mode} · outcome: {activeAiSession.stoppedReason}
                    </div>
                    <h2 className="text-sm font-semibold text-slate-900 mt-1">{activeAiSession.prompt}</h2>
                    {activeAiSession.modeRecommendationReason ? (
                      <p className="text-xs text-slate-600 mt-1">{activeAiSession.modeRecommendationReason}</p>
                    ) : null}
                  </div>
                  <div className="text-right text-xs font-mono tabular-nums text-slate-600">
                    <div>Est. Cost: ${Number(activeAiSession.estimatedTotalCostUsd ?? 0).toFixed(4)}</div>
                    <div>
                      Confidence:{' '}
                      <span className="font-semibold text-slate-900">
                        {activeAiSession.consolidated?.evidenceBasedConfidence ?? 'unverified_hypothesis'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Redaction & Echo Warnings */}
                {(activeAiSession.redactionNotes?.length > 0 ||
                  (activeAiSession.reconciledClaims ?? []).some((rc: any) => rc.sharedSingleSourceWarning)) ? (
                  <div className="px-4 py-3 bg-amber-50/70 text-xs text-amber-900 space-y-1">
                    {(activeAiSession.reconciledClaims ?? []).some((rc: any) => rc.sharedSingleSourceWarning) ? (
                      <div className="flex items-start gap-2">
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-amber-700" />
                        <span>
                          Single-source echo detected: multiple models agreed on a claim citing only one underlying
                          source. Model agreement on a single source is NOT independent verification.
                        </span>
                      </div>
                    ) : null}
                    {(activeAiSession.redactionNotes ?? []).map((note: string, idx: number) => (
                      <div key={idx} className="flex items-start gap-2">
                        <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5 text-amber-700" />
                        <span>Privacy redaction applied: {note}</span>
                      </div>
                    ))}
                  </div>
                ) : null}

                {/* 8-Part Consolidated Intelligence Response */}
                {activeAiSession.consolidated ? (
                  <div className="p-4 space-y-4 text-xs">
                    <div>
                      <div className="font-semibold text-slate-900 mb-1">1. Direct Answer</div>
                      <p className="text-slate-700 leading-relaxed whitespace-pre-wrap">
                        {activeAiSession.consolidated.directAnswer}
                      </p>
                      <p className="text-[11px] text-slate-500 mt-1">
                        Confidence rationale: {activeAiSession.consolidated.confidenceRationale}
                      </p>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <div className="font-semibold text-slate-900 mb-1">2. Areas of Agreement</div>
                        <ul className="list-disc pl-4 space-y-1 text-slate-700">
                          {(activeAiSession.consolidated.areasOfAgreement ?? []).map((item: string, idx: number) => (
                            <li key={idx}>{item}</li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <div className="font-semibold text-slate-900 mb-1">3. Disagreements &amp; Conflicts</div>
                        {(activeAiSession.consolidated.areasOfDisagreement ?? []).length === 0 ? (
                          <p className="text-slate-500">No direct contradictions recorded between models.</p>
                        ) : (
                          <ul className="list-disc pl-4 space-y-1 text-red-800">
                            {activeAiSession.consolidated.areasOfDisagreement.map((item: string, idx: number) => (
                              <li key={idx}>{item}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <div className="font-semibold text-slate-900 mb-1">4. Strongest Supporting Evidence</div>
                        {(activeAiSession.consolidated.strongestSupportingEvidence ?? []).length === 0 ? (
                          <p className="text-slate-500">No independently corroborated claims recorded yet.</p>
                        ) : (
                          <ul className="list-disc pl-4 space-y-1 text-slate-700">
                            {activeAiSession.consolidated.strongestSupportingEvidence.map((item: any, idx: number) => (
                              <li key={idx}>
                                {typeof item === 'string'
                                  ? item
                                  : `${item.statement} (${item.classification}${item.sources?.length ? ` · ${item.sources.length} source(s)` : ''})`}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                      <div>
                        <div className="font-semibold text-slate-900 mb-1">5. Alternative Approaches</div>
                        <ul className="list-disc pl-4 space-y-1 text-slate-700">
                          {(activeAiSession.consolidated.alternativeApproaches ?? []).map(
                            (item: string, idx: number) => (
                              <li key={idx}>{item}</li>
                            )
                          )}
                        </ul>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div>
                        <div className="font-semibold text-slate-900 mb-1">6. Remaining Uncertainties</div>
                        <ul className="list-disc pl-4 space-y-1 text-amber-900">
                          {(activeAiSession.consolidated.remainingUncertainties ?? []).map(
                            (item: string, idx: number) => (
                              <li key={idx}>{item}</li>
                            )
                          )}
                        </ul>
                      </div>
                      <div>
                        <div className="font-semibold text-slate-900 mb-1">7. Practical Verification Next Steps</div>
                        <ul className="list-disc pl-4 space-y-1 text-slate-700">
                          {(activeAiSession.consolidated.practicalVerificationNextSteps ?? []).map(
                            (item: string, idx: number) => (
                              <li key={idx}>{item}</li>
                            )
                          )}
                        </ul>
                      </div>
                    </div>

                    <div>
                      <div className="font-semibold text-slate-900 mb-1">8. Original Source References</div>
                      {(activeAiSession.consolidated.originalSourceReferences ?? []).length === 0 ? (
                        <p className="text-slate-500">No external documentation URLs cited in this session.</p>
                      ) : (
                        <ul className="space-y-1">
                          {activeAiSession.consolidated.originalSourceReferences.map((src: any, idx: number) => {
                            const href = safeExternalUrl(src.url);
                            return (
                              <li key={idx} className="flex items-center gap-2 text-slate-700">
                                <span className="font-mono text-[11px] text-slate-500">[{src.authority || src.provider}]</span>
                                {href ? (
                                  <a
                                    href={href}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="text-blue-700 hover:underline inline-flex items-center gap-1"
                                  >
                                    <span>{src.title || href}</span>
                                    <ExternalLink className="h-3 w-3" />
                                  </a>
                                ) : (
                                  <span>{src.title}</span>
                                )}
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </div>
                  </div>
                ) : null}

                {/* Reconciled Claims Matrix */}
                {activeAiSession.reconciledClaims?.length > 0 ? (
                  <div className="p-4">
                    <div className="text-xs font-semibold text-slate-900 mb-2">
                      Reconciled Claims &amp; Echo Detection ({activeAiSession.reconciledClaims.length})
                    </div>
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs border-collapse">
                        <thead>
                          <tr className="border-b border-slate-200 text-slate-500">
                            <th className="py-1.5 pr-3 font-medium">Claim</th>
                            <th className="py-1.5 pr-3 font-medium">Classification</th>
                            <th className="py-1.5 pr-3 font-medium">Evidence</th>
                            <th className="py-1.5 font-medium">Supporting Models</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {activeAiSession.reconciledClaims.map((rc: any) => (
                            <tr key={rc.claimId}>
                              <td className="py-2 pr-3 text-slate-800">
                                <div>{rc.statement}</div>
                                {rc.sharedSingleSourceWarning ? (
                                  <div className="text-[11px] text-amber-800 mt-0.5">
                                    Warning: Single-source echo — multiple models cited the same underlying source.
                                  </div>
                                ) : null}
                              </td>
                              <td className={`py-2 pr-3 font-mono ${classificationTextClass(rc.classification)}`}>
                                {rc.classification}
                              </td>
                              <td className={`py-2 pr-3 font-mono ${evidenceStateTextClass(rc.evidenceState)}`}>
                                {rc.evidenceState}
                              </td>
                              <td className="py-2 font-mono text-slate-600">
                                {(rc.supportingModels ?? []).join(', ') || '—'}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                ) : null}

                {/* Central Application Brain (CAB) Arbitration Gate */}
                <div className="p-4 bg-slate-50/70 space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900">
                        Central Arbitration Gate (CAB + SDIM + SecurityEngine + URAL)
                      </div>
                      <div className="text-[11px] text-slate-600">
                        Evaluates whether a candidate capability/operation informed by this session passes live authorization and resource checks without executing commands.
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500">executed: false</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <input
                      type="text"
                      value={arbCapabilityId}
                      onChange={(e) => setArbCapabilityId(e.target.value)}
                      placeholder="Capability ID (optional, e.g. cap.host.metrics)"
                      className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                    />
                    <input
                      type="text"
                      value={arbOperationId}
                      onChange={(e) => setArbOperationId(e.target.value)}
                      placeholder="Operation ID (optional)"
                      className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => void handleArbitrateSession(activeAiSession.sessionId)}
                      disabled={busyAction !== null}
                      className="px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md disabled:opacity-50"
                    >
                      {busyAction === 'arbitrate_ai' ? 'Evaluating…' : 'Evaluate Through CAB'}
                    </button>
                  </div>
                  {arbVerdict && arbVerdict.sessionId === activeAiSession.sessionId ? (
                    <div className="border border-slate-200 rounded-md bg-white p-3 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-slate-900">
                          Verdict: {arbVerdict.verdict}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500">
                          SDIM: {arbVerdict.liveSecurityStatus?.sdimLifecycleState} · URAL Contended:{' '}
                          {String(Boolean(arbVerdict.uralContentionStatus?.contended))} · Executed: false
                        </span>
                      </div>
                      <p className="text-slate-700">{arbVerdict.rationale}</p>
                      {arbVerdict.selectedTarget?.systemId ? (
                        <div className="font-mono text-[11px] text-slate-600">
                          Selected Target: {arbVerdict.selectedTarget.nodeId}/{arbVerdict.selectedTarget.systemId} (
                          {arbVerdict.selectedTarget.targetType})
                        </div>
                      ) : null}
                      {(arbVerdict.blockingReasons ?? []).length > 0 ? (
                        <ul className="list-disc pl-4 text-red-700 space-y-0.5">
                          {arbVerdict.blockingReasons.map((r: string, idx: number) => (
                            <li key={idx}>{r}</li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  ) : null}
                </div>

                {/* Individual Blind Round 0 & Collaborative Discussion Rounds */}
                <div className="p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="text-xs font-semibold text-slate-900">
                      Independent Blind Contributions &amp; Discussion Audit Trail
                    </div>
                    <button
                      type="button"
                      onClick={() => setShowIndividualRounds((v) => !v)}
                      className="text-xs text-blue-700 hover:underline"
                    >
                      {showIndividualRounds ? 'Hide Audit Trail' : 'Show Audit Trail'}
                    </button>
                  </div>
                  {showIndividualRounds ? (
                    <div className="space-y-3">
                      <div className="text-[11px] font-medium text-slate-500">
                        Round 0 — Independent Blind Responses ({activeAiSession.independentContributions?.length ?? 0})
                      </div>
                      {(activeAiSession.independentContributions ?? []).map((c: any, idx: number) => (
                        <div key={`${c.providerId}-${idx}`} className="border border-slate-200 rounded-md p-3 text-xs space-y-1.5">
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-slate-900">
                              {c.displayName} <span className="font-mono font-normal text-slate-500">({c.modelId})</span>
                            </span>
                            <span className="font-mono text-slate-500 tabular-nums">
                              {c.status} · {c.latencyMs}ms
                            </span>
                          </div>
                          {c.error ? (
                            <div className="text-red-700">{c.error}</div>
                          ) : (
                            <p className="text-slate-700 whitespace-pre-wrap">{c.proposedAnswer}</p>
                          )}
                          {c.uncertainties?.length > 0 ? (
                            <div className="text-[11px] text-slate-500">
                              Uncertainties: {c.uncertainties.join(' · ')}
                            </div>
                          ) : null}
                        </div>
                      ))}

                      {(activeAiSession.discussionRounds ?? []).map((round: any) => (
                        <div key={round.roundNumber} className="space-y-2 pt-2 border-t border-slate-100">
                          <div className="text-[11px] font-medium text-slate-500">
                            Collaborative Round {round.roundNumber} — {round.roundSummary}
                          </div>
                          {(round.contributions ?? []).map((c: any, idx: number) => (
                            <div key={`${c.providerId}-r${round.roundNumber}-${idx}`} className="border border-slate-200 rounded-md p-3 text-xs space-y-1">
                              <div className="flex items-center justify-between">
                                <span className="font-semibold text-slate-900">{c.displayName}</span>
                                <span className="font-mono text-slate-500">{c.status}</span>
                              </div>
                              <p className="text-slate-700">{c.proposedAnswer}</p>
                              {c.challengedPeerPoints?.length > 0 ? (
                                <div className="text-[11px] text-slate-600">
                                  Challenges: {c.challengedPeerPoints.join(' | ')}
                                </div>
                              ) : null}
                              {c.revisionsMade?.length > 0 ? (
                                <div className="text-[11px] text-emerald-800">
                                  Revisions: {c.revisionsMade.join(' | ')}
                                </div>
                              ) : null}
                            </div>
                          ))}
                        </div>
                      ))}
                    </div>
                  ) : null}
                </div>
              </div>
            ) : (
              <div className="border border-slate-200 rounded-lg p-8 text-center text-sm text-slate-500 bg-white">
                Submit a technical prompt on the left to start an independent blind or collaborative multi-model
                intelligence session grounded in SoSC&apos;s persistent knowledge index.
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* TAB 2: UNIVERSAL DISCOVERY & DEVICE RESEARCH */}
      {tab === 'discovery' ? (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <form
              onSubmit={handleUniversalSearch}
              className="lg:col-span-6 border border-slate-200 rounded-lg p-4 space-y-3 bg-white"
            >
              <h2 className="text-sm font-semibold text-slate-900">Universal Multi-Channel Discovery &amp; Device Research</h2>
              <p className="text-xs text-slate-600">
                Queries internal SoSC registries, GitHub repositories, Linux/AOSP sources, IETF/RFC standards, arXiv,
                Wayback archive, manufacturer docs, and Google CSE (when configured server-side) in parallel with SSRF
                and rate-limit governance.
              </p>

              {udcrDevices.length > 0 ? (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">
                    Select Observed UDCR Device (Optional)
                  </label>
                  <select
                    value={selectedUdcrId}
                    onChange={(e) => {
                      setSelectedUdcrId(e.target.value);
                      const dev = udcrDevices.find((d) => d.deviceId === e.target.value);
                      if (dev) {
                        setSearchManufacturer(dev.manufacturer ?? '');
                        setSearchModel(dev.model ?? '');
                        setSearchVid(dev.hardwareIdentifiers?.usbVendorIdHex ?? '');
                        setSearchPid(dev.hardwareIdentifiers?.usbProductIdHex ?? '');
                      }
                    }}
                    className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs bg-white"
                  >
                    <option value="">Manual device / technical query</option>
                    {udcrDevices.map((d) => (
                      <option key={d.deviceId} value={d.deviceId}>
                        {d.displayName} ({d.manufacturer} · {d.highestVerifiedStage})
                      </option>
                    ))}
                  </select>
                </div>
              ) : null}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Search Query</label>
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="e.g. FTDI FT232R USB serial protocol register map driver"
                  className="w-full rounded-md border border-slate-300 px-3 py-1.5 text-xs"
                />
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                <input
                  type="text"
                  value={searchManufacturer}
                  onChange={(e) => setSearchManufacturer(e.target.value)}
                  placeholder="Manufacturer"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={searchModel}
                  onChange={(e) => setSearchModel(e.target.value)}
                  placeholder="Model"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={searchChipset}
                  onChange={(e) => setSearchChipset(e.target.value)}
                  placeholder="Chipset / SoC"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={searchVid}
                  onChange={(e) => setSearchVid(e.target.value)}
                  placeholder="USB VID (e.g. 0403)"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
                <input
                  type="text"
                  value={searchPid}
                  onChange={(e) => setSearchPid(e.target.value)}
                  placeholder="USB PID (e.g. 6001)"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
                <input
                  type="text"
                  value={searchFirmware}
                  onChange={(e) => setSearchFirmware(e.target.value)}
                  placeholder="Firmware Version"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                />
              </div>

              <input
                type="text"
                value={searchProtocol}
                onChange={(e) => setSearchProtocol(e.target.value)}
                placeholder="Protocol hint (e.g. modbus, coap, usb_cdc, ble_gatt, mqtt)"
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
              />

              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="submit"
                  disabled={busyAction !== null}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50"
                >
                  <Search className="h-3.5 w-3.5" />
                  <span>{busyAction === 'udide_search' ? 'Searching…' : 'Universal Search Only'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleResearchDevice()}
                  disabled={busyAction !== null}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                >
                  <Globe className="h-3.5 w-3.5" />
                  <span>{busyAction === 'udide_research' ? 'Researching…' : 'Research & Persist Device Profile'}</span>
                </button>
              </div>
            </form>

            {/* Provider Coverage Matrix */}
            <div className="lg:col-span-6 border border-slate-200 rounded-lg bg-white overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between">
                <h3 className="text-xs font-semibold text-slate-900">Discovery Providers &amp; Live Status</h3>
                <span className="text-xs text-slate-500">{udideProviders.length} channels</span>
              </div>
              <div className="divide-y divide-slate-100 max-h-80 overflow-y-auto">
                {udideProviders.map((p) => (
                  <div key={p.providerId} className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs">
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900">{p.displayName}</div>
                      <div className="text-[11px] text-slate-500 font-mono">
                        {p.channelKind} · max {p.rateLimit?.maxRequestsPerMinute ?? 20}/min
                      </div>
                    </div>
                    <span
                      className={`text-xs shrink-0 ${
                        p.status === 'available' ? 'text-emerald-700 font-medium' : 'text-amber-700'
                      }`}
                    >
                      {p.status === 'available' ? 'Available' : p.status}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Search / Research Results */}
          {lastSearchSession ? (
            <div className="border border-slate-200 rounded-lg bg-white divide-y divide-slate-200">
              <div className="p-4 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-semibold text-slate-900">
                    Session {lastSearchSession.sessionId} — {lastSearchSession.deduplicatedItems?.length ?? 0} Deduplicated Results
                  </h3>
                  <div className="text-xs text-slate-500 mt-0.5 font-mono">
                    {(lastSearchSession.providerOutcomes ?? [])
                      .map((o: any) => `${o.providerId}:${o.status}(${o.itemCount})`)
                      .join(' · ')}
                  </div>
                </div>
              </div>
              <div className="divide-y divide-slate-100">
                {(lastSearchSession.deduplicatedItems ?? []).map((item: any) => {
                  const href = safeExternalUrl(item.url);
                  return (
                    <div key={item.itemId} className="p-4 text-xs space-y-1">
                      <div className="flex items-start justify-between gap-3">
                        <div className="font-medium text-slate-900">
                          {href ? (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-blue-700 hover:underline inline-flex items-center gap-1"
                            >
                              <span>{item.title}</span>
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          ) : (
                            item.title
                          )}
                        </div>
                        <span className="font-mono text-[11px] text-slate-500 shrink-0">
                          {item.providerId} · {item.sourceAuthority} · {item.license || 'Unspecified'}
                        </span>
                      </div>
                      <p className="text-slate-600">{item.summary}</p>
                      {item.sanitization?.promptInjectionDetected ? (
                        <div className="text-amber-800 flex items-center gap-1.5">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          <span>Prompt-injection pattern stripped during sanitization (stored as inert text).</span>
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>
            </div>
          ) : null}

          {/* Recent Research Sessions */}
          {researchSessions.length > 0 ? (
            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 text-xs font-semibold text-slate-900">
                Persisted Research Sessions ({researchSessions.length})
              </div>
              <div className="divide-y divide-slate-100">
                {researchSessions.slice(0, 10).map((s) => (
                  <div
                    key={s.sessionId}
                    onClick={() => setLastSearchSession(s)}
                    className="px-4 py-2.5 flex items-center justify-between text-xs cursor-pointer hover:bg-slate-50"
                  >
                    <div>
                      <span className="font-medium text-slate-900">{s.query?.query || s.sessionId}</span>
                      <span className="text-slate-500 ml-2 font-mono">({s.kind})</span>
                    </div>
                    <div className="font-mono text-slate-500 tabular-nums">
                      {s.deduplicatedItems?.length ?? 0} results · {formatIsoShort(s.startedAt)}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      ) : null}

      {/* TAB 3: KNOWLEDGE INDEX (UTKI) */}
      {tab === 'knowledge' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 space-y-4">
            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
              <div className="p-3 border-b border-slate-200 flex gap-2">
                <input
                  type="text"
                  value={entityFilter}
                  onChange={(e) => setEntityFilter(e.target.value)}
                  placeholder="Filter devices, chipsets, protocols…"
                  className="flex-1 rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <select
                  value={entityTypeFilter}
                  onChange={(e) => setEntityTypeFilter(e.target.value)}
                  className="rounded-md border border-slate-300 px-2 py-1.5 text-xs bg-white"
                >
                  <option value="ALL">All Types</option>
                  <option value="device">Device</option>
                  <option value="chipset">Chipset</option>
                  <option value="protocol">Protocol</option>
                  <option value="sdk">SDK</option>
                  <option value="driver">Driver</option>
                </select>
              </div>
              <div className="divide-y divide-slate-100 max-h-[420px] overflow-y-auto">
                {filteredEntities.length === 0 ? (
                  <div className="p-4 text-xs text-slate-500">
                    No UTKI entities match the filter. Run a device research query or add an entity below.
                  </div>
                ) : (
                  filteredEntities.map((e) => (
                    <div
                      key={e.entityId}
                      onClick={() => {
                        setSelectedEntityId(e.entityId);
                        setCompatibilityReport(null);
                        setGraphReport(null);
                        setGapResearchReport(null);
                      }}
                      className={`px-4 py-2.5 cursor-pointer hover:bg-slate-50 flex items-center justify-between gap-2 ${
                        selectedEntity?.entityId === e.entityId ? 'bg-blue-50/50' : ''
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-medium text-slate-900 truncate">{e.name}</div>
                        <div className="text-[11px] text-slate-500 font-mono truncate">
                          {e.type} · {e.manufacturer || 'Unknown OEM'} · v{e.version}
                        </div>
                      </div>
                      <span className={`text-[11px] font-mono shrink-0 ${evidenceStateTextClass(e.evidenceState)}`}>
                        {e.evidenceState}
                      </span>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Add Entity Form */}
            <form onSubmit={handleCreateEntity} className="border border-slate-200 rounded-lg p-4 space-y-2.5 bg-white">
              <h3 className="text-xs font-semibold text-slate-900">Add Documented UTKI Profile</h3>
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={newEntityType}
                  onChange={(e) => setNewEntityType(e.target.value as any)}
                  className="rounded-md border border-slate-300 px-2 py-1.5 text-xs bg-white"
                >
                  <option value="device">Device</option>
                  <option value="chipset">Chipset</option>
                  <option value="protocol">Protocol</option>
                  <option value="sdk">SDK</option>
                  <option value="driver">Driver</option>
                </select>
                <input
                  type="text"
                  value={newEntityName}
                  onChange={(e) => setNewEntityName(e.target.value)}
                  placeholder="Profile Name *"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={newEntityManufacturer}
                  onChange={(e) => setNewEntityManufacturer(e.target.value)}
                  placeholder="Manufacturer"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={newEntityModel}
                  onChange={(e) => setNewEntityModel(e.target.value)}
                  placeholder="Model"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={newEntityChipset}
                  onChange={(e) => setNewEntityChipset(e.target.value)}
                  placeholder="Chipset / ISA"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
                <input
                  type="text"
                  value={newEntityProtocols}
                  onChange={(e) => setNewEntityProtocols(e.target.value)}
                  placeholder="Protocols (comma-sep)"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                />
              </div>
              <button
                type="submit"
                disabled={busyAction !== null || !newEntityName.trim()}
                className="w-full px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                Save UTKI Entity (DOCUMENTED)
              </button>
            </form>
          </div>

          <div className="lg:col-span-7 space-y-4">
            {selectedEntity ? (
              <div className="border border-slate-200 rounded-lg bg-white divide-y divide-slate-200">
                <div className="p-4 flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="text-xs font-mono text-slate-500">
                      {selectedEntity.entityId} · {selectedEntity.type} · rev {selectedEntity.version}
                    </div>
                    <h2 className="text-base font-semibold text-slate-900 mt-0.5">{selectedEntity.name}</h2>
                    <div className={`text-xs font-mono mt-1 ${evidenceStateTextClass(selectedEntity.evidenceState)}`}>
                      Evidence State: {selectedEntity.evidenceState}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handleLoadCompatibility(selectedEntity.entityId)}
                      disabled={busyAction !== null}
                      className="px-2.5 py-1.5 text-xs font-medium text-blue-700 bg-white border border-blue-200 rounded-md hover:bg-blue-50"
                    >
                      Compatibility
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleTraverseGraph(selectedEntity.entityId)}
                      disabled={busyAction !== null}
                      className="px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50"
                    >
                      Traverse Graph
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleFillKnowledgeGaps(selectedEntity.entityId)}
                      disabled={busyAction !== null}
                      className="px-2.5 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                    >
                      {busyAction === 'fill_gaps' ? 'Researching Gaps…' : 'Fill Knowledge Gaps'}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        void runAction('del_entity', async () => {
                          await soscApi.udideDeleteEntity(selectedEntity.entityId);
                          setSelectedEntityId(null);
                          await onRefresh();
                        })
                      }
                      className="p-1.5 text-slate-400 hover:text-red-700 border border-slate-200 rounded-md"
                      aria-label="Delete entity"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <div className="p-4 grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
                  <div>
                    <div className="text-slate-500">Manufacturer</div>
                    <div className="font-medium text-slate-900">{selectedEntity.manufacturer || 'Unknown'}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">Model / Revision</div>
                    <div className="font-medium text-slate-900">
                      {selectedEntity.model || 'Unknown'} {selectedEntity.hardwareRevision ? `(${selectedEntity.hardwareRevision})` : ''}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Chipset / ISA</div>
                    <div className="font-medium text-slate-900">
                      {selectedEntity.chipset || 'Unknown'} {selectedEntity.architectureIsa ? `· ${selectedEntity.architectureIsa}` : ''}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">USB VID / PID</div>
                    <div className="font-mono text-slate-900">
                      {selectedEntity.usbVendorId || '—'} : {selectedEntity.usbProductId || '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">OS / Firmware</div>
                    <div className="font-mono text-slate-900">
                      {selectedEntity.osName || '—'} · {selectedEntity.firmwareVersion || '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500">Protocols</div>
                    <div className="font-mono text-slate-900">
                      {(selectedEntity.protocols ?? []).join(', ') || 'None recorded'}
                    </div>
                  </div>
                </div>

                {compatibilityReport && compatibilityReport.entityId === selectedEntity.entityId ? (
                  <div className="p-4 bg-slate-50/70 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">
                        Read-Only Hardware Compatibility Recommendations
                      </span>
                      <span className="font-mono text-slate-500">
                        advisoryOnly · executionAuthorityGranted: false
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500">Matched UPF Decoders: </span>
                      <span className="font-mono text-slate-900">
                        {(compatibilityReport.upfProtocolMatches ?? []).map((m: any) => m.protocolId).join(', ') || 'None'}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500">Matched Manufacturer Ecosystem (MHCR): </span>
                      <span className="text-slate-900">
                        {(compatibilityReport.mhcrMatches ?? []).map((m: any) => m.manufacturerName).join(', ') || 'None'}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500">Candidate UOIC Generic Operations: </span>
                      <span className="font-mono text-slate-900">
                        {(compatibilityReport.uoicCandidateOperations ?? [])
                          .slice(0, 6)
                          .map((o: any) => o.operationId)
                          .join(', ') || 'None'}
                      </span>
                    </div>
                  </div>
                ) : null}

                {selectedEntity.attributes?.operationalLearning ? (
                  <div className="p-4 bg-emerald-50/40 space-y-1.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">Closed-Loop Operational Learning Summary</span>
                      <span className="font-mono text-[11px] text-slate-500">grantsFutureAuthority: false</span>
                    </div>
                    <div className="grid grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
                      <div>
                        Observed Successes:{' '}
                        <span className="text-emerald-700 font-semibold">
                          {selectedEntity.attributes.operationalLearning.observedSuccessCount ?? 0}
                        </span>
                      </div>
                      <div>
                        Observed Failures:{' '}
                        <span className="text-red-700 font-semibold">
                          {selectedEntity.attributes.operationalLearning.observedFailureCount ?? 0}
                        </span>
                      </div>
                      <div>
                        Revalidation Flag:{' '}
                        <span className="text-slate-900">
                          {String(Boolean(selectedEntity.attributes.operationalLearning.needsRevalidation))}
                        </span>
                      </div>
                    </div>
                  </div>
                ) : null}

                {graphReport && graphReport.rootEntityId === selectedEntity.entityId ? (
                  <div className="p-4 bg-slate-50/70 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">
                        Multi-Hop Knowledge Graph ({graphReport.nodes?.length ?? 0} nodes · {graphReport.edges?.length ?? 0} edges)
                      </span>
                      <span className="font-mono text-[11px] text-slate-500">depth ≤ {graphReport.maxDepth}</span>
                    </div>
                    <div className="space-y-1">
                      {(graphReport.nodes ?? []).map((n: any) => (
                        <div key={n.entity.entityId} className="font-mono text-[11px] text-slate-700">
                          [hop {n.depth}] {n.entity.type}: {n.entity.name} ({n.entity.evidenceState}
                          {n.inheritedHypothesis ? ' · inherited hypothesis' : ''})
                        </div>
                      ))}
                    </div>
                    {(graphReport.priorSuccessfulMethods ?? []).length > 0 ? (
                      <div>
                        <span className="text-slate-500">Prior Successful Methods: </span>
                        <span className="font-mono text-emerald-700">
                          {graphReport.priorSuccessfulMethods.join(', ')}
                        </span>
                      </div>
                    ) : null}
                  </div>
                ) : null}

                {gapResearchReport && gapResearchReport.entityId === selectedEntity.entityId ? (
                  <div className="p-4 bg-blue-50/40 space-y-1.5 text-xs">
                    <div className="font-semibold text-slate-900">
                      Adaptive Capability Gap Discovery ({gapResearchReport.gapsDetected?.length ?? 0} gap(s))
                    </div>
                    <p className="text-slate-700">{gapResearchReport.note}</p>
                    {(gapResearchReport.gapsDetected ?? []).length > 0 ? (
                      <ul className="list-disc pl-4 text-slate-700 space-y-0.5">
                        {gapResearchReport.gapsDetected.map((g: any, idx: number) => (
                          <li key={idx}>
                            <span className="font-mono">{g.dimension}</span> ({g.field}): {g.reason}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                ) : null}

                {/* Related Graph Edges */}
                <div className="p-4 space-y-2 text-xs">
                  <div className="font-semibold text-slate-900">Relational Links &amp; Shared-Component Candidates</div>
                  {relations.filter(
                    (r) => r.fromEntityId === selectedEntity.entityId || r.toEntityId === selectedEntity.entityId
                  ).length === 0 ? (
                    <p className="text-slate-500">No relational edges recorded for this entity yet.</p>
                  ) : (
                    <ul className="space-y-1">
                      {relations
                        .filter(
                          (r) => r.fromEntityId === selectedEntity.entityId || r.toEntityId === selectedEntity.entityId
                        )
                        .map((r) => (
                          <li key={r.relationId} className="text-slate-700 font-mono text-[11px]">
                            {r.relationType} → {r.toEntityId === selectedEntity.entityId ? r.fromEntityId : r.toEntityId}{' '}
                            ({r.evidenceState}
                            {r.inheritedHypothesis ? ' · inherited hypothesis only' : ''})
                          </li>
                        ))}
                    </ul>
                  )}
                </div>

                {/* Revision History */}
                <div className="p-4 space-y-1.5 text-xs">
                  <div className="font-semibold text-slate-900">Immutable Revision History</div>
                  {(selectedEntity.revisionHistory ?? []).slice(-6).reverse().map((rev: any) => (
                    <div key={rev.version} className="flex items-center justify-between text-[11px] text-slate-600">
                      <span>
                        <span className="font-mono text-slate-900">v{rev.version}</span> · {rev.changeSummary}
                      </span>
                      <span className="font-mono text-slate-400">{formatIsoShort(rev.timestamp)}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="border border-slate-200 rounded-lg p-8 text-center text-sm text-slate-500 bg-white">
                Select or create a UTKI entity to inspect its hardware profile, evidence history, and compatibility map.
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* TAB 4: PROTOCOLS & BINARY SPECS */}
      {tab === 'protocols' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-8 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">7-Layer Protocol &amp; Binary Specification Index</h2>
              <select
                value={osiFilter}
                onChange={(e) => setOsiFilter(e.target.value)}
                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs bg-white"
              >
                <option value="ALL">All OSI Layers (1–7)</option>
                {[1, 2, 3, 4, 5, 6, 7].map((layer) => (
                  <option key={layer} value={String(layer)}>
                    Layer {layer}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-3">
              {filteredSpecs.map((spec) => (
                <div key={spec.specId} className="border border-slate-200 rounded-lg p-4 bg-white space-y-2 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-semibold text-slate-900 text-sm">{spec.name}</span>
                      <span className="ml-2 font-mono text-slate-500">
                        {spec.protocolId} · OSI Layer {spec.osiLayer} · {spec.endianness}
                      </span>
                    </div>
                    <span className={`font-mono ${evidenceStateTextClass(spec.evidenceState)}`}>
                      {spec.evidenceState}
                    </span>
                  </div>
                  <p className="text-slate-600">{spec.description}</p>
                  {spec.layerSeparation ? (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-2 border-t border-slate-100 text-[11px] text-slate-600">
                      <div>
                        <span className="font-medium text-slate-800">Reception:</span> {spec.layerSeparation.reception}
                      </div>
                      <div>
                        <span className="font-medium text-slate-800">Framing:</span> {spec.layerSeparation.framing}
                      </div>
                      <div>
                        <span className="font-medium text-slate-800">Interpretation:</span>{' '}
                        {spec.layerSeparation.interpretation}
                      </div>
                      <div>
                        <span className="font-medium text-slate-800">Execution Authority:</span>{' '}
                        <span className="font-mono text-slate-900">{spec.layerSeparation.executionAuthority}</span>
                      </div>
                    </div>
                  ) : null}
                  {spec.fields?.length > 0 ? (
                    <div className="overflow-x-auto pt-2">
                      <table className="w-full text-left text-[11px] border-collapse">
                        <thead>
                          <tr className="border-b border-slate-200 text-slate-500">
                            <th className="py-1 pr-3 font-medium">Field</th>
                            <th className="py-1 pr-3 font-medium">Offset (B)</th>
                            <th className="py-1 pr-3 font-medium">Width (bits)</th>
                            <th className="py-1 font-medium">Description</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-100">
                          {spec.fields.map((f: any, idx: number) => (
                            <tr key={idx}>
                              <td className="py-1 pr-3 font-mono text-slate-900">{f.name}</td>
                              <td className="py-1 pr-3 font-mono tabular-nums">{f.byteOffset}</td>
                              <td className="py-1 pr-3 font-mono tabular-nums">{f.bitLength}</td>
                              <td className="py-1 text-slate-600">{f.description}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          </div>

          <form
            onSubmit={handleSaveBinarySpec}
            className="lg:col-span-4 border border-slate-200 rounded-lg p-4 space-y-3 bg-white h-fit"
          >
            <h3 className="text-xs font-semibold text-slate-900">Document Protocol / Binary Specification</h3>
            <input
              type="text"
              value={specName}
              onChange={(e) => setSpecName(e.target.value)}
              placeholder="Specification Name *"
              className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
            />
            <input
              type="text"
              value={specProtocolId}
              onChange={(e) => setSpecProtocolId(e.target.value)}
              placeholder="Protocol ID (e.g. canopen_sdo) *"
              className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                value={specLayer}
                onChange={(e) => setSpecLayer(Number(e.target.value))}
                className="rounded-md border border-slate-300 px-2 py-1.5 text-xs bg-white"
              >
                {[1, 2, 3, 4, 5, 6, 7].map((l) => (
                  <option key={l} value={l}>
                    OSI Layer {l}
                  </option>
                ))}
              </select>
              <select
                value={specEndianness}
                onChange={(e) => setSpecEndianness(e.target.value as any)}
                className="rounded-md border border-slate-300 px-2 py-1.5 text-xs bg-white"
              >
                <option value="big_endian">Big Endian</option>
                <option value="little_endian">Little Endian</option>
                <option value="mixed">Mixed</option>
                <option value="not_applicable">N/A (Text)</option>
              </select>
            </div>
            <textarea
              rows={3}
              value={specSummary}
              onChange={(e) => setSpecSummary(e.target.value)}
              placeholder="Framing, checksum, state machine, or register notes…"
              className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
            />
            <button
              type="submit"
              disabled={busyAction !== null || !specName.trim() || !specProtocolId.trim()}
              className="w-full px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              Save Documented Specification
            </button>
          </form>
        </div>
      ) : null}

      {/* TAB 5: EVIDENCE & VERIFICATION CENTRE */}
      {tab === 'evidence' ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Evidence &amp; Verification Centre</h2>
              <p className="text-xs text-slate-600">
                Discovery and AI reasoning can never auto-promote a claim to VERIFIED. Only an explicit operator
                verification record with test conditions can promote a claim to VERIFIED.
              </p>
            </div>
            <select
              value={claimStateFilter}
              onChange={(e) => setClaimStateFilter(e.target.value)}
              className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs bg-white font-mono"
            >
              {EVIDENCE_STATES.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>
          </div>

          {verifyingClaimId ? (
            <form
              onSubmit={handleVerifyClaimSubmit}
              className="border border-blue-200 bg-blue-50/30 rounded-lg p-4 space-y-3 text-xs"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-900">
                  Record Verification Evidence for Claim <span className="font-mono">{verifyingClaimId}</span>
                </span>
                <button
                  type="button"
                  onClick={() => setVerifyingClaimId(null)}
                  className="text-slate-500 hover:text-slate-900"
                >
                  Cancel
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                <select
                  value={verifyOutcome}
                  onChange={(e) => setVerifyOutcome(e.target.value as any)}
                  className="rounded-md border border-slate-300 px-2 py-1.5 bg-white"
                >
                  <option value="passed">Passed (Promote to VERIFIED)</option>
                  <option value="inconclusive">Inconclusive (PARTIALLY_VERIFIED)</option>
                  <option value="failed">Failed (Mark DISPUTED)</option>
                </select>
                <select
                  value={verifyMethod}
                  onChange={(e) => setVerifyMethod(e.target.value as any)}
                  className="rounded-md border border-slate-300 px-2 py-1.5 bg-white"
                >
                  <option value="physical_hardware_test">Physical Hardware Test</option>
                  <option value="protocol_capture_validation">Protocol Capture Validation</option>
                  <option value="isolated_decoder_test">Isolated Decoder Test</option>
                  <option value="driver_conformance">Driver Conformance</option>
                </select>
                <input
                  type="text"
                  value={verifyHwRev}
                  onChange={(e) => setVerifyHwRev(e.target.value)}
                  placeholder="Hardware Rev (e.g. rev-B)"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 bg-white"
                />
                <input
                  type="text"
                  value={verifyFwVer}
                  onChange={(e) => setVerifyFwVer(e.target.value)}
                  placeholder="Firmware Ver (e.g. 2.1.4)"
                  className="rounded-md border border-slate-300 px-2.5 py-1.5 bg-white"
                />
              </div>
              <input
                type="text"
                value={verifyConditions}
                onChange={(e) => setVerifyConditions(e.target.value)}
                placeholder="Required test conditions (bench setup, interface, capture tool, pass criteria) *"
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 bg-white"
              />
              <input
                type="text"
                value={verifyNotes}
                onChange={(e) => setVerifyNotes(e.target.value)}
                placeholder="Additional verification notes (optional)"
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 bg-white"
              />
              <button
                type="submit"
                disabled={busyAction !== null || !verifyConditions.trim()}
                className="px-3.5 py-1.5 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                Commit Verification Record
              </button>
            </form>
          ) : null}

          <div className="border border-slate-200 rounded-lg bg-white overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 bg-slate-50/50">
                  <th className="py-2.5 px-4 font-medium">Entity / Attribute</th>
                  <th className="py-2.5 px-3 font-medium">Claim Value</th>
                  <th className="py-2.5 px-3 font-medium">State</th>
                  <th className="py-2.5 px-3 font-medium">Citations</th>
                  <th className="py-2.5 px-4 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredClaims.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 px-4 text-center text-slate-500">
                      No claims match this evidence state.
                    </td>
                  </tr>
                ) : (
                  filteredClaims.map((c) => (
                    <tr key={c.claimId}>
                      <td className="py-2.5 px-4">
                        <div className="font-mono text-slate-900">{c.attributeKey}</div>
                        <div className="text-[11px] font-mono text-slate-400">{c.entityId}</div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-800 max-w-md">
                        <div>{c.value}</div>
                        {c.conflictExplanation ? (
                          <div className="text-[11px] text-red-700 mt-0.5">{c.conflictExplanation}</div>
                        ) : null}
                      </td>
                      <td className={`py-2.5 px-3 font-mono ${evidenceStateTextClass(c.state)}`}>{c.state}</td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-slate-600">
                        {c.citations?.length ?? 0} src · {c.verifications?.length ?? 0} verif
                      </td>
                      <td className="py-2.5 px-4 text-right">
                        <button
                          type="button"
                          onClick={() => setVerifyingClaimId(c.claimId)}
                          className="text-xs font-medium text-blue-700 hover:underline"
                        >
                          Verify
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {/* TAB 6: OPERATIONAL MEMORY & KNOWLEDGE REUSE */}
      {tab === 'memory' ? (
        <div className="space-y-6">
          {/* 10-Step Pre-Operation Knowledge Consultation */}
          <div className="border border-slate-200 rounded-lg p-4 bg-white space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                10-Step Pre-Operation Knowledge Consultation &amp; Live Authority Check
              </h2>
              <p className="text-xs text-slate-600 mt-0.5">
                Consults existing device profiles, checks hardware/firmware revision drift, reviews prior connections
                and failures, surfaces shared-component hypotheses, and verifies LIVE SecurityEngine grants.
              </p>
            </div>
            <form onSubmit={handleConsultDevice} className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
              <input
                type="text"
                value={consultDeviceRef}
                onChange={(e) => setConsultDeviceRef(e.target.value)}
                placeholder="Device Ref / Entity ID / Name *"
                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
              />
              <input
                type="text"
                value={consultHwRev}
                onChange={(e) => setConsultHwRev(e.target.value)}
                placeholder="Current Hardware Revision"
                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
              <input
                type="text"
                value={consultFwVer}
                onChange={(e) => setConsultFwVer(e.target.value)}
                placeholder="Current Firmware Version"
                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
              <button
                type="submit"
                disabled={busyAction !== null || !consultDeviceRef.trim()}
                className="px-3.5 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                Consult Persistent Memory
              </button>
            </form>

            {consultationResult ? (
              <div className="border-t border-slate-200 pt-3 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="space-y-1.5">
                  <div>
                    <span className="text-slate-500">Profile Matched: </span>
                    <span className="font-medium text-slate-900">
                      {consultationResult.matchedEntity
                        ? `${consultationResult.matchedEntity.name} (${consultationResult.matchedEntity.evidenceState})`
                        : 'No stored profile yet'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Revision Drift: </span>
                    <span className={consultationResult.revisionDriftDetected ? 'text-amber-700 font-semibold' : 'text-emerald-700'}>
                      {consultationResult.revisionDriftDetected
                        ? consultationResult.revisionDriftNote
                        : 'None detected'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Live Authority Check: </span>
                    <span className="text-slate-900">{consultationResult.currentAuthorityCheck?.summary}</span>
                  </div>
                </div>
                <div className="space-y-1">
                  <div className="font-medium text-slate-900">Advisory Next Steps</div>
                  <ul className="list-disc pl-4 text-slate-700 space-y-0.5">
                    {(consultationResult.advisoryNextSteps ?? []).map((step: string, idx: number) => (
                      <li key={idx}>{step}</li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : null}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Connection Intelligence Store */}
            <div className="border border-slate-200 rounded-lg bg-white divide-y divide-slate-200">
              <div className="p-4">
                <h3 className="text-xs font-semibold text-slate-900">
                  Connection Intelligence Store (Secrets Strictly Stripped)
                </h3>
                <form onSubmit={handleRecordConnection} className="mt-3 grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={connDeviceRef}
                    onChange={(e) => setConnDeviceRef(e.target.value)}
                    placeholder="Device Ref *"
                    className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                  <input
                    type="text"
                    value={connMethod}
                    onChange={(e) => setConnMethod(e.target.value)}
                    placeholder="Method (e.g. usb_cdc)"
                    className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={connTransport}
                    onChange={(e) => setConnTransport(e.target.value)}
                    placeholder="Transport (usb/tcp/ble)"
                    className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                  />
                  <select
                    value={connResult}
                    onChange={(e) => setConnResult(e.target.value as any)}
                    className="rounded-md border border-slate-300 px-2 py-1.5 text-xs bg-white"
                  >
                    <option value="succeeded">Succeeded</option>
                    <option value="degraded">Degraded</option>
                    <option value="failed">Failed</option>
                  </select>
                  <input
                    type="text"
                    value={connHwRev}
                    onChange={(e) => setConnHwRev(e.target.value)}
                    placeholder="Hardware Rev"
                    className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={connFwVer}
                    onChange={(e) => setConnFwVer(e.target.value)}
                    placeholder="Firmware Ver"
                    className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                  />
                  <button
                    type="submit"
                    disabled={busyAction !== null || !connDeviceRef.trim()}
                    className="col-span-2 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                  >
                    Record Connection Intelligence
                  </button>
                </form>
              </div>
              <div className="divide-y divide-slate-100 max-h-64 overflow-y-auto">
                {connections.length === 0 ? (
                  <div className="p-4 text-xs text-slate-500">No connection records persisted yet.</div>
                ) : (
                  connections.map((c) => (
                    <div key={c.recordId} className="px-4 py-2.5 text-xs flex items-center justify-between gap-2">
                      <div>
                        <div className="font-medium text-slate-900">
                          {c.deviceIdentityRef} · <span className="font-mono">{c.connectionMethod}</span> ({c.transport})
                        </div>
                        <div className="text-[11px] font-mono text-slate-500">
                          {c.establishmentResult} · {c.evidenceState}
                          {c.requiresRevalidation ? ' · revalidation required' : ''}
                        </div>
                      </div>
                      {c.evidenceState !== 'OUTDATED' ? (
                        <button
                          type="button"
                          onClick={() =>
                            void runAction('mark_outdated', async () => {
                              await soscApi.udideMarkConnectionOutdated(c.recordId, 'Marked outdated via console');
                              await onRefresh();
                            })
                          }
                          className="text-[11px] text-amber-700 hover:underline shrink-0"
                        >
                          Mark Outdated
                        </button>
                      ) : null}
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Operational Intelligence Store */}
            <div className="border border-slate-200 rounded-lg bg-white divide-y divide-slate-200">
              <div className="p-4">
                <h3 className="text-xs font-semibold text-slate-900">
                  Operational History Store (Successes &amp; Failures — Never Grants Future Authority)
                </h3>
                <form onSubmit={handleRecordOperation} className="mt-3 grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={opName}
                    onChange={(e) => setOpName(e.target.value)}
                    placeholder="Operation Name *"
                    className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                  <input
                    type="text"
                    value={opDeviceRef}
                    onChange={(e) => setOpDeviceRef(e.target.value)}
                    placeholder="Device / Subsystem Ref *"
                    className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                  <input
                    type="text"
                    value={opPath}
                    onChange={(e) => setOpPath(e.target.value)}
                    placeholder="Approved Execution Path"
                    className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
                  />
                  <select
                    value={opOutcome}
                    onChange={(e) => setOpOutcome(e.target.value as any)}
                    className="rounded-md border border-slate-300 px-2 py-1.5 text-xs bg-white"
                  >
                    <option value="succeeded">Succeeded</option>
                    <option value="partially_succeeded">Partially Succeeded</option>
                    <option value="failed">Failed</option>
                    <option value="aborted">Aborted</option>
                  </select>
                  <input
                    type="text"
                    value={opEvidence}
                    onChange={(e) => setOpEvidence(e.target.value)}
                    placeholder="Observed evidence / error summary"
                    className="col-span-2 rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                  <button
                    type="submit"
                    disabled={busyAction !== null || !opName.trim() || !opDeviceRef.trim()}
                    className="col-span-2 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                  >
                    Record Operational Outcome
                  </button>
                </form>
              </div>
              <div className="divide-y divide-slate-100 max-h-64 overflow-y-auto">
                {operations.length === 0 ? (
                  <div className="p-4 text-xs text-slate-500">No operational outcomes persisted yet.</div>
                ) : (
                  operations.map((o) => (
                    <div key={o.recordId} className="px-4 py-2.5 text-xs">
                      <div className="flex items-center justify-between">
                        <span className="font-medium text-slate-900">
                          {o.requestedOperation} → {o.deviceOrSubsystemRef}
                        </span>
                        <span
                          className={`font-mono ${
                            o.outcome === 'succeeded' ? 'text-emerald-700' : 'text-red-700'
                          }`}
                        >
                          {o.outcome}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{o.evidenceSummary}</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Non-Granting Authority Reference Log */}
          <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-900">
                Historical Permission &amp; Revocation Reference Log
              </span>
              <span className="font-mono text-slate-500">grantsCurrentPermission: false (always)</span>
            </div>
            <div className="divide-y divide-slate-100 max-h-48 overflow-y-auto">
              {authorityLogs.length === 0 ? (
                <div className="p-4 text-xs text-slate-500">No historical authority/revocation references recorded.</div>
              ) : (
                authorityLogs.map((a) => (
                  <div key={a.referenceId} className="px-4 py-2 text-xs flex items-center justify-between gap-2">
                    <span className="text-slate-800">
                      <span className="font-mono text-slate-900">{a.eventType}</span> · {a.deviceOrSystemRef} ·{' '}
                      {a.reason || 'Recorded audit reference'}
                    </span>
                    <span className="font-mono text-slate-400 shrink-0">{formatIsoShort(a.recordedAt)}</span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      ) : null}

      {/* TAB 7: ADAPTIVE UNKNOWN-DEVICE WORKBENCH */}
      {tab === 'adaptive' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <form
            onSubmit={handleAdaptiveAnalyze}
            className="lg:col-span-5 border border-slate-200 rounded-lg p-4 space-y-3 bg-white h-fit"
          >
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Adaptive Unknown-Device Workbench</h2>
              <p className="text-xs text-slate-600 mt-0.5">
                Offline structural framing, Shannon entropy, and UPF decoder profiling for captured packet samples and
                unfamiliar hardware fingerprints. Zero live hardware commands are transmitted.
              </p>
            </div>
            <input
              type="text"
              value={adaptiveLabel}
              onChange={(e) => setAdaptiveLabel(e.target.value)}
              placeholder="Device Label (e.g. Unknown Industrial Sensor)"
              className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
            />
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={adaptiveVid}
                onChange={(e) => setAdaptiveVid(e.target.value)}
                placeholder="USB VID (hex)"
                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
              <input
                type="text"
                value={adaptivePid}
                onChange={(e) => setAdaptivePid(e.target.value)}
                placeholder="USB PID (hex)"
                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
              <input
                type="text"
                value={adaptiveChipset}
                onChange={(e) => setAdaptiveChipset(e.target.value)}
                placeholder="Chipset Hint"
                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
              />
              <input
                type="text"
                value={adaptiveInterface}
                onChange={(e) => setAdaptiveInterface(e.target.value)}
                placeholder="Interface Hint (RS-485/USB/BLE)"
                className="rounded-md border border-slate-300 px-2.5 py-1.5 text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Captured Binary Sample (Hex)</label>
              <textarea
                rows={3}
                value={adaptiveHex}
                onChange={(e) => setAdaptiveHex(e.target.value)}
                placeholder="e.g. 000100000006010300000002 (Modbus TCP) or 1201000200000040..."
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Or Captured Text Sample (UTF-8)</label>
              <input
                type="text"
                value={adaptiveUtf8}
                onChange={(e) => setAdaptiveUtf8(e.target.value)}
                placeholder='e.g. {"telemetry":"ok"}'
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={busyAction !== null}
              className="w-full px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              {busyAction === 'adaptive' ? 'Analyzing Offline…' : 'Run Isolated Offline Analysis'}
            </button>
          </form>

          <div className="lg:col-span-7">
            {adaptiveResult ? (
              <div className="border border-slate-200 rounded-lg bg-white divide-y divide-slate-200 text-xs">
                <div className="p-4 flex items-center justify-between">
                  <div>
                    <div className="font-semibold text-slate-900 text-sm">{adaptiveResult.deviceLabel}</div>
                    <div className="font-mono text-slate-500 mt-0.5">
                      Status: {adaptiveResult.isolatedValidationStatus}
                    </div>
                  </div>
                  <div className="text-right font-mono text-emerald-700">
                    <div>liveHardwareCommandsSent: {adaptiveResult.safetyBoundary?.liveHardwareCommandsSent ?? 0}</div>
                    <div>executionAuthorityGranted: false</div>
                  </div>
                </div>

                {adaptiveResult.structuralPayloadProfile ? (
                  <div className="p-4 space-y-2">
                    <div className="font-semibold text-slate-900">Offline Binary Structural Profile</div>
                    <div className="grid grid-cols-3 gap-3 font-mono tabular-nums">
                      <div>Bytes: {adaptiveResult.structuralPayloadProfile.byteLength}</div>
                      <div>Entropy: {adaptiveResult.structuralPayloadProfile.entropyBitsPerByte} bits/B</div>
                      <div>ASCII Ratio: {adaptiveResult.structuralPayloadProfile.printableAsciiRatio}</div>
                    </div>
                    <div>
                      <span className="text-slate-500">UPF Decoder Match: </span>
                      <span className="font-mono text-slate-900">
                        {adaptiveResult.structuralPayloadProfile.matchedUpfProtocolId || 'No verified decoder matched'}
                      </span>
                    </div>
                    {adaptiveResult.structuralPayloadProfile.detectedFramingHints?.length > 0 ? (
                      <ul className="list-disc pl-4 text-slate-700">
                        {adaptiveResult.structuralPayloadProfile.detectedFramingHints.map((h: string, i: number) => (
                          <li key={i}>{h}</li>
                        ))}
                      </ul>
                    ) : null}
                  </div>
                ) : null}

                <div className="p-4 space-y-1.5">
                  <div className="font-semibold text-slate-900">
                    Candidate Specifications ({adaptiveResult.candidateSpecs?.length ?? 0})
                  </div>
                  {(adaptiveResult.candidateSpecs ?? []).length === 0 ? (
                    <p className="text-slate-500">No UTKI binary specifications matched yet.</p>
                  ) : (
                    adaptiveResult.candidateSpecs.map((s: any) => (
                      <div key={s.specId} className="text-slate-700">
                        <span className="font-medium text-slate-900">{s.name}</span> (L{s.osiLayer} · {s.evidenceState})
                        — {s.matchReason}
                      </div>
                    ))
                  )}
                </div>

                <div className="p-4 space-y-1">
                  <div className="font-semibold text-slate-900">Recommended Validation Steps</div>
                  <ul className="list-disc pl-4 text-slate-700 space-y-0.5">
                    {(adaptiveResult.recommendedNextSteps ?? []).map((step: string, i: number) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : (
              <div className="border border-slate-200 rounded-lg p-8 text-center text-sm text-slate-500 bg-white">
                Provide hardware hints or a passive packet capture to analyze framing and candidate decoders offline.
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* TAB 8: PROVIDERS & GOVERNANCE */}
      {tab === 'governance' ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 border border-slate-200 rounded-lg bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200">
              <h2 className="text-sm font-semibold text-slate-900">Collaborative AI Providers</h2>
              <p className="text-xs text-slate-500 mt-0.5">
                API credentials are managed strictly server-side via environment variables (GEMINI_API_KEY,
                OPENAI_API_KEY, ANTHROPIC_API_KEY, SOSC_LOCAL_LLM_URL) and are never stored in browser UI or persisted
                state.
              </p>
            </div>
            <div className="divide-y divide-slate-100">
              {aiProviders.map((p) => (
                <div key={p.providerId} className="p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="space-y-0.5">
                    <div className="font-semibold text-slate-900">
                      {p.displayName} <span className="font-mono font-normal text-slate-500">({p.modelId})</span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">
                      {p.vendor} · {p.isExternalCloud ? 'External Cloud' : 'Local Runtime'} ·{' '}
                      {p.credentialsConfigured
                        ? 'Server Env Ready'
                        : `Set ${(p.requiredEnvVars ?? []).join(' / ') || 'server env'} to activate`}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <select
                      value={p.dataSharingPolicy}
                      onChange={(e) => void handleUpdateAiProviderPolicy(p.providerId, e.target.value as any)}
                      disabled={busyAction !== null}
                      className="rounded-md border border-slate-300 px-2 py-1 text-xs bg-white"
                    >
                      <option value="local_only">Local Only</option>
                      <option value="redacted_technical">Redacted Technical</option>
                      <option value="full_non_secret">Full Non-Secret</option>
                    </select>
                    <button
                      type="button"
                      onClick={() => void handleToggleAiProvider(p)}
                      disabled={busyAction !== null}
                      className={`px-2.5 py-1 rounded-md border text-xs font-medium ${
                        p.enabled
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                          : 'border-slate-300 bg-white text-slate-600'
                      }`}
                    >
                      {p.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <form
            onSubmit={handleSaveGovernance}
            className="lg:col-span-5 border border-slate-200 rounded-lg p-4 space-y-3 bg-white h-fit text-xs"
          >
            <h2 className="text-sm font-semibold text-slate-900">Collaboration &amp; Privacy Governance</h2>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block font-medium text-slate-700 mb-1">Default Max Rounds</label>
                <input
                  type="number"
                  min={0}
                  max={6}
                  value={govEdits.defaultMaxDiscussionRounds ?? governance.defaultMaxDiscussionRounds ?? 2}
                  onChange={(e) =>
                    setGovEdits((g) => ({ ...g, defaultMaxDiscussionRounds: Number(e.target.value) }))
                  }
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 tabular-nums"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Hard Cap Rounds</label>
                <input
                  type="number"
                  min={1}
                  max={6}
                  value={govEdits.hardCapDiscussionRounds ?? governance.hardCapDiscussionRounds ?? 4}
                  onChange={(e) => setGovEdits((g) => ({ ...g, hardCapDiscussionRounds: Number(e.target.value) }))}
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 tabular-nums"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Default Budget (USD)</label>
                <input
                  type="number"
                  step={0.05}
                  min={0.05}
                  value={govEdits.defaultSessionBudgetUsd ?? governance.defaultSessionBudgetUsd ?? 0.5}
                  onChange={(e) => setGovEdits((g) => ({ ...g, defaultSessionBudgetUsd: Number(e.target.value) }))}
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 tabular-nums"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Retention (Days)</label>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={govEdits.retentionDays ?? governance.retentionDays ?? 90}
                  onChange={(e) => setGovEdits((g) => ({ ...g, retentionDays: Number(e.target.value) }))}
                  className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 tabular-nums"
                />
              </div>
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">Default External Data-Sharing Policy</label>
              <select
                value={
                  govEdits.defaultExternalDataSharing ?? governance.defaultExternalDataSharing ?? 'redacted_technical'
                }
                onChange={(e) => setGovEdits((g) => ({ ...g, defaultExternalDataSharing: e.target.value }))}
                className="w-full rounded-md border border-slate-300 px-2.5 py-1.5 bg-white"
              >
                <option value="local_only">Local Only</option>
                <option value="redacted_technical">Redacted Technical</option>
                <option value="full_non_secret">Full Non-Secret</option>
              </select>
            </div>
            <label className="flex items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={
                  govEdits.allowBackgroundContinuousKnowledge ??
                  Boolean(governance.allowBackgroundContinuousKnowledge)
                }
                onChange={(e) =>
                  setGovEdits((g) => ({ ...g, allowBackgroundContinuousKnowledge: e.target.checked }))
                }
                className="rounded border-slate-300"
              />
              <span>Allow bounded background continuous knowledge enrichment</span>
            </label>
            <button
              type="submit"
              disabled={busyAction !== null || Object.keys(govEdits).length === 0}
              className="w-full px-3.5 py-1.5 font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              Save Governance Policy
            </button>

            <div className="pt-3 border-t border-slate-200 space-y-1 text-[11px] text-slate-600">
              <div className="font-semibold text-slate-800">UDIDE Outbound Security &amp; Compliance Boundary</div>
              <div>
                SSRF private/loopback/metadata blocker: <span className="font-mono text-emerald-700">ACTIVE</span>
              </div>
              <div>
                robots.txt &amp; per-provider rate limits: <span className="font-mono text-emerald-700">ENFORCED</span>
              </div>
              <div>
                Max payload:{' '}
                <span className="font-mono">
                  {Math.round((udideData?.securityPolicy?.maxResponseBytes ?? 524288) / 1024)} KB
                </span>{' '}
                · Timeout:{' '}
                <span className="font-mono">{udideData?.securityPolicy?.requestTimeoutMs ?? 8000} ms</span>
              </div>
            </div>
          </form>
        </div>
      ) : null}
    </div>
  );
}
