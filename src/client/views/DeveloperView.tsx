import { useState } from 'react';
import { soscApi } from '../api';
import { SectionHeader, StatusText } from '../components/StatusLabel';

interface DeveloperViewProps {
  data: any;
  onRefresh: () => Promise<void>;
}

export function DeveloperView({ data, onRefresh }: DeveloperViewProps) {
  const [selectedExample, setSelectedExample] = useState('host_runtime');
  const [jsonText, setJsonText] = useState<string>(() =>
    data?.examples?.host_runtime ? JSON.stringify(data.examples.host_runtime, null, 2) : ''
  );
  const [validationResult, setValidationResult] = useState<any>(null);
  const [registerFeedback, setRegisterFeedback] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!data) {
    return <div className="py-12 text-sm text-slate-500">Loading developer specification and SDK documentation...</div>;
  }

  const { docs, examples } = data;
  const fallbackKey = Object.keys(examples)[0] ?? 'host_runtime';
  const activeKey = examples[selectedExample] ? selectedExample : fallbackKey;
  const activeJson = jsonText || JSON.stringify(examples[activeKey], null, 2);

  function loadExample(key: string) {
    setSelectedExample(key);
    setJsonText(JSON.stringify(examples[key], null, 2));
    setValidationResult(null);
    setRegisterFeedback(null);
  }

  async function handleValidate() {
    setBusy(true);
    setRegisterFeedback(null);
    try {
      const parsed = JSON.parse(activeJson);
      const res = await soscApi.validateContract(parsed);
      setValidationResult(res);
    } catch (err) {
      setValidationResult({
        valid: false,
        versionCompatible: false,
        issues: [{ path: '/', keyword: 'jsonParse', message: (err as Error).message }],
        warnings: [],
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleRegisterContract() {
    setBusy(true);
    setRegisterFeedback(null);
    try {
      const parsed = JSON.parse(activeJson);
      const res = await soscApi.registerCustomContract(parsed, true);
      await onRefresh();
      setRegisterFeedback(
        `Registered system "${res.record.systemId}" (${res.capabilities.length} capability declaration(s)) directly via USIC v${res.record.contract.contractVersion}.`
      );
    } catch (err) {
      setRegisterFeedback(`Registration failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <SectionHeader
        title="Developer Environment"
        description="USIC v1.0 contract specification, live JSON Schema Draft-07 validator, BaseConnector SDK lifecycle documentation, and third-party integration reference."
      />

      {/* Interactive Contract Validator & Direct Registration */}
      <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">USIC v1.0 Contract Validator &amp; Sandbox Tester</h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Validate any custom USIC JSON contract against Ajv JSON Schema Draft-07, SemVer compatibility, and cross-field referential integrity.
            </p>
          </div>
          <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-md">
            {Object.keys(examples).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => loadExample(key)}
                className={`px-2.5 py-1 text-xs font-medium rounded capitalize ${
                  selectedExample === key ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                }`}
              >
                {key}
              </button>
            ))}
          </div>
        </div>

        <textarea
          value={activeJson}
          onChange={(e) => setJsonText(e.target.value)}
          rows={14}
          spellCheck={false}
          className="w-full p-3 font-mono text-xs bg-slate-50 border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
        />

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={busy}
            onClick={handleValidate}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
          >
            Validate Contract Schema
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleRegisterContract}
            className="px-4 py-2 text-xs font-medium text-slate-900 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
          >
            Validate &amp; Register to Registry
          </button>
        </div>

        {registerFeedback ? (
          <div className="p-3 rounded border border-blue-200 bg-blue-50/50 text-xs text-blue-900">
            {registerFeedback}
          </div>
        ) : null}

        {validationResult ? (
          <div
            className={`p-4 rounded border text-xs space-y-2 ${
              validationResult.valid
                ? 'border-emerald-200 bg-emerald-50/50 text-emerald-950'
                : 'border-red-200 bg-red-50/50 text-red-950'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold">
                {validationResult.valid ? 'Contract is valid USIC v1.0' : 'Contract validation failed'}
              </span>
              <StatusText
                label={`versionCompatible=${String(validationResult.versionCompatible)}`}
                mono
                tone={validationResult.versionCompatible ? 'positive' : 'negative'}
              />
            </div>
            {validationResult.issues.length > 0 ? (
              <ul className="list-disc pl-5 space-y-1 font-mono">
                {validationResult.issues.map((iss: any, idx: number) => (
                  <li key={idx}>
                    {iss.path} ({iss.keyword}): {iss.message}
                  </li>
                ))}
              </ul>
            ) : null}
            {validationResult.warnings.length > 0 ? (
              <div className="text-amber-800">Warnings: {validationResult.warnings.join(' · ')}</div>
            ) : null}
          </div>
        ) : null}
      </section>

      {/* Connector Lifecycle Specification & Compatibility Guidance */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900">Connector SDK Lifecycle Specification</h2>
          </div>
          <div className="divide-y divide-slate-100 text-xs">
            {docs.connectorLifecycle.map((step: any) => (
              <div key={step.phase} className="px-5 py-3">
                <div className="font-mono font-medium text-blue-700">
                  {step.phase}. {step.method}
                </div>
                <div className="text-slate-600 mt-0.5">{step.description}</div>
              </div>
            ))}
          </div>
        </section>

        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-5 text-xs">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 mb-2">Authentication &amp; Least-Privilege Rules</h2>
            <ul className="space-y-1.5 text-slate-600 list-disc pl-4">
              {docs.authenticationRequirements.map((item: string, idx: number) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>
          <div className="pt-4 border-t border-slate-200">
            <h2 className="text-sm font-semibold text-slate-900 mb-2">Version &amp; Extension Compatibility</h2>
            <ul className="space-y-1.5 text-slate-600 list-disc pl-4">
              {docs.compatibilityGuidance.map((item: string, idx: number) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>
        </section>
      </div>

      {/* Reference Adapter Example */}
      <section className="border border-slate-200 rounded-lg bg-white overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">External Connector SDK Example (Zero Core Edits)</h2>
          <span className="font-mono text-xs text-slate-500">extends BaseConnector</span>
        </div>
        <pre className="p-5 text-xs font-mono text-slate-800 bg-slate-50 overflow-x-auto leading-relaxed">
          {docs.sampleAdapterCode}
        </pre>
      </section>
    </div>
  );
}
