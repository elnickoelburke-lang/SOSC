import { GoogleGenAI } from '@google/genai';
import {
  OrchestrationAIProvider,
  OrchestrationObjectiveInput,
  RecommendedStep,
  StrategyRecommendation,
} from './types.js';

/**
 * Built-in Deterministic Strategy Planner.
 * Zero external dependencies — maps objectives strictly to genuinely registered capabilities.
 */
export class DeterministicRulePlanner implements OrchestrationAIProvider {
  readonly providerId = 'deterministic-rule-v1';
  readonly providerName = 'Deterministic Capability Planner (Built-In)';
  readonly providerType = 'deterministic' as const;

  isAvailable(): boolean {
    return true;
  }

  async recommendStrategy(
    objective: OrchestrationObjectiveInput,
    availableCapabilities: Array<{
      systemId: string;
      systemName: string;
      capabilityId: string;
      operations: string[];
      description: string;
      verificationStatus: string;
    }>
  ): Promise<StrategyRecommendation> {
    if (availableCapabilities.length === 0) {
      throw new Error(
        'No capabilities are currently registered. Register at least one genuine system in System Discovery before creating an execution plan.'
      );
    }

    const text = `${objective.title} ${objective.description}`.toLowerCase();
    const steps: RecommendedStep[] = [];

    const hasDiskExporter = availableCapabilities.find((c) => c.capabilityId === 'cap.workspace.file.export');
    const hasDiskInbox = availableCapabilities.find((c) => c.capabilityId === 'cap.workspace.file.receive');
    const hasHostTelemetry = availableCapabilities.find((c) => c.capabilityId === 'cap.host.telemetry');
    const hasHttpProbe = availableCapabilities.find((c) => c.capabilityId === 'cap.http.probe');
    const hasTextNorm = availableCapabilities.find((c) => c.capabilityId === 'cap.text.normalize');

    if ((text.includes('file') || text.includes('transfer') || text.includes('archive') || text.includes('disk')) && hasDiskExporter && hasDiskInbox) {
      const fileName =
        typeof objective.parameters?.fileName === 'string' && objective.parameters.fileName.trim()
          ? objective.parameters.fileName.trim()
          : '';
      if (!fileName) {
        throw new Error('Specify a real fileName parameter from .sosc-workspace/exports to run a file transfer workflow.');
      }

      steps.push(
        {
          stepId: 'step_1_export',
          title: `Read "${fileName}" from host disk exports and compute SHA-256`,
          requiredCapabilityId: 'cap.workspace.file.export',
          operationId: 'op.host.file.export',
          preferredSystemId: hasDiskExporter.systemId,
          dependsOn: [],
          inputTemplate: { fileName },
          plane: 'control',
        },
        {
          stepId: 'step_2_receive',
          title: `Transfer "${fileName}" over Data Plane and commit to disk inbox`,
          requiredCapabilityId: 'cap.workspace.file.receive',
          operationId: 'op.inbox.file.receive',
          preferredSystemId: hasDiskInbox.systemId,
          dependsOn: ['step_1_export'],
          inputTemplate: {
            fileName: '$ref:step_1_export.fileName',
            contentBase64: '$ref:step_1_export.contentBase64',
            expectedSha256: '$ref:step_1_export.sha256',
            sourceSystemId: hasDiskExporter.systemId,
          },
          plane: 'data',
        },
        {
          stepId: 'step_3_verify',
          title: `Re-read "${fileName}" from disk inbox to verify SHA-256 integrity`,
          requiredCapabilityId: 'cap.workspace.file.receive',
          operationId: 'op.inbox.file.verify',
          preferredSystemId: hasDiskInbox.systemId,
          dependsOn: ['step_2_receive'],
          inputTemplate: {
            fileName: '$ref:step_1_export.fileName',
            expectedSha256: '$ref:step_1_export.sha256',
          },
          plane: 'control',
        }
      );

      return {
        providerName: this.providerName,
        providerType: 'deterministic',
        summary: '3-step real disk-to-disk transfer (Read & SHA-256 -> Data-Plane Commit -> Disk Re-Read Verification).',
        steps,
        confidenceNote: 'Mapped deterministically from registered local_host disk capabilities.',
      };
    }

    if ((text.includes('http') || text.includes('rest') || text.includes('probe') || text.includes('web') || text.includes('url')) && hasHttpProbe) {
      steps.push({
        stepId: 'step_1_http_probe',
        title: 'Execute live outbound HTTP GET probe',
        requiredCapabilityId: 'cap.http.probe',
        operationId: 'op.rest.get',
        preferredSystemId: hasHttpProbe.systemId,
        dependsOn: [],
        inputTemplate: {
          path: typeof objective.parameters?.path === 'string' && objective.parameters.path.trim() ? objective.parameters.path : '/',
        },
        plane: 'control',
      });
      return {
        providerName: this.providerName,
        providerType: 'deterministic',
        summary: 'Live outbound HTTP GET probe via GenericRestConnector.',
        steps,
        confidenceNote: 'Mapped deterministically to cap.http.probe.',
      };
    }

    if ((text.includes('normalize') || text.includes('text') || text.includes('digest') || text.includes('hash')) && hasTextNorm) {
      steps.push({
        stepId: 'step_1_normalize',
        title: 'Normalize text and compute SHA-256 digest via External SDK',
        requiredCapabilityId: 'cap.text.normalize',
        operationId: 'op.sdk.normalize',
        preferredSystemId: hasTextNorm.systemId,
        dependsOn: [],
        inputTemplate: {
          text:
            typeof objective.parameters?.text === 'string' && objective.parameters.text.trim()
              ? objective.parameters.text
              : objective.description,
        },
        plane: 'control',
      });
      return {
        providerName: this.providerName,
        providerType: 'deterministic',
        summary: 'External SDK deterministic text normalization and SHA-256 digest workflow.',
        steps,
        confidenceNote: 'Mapped deterministically to cap.text.normalize.',
      };
    }

    if ((text.includes('host') || text.includes('telemetry') || text.includes('memory') || text.includes('cpu') || text.includes('uptime')) && hasHostTelemetry) {
      steps.push({
        stepId: 'step_1_host_telemetry',
        title: 'Query live OS CPU, memory, and uptime telemetry from node:os',
        requiredCapabilityId: 'cap.host.telemetry',
        operationId: 'op.host.telemetry.read',
        preferredSystemId: hasHostTelemetry.systemId,
        dependsOn: [],
        inputTemplate: {},
        plane: 'control',
      });
      return {
        providerName: this.providerName,
        providerType: 'deterministic',
        summary: 'Live host OS telemetry acquisition.',
        steps,
        confidenceNote: 'Mapped deterministically to cap.host.telemetry.',
      };
    }

    throw new Error(
      `No registered capabilities matched "${objective.title}". Currently registered capabilities: ${availableCapabilities
        .map((c) => c.capabilityId)
        .join(', ')}.`
    );
  }
}

/**
 * Optional Server-Side Gemini AI Provider using @google/genai Interactions API.
 * Strictly advisory: recommends candidate steps from genuinely registered capabilities
 * which MUST still pass deterministic schema, capability, and SecurityEngine enforcement.
 */
export class GeminiStrategyPlanner implements OrchestrationAIProvider {
  readonly providerId = 'gemini-4-hydrogen';
  readonly providerName = 'Gemini Strategy Advisor (Server-Side Advisory)';
  readonly providerType = 'ai_assisted' as const;

  isAvailable(): boolean {
    const key = process.env.GEMINI_API_KEY;
    return Boolean(key && key.trim() && key !== 'MY_GEMINI_API_KEY');
  }

  async recommendStrategy(
    objective: OrchestrationObjectiveInput,
    availableCapabilities: Array<{
      systemId: string;
      systemName: string;
      capabilityId: string;
      operations: string[];
      description: string;
      verificationStatus: string;
    }>
  ): Promise<StrategyRecommendation> {
    if (!this.isAvailable()) {
      throw new Error('GEMINI_API_KEY is not configured on the server.');
    }
    if (availableCapabilities.length === 0) {
      throw new Error('No capabilities are registered in the registry.');
    }

    const ai = new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });

    const prompt = [
      'Translate the following systems coordination objective into a JSON execution strategy using ONLY the registered capabilities listed below.',
      'Do NOT invent capabilityIds, operationIds, or systemIds.',
      `Objective Title: ${objective.title}`,
      `Objective Description: ${objective.description}`,
      `Parameters: ${JSON.stringify(objective.parameters ?? {})}`,
      `Registered Capabilities: ${JSON.stringify(availableCapabilities)}`,
    ].join('\n');

    const interaction = await ai.interactions.create({
      model: 'gemini-4-hydrogen',
      input: prompt,
      system_instruction:
        'You are a systems orchestration planner for UIF v1.0. Output a valid JSON plan referencing only provided capabilities and operations. You cannot authorize operations; deterministic security checks occur downstream.',
      store: false,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            summary: { type: 'string' },
            steps: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  stepId: { type: 'string' },
                  title: { type: 'string' },
                  requiredCapabilityId: { type: 'string' },
                  operationId: { type: 'string' },
                  preferredSystemId: { type: 'string' },
                  dependsOn: { type: 'array', items: { type: 'string' } },
                  inputTemplateJson: { type: 'string' },
                  plane: { type: 'string', enum: ['control', 'data'] },
                },
                required: [
                  'stepId',
                  'title',
                  'requiredCapabilityId',
                  'operationId',
                  'dependsOn',
                  'inputTemplateJson',
                  'plane',
                ],
              },
            },
          },
          required: ['summary', 'steps'],
        },
      },
    });

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      throw new Error('Gemini strategy advisor returned an empty response.');
    }

    const parsed = JSON.parse(rawText) as {
      summary: string;
      steps: Array<{
        stepId: string;
        title: string;
        requiredCapabilityId: string;
        operationId: string;
        preferredSystemId?: string;
        dependsOn: string[];
        inputTemplateJson: string;
        plane: 'control' | 'data';
      }>;
    };

    const steps: RecommendedStep[] = parsed.steps.map((s) => {
      let inputTemplate: Record<string, unknown> = {};
      try {
        inputTemplate = JSON.parse(s.inputTemplateJson || '{}') as Record<string, unknown>;
      } catch {
        inputTemplate = {};
      }
      return {
        stepId: s.stepId,
        title: s.title,
        requiredCapabilityId: s.requiredCapabilityId,
        operationId: s.operationId,
        preferredSystemId: s.preferredSystemId,
        dependsOn: Array.isArray(s.dependsOn) ? s.dependsOn : [],
        inputTemplate,
        plane: s.plane === 'data' ? 'data' : 'control',
      };
    });

    return {
      providerName: this.providerName,
      providerType: 'ai_assisted',
      summary: parsed.summary,
      steps,
      confidenceNote: 'AI-recommended strategy; must pass deterministic capability, schema, and security validation.',
    };
  }
}
