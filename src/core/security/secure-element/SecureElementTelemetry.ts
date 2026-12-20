import { AdaptiveIntelligenceEngine } from '../../saie/engine.js';
import { SecureElementVerificationEnvironment } from './SecureElementProvider.js';

export interface SecureElementTelemetryEvent {
  eventId: string;
  timestamp: string;
  kind:
    | 'reader_discovery'
    | 'enrollment'
    | 'challenge_verified'
    | 'challenge_rejected'
    | 'replay_rejected'
    | 'sim_swap_detected'
    | 'card_removed'
    | 'key_rotated'
    | 'credential_revoked'
    | 'session_recovered'
    | 'ural_contention';
  secureElementId?: string;
  readerId?: string;
  deviceNodeId: string;
  verificationEnvironment: SecureElementVerificationEnvironment;
  succeeded: boolean;
  latencyMs: number;
  summary: string;
}

export class SecureElementTelemetry {
  private events: SecureElementTelemetryEvent[] = [];
  private replayRejectionCount = 0;
  private simSwapAlertCount = 0;
  private verifiedChallengeCount = 0;
  private failedChallengeCount = 0;
  private sessionRecoveryCount = 0;

  constructor(private readonly saie?: AdaptiveIntelligenceEngine) {}

  async record(
    event: Omit<SecureElementTelemetryEvent, 'eventId' | 'timestamp'>
  ): Promise<SecureElementTelemetryEvent> {
    const full: SecureElementTelemetryEvent = {
      ...event,
      eventId: `setel_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
    };
    this.events.unshift(full);
    if (this.events.length > 200) {
      this.events = this.events.slice(0, 200);
    }

    if (event.kind === 'replay_rejected') this.replayRejectionCount += 1;
    if (event.kind === 'sim_swap_detected') this.simSwapAlertCount += 1;
    if (event.kind === 'challenge_verified') this.verifiedChallengeCount += 1;
    if (event.kind === 'challenge_rejected') this.failedChallengeCount += 1;
    if (event.kind === 'session_recovered') this.sessionRecoveryCount += 1;

    if (this.saie) {
      await this.saie.recordOutcomeFeedback({
        actorId: 'sosc.secure_element',
        sourceNodeId: event.deviceNodeId,
        systemId: event.secureElementId ?? 'secure-element://uicc/slot-1',
        capabilityId: 'cap.security.secure_element_uicc',
        resourceKey: 'secure-element://uicc/slot-1',
        actionType: 'security_attestation',
        succeeded: event.succeeded,
        latencyMs: Math.max(1, event.latencyMs),
        contextFeatures: {
          assuranceTier:
            event.verificationEnvironment === 'physical_hardware'
              ? 'tier3_secure_element'
              : 'tier0_software',
        },
        note: `[${event.verificationEnvironment}] ${event.kind}: ${event.summary}`,
      });
    }

    return full;
  }

  getSummary() {
    return {
      verifiedChallengeCount: this.verifiedChallengeCount,
      failedChallengeCount: this.failedChallengeCount,
      replayRejectionCount: this.replayRejectionCount,
      simSwapAlertCount: this.simSwapAlertCount,
      sessionRecoveryCount: this.sessionRecoveryCount,
      recentEvents: this.events.slice(0, 40),
    };
  }
}
