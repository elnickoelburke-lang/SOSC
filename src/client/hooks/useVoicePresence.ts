import { useCallback, useEffect, useRef, useState } from 'react';

export interface VoicePresenceController {
  sttSupported: boolean;
  ttsSupported: boolean;
  voiceEnabled: boolean;
  listening: boolean;
  speaking: boolean;
  speechEnergy: number;
  interimTranscript: string;
  toggleVoiceEnabled: () => void;
  startListening: (onFinalTranscript: (text: string) => void) => void;
  stopListening: () => void;
  speak: (text: string, onEnd?: () => void) => void;
  stopSpeaking: () => void;
}

export function useVoicePresence(): VoicePresenceController {
  const sttSupported =
    typeof window !== 'undefined' &&
    Boolean((window as any).SpeechRecognition || (window as any).webkitSpeechRecognition);
  const ttsSupported = typeof window !== 'undefined' && 'speechSynthesis' in window;

  const [voiceEnabled, setVoiceEnabled] = useState(true);
  const [listening, setListening] = useState(false);
  const [speaking, setSpeaking] = useState(false);
  const [speechEnergy, setSpeechEnergy] = useState(0);
  const [interimTranscript, setInterimTranscript] = useState('');

  const recognitionRef = useRef<any>(null);
  const fallbackTimerRef = useRef<number | null>(null);

  const stopSpeaking = useCallback(() => {
    if (fallbackTimerRef.current) {
      window.clearTimeout(fallbackTimerRef.current);
      fallbackTimerRef.current = null;
    }
    if (ttsSupported) {
      try {
        window.speechSynthesis.cancel();
      } catch {
        // Ignore synthesis cancel failures
      }
    }
    setSpeaking(false);
    setSpeechEnergy(0);
  }, [ttsSupported]);

  const stopListening = useCallback(() => {
    if (recognitionRef.current) {
      try {
        recognitionRef.current.stop();
      } catch {
        // Ignore stop errors
      }
      recognitionRef.current = null;
    }
    setListening(false);
    setInterimTranscript('');
  }, []);

  const startListening = useCallback(
    (onFinalTranscript: (text: string) => void) => {
      stopSpeaking();
      if (!sttSupported) return;
      const SpeechRec = (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition;
      if (!SpeechRec) return;

      try {
        const rec = new SpeechRec();
        rec.lang = 'en-US';
        rec.interimResults = true;
        rec.continuous = false;
        recognitionRef.current = rec;
        setListening(true);

        rec.onresult = (ev: any) => {
          const transcript = Array.from(ev.results)
            .map((r: any) => r[0]?.transcript ?? '')
            .join('')
            .trim();
          setInterimTranscript(transcript);
          const last = ev.results[ev.results.length - 1];
          if (last?.isFinal && transcript) {
            setListening(false);
            setInterimTranscript('');
            recognitionRef.current = null;
            onFinalTranscript(transcript);
          }
        };
        rec.onerror = () => {
          setListening(false);
          setInterimTranscript('');
          recognitionRef.current = null;
        };
        rec.onend = () => {
          setListening(false);
          recognitionRef.current = null;
        };
        rec.start();
      } catch {
        setListening(false);
      }
    },
    [stopSpeaking, sttSupported]
  );

  const speak = useCallback(
    (text: string, onEnd?: () => void) => {
      stopSpeaking();
      const trimmed = text.trim();
      if (!trimmed) return;

      if (!voiceEnabled || !ttsSupported) {
        setSpeaking(true);
        setSpeechEnergy(0.75);
        const dur = Math.min(4500, Math.max(1400, trimmed.length * 32));
        fallbackTimerRef.current = window.setTimeout(() => {
          setSpeaking(false);
          setSpeechEnergy(0);
          onEnd?.();
        }, dur);
        return;
      }

      try {
        const utter = new SpeechSynthesisUtterance(trimmed);
        utter.rate = 1.02;
        utter.pitch = 1.0;
        utter.onstart = () => {
          setSpeaking(true);
          setSpeechEnergy(0.85);
        };
        utter.onboundary = () => {
          setSpeechEnergy(0.6 + Math.random() * 0.45);
        };
        utter.onend = () => {
          setSpeaking(false);
          setSpeechEnergy(0);
          onEnd?.();
        };
        utter.onerror = () => {
          setSpeaking(false);
          setSpeechEnergy(0);
          onEnd?.();
        };
        window.speechSynthesis.speak(utter);
      } catch {
        setSpeaking(false);
        setSpeechEnergy(0);
        onEnd?.();
      }
    },
    [stopSpeaking, ttsSupported, voiceEnabled]
  );

  const toggleVoiceEnabled = useCallback(() => {
    setVoiceEnabled((prev) => {
      const next = !prev;
      if (!next) stopSpeaking();
      return next;
    });
  }, [stopSpeaking]);

  useEffect(() => {
    return () => {
      stopSpeaking();
      stopListening();
    };
  }, [stopListening, stopSpeaking]);

  return {
    sttSupported,
    ttsSupported,
    voiceEnabled,
    listening,
    speaking,
    speechEnergy,
    interimTranscript,
    toggleVoiceEnabled,
    startListening,
    stopListening,
    speak,
    stopSpeaking,
  };
}
