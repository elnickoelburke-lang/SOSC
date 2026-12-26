import { Lock, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { OperatorAuthStatus, soscApi } from '../api';

interface AuthModalProps {
  open: boolean;
  authStatus: OperatorAuthStatus | null;
  onClose: () => void;
  onAuthenticated: () => Promise<void>;
}

export function AuthModal({ open, authStatus, onClose, onAuthenticated }: AuthModalProps) {
  const mode = authStatus?.mode ?? 'unclaimed';
  const [operatorId, setOperatorId] = useState(authStatus?.claimedOperatorId ?? 'operator.admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setOperatorId(authStatus?.claimedOperatorId ?? 'operator.admin');
      setPassword('');
      setConfirmPassword('');
      setError(null);
    }
  }, [open, authStatus?.claimedOperatorId, mode]);

  if (!open) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (mode === 'unclaimed') {
      if (password.length < 10) {
        setError('Operator password must be at least 10 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      if (mode === 'unclaimed') {
        await soscApi.claimOperator(operatorId.trim(), password);
      } else {
        await soscApi.loginOperator(operatorId.trim() || undefined, password);
      }
      setPassword('');
      setConfirmPassword('');
      await onAuthenticated();
      onClose();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="operator-auth-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-md bg-[#0e1525] border border-slate-700/60 rounded-xl shadow-2xl overflow-hidden text-slate-100">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Lock className="h-4 w-4 text-sky-400" />
            <h2 id="operator-auth-title" className="text-base font-semibold text-slate-100">
              {mode === 'unclaimed'
                ? 'First-Run Operator Setup'
                : mode === 'env_passcode'
                  ? 'Operator Passcode Sign-In'
                  : 'Operator Sign-In'}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close authentication modal"
            className="p-1.5 text-slate-400 hover:text-slate-100 rounded-lg transition-colors cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4 text-sm">
          <p className="text-slate-300 leading-relaxed text-[13px]">
            {mode === 'unclaimed'
              ? 'Create the primary operator password for this SoSC instance. It is salted and hashed on the server and permanently locks first-run setup.'
              : mode === 'env_passcode'
                ? 'Server-side operator passcode enforcement is active. Enter your operator ID and passcode to authorize configuration and task execution.'
                : 'Sign in with your operator credentials to issue commands in IOR and manage policies in ATLAS and Advanced Settings.'}
          </p>

          {error ? (
            <div className="px-3.5 py-2.5 rounded-lg border border-rose-500/40 bg-rose-950/50 text-rose-200 text-xs">
              {error}
            </div>
          ) : null}

          <label className="block space-y-1.5">
            <span className="text-slate-300 text-xs font-medium">Operator ID</span>
            <input
              type="text"
              value={operatorId}
              onChange={(e) => setOperatorId(e.target.value)}
              required
              autoComplete="username"
              placeholder="operator.admin"
              className="w-full px-3.5 py-2.5 bg-[#070b14] border border-slate-700/70 rounded-lg font-mono text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-400"
            />
          </label>

          <label className="block space-y-1.5">
            <span className="text-slate-300 text-xs font-medium">
              {mode === 'env_passcode' ? 'Operator Passcode' : 'Password'}
            </span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoComplete={mode === 'unclaimed' ? 'new-password' : 'current-password'}
              placeholder={mode === 'unclaimed' ? 'Minimum 10 characters' : 'Enter password'}
              className="w-full px-3.5 py-2.5 bg-[#070b14] border border-slate-700/70 rounded-lg text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-400"
            />
          </label>

          {mode === 'unclaimed' ? (
            <label className="block space-y-1.5">
              <span className="text-slate-300 text-xs font-medium">Confirm Password</span>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                autoComplete="new-password"
                placeholder="Re-enter password"
                className="w-full px-3.5 py-2.5 bg-[#070b14] border border-slate-700/70 rounded-lg text-sm text-slate-100 placeholder-slate-500 focus:outline-none focus:border-sky-400"
              />
            </label>
          ) : null}

          <div className="pt-2 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-medium text-slate-300 border border-slate-700 rounded-lg hover:bg-slate-800/70 transition-colors cursor-pointer whitespace-nowrap"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 text-xs font-semibold text-slate-950 bg-sky-400 hover:bg-sky-300 rounded-lg disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              {submitting
                ? 'Verifying...'
                : mode === 'unclaimed'
                  ? 'Create Operator & Sign In'
                  : 'Sign In'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
