import { useEffect, useState } from 'react';
import { Lock, X } from 'lucide-react';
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
      className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="operator-auth-title"
    >
      <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg shadow-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-blue-700" />
            <h2 id="operator-auth-title" className="text-sm font-semibold text-slate-900">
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
            className="p-1 text-slate-400 hover:text-slate-700 rounded"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4 text-xs">
          <p className="text-slate-600 leading-relaxed">
            {mode === 'unclaimed'
              ? 'Create the primary operator password for this SoSC instance. It is salted and hashed with scrypt on the server and permanently locks first-run setup. Session tokens stay in memory only.'
              : mode === 'env_passcode'
                ? 'Server-side SOSC_OPERATOR_PASSCODE enforcement is active. Enter your operator ID and passcode to authorize state-mutating operations.'
                : 'Sign in with the claimed operator credentials to authorize discovery, registration, messaging, security, and orchestration mutations.'}
          </p>

          {error ? (
            <div className="px-3.5 py-2.5 rounded border border-red-200 bg-red-50/60 text-red-900">
              {error}
            </div>
          ) : null}

          <label className="block space-y-1">
            <span className="text-slate-700 font-medium">Operator ID</span>
            <input
              type="text"
              value={operatorId}
              onChange={(e) => setOperatorId(e.target.value)}
              required
              autoComplete="username"
              placeholder="operator.admin"
              className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </label>

          <label className="block space-y-1">
            <span className="text-slate-700 font-medium">
              {mode === 'env_passcode' ? 'Operator Passcode' : 'Password'}
            </span>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoComplete={mode === 'unclaimed' ? 'new-password' : 'current-password'}
              placeholder={mode === 'unclaimed' ? 'Minimum 10 characters' : 'Enter password'}
              className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </label>

          {mode === 'unclaimed' ? (
            <label className="block space-y-1">
              <span className="text-slate-700 font-medium">Confirm Password</span>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                autoComplete="new-password"
                placeholder="Re-enter password"
                className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </label>
          ) : null}

          <div className="pt-2 flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              {submitting
                ? 'Verifying...'
                : mode === 'unclaimed'
                  ? 'Claim Admin Password & Sign In'
                  : 'Sign In'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
