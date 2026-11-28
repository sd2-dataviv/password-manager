import { useState, type FormEvent } from 'react';
import type { HostInfo, VaultApi } from '../lib/api';
import { fingerprint, normalizeFingerprint, signText, trustMessage, type AdminSigningKey } from '../lib/fleet';

interface ConfirmFingerprintProps {
  api: VaultApi;
  host: HostInfo;
  signingKey: AdminSigningKey;
  onTrusted: (host: HostInfo) => void;
}

/**
 * The admin types the fingerprint the machine printed. It must match the key the server says the
 * machine sent; only then is the key signed. This is what stops a compromised server from
 * slipping in its own key and later reading the password hashes meant for the machine.
 */
export function ConfirmFingerprint({ api, host, signingKey, onTrusted }: ConfirmFingerprintProps) {
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const expected = await fingerprint(host.agent_public_key);
    if (normalizeFingerprint(value) !== expected) {
      setError(
        "That doesn't match the key this machine sent. Check for typos. If it still doesn't match, " +
          'someone may be interfering with the enrollment: remove this machine and enroll it again.',
      );
      return;
    }
    setBusy(true);
    try {
      const signature = await signText(signingKey, trustMessage(host.id, host.agent_public_key));
      onTrusted(await api.trustHost(host.id, signature));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not confirm the machine.');
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={onSubmit}>
      <div className="field">
        <label htmlFor="agent-fingerprint">Agent key fingerprint printed on the machine</label>
        <input
          id="agent-fingerprint"
          className="mono"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder="SHA256:…"
          autoComplete="off"
          spellCheck={false}
          required
        />
        <p className="meta">
          Shown by <code>pm-agent enroll</code>, or later by <code>sudo pm-agent status</code> on the machine.
        </p>
      </div>
      {error && (
        <p className="form-error" role="alert">
          {error}
        </p>
      )}
      <footer className="modal-footer">
        <span className="spacer" />
        <button type="submit" className="btn btn-primary" disabled={busy || !value.trim()}>
          {busy ? 'Confirming…' : 'Confirm machine'}
        </button>
      </footer>
    </form>
  );
}
