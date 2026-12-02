import { useEffect, useState, type FormEvent } from 'react';
import type { EnrollmentToken, HostInfo, VaultApi } from '../lib/api';
import { CLIPBOARD_CLEAR_MS, copySecret } from '../lib/clipboard';
import { enrollmentCommand, startCommand, type AdminSigningKey, type MachinePlatform } from '../lib/fleet';
import { formatRelative } from '../lib/format';
import { ConfirmFingerprint } from './ConfirmFingerprint';
import { Icon } from './Icon';
import { Modal } from './Modal';
import { useToast } from './Toast';

const POLL_MS = 3000;

type Step =
  | { kind: 'name' }
  | { kind: 'command'; token: EnrollmentToken & { token: string } }
  | { kind: 'confirm'; host: HostInfo };

interface AddMachineDialogProps {
  api: VaultApi;
  signingKey: AdminSigningKey;
  onClose: () => void;
  /** Called whenever the machine list should be refreshed. */
  onChanged: () => void;
}

export function AddMachineDialog({ api, signingKey, onClose, onChanged }: AddMachineDialogProps) {
  const notify = useToast();
  const [step, setStep] = useState<Step>({ kind: 'name' });
  const [name, setName] = useState('');
  const [platform, setPlatform] = useState<MachinePlatform>('linux');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expired, setExpired] = useState(false);

  async function createToken(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      setStep({ kind: 'command', token: await api.createEnrollmentToken(name.trim()) });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create the enrollment command.');
    } finally {
      setBusy(false);
    }
  }

  // Wait for the machine to run the command.
  const tokenId = step.kind === 'command' ? step.token.id : null;
  const expiresAt = step.kind === 'command' ? step.token.expires_at : null;
  useEffect(() => {
    if (!tokenId || !expiresAt) return;
    let cancelled = false;
    const timer = window.setInterval(async () => {
      if (Date.now() > new Date(expiresAt).getTime()) {
        setExpired(true);
        window.clearInterval(timer);
        return;
      }
      try {
        const status = await api.getEnrollmentToken(tokenId);
        if (cancelled || !status.host_id) return;
        window.clearInterval(timer);
        const host = await api.getHost(status.host_id);
        if (!cancelled) {
          onChanged();
          setStep({ kind: 'confirm', host });
        }
      } catch {
        // Transient errors: keep polling.
      }
    }, POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [api, tokenId, expiresAt, onChanged]);

  async function copy(text: string) {
    try {
      await copySecret(text);
      notify(`Command copied. Clipboard clears in ${CLIPBOARD_CLEAR_MS / 1000}s.`);
    } catch {
      notify('The browser blocked clipboard access.', 'error');
    }
  }

  return (
    <Modal title="Add a machine" onClose={onClose} wide>
      {step.kind === 'name' && (
        <form className="form" onSubmit={createToken}>
          <div className="segmented" role="tablist" aria-label="System">
            <button
              type="button"
              role="tab"
              aria-selected={platform === 'linux'}
              className={platform === 'linux' ? 'active' : ''}
              onClick={() => setPlatform('linux')}
            >
              Ubuntu
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={platform === 'windows'}
              className={platform === 'windows' ? 'active' : ''}
              onClick={() => setPlatform('windows')}
            >
              Windows
            </button>
          </div>
          <p className="meta">
            {platform === 'windows'
              ? 'Supported: Windows 10 and 11 (Home, Pro, Enterprise and Education), not joined to a domain. For now the app shows the machine’s local accounts; it doesn’t change them yet.'
              : 'Supported: Ubuntu 22.04 and 24.04.'}{' '}
            The machine only needs outbound HTTPS access to this site; no ports are opened on it.
          </p>
          <div className="field">
            <label htmlFor="machine-name">Name</label>
            <input
              id="machine-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. web-01"
              maxLength={64}
              autoFocus
              required
            />
          </div>
          {error && (
            <p className="form-error" role="alert">
              {error}
            </p>
          )}
          <footer className="modal-footer">
            <span className="spacer" />
            <button type="button" className="btn btn-ghost" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={busy || !name.trim()}>
              {busy ? 'Creating…' : 'Continue'}
            </button>
          </footer>
        </form>
      )}

      {step.kind === 'command' && (
        <div className="form">
          <ol className="steps">
            {platform === 'windows' ? (
              <li>
                <strong>Install the agent.</strong> Copy <code>pm-agent.msi</code> (built by this project's CI) to the
                machine and run it. Windows may warn that the installer is from an unknown publisher: it isn't signed
                yet.
              </li>
            ) : (
              <li>
                <strong>Install the agent.</strong> Copy the <code>agent</code> folder from this project to the machine
                and run <code>sudo ./install.sh</code> in it.
              </li>
            )}
            <li>
              <strong>
                {platform === 'windows'
                  ? 'Open PowerShell as administrator and run this command.'
                  : 'Run this command on the machine.'}
              </strong>{' '}
              It works once and expires {formatRelative(step.token.expires_at)}.
              <CommandBlock
                text={enrollmentCommand(window.location.origin, step.token.token, signingKey.fingerprint, platform)}
                onCopy={copy}
              />
            </li>
            <li>
              <strong>Start the agent:</strong>
              <CommandBlock text={startCommand(platform)} onCopy={copy} />
            </li>
          </ol>
          {expired ? (
            <p className="form-error" role="alert">
              This command has expired. Close this window and add the machine again.
            </p>
          ) : (
            <p className="notice" role="status">
              <span className="spinner" aria-hidden="true" /> Waiting for “{step.token.name}” to connect…
            </p>
          )}
        </div>
      )}

      {step.kind === 'confirm' && (
        <div className="form">
          <p className="notice">
            <Icon name="check" /> “{step.host.name}” connected from {step.host.hostname} ({step.host.os_name}{' '}
            {step.host.os_version}).
          </p>
          <p className="meta">
            Last step: compare keys, like accepting an SSH host key. The enrollment command printed an{' '}
            <em>agent key fingerprint</em>. Type or paste it here.
          </p>
          <ConfirmFingerprint
            api={api}
            host={step.host}
            signingKey={signingKey}
            onTrusted={(host) => {
              onChanged();
              notify(`“${host.name}” added.`);
              onClose();
            }}
          />
        </div>
      )}
    </Modal>
  );
}

function CommandBlock({ text, onCopy }: { text: string; onCopy: (text: string) => void }) {
  return (
    <div className="command">
      <code>{text}</code>
      <button type="button" className="icon-btn" onClick={() => onCopy(text)} aria-label="Copy command" title="Copy">
        <Icon name="copy" />
      </button>
    </div>
  );
}
