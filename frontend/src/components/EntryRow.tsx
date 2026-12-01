import type { CSSProperties } from 'react';
import { displayDomain, isWeak, safeHref, type EntryHealth, type VaultEntry } from '../lib/vault';
import { Icon, type IconName } from './Icon';

function avatarHue(text: string): number {
  let hash = 0;
  for (const ch of text) hash = (hash * 31 + ch.charCodeAt(0)) | 0;
  return Math.abs(hash) % 360;
}

export interface EntryRowProps {
  entry: VaultEntry;
  health: EntryHealth | undefined;
  onOpen: () => void;
  onCopy: (text: string, label: string) => void;
}

export function EntryRow({ entry, health, onOpen, onCopy }: EntryRowProps) {
  const href = safeHref(entry.url);
  const domain = displayDomain(entry.url);
  const subtitle = [entry.username, domain].filter(Boolean).join(' · ') || 'No username';

  const action = (icon: IconName, label: string, onClick: () => void) => (
    <button
      type="button"
      className="icon-btn"
      aria-label={label}
      title={label}
      onClick={(e) => {
        e.stopPropagation();
        onClick();
      }}
    >
      <Icon name={icon} />
    </button>
  );

  return (
    <li
      className="entry"
      tabIndex={0}
      onClick={onOpen}
      onKeyDown={(e) => {
        if (e.key === 'Enter' && e.target === e.currentTarget) onOpen();
      }}
    >
      <span className="avatar" style={{ '--hue': avatarHue(entry.title) } as CSSProperties} aria-hidden="true">
        {[...entry.title][0]?.toUpperCase() ?? '?'}
      </span>
      <div className="entry-main">
        <div className="entry-title">
          <span className="truncate">{entry.title}</span>
          {entry.favorite && <Icon name="star" className="fav" />}
        </div>
        <div className="entry-sub truncate">{subtitle}</div>
      </div>
      <div className="entry-badges">
        {entry.assignedBy && (
          <span className="badge badge-muted" title={`Given by ${entry.assignedBy}. Read-only.`}>
            From admin
          </span>
        )}
        {isWeak(health) && <span className="badge badge-warn">Weak</span>}
        {health?.reused && <span className="badge badge-danger">Reused</span>}
      </div>
      <div className="entry-actions">
        {entry.username && action('user', `Copy username for ${entry.title}`, () => onCopy(entry.username, 'Username'))}
        {entry.password && action('key', `Copy password for ${entry.title}`, () => onCopy(entry.password, 'Password'))}
        {href && (
          <a
            className="icon-btn"
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            aria-label={`Open ${domain}`}
            title={`Open ${domain}`}
            onClick={(e) => e.stopPropagation()}
          >
            <Icon name="external" />
          </a>
        )}
      </div>
    </li>
  );
}
