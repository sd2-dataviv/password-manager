import type { EncryptedItem } from './api';
import { decryptJson, encryptJson } from './crypto';
import { estimateStrength, type StrengthScore } from './passwordTools';

/** The decrypted contents of a vault item. This shape never leaves the browser unencrypted. */
export interface LoginPayload {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  favorite: boolean;
  passwordChangedAt: string;
}

export type LoginFields = Omit<LoginPayload, 'passwordChangedAt'>;

export interface VaultEntry extends LoginPayload {
  id: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
  /** Platform mode: the admin who gave this password; the owner can read it but not change it. */
  assignedBy: string | null;
}

export const itemAad = (id: string) => `pm:item:v1:${id}`;

export function encryptEntry(vaultKey: CryptoKey, id: string, payload: LoginPayload): Promise<string> {
  return encryptJson(vaultKey, payload, itemAad(id));
}

export function toEntry(item: EncryptedItem, payload: LoginPayload): VaultEntry {
  return {
    ...payload,
    id: item.id,
    revision: item.revision,
    createdAt: item.created_at,
    updatedAt: item.updated_at,
    assignedBy: item.assigned_by ?? null,
  };
}

export async function decryptItems(
  vaultKey: CryptoKey,
  items: EncryptedItem[],
): Promise<{ entries: VaultEntry[]; failed: number }> {
  const results = await Promise.allSettled(
    items.map(async (item) => toEntry(item, await decryptJson<LoginPayload>(vaultKey, item.data, itemAad(item.id)))),
  );
  const entries: VaultEntry[] = [];
  let failed = 0;
  for (const r of results) {
    if (r.status === 'fulfilled') entries.push(r.value);
    else failed++;
  }
  return { entries, failed };
}

export interface EntryHealth {
  score: StrengthScore | null;
  reused: boolean;
}

export function analyzeEntries(entries: VaultEntry[]): Map<string, EntryHealth> {
  const counts = new Map<string, number>();
  for (const e of entries) if (e.password) counts.set(e.password, (counts.get(e.password) ?? 0) + 1);
  return new Map(
    entries.map((e) => [
      e.id,
      {
        score: e.password ? estimateStrength(e.password).score : null,
        reused: Boolean(e.password) && (counts.get(e.password) ?? 0) > 1,
      },
    ]),
  );
}

export const isWeak = (health: EntryHealth | undefined) => health?.score != null && health.score <= 1;

/** Returns an http(s) URL safe to use as a link, or null. Bare domains get https://. */
export function safeHref(url: string): string | null {
  const trimmed = url.trim();
  if (!trimmed) return null;
  const candidate = /^[a-z][a-z0-9+.-]*:/i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : null;
  } catch {
    return null;
  }
}

export function displayDomain(url: string): string {
  const href = safeHref(url);
  return href ? new URL(href).hostname.replace(/^www\./, '') : '';
}
