export const CLIPBOARD_CLEAR_MS = 30_000;

let clearTimer: number | undefined;

/** Copy text and wipe the clipboard after a delay so secrets don't linger. */
export async function copySecret(text: string): Promise<void> {
  await navigator.clipboard.writeText(text);
  window.clearTimeout(clearTimer);
  clearTimer = window.setTimeout(() => {
    clearTimer = undefined;
    navigator.clipboard.writeText('').catch(() => {});
  }, CLIPBOARD_CLEAR_MS);
}

/** Immediately clear a pending copied secret (e.g. when the vault locks). */
export function clearCopiedSecret(): void {
  if (clearTimer === undefined) return;
  window.clearTimeout(clearTimer);
  clearTimer = undefined;
  navigator.clipboard.writeText('').catch(() => {});
}
