/**
 * WorkflowHub sign-in (server PM_AUTH_MODE=platform).
 *
 * WorkflowHub's gate signs the user in before this page loads and makes their platform token
 * available: through an injected `window.__wfhSso` helper, as `#sso_token=` on the first visit,
 * or from the gate's cookie at /__wfh_sso/app-token. We take the first one that answers.
 */

declare global {
  interface Window {
    __wfhSso?: { token?: () => string | null | Promise<string | null> };
    __wfhSsoToken?: string | null;
  }
}

async function fromGateCookie(): Promise<string | null> {
  try {
    const response = await fetch('/__wfh_sso/app-token', { credentials: 'same-origin', cache: 'no-store' });
    if (!response.ok) return null;
    const text = (await response.text()).trim();
    try {
      const data = JSON.parse(text) as Record<string, unknown> | string;
      if (typeof data === 'string') return data || null;
      const token = data.token ?? data.access_token ?? data.sso_token;
      return typeof token === 'string' && token ? token : null;
    } catch {
      // A bare token, but never an HTML page (e.g. an error page).
      return text && !text.startsWith('<') && !/\s/.test(text) ? text : null;
    }
  } catch {
    return null;
  }
}

/** The token of whoever is signed in to WorkflowHub right now, or null when opened outside it. */
export async function platformToken(): Promise<string | null> {
  const host = window.__wfhSso;
  if (host && typeof host.token === 'function') {
    try {
      const token = await host.token();
      if (token) return token;
    } catch {
      // fall through to the other sources
    }
  }
  if (window.__wfhSsoToken) return window.__wfhSsoToken;
  const match = (location.hash || '').match(/[#&]sso_token=([^&]+)/);
  if (match) return decodeURIComponent(match[1]);
  return fromGateCookie();
}

/** Keep the token out of the address bar, history and bookmarks. */
export function clearTokenFromUrl(): void {
  if (location.hash.includes('sso_token=')) history.replaceState(null, '', location.pathname + location.search);
}
