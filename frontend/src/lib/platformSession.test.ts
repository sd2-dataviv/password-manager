import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { randomBytes } from './crypto';
import { b64encode } from './encoding';
import { NotInPlatformError, forgetPlatformSession, platformPasswordSignIn, platformSignIn } from './session';

const account = {
  idle_timeout_seconds: 900,
  email: 'alice@example.com',
  vault_key: b64encode(randomBytes(32)),
  role: 'user',
};

/** A fake server: platform token "wfh-ok" and Alice's WorkflowHub password work; sessions s1, s2… */
function fakeServer() {
  const live = new Set<string>();
  const calls: string[] = [];
  let next = 1;
  const json = (status: number, body?: unknown) =>
    new Response(body === undefined ? null : JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });
  const start = () => {
    const token = `s${next++}`;
    live.add(token);
    return json(200, { ...account, token });
  };
  const fetch = vi.fn(async (path: string, init: RequestInit = {}) => {
    const method = init.method ?? 'GET';
    const auth = (init.headers as Record<string, string> | undefined)?.Authorization?.replace('Bearer ', '');
    const body = init.body ? JSON.parse(init.body as string) : {};
    calls.push(`${method} ${path}`);
    if (path === '/api/auth/platform-session' && method === 'POST')
      return body.token === 'wfh-ok' ? start() : json(401);
    if (path === '/api/auth/platform-session') return auth && live.has(auth) ? json(200, account) : json(401);
    if (path === '/api/auth/platform-login') {
      const ok = body.email === 'alice@example.com' && body.password === 'right';
      return ok ? start() : json(401, { detail: 'Wrong email or password' });
    }
    if (path === '/api/auth/logout') {
      if (auth) live.delete(auth);
      return json(204);
    }
    return json(404); // includes /__wfh_sso/app-token: no gate
  });
  return { fetch, live, calls };
}

let server: ReturnType<typeof fakeServer>;
let stored: Map<string, string>;

function openPage(hash = '') {
  vi.stubGlobal('location', { hash, pathname: '/', search: '' });
}

beforeEach(() => {
  server = fakeServer();
  stored = new Map();
  vi.stubGlobal('fetch', server.fetch);
  vi.stubGlobal('window', {});
  vi.stubGlobal('history', { replaceState: () => {} });
  vi.stubGlobal('sessionStorage', {
    getItem: (k: string) => stored.get(k) ?? null,
    setItem: (k: string, v: string) => stored.set(k, v),
    removeItem: (k: string) => stored.delete(k),
  });
  openPage();
});

afterEach(() => vi.unstubAllGlobals());

describe('WorkflowHub sign-in without the gate', () => {
  it('signs in with the #sso_token from Open, and a reload resumes that session', async () => {
    openPage('#sso_token=wfh-ok');
    const first = await platformSignIn();
    expect(first.token).toBe('s1');
    expect([...stored.values()]).toEqual(['s1']); // the app session, never the platform token

    openPage(); // reloaded: the token was removed from the address bar
    const again = await platformSignIn();
    expect(again.token).toBe('s1');
    expect(again.account.email).toBe('alice@example.com');
    expect(server.calls.filter((c) => c === 'POST /api/auth/platform-session')).toHaveLength(1);
  });

  it('asks for the WorkflowHub password when there is nothing to resume', async () => {
    await expect(platformSignIn()).rejects.toBeInstanceOf(NotInPlatformError);
    await expect(platformPasswordSignIn('alice@example.com', 'wrong')).rejects.toThrow('Wrong email or password');

    const session = await platformPasswordSignIn(' Alice@Example.com ', 'right');
    expect(session.token).toBe('s1');
    expect((await platformSignIn()).token).toBe('s1');
  });

  it('asks again once the session has ended or was signed out', async () => {
    await platformPasswordSignIn('alice@example.com', 'right');
    server.live.clear(); // the server's idle limit passed
    await expect(platformSignIn()).rejects.toBeInstanceOf(NotInPlatformError);
    expect(stored.size).toBe(0);

    await platformPasswordSignIn('alice@example.com', 'right');
    forgetPlatformSession();
    await expect(platformSignIn()).rejects.toBeInstanceOf(NotInPlatformError);
  });

  it('a new token from WorkflowHub replaces the saved session and ends the old one', async () => {
    await platformPasswordSignIn('alice@example.com', 'right');
    openPage('#sso_token=wfh-ok');
    expect((await platformSignIn()).token).toBe('s2');
    expect(server.live.has('s1')).toBe(false);
    expect([...stored.values()]).toEqual(['s2']);
  });

  it('an expired token from WorkflowHub falls back to the saved session', async () => {
    await platformPasswordSignIn('alice@example.com', 'right');
    openPage('#sso_token=expired');
    expect((await platformSignIn()).token).toBe('s1');
  });
});
