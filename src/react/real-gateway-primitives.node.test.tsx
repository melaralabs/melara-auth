// @vitest-environment jsdom

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { createMelaraNextHandlers } from '../next';
import {
  AccountMenu,
  AuthPanel,
  MelaraAuthProvider,
  useMelaraAuthStatus,
  useMelaraUser,
} from './primitives';

type LiveUiConfig = {
  gatewayRoot: string;
  oidcIssuer: string;
  oidcClientId: string;
  oidcClientSecret: string;
};

const TRUTHY = new Set(['1', 'true', 'yes']);

function isRequired(): boolean {
  return TRUTHY.has((process.env.MELARA_LIVE_GATEWAY_REQUIRED ?? '').trim().toLowerCase());
}

function loadLiveUiConfig(): LiveUiConfig | null {
  const rawUrl = (process.env.MELARA_LIVE_GATEWAY_URL ?? '').trim();
  const required = isRequired();
  if (!rawUrl) {
    if (required) {
      throw new Error('MELARA_LIVE_GATEWAY_REQUIRED=1 requires MELARA_LIVE_GATEWAY_URL');
    }
    return null;
  }
  const missing = [
    'MELARA_LIVE_OIDC_ISSUER',
    'MELARA_LIVE_OIDC_CLIENT_ID',
    'MELARA_LIVE_OIDC_CLIENT_SECRET',
  ].filter((name) => !(process.env[name] ?? '').trim());
  if (missing.length > 0) {
    const msg = `Missing live auth UI env vars: ${missing.join(', ')}`;
    if (required) {
      throw new Error(msg);
    }
    return null;
  }
  return {
    gatewayRoot: rawUrl.replace(/\/+$/, '').replace(/\/v1$/, ''),
    oidcIssuer: process.env.MELARA_LIVE_OIDC_ISSUER!.trim().replace(/\/+$/, ''),
    oidcClientId: process.env.MELARA_LIVE_OIDC_CLIENT_ID!.trim(),
    oidcClientSecret: process.env.MELARA_LIVE_OIDC_CLIENT_SECRET!.trim(),
  };
}

const LIVE = loadLiveUiConfig();
const describeLive = LIVE ? describe : describe.skip;

describeLive('@melara/auth headless primitives over real HTTP wire backed by real gateway', () => {
  const cfg = LIVE!;
  let appServer: http.Server;
  let appOrigin = '';

  beforeAll(async () => {
    if (!HTMLDialogElement.prototype.showModal) {
      HTMLDialogElement.prototype.showModal = function showModal() {
        this.open = true;
      };
    }
    if (!HTMLDialogElement.prototype.close) {
      HTMLDialogElement.prototype.close = function close() {
        if (this.open) {
          this.open = false;
          this.dispatchEvent(new Event('close'));
        }
      };
    }

    const sessionSecret = 'wave10-primitives-session-secret-0123456789abcdef012345';
    let handlers: ReturnType<typeof createMelaraNextHandlers>;

    appServer = http.createServer(async (req, res) => {
      const url = `${appOrigin}${req.url ?? '/'}`;
      const bodyChunks: Buffer[] = [];
      for await (const chunk of req) {
        bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const rawBody = Buffer.concat(bodyChunks);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          headers.set(k, v.join(', '));
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }
      const method = req.method ?? 'GET';
      const webReq = new Request(url, {
        method,
        headers,
        ...(method !== 'GET' && method !== 'HEAD' && rawBody.length > 0 ? { body: rawBody } : {}),
      });
      const webRes = method === 'POST' ? await handlers.POST(webReq) : await handlers.GET(webReq);
      res.statusCode = webRes.status;
      webRes.headers.forEach((value, key) => {
        if (key.toLowerCase() !== 'set-cookie') {
          res.setHeader(key, value);
        }
      });
      const cookies = webRes.headers.getSetCookie();
      if (cookies.length > 0) {
        res.setHeader('set-cookie', cookies);
      }
      const out = Buffer.from(await webRes.arrayBuffer());
      res.end(out);
    });

    await new Promise<void>((resolve) => appServer.listen(0, '127.0.0.1', () => resolve()));
    const port = (appServer.address() as AddressInfo).port;
    appOrigin = `http://127.0.0.1:${port}`;

    handlers = createMelaraNextHandlers({
      issuer: cfg.oidcIssuer,
      clientId: cfg.oidcClientId,
      clientSecret: cfg.oidcClientSecret,
      publicUrl: appOrigin,
      sessionSecret,
      resolveUser: async (baseUser, context) => {
        const meRes = await fetch(`${cfg.gatewayRoot}/account/me`, {
          headers: { authorization: `Bearer ${context.tokens.accessToken}` },
        });
        expect(meRes.status).toBe(200);
        const me = (await meRes.json()) as {
          user: { id: string; email: string | null; emailVerified: boolean };
        };
        return Object.freeze({
          ...baseUser,
          email: me.user.email,
          emailVerified: me.user.emailVerified,
        });
      },
    });
  });

  afterEach(() => {
    cleanup();
  });

  afterAll(async () => {
    appServer.closeAllConnections();
    await new Promise<void>((resolve) => appServer.close(() => resolve()));
  });

  function createRealCookieFetch(initialCookies: Map<string, string>): typeof fetch {
    return async (input, init) => {
      const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const target = raw.startsWith('/') ? `${appOrigin}${raw}` : raw;
      const headers = new Headers(init?.headers);
      headers.set('origin', appOrigin);
      const cookieHeader = Array.from(initialCookies.entries())
        .map(([k, v]) => `${k}=${v}`)
        .join('; ');
      if (cookieHeader) {
        headers.set('cookie', cookieHeader);
      }
      const response = await globalThis.fetch(target, { ...init, headers });
      for (const rawSet of response.headers.getSetCookie()) {
        const pair = rawSet.split(';')[0] ?? '';
        const eq = pair.indexOf('=');
        if (eq > 0) {
          const name = pair.slice(0, eq).trim();
          const val = pair.slice(eq + 1).trim();
          if (val === '' || rawSet.toLowerCase().includes('max-age=0')) {
            initialCookies.delete(name);
          } else {
            initialCookies.set(name, val);
          }
        }
      }
      return response;
    };
  }

  it('hydrates MelaraAuthProvider, AccountMenu, and AuthPanel over real TCP wire', async () => {
    const cookies = new Map<string, string>();
    const wireFetch = createRealCookieFetch(cookies);

    const loginRes = await wireFetch('/api/auth/login?returnTo=%2Fhome', { redirect: 'manual' });
    expect(loginRes.status).toBe(302);
    const oidcRes = await globalThis.fetch(loginRes.headers.get('location') ?? '', {
      redirect: 'manual',
    });
    expect(oidcRes.status).toBe(302);
    const cbRes = await wireFetch(oidcRes.headers.get('location') ?? '', { redirect: 'manual' });
    expect(cbRes.status).toBe(303);
    expect(cookies.has('melara_session')).toBe(true);

    const navigated: string[] = [];

    function Probe() {
      const user = useMelaraUser();
      const { status } = useMelaraAuthStatus();
      return (
        <div>
          <span data-testid='live-status'>{status}</span>
          <span data-testid='live-email'>{user?.email ?? 'none'}</span>
          <span data-testid='live-verified'>{String(user?.emailVerified ?? false)}</span>
          <AccountMenu.Root>
            <AccountMenu.Trigger data-testid='menu-trigger'>Account</AccountMenu.Trigger>
            <AccountMenu.Content>
              <AccountMenu.SignOut data-testid='menu-signout'>Sign out</AccountMenu.SignOut>
            </AccountMenu.Content>
          </AccountMenu.Root>
          <AuthPanel.Root>
            <AuthPanel.MelaraButton data-testid='panel-melara-btn'>
              Continue with Melara
            </AuthPanel.MelaraButton>
          </AuthPanel.Root>
        </div>
      );
    }

    render(
      <MelaraAuthProvider
        fetch={wireFetch}
        navigate={(url) => {
          navigated.push(url);
        }}
      >
        <Probe />
      </MelaraAuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('live-status').textContent).toBe('authenticated');
      expect(screen.getByTestId('live-email').textContent).toBe('verified@melara.test');
      expect(screen.getByTestId('live-verified').textContent).toBe('true');
    });

    fireEvent.click(screen.getByTestId('menu-trigger'));
    const signOutBtn = await screen.findByTestId('menu-signout');
    fireEvent.click(signOutBtn);

    await waitFor(() => {
      expect(screen.getByTestId('live-status').textContent).toBe('unauthenticated');
      expect(screen.getByTestId('live-email').textContent).toBe('none');
    });
    expect(cookies.has('melara_session')).toBe(false);

    const melaraBtn = await screen.findByTestId('panel-melara-btn');
    fireEvent.click(melaraBtn);
    expect(navigated.length).toBe(1);
    expect(navigated[0]).toContain('/api/auth/login');
  });
});
