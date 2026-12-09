import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import {
  type MelaraHonoEnv,
  type MelaraHonoVariables,
  melaraAuth,
  requireRole,
  requireUser,
} from './hono';
import { clearOidcDiscoveryCache, computeS256Challenge } from './index';
import { createMelaraNextHandlers, getMelaraServerSession } from './next';
import { MelaraAuthProvider, SignInWithMelaraButton, useMelaraAuth } from './react';

interface TestHonoRouteContext<V extends MelaraHonoVariables> {
  readonly req: { readonly raw: Request };
  readonly env: Record<string, unknown>;
  get<K extends keyof V>(key: K): V[K];
  set<K extends keyof V>(key: K, value: V[K]): void;
  json(body: unknown, status?: number): Response;
}

type TestHonoStep<V extends MelaraHonoVariables> = (
  c: TestHonoRouteContext<V>,
  next: () => Promise<void>,
) => Response | Promise<Response | undefined>;

function matchRoutePattern(pattern: string, pathname: string): boolean {
  if (pattern.endsWith('/*')) {
    const prefix = pattern.slice(0, -2);
    return pathname === prefix || pathname.startsWith(`${prefix}/`);
  }
  return pathname === pattern;
}

function createTestHonoApp<E extends MelaraHonoEnv>() {
  type Vars = E['Variables'];
  const routes: Array<{
    readonly method: string | null;
    readonly pattern: string;
    readonly steps: readonly TestHonoStep<Vars>[];
  }> = [];

  return {
    use(pattern: string, ...steps: TestHonoStep<Vars>[]) {
      routes.push({ method: null, pattern, steps });
    },
    get(pattern: string, ...steps: TestHonoStep<Vars>[]) {
      routes.push({ method: 'GET', pattern, steps });
    },
    async request(
      url: string,
      init: RequestInit = {},
      env: Record<string, unknown> = {},
    ): Promise<Response> {
      const raw = new Request(url, init);
      const pathname = new URL(raw.url).pathname;
      const variables = new Map<keyof Vars, Vars[keyof Vars]>();
      let finalResponse: Response | undefined;

      const ctx: TestHonoRouteContext<Vars> = {
        req: { raw },
        env,
        get<K extends keyof Vars>(key: K): Vars[K] {
          return variables.get(key) as Vars[K];
        },
        set<K extends keyof Vars>(key: K, value: Vars[K]): void {
          variables.set(key, value);
        },
        json(body: unknown, status = 200): Response {
          return new Response(JSON.stringify(body), {
            status,
            headers: { 'content-type': 'application/json; charset=utf-8' },
          });
        },
      };

      const matchedSteps: TestHonoStep<Vars>[] = [];
      for (const route of routes) {
        if (route.method !== null && route.method !== raw.method) {
          continue;
        }
        if (matchRoutePattern(route.pattern, pathname)) {
          matchedSteps.push(...route.steps);
        }
      }

      let index = 0;
      const next = async (): Promise<void> => {
        const step = matchedSteps[index];
        index += 1;
        if (!step) {
          return;
        }
        const res = await step(ctx, next);
        if (res instanceof Response) {
          finalResponse = res;
        }
      };

      await next();
      return finalResponse ?? new Response('Not Found', { status: 404 });
    },
  };
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function encodeJsonSegment(value: unknown): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
}

async function createMockOidcServer() {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );
  const publicJwk = {
    ...(await crypto.subtle.exportKey('jwk', pair.publicKey)),
    kid: 'hydra-kid-1',
    use: 'sig',
    alg: 'RS256',
  };

  const issuer = 'https://auth.melara.test';
  const clientId = 'build-app-client';
  const clientSecret = 'build-app-secret-value';

  const pendingCodes = new Map<
    string,
    {
      nonce: string;
      codeChallenge: string;
      redirectUri: string;
      sub: string;
      email: string;
      emailVerified: boolean;
      name: string;
    }
  >();

  let nextCodeCounter = 1;

  function issueCode(params: {
    authRedirectUrl: string;
    sub?: string;
    email?: string;
    emailVerified?: boolean;
    name?: string;
  }): { code: string; state: string } {
    const parsed = new URL(params.authRedirectUrl);
    const code = `auth-code-${nextCodeCounter++}`;
    pendingCodes.set(code, {
      nonce: parsed.searchParams.get('nonce') ?? '',
      codeChallenge: parsed.searchParams.get('code_challenge') ?? '',
      redirectUri: parsed.searchParams.get('redirect_uri') ?? '',
      sub: params.sub ?? 'user-100',
      email: params.email ?? 'creator@example.com',
      emailVerified: params.emailVerified ?? true,
      name: params.name ?? 'Creator Person',
    });
    return {
      code,
      state: parsed.searchParams.get('state') ?? '',
    };
  }

  const mockFetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' || input instanceof URL ? String(input) : input.url;
    if (url === `${issuer}/.well-known/openid-configuration`) {
      return new Response(
        JSON.stringify({
          issuer,
          authorization_endpoint: `${issuer}/oauth2/auth`,
          token_endpoint: `${issuer}/oauth2/token`,
          jwks_uri: `${issuer}/.well-known/jwks.json`,
          userinfo_endpoint: `${issuer}/userinfo`,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url === `${issuer}/.well-known/jwks.json`) {
      return new Response(JSON.stringify({ keys: [publicJwk] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url === `${issuer}/oauth2/token` && init?.method === 'POST') {
      const body = new URLSearchParams(String(init.body ?? ''));
      const code = body.get('code') ?? '';
      const verifier = body.get('code_verifier') ?? '';
      const record = pendingCodes.get(code);
      if (
        !record ||
        body.get('client_id') !== clientId ||
        body.get('client_secret') !== clientSecret ||
        body.get('redirect_uri') !== record.redirectUri
      ) {
        return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
      }
      const computedChallenge = await computeS256Challenge(verifier);
      if (computedChallenge !== record.codeChallenge) {
        return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
      }
      pendingCodes.delete(code);

      const now = Math.floor(Date.now() / 1000);
      const headerSeg = encodeJsonSegment({ alg: 'RS256', typ: 'JWT', kid: 'hydra-kid-1' });
      const payloadSeg = encodeJsonSegment({
        iss: issuer,
        sub: record.sub,
        aud: clientId,
        iat: now - 5,
        exp: now + 600,
        nonce: record.nonce,
        email: record.email,
        email_verified: record.emailVerified,
        name: record.name,
      });
      const signingInput = `${headerSeg}.${payloadSeg}`;
      const sig = await crypto.subtle.sign(
        { name: 'RSASSA-PKCS1-v1_5' },
        pair.privateKey,
        new TextEncoder().encode(signingInput),
      );
      const idToken = `${signingInput}.${toBase64Url(new Uint8Array(sig))}`;
      return new Response(
        JSON.stringify({
          access_token: 'opaque-access-token',
          id_token: idToken,
          token_type: 'Bearer',
          expires_in: 600,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response('not found', { status: 404 });
  };

  return { issuer, clientId, clientSecret, mockFetch, issueCode };
}

function extractCookies(response: Response): Map<string, string> {
  const map = new Map<string, string>();
  const rawHeaders = response.headers as Headers & { getSetCookie?: () => string[] };
  const list =
    typeof rawHeaders.getSetCookie === 'function'
      ? rawHeaders.getSetCookie()
      : (response.headers.get('set-cookie') ?? '').split(/,(?=\s*[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/);
  for (const item of list) {
    const first = item.split(';')[0]?.trim();
    if (!first) {
      continue;
    }
    const eq = first.indexOf('=');
    if (eq > 0) {
      map.set(first.slice(0, eq), first.slice(eq + 1));
    }
  }
  return map;
}

describe('@melara/auth Hono, Next.js, and React adapters', () => {
  it('completes Hono login/callback/session/logout flow, enforces state-cookie + replay CSRF rejection, and promotes verified admins', async () => {
    clearOidcDiscoveryCache();
    const oidc = await createMockOidcServer();
    const sessionSecret = 'hono-session-secret-minimum-32-characters-long';

    const app = createTestHonoApp<MelaraHonoEnv>();
    const envBindings = {
      MELARA_ISSUER: oidc.issuer,
      MELARA_CLIENT_ID: oidc.clientId,
      MELARA_CLIENT_SECRET: oidc.clientSecret,
      MELARA_SESSION_SECRET: sessionSecret,
    };

    const sharedOptions = {
      fetch: oidc.mockFetch,
      adminEmails: ['creator@example.com'],
      adminSubList: ['explicit-admin-sub'],
    };

    app.use('/api/auth/*', melaraAuth(sharedOptions));
    app.get('/api/orders', requireUser(sharedOptions), (c) => {
      return c.json({ user: c.get('melaraUser') });
    });
    app.get('/api/admin', requireRole(['admin'], sharedOptions), (c) => {
      return c.json({ adminSub: c.get('melaraUser').sub });
    });

    const unauthOrders = await app.request(
      'https://myapp.example.test/api/orders',
      {},
      envBindings,
    );
    expect(unauthOrders.status).toBe(401);

    const loginRes = await app.request(
      'https://myapp.example.test/api/auth/login?returnTo=https://evil.example/steal',
      {},
      envBindings,
    );
    expect(loginRes.status).toBe(302);
    const hydraLocation = loginRes.headers.get('location')!;
    expect(hydraLocation.startsWith(`${oidc.issuer}/oauth2/auth?`)).toBe(true);

    const loginCookies = extractCookies(loginRes);
    const stateCookieVal = loginCookies.get('__Host-melara_oauth_state');
    expect(stateCookieVal).toBeTruthy();

    const { code, state } = oidc.issueCode({ authRedirectUrl: hydraLocation });

    const missingCookieRes = await app.request(
      `https://myapp.example.test/api/auth/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
      {},
      envBindings,
    );
    expect(missingCookieRes.status).toBe(403);

    const wrongStateRes = await app.request(
      `https://myapp.example.test/api/auth/callback?code=${encodeURIComponent(code)}&state=wrong-state-value`,
      {
        headers: {
          Cookie: `__Host-melara_oauth_state=${stateCookieVal}`,
        },
      },
      envBindings,
    );
    expect(wrongStateRes.status).toBe(403);

    const callbackRes = await app.request(
      `https://myapp.example.test/api/auth/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
      {
        headers: {
          Cookie: `__Host-melara_oauth_state=${stateCookieVal}`,
        },
      },
      envBindings,
    );
    expect(callbackRes.status).toBe(303);
    expect(callbackRes.headers.get('location')).toBe('/');
    const callbackCookies = extractCookies(callbackRes);
    expect(callbackCookies.get('__Host-melara_oauth_state')).toBe('');
    const sessionCookieVal = callbackCookies.get('__Host-melara_session');
    expect(sessionCookieVal).toBeTruthy();

    const replayedRes = await app.request(
      `https://myapp.example.test/api/auth/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
      {
        headers: {
          Cookie: `__Host-melara_oauth_state=${stateCookieVal}`,
        },
      },
      envBindings,
    );
    expect(replayedRes.status).toBe(403);

    const cookieHeader = `__Host-melara_session=${sessionCookieVal}`;
    const sessionRes = await app.request(
      'https://myapp.example.test/api/auth/session',
      { headers: { Cookie: cookieHeader } },
      envBindings,
    );
    expect(sessionRes.status).toBe(200);
    const sessionBody = (await sessionRes.json()) as {
      authenticated: boolean;
      csrfToken: string;
      user: { sub: string; email: string; role: string };
    };
    expect(sessionBody.authenticated).toBe(true);
    expect(sessionBody.user.role).toBe('admin');

    const ordersRes = await app.request(
      'https://myapp.example.test/api/orders',
      { headers: { Cookie: cookieHeader } },
      envBindings,
    );
    expect(ordersRes.status).toBe(200);

    const adminRes = await app.request(
      'https://myapp.example.test/api/admin',
      { headers: { Cookie: cookieHeader } },
      envBindings,
    );
    expect(adminRes.status).toBe(200);

    const getLogout = await app.request(
      'https://myapp.example.test/api/auth/logout',
      { headers: { Cookie: cookieHeader } },
      envBindings,
    );
    expect(getLogout.status).toBe(405);

    const crossOriginLogout = await app.request(
      'https://myapp.example.test/api/auth/logout',
      {
        method: 'POST',
        headers: {
          Cookie: cookieHeader,
          Origin: 'https://attacker.example',
        },
      },
      envBindings,
    );
    expect(crossOriginLogout.status).toBe(403);

    const missingCsrfLogout = await app.request(
      'https://myapp.example.test/api/auth/logout',
      {
        method: 'POST',
        headers: {
          Cookie: cookieHeader,
        },
      },
      envBindings,
    );
    expect(missingCsrfLogout.status).toBe(403);

    const wrongCsrfLogout = await app.request(
      'https://myapp.example.test/api/auth/logout',
      {
        method: 'POST',
        headers: {
          Cookie: cookieHeader,
          Origin: 'https://myapp.example.test',
          'X-Melara-CSRF': 'wrong-csrf-token-value',
        },
      },
      envBindings,
    );
    expect(wrongCsrfLogout.status).toBe(403);

    const validLogout = await app.request(
      'https://myapp.example.test/api/auth/logout',
      {
        method: 'POST',
        headers: {
          Cookie: cookieHeader,
          Origin: 'https://myapp.example.test',
          'X-Melara-CSRF': sessionBody.csrfToken,
        },
      },
      envBindings,
    );
    expect(validLogout.status).toBe(200);
    expect(extractCookies(validLogout).get('__Host-melara_session')).toBe('');

    const memberLogin = await app.request(
      'https://myapp.example.test/api/auth/login?returnTo=/orders',
      {},
      envBindings,
    );
    const memberStateCookie = extractCookies(memberLogin).get('__Host-melara_oauth_state')!;
    const memberIssued = oidc.issueCode({
      authRedirectUrl: memberLogin.headers.get('location')!,
      sub: 'member-sub-2',
      email: 'creator@example.com',
      emailVerified: false,
      name: 'Unverified Member',
    });
    const memberCb = await app.request(
      `https://myapp.example.test/api/auth/callback?code=${encodeURIComponent(memberIssued.code)}&state=${encodeURIComponent(memberIssued.state)}`,
      { headers: { Cookie: `__Host-melara_oauth_state=${memberStateCookie}` } },
      envBindings,
    );
    expect(memberCb.headers.get('location')).toBe('/orders');
    const memberSessionCookie = extractCookies(memberCb).get('__Host-melara_session')!;
    const memberAdminTry = await app.request(
      'https://myapp.example.test/api/admin',
      { headers: { Cookie: `__Host-melara_session=${memberSessionCookie}` } },
      envBindings,
    );
    expect(memberAdminTry.status).toBe(403);
  });

  it('supports Next.js App Router Web-Standard route handlers and cookie-store session reading with zero Next runtime dependency', async () => {
    clearOidcDiscoveryCache();
    const oidc = await createMockOidcServer();
    const options = {
      issuer: oidc.issuer,
      clientId: oidc.clientId,
      clientSecret: oidc.clientSecret,
      sessionSecret: 'next-session-secret-with-at-least-32-chars!!',
      basePath: '/api/auth',
      fetch: oidc.mockFetch,
    };

    const { GET, POST } = createMelaraNextHandlers(options);
    const loginRes = await GET(
      new Request('http://localhost:3000/api/auth/login?returnTo=/account'),
    );
    expect(loginRes.status).toBe(302);

    const stateCookie = extractCookies(loginRes).get('melara_oauth_state')!;
    expect(stateCookie).toBeTruthy();
    const { code, state } = oidc.issueCode({
      authRedirectUrl: loginRes.headers.get('location')!,
      sub: 'next-user-1',
      email: 'next@example.com',
    });

    const cbRes = await GET(
      new Request(
        `http://localhost:3000/api/auth/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
        { headers: { Cookie: `melara_oauth_state=${stateCookie}` } },
      ),
    );
    expect(cbRes.status).toBe(303);
    expect(cbRes.headers.get('location')).toBe('/account');

    const sessionVal = extractCookies(cbRes).get('melara_session')!;
    expect(sessionVal).toBeTruthy();

    const fromStore = await getMelaraServerSession(
      {
        get(name: string) {
          return name === 'melara_session' ? { value: sessionVal } : undefined;
        },
      },
      options,
    );
    expect(fromStore?.user.sub).toBe('next-user-1');

    const fromReq = await getMelaraServerSession(
      new Request('http://localhost:3000/account', {
        headers: { Cookie: `melara_session=${sessionVal}` },
      }),
      options,
    );
    expect(fromReq?.user.email).toBe('next@example.com');

    const logoutRes = await POST(
      new Request('http://localhost:3000/api/auth/logout', {
        method: 'POST',
        headers: {
          Cookie: `melara_session=${sessionVal}`,
          Origin: 'http://localhost:3000',
          'X-Melara-CSRF': fromStore!.csrf,
        },
      }),
    );
    expect(logoutRes.status).toBe(200);
  });

  it('renders MelaraAuthProvider, useMelaraAuth, and SignInWithMelaraButton with D811 light/dark monochrome mark inversion and localized labels', () => {
    const lightHtml = renderToStaticMarkup(<SignInWithMelaraButton theme='light' />);
    expect(lightHtml).toContain('Sign in with Melara');
    expect(lightHtml).toContain('data-melara-theme="light"');
    expect(lightHtml).toContain('#0a0a0a');
    expect(lightHtml).toContain('#ffffff');

    const darkHtml = renderToStaticMarkup(
      <SignInWithMelaraButton theme='dark' labels={{ signInButton: 'Войти через Melara' }} />,
    );
    expect(darkHtml).toContain('Войти через Melara');
    expect(darkHtml).toContain('data-melara-theme="dark"');

    function ConsumerProbe() {
      const { user, labels } = useMelaraAuth();
      return (
        <div>
          <span>{user?.email ?? 'guest'}</span>
          <SignInWithMelaraButton />
          <span>{labels.signOutButton}</span>
        </div>
      );
    }

    const providerHtml = renderToStaticMarkup(
      <MelaraAuthProvider
        initialUser={{
          id: 'u-1',
          sub: 'u-1',
          email: 'viewer@example.com',
          emailVerified: true,
          name: 'Viewer',
          picture: null,
          role: 'member',
        }}
        labels={{ signInButton: 'Continue with Melara', signOutButton: 'Leave session' }}
      >
        <ConsumerProbe />
      </MelaraAuthProvider>,
    );
    expect(providerHtml).toContain('viewer@example.com');
    expect(providerHtml).toContain('Continue with Melara');
    expect(providerHtml).toContain('Leave session');
  });
});
