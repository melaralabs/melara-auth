import { describe, expect, it } from 'vitest';
import {
  createMelaraBetterAuthHandler,
  createMelaraBetterAuthProvider,
  mapMelaraProfileToUser,
} from './better-auth';
import {
  clearOidcDiscoveryCache,
  createJwksVerifier,
  createMelaraAuthHandler,
  exchangeAuthorizationCode,
  MelaraAuthConfigError,
  MelaraAuthError,
  MelaraAuthVerificationError,
  resolveUiLabels,
  sanitizeReturnTo,
  sealSession,
} from './index';
import { createMelaraNextHandlers, getMelaraServerSession } from './next';

const ISSUER = 'https://auth.hardening.test';
const PUBLIC = 'https://app.hardening.test';
const SECRET = 'h'.repeat(40);

function base64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const segment = (value: unknown): string =>
  base64Url(new TextEncoder().encode(JSON.stringify(value)));

async function createTestOidcServer() {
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
  const jwk = {
    ...(await crypto.subtle.exportKey('jwk', pair.publicKey)),
    kid: 'k-hard',
    use: 'sig',
    alg: 'RS256',
  };
  let expectedNonce = '';
  const fetchImpl: typeof fetch = async (input) => {
    const url = String(input);
    if (url.endsWith('/.well-known/openid-configuration')) {
      return Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/oauth2/auth`,
        token_endpoint: `${ISSUER}/oauth2/token`,
        jwks_uri: `${ISSUER}/jwks`,
      });
    }
    if (url.endsWith('/jwks')) {
      return Response.json({ keys: [jwk] });
    }
    const now = Math.floor(Date.now() / 1000);
    const payload = `${segment({ alg: 'RS256', kid: 'k-hard' })}.${segment({
      iss: ISSUER,
      aud: 'client-h',
      sub: 'sub-h',
      iat: now,
      exp: now + 300,
      nonce: expectedNonce,
      email: 'user@hardening.test',
      email_verified: true,
    })}`;
    const sig = await crypto.subtle.sign(
      { name: 'RSASSA-PKCS1-v1_5' },
      pair.privateKey,
      new TextEncoder().encode(payload),
    );
    return Response.json({
      access_token: 'tok',
      id_token: `${payload}.${base64Url(new Uint8Array(sig))}`,
    });
  };
  return {
    fetchImpl,
    setNonce(nonce: string) {
      expectedNonce = nonce;
    },
  };
}

describe('@melara/auth core security and adapter hardening', () => {
  it('allows idempotent same-origin logout when session already expired even with stale x-melara-csrf, while rejecting cross-site', async () => {
    const server = await createTestOidcServer();
    const handler = createMelaraAuthHandler({
      issuer: ISSUER,
      clientId: 'client-h',
      sessionSecret: SECRET,
      fetch: server.fetchImpl,
    });

    const expiredLogout = await handler.handleRequest(
      new Request(`${PUBLIC}/api/auth/logout`, {
        method: 'POST',
        headers: {
          origin: PUBLIC,
          'x-melara-csrf': 'stale-token-from-expired-tab',
        },
      }),
    );
    expect(expiredLogout?.status).toBe(200);
    expect(expiredLogout?.headers.get('set-cookie')).toContain('Max-Age=0');

    const crossSiteLogout = await handler.handleRequest(
      new Request(`${PUBLIC}/api/auth/logout`, {
        method: 'POST',
        headers: {
          origin: 'https://evil.example',
          'x-melara-csrf': 'stale-token',
        },
      }),
    );
    expect(crossSiteLogout?.status).toBe(403);

    const noOriginExpiredLogout = await handler.handleRequest(
      new Request(`${PUBLIC}/api/auth/logout`, {
        method: 'POST',
        headers: {
          'x-melara-csrf': 'stale-token',
        },
      }),
    );
    expect(noOriginExpiredLogout?.status).toBe(403);
  });

  it('prevents concurrent TOCTOU callback replay when onConsumeState is async', async () => {
    const server = await createTestOidcServer();
    let consumeCalls = 0;
    let releaseConsume!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseConsume = resolve;
    });

    const handler = createMelaraAuthHandler({
      issuer: ISSUER,
      clientId: 'client-h',
      sessionSecret: SECRET,
      fetch: server.fetchImpl,
      onConsumeState: async () => {
        consumeCalls += 1;
        await gate;
        return true;
      },
    });

    const loginRes = await handler.handleRequest(new Request(`${PUBLIC}/api/auth/login`));
    const location = new URL(loginRes!.headers.get('location')!);
    const state = location.searchParams.get('state')!;
    const nonce = location.searchParams.get('nonce')!;
    const cookie = loginRes!.headers.get('set-cookie')!.split(';')[0]!;
    server.setNonce(nonce);

    const cbUrl = `${PUBLIC}/api/auth/callback?code=c1&state=${encodeURIComponent(state)}`;
    const first = handler.handleRequest(new Request(cbUrl, { headers: { cookie } }));
    const second = handler.handleRequest(new Request(cbUrl, { headers: { cookie } }));

    await Promise.resolve();
    releaseConsume();

    const [res1, res2] = await Promise.all([first, second]);
    expect(consumeCalls).toBe(1);
    expect([res1!.status, res2!.status].sort()).toEqual([303, 403]);
  });

  it('caches empty JWKS responses to prevent refresh stampedes and rejects oversized JWKS payloads', async () => {
    let calls = 0;
    let nowMs = 1_000_000;
    const emptyVerifier = createJwksVerifier({
      jwksUri: `${ISSUER}/empty-jwks`,
      cacheTtlMs: 300_000,
      refreshCooldownMs: 60_000,
      now: () => nowMs,
      fetch: async () => {
        calls += 1;
        return Response.json({ keys: [] });
      },
    });

    const dummyToken = `${segment({ alg: 'RS256', kid: 'missing' })}.${segment({
      iss: ISSUER,
      sub: 'u',
      aud: 'c',
      iat: 1,
      exp: 9999999999,
    })}.${base64Url(new Uint8Array(32))}`;

    await expect(
      emptyVerifier.verifyIdToken(dummyToken, { issuer: ISSUER, clientId: 'c' }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);
    await expect(
      emptyVerifier.verifyIdToken(dummyToken, { issuer: ISSUER, clientId: 'c' }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);
    expect(calls).toBe(1);

    nowMs += 61_000;
    await expect(
      emptyVerifier.verifyIdToken(dummyToken, { issuer: ISSUER, clientId: 'c' }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);
    expect(calls).toBe(2);

    const oversizedVerifier = createJwksVerifier({
      jwksUri: `${ISSUER}/big-jwks`,
      fetch: async () =>
        new Response('{"keys":[' + '"x",'.repeat(100_000) + ']}', {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    });
    await expect(
      oversizedVerifier.verifyIdToken(dummyToken, { issuer: ISSUER, clientId: 'c' }),
    ).rejects.toBeInstanceOf(MelaraAuthError);
  });

  it('supports partitionedCookies on HTTPS, rejects blocked users on callback and /session, and respects publicUrl in readSessionFromLookup', async () => {
    const server = await createTestOidcServer();
    const blockedHandler = createMelaraAuthHandler({
      issuer: ISSUER,
      clientId: 'client-h',
      sessionSecret: SECRET,
      partitionedCookies: true,
      fetch: server.fetchImpl,
      resolveUser: (base) => ({ ...base, role: 'blocked' }),
    });

    const loginRes = await blockedHandler.handleRequest(new Request(`${PUBLIC}/api/auth/login`));
    const stateCookieHeader = loginRes!.headers.get('set-cookie')!;
    expect(stateCookieHeader).toContain('SameSite=None; Secure; Partitioned');

    const location = new URL(loginRes!.headers.get('location')!);
    server.setNonce(location.searchParams.get('nonce')!);
    const cbRes = await blockedHandler.handleRequest(
      new Request(
        `${PUBLIC}/api/auth/callback?code=c1&state=${encodeURIComponent(location.searchParams.get('state')!)}`,
        { headers: { cookie: stateCookieHeader.split(';')[0]! } },
      ),
    );
    expect(cbRes?.status).toBe(403);

    const { token: blockedToken } = await sealSession(
      {
        id: 'b1',
        sub: 'b1',
        email: 'b@example.com',
        emailVerified: true,
        name: 'Blocked',
        picture: null,
        role: 'blocked',
      },
      { sessionSecret: SECRET, cookieName: '__Host-melara_session' },
    );
    const sessionRes = await blockedHandler.handleRequest(
      new Request(`${PUBLIC}/api/auth/session`, {
        headers: { cookie: `__Host-melara_session=${blockedToken}` },
      }),
    );
    expect(await sessionRes?.json()).toMatchObject({ authenticated: false, user: null });

    const { token: validToken } = await sealSession(
      {
        id: 'ok1',
        sub: 'ok1',
        email: 'ok@example.com',
        emailVerified: true,
        name: 'Ok',
        picture: null,
        role: 'member',
      },
      { sessionSecret: SECRET, cookieName: '__Host-melara_session' },
    );
    const readViaPublicUrl = await getMelaraServerSession(
      {
        get: (name) => (name === '__Host-melara_session' ? { value: validToken } : undefined),
      },
      { sessionSecret: SECRET, publicUrl: PUBLIC },
    );
    expect(readViaPublicUrl?.user.id).toBe('ok1');
  });

  it('supports Next.js handlers.providers and streaming POST request forwarding', async () => {
    const server = await createTestOidcServer();
    const next = createMelaraNextHandlers({
      issuer: ISSUER,
      clientId: 'client-h',
      sessionSecret: SECRET,
      fetch: server.fetchImpl,
    });

    const provRes = await next.handlers.providers(new Request(`${PUBLIC}/custom-route`));
    expect(provRes.status).toBe(200);
    expect(await provRes.json()).toEqual({
      melara: true,
      emailOtp: false,
      password: false,
      guest: false,
    });

    const bodyStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{}'));
        controller.close();
      },
    });
    const streamingInit: RequestInit & { duplex: 'half' } = {
      method: 'POST',
      headers: { origin: PUBLIC, 'content-type': 'application/json' },
      body: bodyStream,
      duplex: 'half',
    };
    const logoutRes = await next.handlers.logout(
      new Request(`${PUBLIC}/custom-logout`, streamingInit),
    );
    expect(logoutRes.status).toBe(200);
  });

  it('rejects malformed percent escapes in sanitizeReturnTo while keeping valid encoded %25', () => {
    expect(sanitizeReturnTo('/%E0%A4%A')).toBe('/');
    expect(sanitizeReturnTo('/%ZZ/path')).toBe('/');
    expect(sanitizeReturnTo('/%2')).toBe('/');
    expect(sanitizeReturnTo('/discount/100%25')).toBe('/discount/100%25');
  });

  it('enforces clientSecret on client_secret_basic with RFC 6749 encoding and scopes discovery cache per fetch', async () => {
    await expect(
      exchangeAuthorizationCode({
        tokenEndpoint: `${ISSUER}/oauth2/token`,
        clientId: 'my client!',
        tokenEndpointAuthMethod: 'client_secret_basic',
        code: 'code1',
        redirectUri: `${PUBLIC}/api/auth/callback`,
        codeVerifier: 'v'.repeat(43),
        fetch: async () => Response.json({}),
      }),
    ).rejects.toBeInstanceOf(MelaraAuthConfigError);

    let capturedAuth = '';
    await exchangeAuthorizationCode({
      tokenEndpoint: `${ISSUER}/oauth2/token`,
      clientId: 'id with space!',
      clientSecret: "sec'ret(1)*",
      tokenEndpointAuthMethod: 'client_secret_basic',
      code: 'code1',
      redirectUri: `${PUBLIC}/api/auth/callback`,
      codeVerifier: 'v'.repeat(43),
      fetch: async (_url, init) => {
        capturedAuth = new Headers(init?.headers).get('authorization') ?? '';
        return Response.json({ access_token: 'a', id_token: 'i' });
      },
    });
    expect(capturedAuth).toBe(`Basic ${btoa('id+with+space%21:sec%27ret%281%29%2A')}`);

    clearOidcDiscoveryCache();
    let callsA = 0;
    let callsB = 0;
    const handlerA = createMelaraAuthHandler({
      issuer: ISSUER,
      clientId: 'client-a',
      sessionSecret: SECRET,
      fetch: async () => {
        callsA += 1;
        return Response.json({
          issuer: ISSUER,
          authorization_endpoint: `${ISSUER}/a/auth`,
          token_endpoint: `${ISSUER}/a/token`,
          jwks_uri: `${ISSUER}/a/jwks`,
        });
      },
    });
    const handlerB = createMelaraAuthHandler({
      issuer: ISSUER,
      clientId: 'client-b',
      sessionSecret: SECRET,
      fetch: async () => {
        callsB += 1;
        return Response.json({
          issuer: ISSUER,
          authorization_endpoint: `${ISSUER}/b/auth`,
          token_endpoint: `${ISSUER}/b/token`,
          jwks_uri: `${ISSUER}/b/jwks`,
        });
      },
    });
    const loginA = await handlerA.handleRequest(new Request(`${PUBLIC}/api/auth/login`));
    const loginB = await handlerB.handleRequest(new Request(`${PUBLIC}/api/auth/login`));
    expect(loginA?.headers.get('location')).toContain(`${ISSUER}/a/auth`);
    expect(loginB?.headers.get('location')).toContain(`${ISSUER}/b/auth`);
    expect(callsA).toBe(1);
    expect(callsB).toBe(1);
  });

  it('hardens Better Auth profile email validation, localized fallbacks, eager providerId check, and resolveUiLabels undefined skipping', () => {
    const mappedBadEmail = mapMelaraProfileToUser({
      sub: 's1',
      email: 'not an email with spaces',
      email_verified: true,
    });
    expect(mappedBadEmail.email).toBeUndefined();
    expect(mappedBadEmail.name).toBe('Melara user');

    expect(() =>
      createMelaraBetterAuthHandler((req) => new Response(req.url), {
        providerId: 'INVALID_ID!',
      }),
    ).toThrow(MelaraAuthConfigError);

    expect(() =>
      createMelaraBetterAuthProvider({
        clientId: 'c1',
        clientSecret: 's1',
        pkce: false,
      }),
    ).toThrow(MelaraAuthConfigError);

    const labels = resolveUiLabels({ signInButton: undefined, close: 'Dismiss' });
    expect(labels.signInButton).toBe('Sign in with Melara');
    expect(labels.close).toBe('Dismiss');
  });
});
