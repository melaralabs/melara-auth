import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createMelaraBetterAuthHandler, createMelaraBetterAuthProvider } from './better-auth';
import {
  clearOidcDiscoveryCache,
  createJwksVerifier,
  createMelaraAuthHandler,
  discoverOidcConfiguration,
  MelaraAuthVerificationError,
} from './index';
import { createMelaraNextHandlers } from './next';

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

async function signEs256Jwt(
  privateKey: CryptoKey,
  kid: string,
  payload: Record<string, unknown>,
): Promise<string> {
  const header = toBase64Url(Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid })));
  const body = toBase64Url(Buffer.from(JSON.stringify(payload)));
  const input = new TextEncoder().encode(`${header}.${body}`);
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, input),
  );
  return `${header}.${body}.${toBase64Url(sig)}`;
}

describe('@melara/auth real-TCP OIDC, JWKS rotation, CSRF, and Better Auth wire contract', () => {
  let idpServer: http.Server;
  let idpOrigin = '';
  let activeKeyPair: CryptoKeyPair;
  let activePublicJwk: JsonWebKey;
  let activeKid = 'kid-v1';
  let redirectNextDiscovery = false;
  let issuedNonce = '';
  let jwksFetches = 0;

  beforeAll(async () => {
    activeKeyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ]);
    activePublicJwk = await crypto.subtle.exportKey('jwk', activeKeyPair.publicKey);

    idpServer = http.createServer(async (req, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');
      const chunks: Buffer[] = [];
      for await (const c of req) {
        chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      }
      const rawBody = Buffer.concat(chunks).toString('utf8');

      if (url.pathname === '/.well-known/openid-configuration') {
        if (redirectNextDiscovery) {
          redirectNextDiscovery = false;
          res.writeHead(302, { location: `${idpOrigin}/evil` });
          res.end();
          return;
        }
        const doc = JSON.stringify({
          issuer: idpOrigin,
          authorization_endpoint: `${idpOrigin}/oauth2/auth`,
          token_endpoint: `${idpOrigin}/oauth2/token`,
          jwks_uri: `${idpOrigin}/.well-known/jwks.json`,
          userinfo_endpoint: `${idpOrigin}/userinfo`,
        });
        res.writeHead(200, {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(doc)),
        });
        res.end(doc);
        return;
      }

      if (url.pathname === '/.well-known/jwks.json') {
        jwksFetches += 1;
        const jwks = JSON.stringify({
          keys: [{ ...activePublicJwk, kid: activeKid, use: 'sig', alg: 'ES256' }],
        });
        res.writeHead(200, {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(jwks)),
        });
        res.end(jwks);
        return;
      }

      if (url.pathname === '/oauth2/token') {
        const params = new URLSearchParams(rawBody);
        const code = params.get('code');
        if (code === 'fail-500') {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'server_error', secret: 'INTERNAL_TOKEN_LEAK' }));
          return;
        }
        const now = Math.floor(Date.now() / 1000);
        const idToken = await signEs256Jwt(activeKeyPair.privateKey, activeKid, {
          iss: idpOrigin,
          sub: 'user-cyrillic-1',
          aud: 'client-wire-1',
          exp: now + 300,
          iat: now - 5,
          nonce: issuedNonce,
          name: 'Иван Петров',
          email: 'ivan@example.com',
          email_verified: true,
        });
        const tok = JSON.stringify({
          access_token: 'at_wire_1',
          token_type: 'Bearer',
          id_token: idToken,
          expires_in: 300,
        });
        res.writeHead(200, {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(tok)),
        });
        res.end(tok);
        return;
      }

      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => idpServer.listen(0, '127.0.0.1', () => resolve()));
    idpOrigin = `http://127.0.0.1:${(idpServer.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    idpServer.closeAllConnections();
    await new Promise<void>((resolve) => idpServer.close(() => resolve()));
  });

  it('completes real-TCP PKCE login -> callback -> session -> logout and enforces CSRF/redirect refusal', async () => {
    clearOidcDiscoveryCache();
    const sessionSecret = 'wire-session-secret-0123456789abcdef0123456789';
    const nextHandlers = createMelaraNextHandlers({
      issuer: idpOrigin,
      clientId: 'client-wire-1',
      clientSecret: 'client-secret-top-secret-999',
      publicUrl: 'http://127.0.0.1:4321',
      sessionSecret,
    });

    const loginRes = await nextHandlers.GET(
      new Request(
        'http://127.0.0.1:4321/api/auth/login?returnTo=%2Fapp%3Fq%3D%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82',
      ),
    );
    expect(loginRes.status).toBe(302);
    const authUrl = new URL(loginRes.headers.get('location') ?? '');
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    const state = authUrl.searchParams.get('state') ?? '';
    issuedNonce = authUrl.searchParams.get('nonce') ?? '';
    const stateCookie = (loginRes.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    expect(stateCookie).toContain('melara_oauth_state=');

    const callbackRes = await nextHandlers.GET(
      new Request(
        `http://127.0.0.1:4321/api/auth/callback?code=code-ok&state=${encodeURIComponent(state)}`,
        { headers: { cookie: stateCookie } },
      ),
    );
    expect(callbackRes.status).toBe(303);
    expect(callbackRes.headers.get('cache-control')).toContain('no-store');
    const setCookies = callbackRes.headers.getSetCookie();
    const sessionCookie = setCookies
      .map((c) => c.split(';')[0] ?? '')
      .find((c) => c.startsWith('melara_session=') && !c.endsWith('='));
    expect(sessionCookie).toBeTruthy();

    const sessionRes = await nextHandlers.GET(
      new Request('http://127.0.0.1:4321/api/auth/session', {
        headers: { cookie: sessionCookie ?? '' },
      }),
    );
    expect(sessionRes.status).toBe(200);
    const sessionJson = (await sessionRes.json()) as {
      authenticated: boolean;
      csrfToken?: string | null;
      user?: { name?: string; id?: string };
    };
    expect(sessionJson.authenticated).toBe(true);
    expect(sessionJson.csrfToken).toBeTruthy();
    expect(sessionJson.user?.name).toBe('Иван Петров');

    const badLogout = await nextHandlers.POST(
      new Request('http://127.0.0.1:4321/api/auth/logout', {
        method: 'POST',
        headers: {
          cookie: sessionCookie ?? '',
          origin: 'https://evil.example',
        },
      }),
    );
    expect(badLogout.status).toBe(403);

    const wrongCsrfLogout = await nextHandlers.POST(
      new Request('http://127.0.0.1:4321/api/auth/logout', {
        method: 'POST',
        headers: {
          cookie: sessionCookie ?? '',
          origin: 'http://127.0.0.1:4321',
          'x-melara-csrf': 'wrong-token',
        },
      }),
    );
    expect(wrongCsrfLogout.status).toBe(403);

    const goodLogout = await nextHandlers.POST(
      new Request('http://127.0.0.1:4321/api/auth/logout', {
        method: 'POST',
        headers: {
          cookie: sessionCookie ?? '',
          origin: 'http://127.0.0.1:4321',
          'x-melara-csrf': sessionJson.csrfToken ?? '',
        },
      }),
    );
    expect(goodLogout.status).toBe(200);

    clearOidcDiscoveryCache();
    redirectNextDiscovery = true;
    await expect(discoverOidcConfiguration(idpOrigin)).rejects.toBeInstanceOf(
      MelaraAuthVerificationError,
    );

    clearOidcDiscoveryCache();
    const failHandler = createMelaraAuthHandler({
      issuer: idpOrigin,
      clientId: 'client-wire-1',
      clientSecret: 'client-secret-top-secret-999',
      publicUrl: 'http://127.0.0.1:4321',
      sessionSecret,
    });
    const login2 = await failHandler.handleRequest(
      new Request('http://127.0.0.1:4321/api/auth/login'),
    );
    expect(login2).not.toBeNull();
    const state2 = new URL(login2!.headers.get('location') ?? '').searchParams.get('state') ?? '';
    const cookie2 = (login2!.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    const errCb = await failHandler.handleRequest(
      new Request(
        `http://127.0.0.1:4321/api/auth/callback?code=fail-500&state=${encodeURIComponent(state2)}`,
        { headers: { cookie: cookie2 } },
      ),
    );
    expect(errCb).not.toBeNull();
    expect(errCb!.status).toBe(303);
    const errLocation = errCb!.headers.get('location') ?? '';
    expect(errLocation).not.toContain('client-secret-top-secret-999');
    expect(errLocation).not.toContain('INTERNAL_TOKEN_LEAK');
    const errText = await errCb!.text();
    expect(errText).not.toContain('client-secret-top-secret-999');
    expect(errText).not.toContain('INTERNAL_TOKEN_LEAK');
  });

  it('verifies JWKS rotation concurrently without cross-request Promise sharing and rewrites Better Auth POST form_post', async () => {
    let clockMs = Date.now();
    jwksFetches = 0;
    const verifier = createJwksVerifier({
      jwksUri: `${idpOrigin}/.well-known/jwks.json`,
      now: () => clockMs,
    });
    const now = Math.floor(clockMs / 1000);
    const tok1 = await signEs256Jwt(activeKeyPair.privateKey, activeKid, {
      iss: idpOrigin,
      sub: 'u1',
      aud: 'client-wire-1',
      exp: now + 300,
      iat: now - 5,
    });
    const [r1, r2] = await Promise.all([
      verifier.verifyIdToken(tok1, { issuer: idpOrigin, clientId: 'client-wire-1' }),
      verifier.verifyIdToken(tok1, { issuer: idpOrigin, clientId: 'client-wire-1' }),
    ]);
    expect(r1.sub).toBe('u1');
    expect(r2.sub).toBe('u1');
    expect(jwksFetches).toBeGreaterThanOrEqual(1);
    const fetchesBeforeRotate = jwksFetches;

    const rotatedKeyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    );
    activeKeyPair = rotatedKeyPair;
    activePublicJwk = await crypto.subtle.exportKey('jwk', rotatedKeyPair.publicKey);
    activeKid = 'kid-v2';
    clockMs += 65_000;

    const tok2 = await signEs256Jwt(activeKeyPair.privateKey, activeKid, {
      iss: idpOrigin,
      sub: 'u2',
      aud: 'client-wire-1',
      exp: Math.floor(clockMs / 1000) + 300,
      iat: Math.floor(clockMs / 1000) - 5,
    });
    const rotatedRes = await verifier.verifyIdToken(tok2, {
      issuer: idpOrigin,
      clientId: 'client-wire-1',
    });
    expect(rotatedRes.sub).toBe('u2');
    expect(jwksFetches).toBeGreaterThan(fetchesBeforeRotate);

    const provider = createMelaraBetterAuthProvider({
      issuer: 'https://auth.example.com',
      internalUrl: idpOrigin,
      clientId: 'client-wire-1',
      clientSecret: 'client-secret-1',
    });
    expect(provider).not.toBeNull();
    expect(provider?.discoveryUrl).toBe(`${idpOrigin}/.well-known/openid-configuration`);
    expect(provider?.authorizationUrl).toBe('https://auth.example.com/oauth2/auth');

    let seenPath = '';
    let seenBody = '';
    const wrapped = createMelaraBetterAuthHandler(async (req) => {
      seenPath = new URL(req.url).pathname;
      seenBody = await req.text();
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const postReq = new Request('http://127.0.0.1:4321/api/auth/callback', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'code=abc&state=xyz',
    });
    const postRes = await wrapped(postReq);
    expect(postRes.status).toBe(200);
    expect(seenPath).toBe('/api/auth/callback/melara');
    expect(seenBody).toBe('code=abc&state=xyz');
  });
});
