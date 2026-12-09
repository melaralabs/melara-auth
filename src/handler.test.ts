import { describe, expect, it } from 'vitest';
import { isAuthPassword } from './input';
import {
  clearOidcDiscoveryCache,
  createMelaraAuthHandler,
  MelaraAuthConfigError,
  MelaraAuthError,
} from './index';

const ISSUER = 'https://auth.example.test';
const PUBLIC = 'https://app.example.com';

function base64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const segment = (value: unknown): string =>
  base64Url(new TextEncoder().encode(JSON.stringify(value)));

async function signInServer() {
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
    kid: 'k1',
    use: 'sig',
    alg: 'RS256',
  };
  const seen = {
    nonce: '',
    tokenCalls: 0,
    tokenStatus: 200,
    tokenEndpoint: `${ISSUER}/oauth2/token`,
    discoveryIssuer: ISSUER,
    tokenIssuer: ISSUER,
  };
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
  const fetchImpl: typeof fetch = async (input) => {
    const url = String(input);
    if (url.endsWith('/.well-known/openid-configuration')) {
      return json({
        issuer: seen.discoveryIssuer,
        authorization_endpoint: `${ISSUER}/oauth2/auth`,
        token_endpoint: seen.tokenEndpoint,
        jwks_uri: `${ISSUER}/jwks`,
      });
    }
    if (url.endsWith('/jwks')) {
      return json({ keys: [jwk] });
    }
    seen.tokenCalls += 1;
    if (seen.tokenStatus !== 200) {
      return new Response('unavailable', { status: seen.tokenStatus });
    }
    const now = Math.floor(Date.now() / 1000);
    const input64 = `${segment({ alg: 'RS256', kid: 'k1' })}.${segment({ iss: seen.tokenIssuer, aud: 'client-1', sub: 'person-1', iat: now, exp: now + 300, nonce: seen.nonce, email: 'person@example.com', email_verified: true })}`;
    const signature = await crypto.subtle.sign(
      { name: 'RSASSA-PKCS1-v1_5' },
      pair.privateKey,
      new TextEncoder().encode(input64),
    );
    return json({
      access_token: 'opaque',
      id_token: `${input64}.${base64Url(new Uint8Array(signature))}`,
    });
  };
  return { fetchImpl, seen };
}

const baseOptions = (fetchImpl: typeof fetch) => ({
  issuer: ISSUER,
  clientId: 'client-1',
  sessionSecret: 's'.repeat(40),
  fetch: fetchImpl,
});

async function startSignIn(
  handler: ReturnType<typeof createMelaraAuthHandler>,
  origin: string,
  returnTo?: string,
) {
  const query = returnTo ? `?returnTo=${encodeURIComponent(returnTo)}` : '';
  const response = await handler.handleRequest(new Request(`${origin}/api/auth/login${query}`));
  const location = new URL(response!.headers.get('location')!);
  const setCookie = response!.headers.get('set-cookie')!;
  return {
    status: response!.status,
    redirectUri: location.searchParams.get('redirect_uri'),
    state: location.searchParams.get('state')!,
    nonce: location.searchParams.get('nonce')!,
    setCookie,
    cookie: setCookie.split(';')[0]!,
  };
}

const callback = (
  handler: ReturnType<typeof createMelaraAuthHandler>,
  origin: string,
  query: string,
  cookie: string,
) =>
  handler.handleRequest(
    new Request(`${origin}/api/auth/callback?${query}`, { headers: { cookie } }),
  );

describe('standalone authentication providers', () => {
  it('disables an invalid issuer or internalUrl without making a discovery request', async () => {
    const noFetch = async () => { throw new Error('unexpected fetch'); };
    for (const override of [{ issuer: 'not a URL' }, { internalUrl: 'http://remote.example' }]) {
      const handler = createMelaraAuthHandler({ ...baseOptions(noFetch), ...override });
      const response = await handler.handleRequest(new Request(`${PUBLIC}/api/auth/providers`));
      expect(await response!.json()).toMatchObject({ melara: false });
    }
  });

  it('aligns strict email validation with HTML5 input while preserving legacy login lookup', async () => {
    const { normalizeAuthEmail, normalizeExistingAuthEmail } = await import('./input');
    expect(normalizeAuthEmail('alice@team_one.example')).toBeNull();
    expect(normalizeAuthEmail('Alice@Team-One.Example')).toBe('alice@team-one.example');
    expect(normalizeExistingAuthEmail('Alice@Team_One.Example')).toBe('alice@team_one.example');
  });

  it.each(['\r', '\n'])('rejects passwords containing %j', (lineBreak) => {
    expect(isAuthPassword(`valid length${lineBreak}password`)).toBe(false);
  });

  it('advertises only configured Melara sign-in under the configured base path', async () => {
    const request = new Request(`${PUBLIC}/nested/auth/providers`);
    const fetchImpl: typeof fetch = async () => {
      throw new Error('Discovery should not call upstream');
    };
    const configured = createMelaraAuthHandler({
      ...baseOptions(fetchImpl),
      basePath: '/nested/auth',
    });
    const unconfigured = createMelaraAuthHandler({ basePath: '/nested/auth' });
    expect(await (await configured.handleRequest(request))?.json()).toEqual({
      melara: true,
      emailOtp: false,
      password: false,
      guest: false,
    });
    expect(await (await unconfigured.handleRequest(request))?.json()).toMatchObject({
      melara: false,
    });
  });
});

describe('a sign-in the visitor does not finish', () => {
  it('returns them to the page they came from with a fixed error code', async () => {
    const server = await signInServer();
    const handler = createMelaraAuthHandler(baseOptions(server.fetchImpl));
    for (const [sent, shown] of [
      ['access_denied', 'access_denied'],
      ['%3Cscript%3E', 'sign_in_failed'],
    ]) {
      const flow = await startSignIn(
        handler,
        PUBLIC,
        '/orders?melara_error=access_denied&tab=2#top',
      );
      const response = await callback(
        handler,
        PUBLIC,
        `error=${sent}&error_description=private&state=${flow.state}`,
        flow.cookie,
      );
      expect(response!.status).toBe(303);
      expect(response!.headers.get('location')).toBe(`/orders?tab=2&melara_error=${shown}#top`);
      expect(response!.headers.get('set-cookie')).toContain('Max-Age=0');
      expect(response!.headers.get('set-cookie')).not.toContain('melara_session=');
    }
    expect(server.seen.tokenCalls).toBe(0);
  });

  it('returns them with sign_in_failed when Melara cannot finish the sign-in, without a session', async () => {
    const server = await signInServer();
    const handler = createMelaraAuthHandler(baseOptions(server.fetchImpl));
    for (const fail of ['token endpoint', 'wrong nonce', 'malformed discovery', 'malformed issuer']) {
      clearOidcDiscoveryCache();
      server.seen.tokenEndpoint = `${ISSUER}/oauth2/token`;
      server.seen.discoveryIssuer = ISSUER;
      const flow = await startSignIn(handler, PUBLIC, '/orders');
      if (fail === 'malformed discovery') {
        clearOidcDiscoveryCache();
        server.seen.tokenEndpoint = 'not a url';
      }
      if (fail === 'malformed issuer') {
        clearOidcDiscoveryCache();
        server.seen.discoveryIssuer = 'not a URL';
      }
      server.seen.tokenStatus = fail === 'token endpoint' ? 503 : 200;
      server.seen.nonce = fail === 'wrong nonce' ? 'not-the-one-sent' : flow.nonce;
      const response = await callback(handler, PUBLIC, `code=abc&state=${flow.state}`, flow.cookie);
      expect(response!.status, fail).toBe(303);
      expect(response!.headers.get('location'), fail).toBe('/orders?melara_error=sign_in_failed');
      expect(response!.headers.get('set-cookie'), fail).toContain('Max-Age=0');
      expect(response!.headers.get('set-cookie'), fail).not.toContain('melara_session=');
    }
  });

  it.each(['discovery', 'ID token'])('requires an exact issuer string in the %s', async (source) => {
    clearOidcDiscoveryCache();
    const server = await signInServer();
    server.seen.discoveryIssuer = `${ISSUER}/`;
    server.seen.tokenIssuer = `${ISSUER}/`;
    const handler = createMelaraAuthHandler({ ...baseOptions(server.fetchImpl), issuer: `${ISSUER}/` });
    const flow = await startSignIn(handler, PUBLIC);
    server.seen.nonce = flow.nonce;
    if (source === 'discovery') {
      clearOidcDiscoveryCache();
      server.seen.discoveryIssuer = ISSUER;
    } else {
      server.seen.tokenIssuer = ISSUER;
    }
    const response = await callback(handler, PUBLIC, `code=abc&state=${flow.state}`, flow.cookie);
    expect(response!.headers.get('location')).toBe('/?melara_error=sign_in_failed');
    expect(response!.headers.getSetCookie()).toHaveLength(1);
  });

  it("keeps the app's own refusal of a signed-in person as it was", async () => {
    const server = await signInServer();
    const handler = createMelaraAuthHandler({
      ...baseOptions(server.fetchImpl),
      resolveUser: () => {
        throw new MelaraAuthError('invite_only', 'This app is invite only.', 403);
      },
    });
    const flow = await startSignIn(handler, PUBLIC);
    server.seen.nonce = flow.nonce;
    const response = await callback(handler, PUBLIC, `code=abc&state=${flow.state}`, flow.cookie);
    expect(response!.status).toBe(403);
  });

  it('still refuses an error callback whose state does not match or was already used', async () => {
    const server = await signInServer();
    const handler = createMelaraAuthHandler(baseOptions(server.fetchImpl));
    const flow = await startSignIn(handler, PUBLIC);
    const forged = await callback(handler, PUBLIC, 'error=access_denied&state=other', flow.cookie);
    expect(forged!.status).toBe(403);
    const query = `error=access_denied&state=${flow.state}`;
    expect((await callback(handler, PUBLIC, query, flow.cookie))!.status).toBe(303);
    expect((await callback(handler, PUBLIC, query, flow.cookie))!.status).toBe(403);
  });
});

describe('an app behind a proxy that ends TLS', () => {
  for (const [label, extra, inner] of [
    ['publicUrl option', { publicUrl: PUBLIC }, 'http://app.example.com'],
    ['MELARA_PUBLIC_URL', { env: { MELARA_PUBLIC_URL: `${PUBLIC}/` } }, 'http://0.0.0.0:3000'],
  ] as const) {
    it(`signs in, reads the session and signs out with ${label}`, async () => {
      const server = await signInServer();
      const handler = createMelaraAuthHandler({ ...baseOptions(server.fetchImpl), ...extra });
      const flow = await startSignIn(handler, inner);
      expect(flow.status).toBe(302);
      expect(flow.redirectUri).toBe(`${PUBLIC}/api/auth/callback`);
      expect(flow.setCookie).toMatch(/^__Host-melara_oauth_state=.*; Secure/);

      server.seen.nonce = flow.nonce;
      const done = await callback(handler, inner, `code=abc&state=${flow.state}`, flow.cookie);
      expect(done!.status).toBe(303);
      const session = done!.headers
        .getSetCookie()
        .find((value) => value.startsWith('__Host-melara_session='))!
        .split(';')[0]!;
      const read = await handler.readSession(
        new Request(`${inner}/`, { headers: { cookie: session } }),
      );
      expect(read?.user.sub).toBe('person-1');

      const logout = (origin: string) =>
        handler.handleRequest(
          new Request(`${inner}/api/auth/logout`, {
            method: 'POST',
            headers: { origin, cookie: session },
          }),
        );
      expect((await logout('https://evil.example.com'))!.status).toBe(403);
      expect((await logout(PUBLIC))!.status).toBe(200);
    });
  }

  it('refuses a public address that is not https or loopback, and still refuses plain http without one', async () => {
    const server = await signInServer();
    for (const publicUrl of [
      'http://app.example.com',
      'javascript:alert(1)',
      'https://user:pass@app.example.com',
      'not a url',
    ]) {
      const handler = createMelaraAuthHandler({ ...baseOptions(server.fetchImpl), publicUrl });
      await expect(
        handler.handleRequest(new Request(`${PUBLIC}/api/auth/login`)),
      ).rejects.toBeInstanceOf(MelaraAuthConfigError);
    }
    await expect(
      createMelaraAuthHandler(baseOptions(server.fetchImpl)).handleRequest(
        new Request('http://app.example.com/api/auth/login'),
      ),
    ).rejects.toBeInstanceOf(MelaraAuthConfigError);
  });
});
