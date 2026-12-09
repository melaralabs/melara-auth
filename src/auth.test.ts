import { describe, expect, it } from 'vitest';
import {
  buildAuthorizationUrl,
  clearOidcDiscoveryCache,
  computeS256Challenge,
  createJwksVerifier,
  discoverOidcConfiguration,
  generateCodeVerifier,
  MelaraAuthConfigError,
  MelaraAuthVerificationError,
  sanitizeReturnTo,
  sealSession,
  unsealSession,
} from './index';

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

async function createRsaTestKeyPair(kid = 'rsa-key-1') {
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
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return {
    privateKey: pair.privateKey,
    publicJwk: { ...publicJwk, kid, use: 'sig', alg: 'RS256' },
  };
}

async function createEcTestKeyPair(kid = 'ec-key-1') {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    true,
    ['sign', 'verify'],
  );
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return {
    privateKey: pair.privateKey,
    publicJwk: { ...publicJwk, kid, use: 'sig', alg: 'ES256' },
  };
}

async function signJwtRs256(
  privateKey: CryptoKey,
  kid: string,
  payload: Record<string, unknown>,
): Promise<string> {
  const headerSegment = encodeJsonSegment({ alg: 'RS256', typ: 'JWT', kid });
  const payloadSegment = encodeJsonSegment(payload);
  const signingInput = `${headerSegment}.${payloadSegment}`;
  const signature = await crypto.subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;
}

async function signJwtEs256(
  privateKey: CryptoKey,
  kid: string,
  payload: Record<string, unknown>,
): Promise<string> {
  const headerSegment = encodeJsonSegment({ alg: 'ES256', typ: 'JWT', kid });
  const payloadSegment = encodeJsonSegment(payload);
  const signingInput = `${headerSegment}.${payloadSegment}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;
}

async function signJwtHs256(
  secret: string,
  kid: string,
  payload: Record<string, unknown>,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const headerSegment = encodeJsonSegment({ alg: 'HS256', typ: 'JWT', kid });
  const payloadSegment = encodeJsonSegment(payload);
  const signingInput = `${headerSegment}.${payloadSegment}`;
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signingInput));
  return `${signingInput}.${toBase64Url(new Uint8Array(signature))}`;
}

describe('@melara/auth core security primitives', () => {
  it('verifies valid RS256 and ES256 ID tokens and rejects tampered, expired, alg=none, HS256, wrong iss/aud, and nonce mismatches', async () => {
    const rsa = await createRsaTestKeyPair('rsa-1');
    const ec = await createEcTestKeyPair('ec-1');
    const nowSeconds = 1_760_000_000;
    const issuer = 'https://auth.example.test';
    const clientId = 'app-client-123';
    const nonce = 'nonce-xyz-987';

    let jwksCalls = 0;
    let activeKeys: Record<string, unknown>[] = [rsa.publicJwk, ec.publicJwk];
    let currentNowMs = nowSeconds * 1000;

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url === `${issuer}/.well-known/jwks.json`) {
        jwksCalls += 1;
        return new Response(JSON.stringify({ keys: activeKeys }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    };

    const verifier = createJwksVerifier({
      jwksUri: `${issuer}/.well-known/jwks.json`,
      fetch: mockFetch,
      refreshCooldownMs: 60_000,
      now: () => currentNowMs,
    });

    const baseClaims = {
      iss: issuer,
      sub: 'user-pairwise-sub-1',
      aud: clientId,
      iat: nowSeconds - 10,
      exp: nowSeconds + 300,
      nonce,
      email: 'alice@example.com',
      email_verified: true,
      name: 'Alice Example',
    };

    const validRs256 = await signJwtRs256(rsa.privateKey, 'rsa-1', baseClaims);
    const verifiedRs = await verifier.verifyIdToken(validRs256, {
      issuer,
      clientId,
      expectedNonce: nonce,
      nowSeconds,
    });
    expect(verifiedRs.sub).toBe('user-pairwise-sub-1');
    expect(verifiedRs.email).toBe('alice@example.com');
    expect(jwksCalls).toBe(1);

    const validEs256 = await signJwtEs256(ec.privateKey, 'ec-1', baseClaims);
    const verifiedEs = await verifier.verifyIdToken(validEs256, {
      issuer,
      clientId,
      expectedNonce: nonce,
      nowSeconds,
    });
    expect(verifiedEs.sub).toBe('user-pairwise-sub-1');
    expect(jwksCalls).toBe(1);

    // Tampered payload with original RS256 signature must fail closed
    const parts = validRs256.split('.');
    const tampered = `${parts[0]}.${encodeJsonSegment({ ...baseClaims, sub: 'admin-impersonator' })}.${parts[2]}`;
    await expect(
      verifier.verifyIdToken(tampered, { issuer, clientId, expectedNonce: nonce, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    // Wrong iss
    const wrongIss = await signJwtRs256(rsa.privateKey, 'rsa-1', {
      ...baseClaims,
      iss: 'https://other.example.test',
    });
    await expect(
      verifier.verifyIdToken(wrongIss, { issuer, clientId, expectedNonce: nonce, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    // Wrong aud
    const wrongAud = await signJwtRs256(rsa.privateKey, 'rsa-1', {
      ...baseClaims,
      aud: 'other-client',
    });
    await expect(
      verifier.verifyIdToken(wrongAud, { issuer, clientId, expectedNonce: nonce, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    const apiAud = await signJwtRs256(rsa.privateKey, 'rsa-1', {
      ...baseClaims,
      aud: [clientId, 'melara-api'],
      azp: clientId,
    });
    await expect(
      verifier.verifyIdToken(apiAud, { issuer, clientId, expectedNonce: nonce, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    // Expired exp (beyond <= 30s skew)
    const expired = await signJwtRs256(rsa.privateKey, 'rsa-1', {
      ...baseClaims,
      iat: nowSeconds - 600,
      exp: nowSeconds - 60,
    });
    await expect(
      verifier.verifyIdToken(expired, { issuer, clientId, expectedNonce: nonce, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    // alg: "none" unsigned token
    const algNone = `${encodeJsonSegment({ alg: 'none', typ: 'JWT' })}.${encodeJsonSegment(baseClaims)}.`;
    await expect(
      verifier.verifyIdToken(algNone, { issuer, clientId, expectedNonce: nonce, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    // alg: "HS256" symmetric key confusion
    const algHs256 = await signJwtHs256('symmetric-secret-attempt-1234567890', 'rsa-1', baseClaims);
    await expect(
      verifier.verifyIdToken(algHs256, { issuer, clientId, expectedNonce: nonce, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    // Mismatched OIDC nonce
    await expect(
      verifier.verifyIdToken(validRs256, {
        issuer,
        clientId,
        expectedNonce: 'different-nonce',
        nowSeconds,
      }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    const rotatedRsa = await createRsaTestKeyPair('rsa-rotated-2');
    activeKeys = [rsa.publicJwk, rotatedRsa.publicJwk];
    const rotatedToken = await signJwtRs256(rotatedRsa.privateKey, 'rsa-rotated-2', baseClaims);

    currentNowMs += 15_000;
    await expect(
      verifier.verifyIdToken(rotatedToken, { issuer, clientId, expectedNonce: nonce, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);
    expect(jwksCalls).toBe(1);

    currentNowMs += 50_000;
    const verifiedRotated = await verifier.verifyIdToken(rotatedToken, {
      issuer,
      clientId,
      expectedNonce: nonce,
      nowSeconds,
    });
    expect(verifiedRotated.sub).toBe('user-pairwise-sub-1');
    expect(jwksCalls).toBe(2);
  });

  it('enforces PKCE S256, identity-only scopes, HTTPS/localhost issuer validation, and forbids audience=melara-api (D838)', async () => {
    const rfcVerifier = toBase64Url(
      new Uint8Array([
        116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77,
        105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
      ]),
    );
    const rfcChallenge = toBase64Url(
      new Uint8Array([
        19, 211, 30, 150, 26, 26, 216, 236, 47, 22, 177, 12, 76, 152, 46, 8, 118, 168, 120, 173,
        109, 241, 68, 86, 110, 225, 137, 74, 203, 112, 249, 195,
      ]),
    );
    expect(await computeS256Challenge(rfcVerifier)).toBe(rfcChallenge);

    const generated = generateCodeVerifier();
    expect(generated.length).toBeGreaterThanOrEqual(43);

    const authUrl = new URL(
      buildAuthorizationUrl({
        authorizationEndpoint: 'https://auth.example.test/oauth2/auth',
        clientId: 'app-123',
        redirectUri: 'https://app.example.test/api/auth/callback',
        state: 'state-1',
        nonce: 'nonce-1',
        codeChallenge: await computeS256Challenge(generated),
      }),
    );
    expect(authUrl.searchParams.get('response_type')).toBe('code');
    expect(authUrl.searchParams.get('scope')).toBe('openid profile email');
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authUrl.searchParams.has('audience')).toBe(false);

    expect(() =>
      buildAuthorizationUrl({
        authorizationEndpoint: 'https://auth.example.test/oauth2/auth',
        clientId: 'app-123',
        redirectUri: 'https://app.example.test/api/auth/callback',
        state: 'state-1',
        nonce: 'nonce-1',
        codeChallenge: 'challenge-1',
        audience: 'melara-api',
      }),
    ).toThrow(MelaraAuthConfigError);

    expect(() =>
      buildAuthorizationUrl({
        authorizationEndpoint: 'https://auth.example.test/oauth2/auth',
        clientId: 'app-123',
        redirectUri: 'https://app.example.test/api/auth/callback',
        state: 'state-1',
        nonce: 'nonce-1',
        codeChallenge: 'challenge-1',
        extraParams: { audience: 'melara-api' },
      }),
    ).toThrow(MelaraAuthConfigError);

    expect(() =>
      buildAuthorizationUrl({
        authorizationEndpoint: 'https://auth.example.test/oauth2/auth',
        clientId: 'app-123',
        redirectUri: 'https://app.example.test/api/auth/callback',
        state: 'state-1',
        nonce: 'nonce-1',
        codeChallenge: 'challenge-1',
        scopes: ['openid', 'melara-api'],
      }),
    ).toThrow(MelaraAuthConfigError);

    clearOidcDiscoveryCache();
    await expect(
      discoverOidcConfiguration('http://insecure.example.test', {
        fetch: async () => new Response('{}', { status: 200 }),
      }),
    ).rejects.toBeInstanceOf(MelaraAuthConfigError);

    let discoveryFetches = 0;
    const localDoc = await discoverOidcConfiguration('http://localhost:4444/', {
      fetch: async (input) => {
        discoveryFetches += 1;
        expect(String(input)).toBe('http://localhost:4444/.well-known/openid-configuration');
        return new Response(
          JSON.stringify({
            issuer: 'http://localhost:4444/',
            authorization_endpoint: 'http://localhost:4444/oauth2/auth',
            token_endpoint: 'http://localhost:4444/oauth2/token',
            jwks_uri: 'http://localhost:4444/.well-known/jwks.json',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });
    expect(localDoc.authorization_endpoint).toBe('http://localhost:4444/oauth2/auth');

    await discoverOidcConfiguration('http://localhost:4444/', {
      fetch: async () => {
        discoveryFetches += 1;
        return new Response('should hit cache', { status: 500 });
      },
    });
    expect(discoveryFetches).toBe(1);

    clearOidcDiscoveryCache();
    await expect(
      discoverOidcConfiguration('https://redirect.example.test', {
        fetch: async () =>
          new Response(null, {
            status: 302,
            headers: { location: 'https://evil.example.test/oidc' },
          }),
      }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);
  });

  it('never carries audience, resource, or a non-identity scope, even when the endpoint query holds them (D838)', () => {
    const endpoints = [
      'https://auth.example.test/oauth2/auth?audience=melara-api',
      'https://auth.example.test/oauth2/auth?Audience=melara-api&resource=melara-api',
      'https://auth.example.test/oauth2/auth?%61udience=melara-api',
      'https://auth.example.test/oauth2/auth?audience=a&audience=melara-api&RESOURCE=x',
      'https://auth.example.test/oauth2/auth?scope=openid%20melara-api&SCOPE=melara-api',
    ];
    for (const authorizationEndpoint of endpoints) {
      const built = new URL(
        buildAuthorizationUrl({
          authorizationEndpoint,
          clientId: 'app-123',
          redirectUri: 'https://app.example.test/api/auth/callback',
          state: 'state-1',
          nonce: 'nonce-1',
          codeChallenge: 'challenge-1',
        }),
      );
      const names = [...built.searchParams.keys()].map((name) => name.toLowerCase());
      expect(names).not.toContain('audience');
      expect(names).not.toContain('resource');
      expect(built.searchParams.getAll('scope')).toEqual(['openid profile email']);
      expect(built.toString()).not.toContain('melara-api');
    }
  });

  it('keeps return paths on the same origin and refuses traversal, double-slash, backslash, and encoded-slash escapes', () => {
    const escapes = [
      '/a/..//evil.example/',
      '/..//evil.example',
      '/.//evil.example',
      '//evil.example',
      '/a/%2e%2e//evil.example',
      '/a/%2E%2E/%2Fevil.example',
      '/a/..%2f/%2fevil.example',
      '/%2f%2fevil.example',
      '/%2Fevil.example',
      '/%252f%252fevil.example',
      '/%255c%255cevil.example',
      '/\\evil.example',
      '/a\\..\\evil.example',
      '/%5cevil.example',
      '/%5Cevil.example',
      '/%09/evil.example',
      '/%0d%0a/evil.example',
      'https://evil.example/',
      'javascript:alert(1)',
    ];
    for (const target of escapes) {
      expect(sanitizeReturnTo(target), target).toBe('/');
    }

    expect(sanitizeReturnTo('/dashboard?tab=1#top')).toBe('/dashboard?tab=1#top');
    expect(sanitizeReturnTo('/a/b/../c')).toBe('/a/c');
    expect(sanitizeReturnTo('/search?q=a%2Fb&next=//x')).toBe('/search?q=a%2Fb&next=//x');
    expect(sanitizeReturnTo('/files/a%2Fb')).toBe('/files/a%2Fb');
    expect(sanitizeReturnTo('/discount/100%25')).toBe('/discount/100%25');
    expect(sanitizeReturnTo(null)).toBe('/');
    expect(sanitizeReturnTo('')).toBe('/');
  });

  it('seals and unseals stateless AES-GCM + HKDF session cookies and rejects short secrets, bit-flips, AAD swaps, and expiry', async () => {
    const cookieName = '__Host-melara_session';
    const secret = '0123456789abcdef0123456789abcdef-super-secret';
    const nowSeconds = 1_760_000_000;
    const user = {
      id: 'sub-1',
      sub: 'sub-1',
      email: 'alice@example.com',
      emailVerified: true,
      name: 'Alice',
      picture: null,
      role: 'admin' as const,
    };

    // Short secret (< 32 chars) must fail closed
    await expect(
      sealSession(user, { sessionSecret: 'too-short-secret', cookieName, nowSeconds }),
    ).rejects.toBeInstanceOf(MelaraAuthConfigError);

    const { token, session } = await sealSession(user, {
      sessionSecret: secret,
      cookieName,
      ttlSeconds: 3600,
      nowSeconds,
    });
    expect(token.startsWith('v1.')).toBe(true);
    expect(session.v).toBe(1);
    expect(session.csrf.length).toBeGreaterThanOrEqual(32);

    const unsealed = await unsealSession(token, {
      sessionSecret: secret,
      cookieName,
      nowSeconds: nowSeconds + 120,
    });
    expect(unsealed.user).toEqual(user);
    expect(unsealed.csrf).toBe(session.csrf);

    // Key rotation via previousSessionSecrets
    const rotatedUnsealed = await unsealSession(token, {
      sessionSecret: 'new-primary-secret-with-at-least-32-chars!!',
      previousSessionSecrets: [secret],
      cookieName,
      nowSeconds: nowSeconds + 120,
    });
    expect(rotatedUnsealed.user.sub).toBe('sub-1');

    // AAD cookieName swap must fail GCM tag verification
    await expect(
      unsealSession(token, {
        sessionSecret: secret,
        cookieName: 'different_cookie_name',
        nowSeconds: nowSeconds + 10,
      }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    // Bit-flipped ciphertext must fail GCM tag verification
    const segments = token.split('.');
    const cipherPart = segments[2]!;
    const flippedChar = cipherPart[0] === 'A' ? 'B' : 'A';
    const flippedToken = `${segments[0]}.${segments[1]}.${flippedChar}${cipherPart.slice(1)}`;
    await expect(
      unsealSession(flippedToken, {
        sessionSecret: secret,
        cookieName,
        nowSeconds: nowSeconds + 10,
      }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);

    // Expired session bound inside ciphertext must fail closed
    await expect(
      unsealSession(token, {
        sessionSecret: secret,
        cookieName,
        nowSeconds: nowSeconds + 3601,
      }),
    ).rejects.toBeInstanceOf(MelaraAuthVerificationError);
  });
});
