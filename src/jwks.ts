import { constantTimeEqual, decodeBase64UrlJson, encodeUtf8, fromBase64Url } from './crypto';
import { MelaraAuthConfigError, MelaraAuthError, MelaraAuthVerificationError } from './errors';
import { errorMessage } from './locales';
import { assertSafeOAuthUrl, fetchNoRedirect, readBoundedJson, validateIssuer } from './oidc';
import type {
  JwksVerifier,
  JwksVerifierOptions,
  MelaraVerifiedIdToken,
  VerifyIdTokenOptions,
} from './types';

type AllowedJwsAlg = 'RS256' | 'ES256';

interface ImportedJwkEntry {
  readonly alg: AllowedJwsAlg;
  readonly key: CryptoKey;
}

interface ParsedJwsEnvelope {
  readonly alg: AllowedJwsAlg;
  readonly kid: string;
  readonly headerSeg: string;
  readonly payloadSeg: string;
  readonly signatureBytes: Uint8Array<ArrayBuffer>;
}

const DEFAULT_JWKS_CACHE_TTL_MS = 300_000;
const MIN_JWKS_REFRESH_COOLDOWN_MS = 60_000;
const MAX_CLOCK_SKEW_SECONDS = 30;
const DEFAULT_CLOCK_SKEW_SECONDS = 15;
const ALLOWED_JWT_TYPES = new Set(['jwt', 'id_token+jwt']);

async function importSanitizedPublicKey(
  rawKey: Record<string, unknown>,
): Promise<{ readonly kid: string; readonly entry: ImportedJwkEntry } | null> {
  if (rawKey.use !== undefined && rawKey.use !== 'sig') {
    return null;
  }
  if (Array.isArray(rawKey.key_ops) && !rawKey.key_ops.includes('verify')) {
    return null;
  }
  const kid = typeof rawKey.kid === 'string' && rawKey.kid.length > 0 ? rawKey.kid : '__default__';

  if (rawKey.kty === 'RSA') {
    if (rawKey.alg !== undefined && rawKey.alg !== 'RS256') {
      return null;
    }
    if (typeof rawKey.n !== 'string' || typeof rawKey.e !== 'string') {
      return null;
    }
    try {
      const modulus = fromBase64Url(rawKey.n);
      const exponent = fromBase64Url(rawKey.e);
      if (modulus.length < 256 || exponent.length === 0) {
        return null;
      }
      const key = await crypto.subtle.importKey(
        'jwk',
        { kty: 'RSA', n: rawKey.n, e: rawKey.e, ext: true },
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify'],
      );
      return { kid, entry: { alg: 'RS256', key } };
    } catch {
      return null;
    }
  }

  if (rawKey.kty === 'EC') {
    if (rawKey.alg !== undefined && rawKey.alg !== 'ES256') {
      return null;
    }
    if (rawKey.crv !== 'P-256' || typeof rawKey.x !== 'string' || typeof rawKey.y !== 'string') {
      return null;
    }
    try {
      const xCoord = fromBase64Url(rawKey.x);
      const yCoord = fromBase64Url(rawKey.y);
      if (xCoord.length !== 32 || yCoord.length !== 32) {
        return null;
      }
      const key = await crypto.subtle.importKey(
        'jwk',
        { kty: 'EC', crv: 'P-256', x: rawKey.x, y: rawKey.y, ext: true },
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify'],
      );
      return { kid, entry: { alg: 'ES256', key } };
    } catch {
      return null;
    }
  }

  return null;
}

function parseJwsEnvelope(idToken: string): ParsedJwsEnvelope {
  if (typeof idToken !== 'string' || idToken.length === 0) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }

  const segments = idToken.split('.');
  if (segments.length !== 3) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }
  const [headerSeg, payloadSeg, signatureSeg] = segments;
  if (!headerSeg || !payloadSeg) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }

  let rawHeader: unknown;
  try {
    rawHeader = decodeBase64UrlJson(headerSeg);
  } catch (cause) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'), { cause });
  }

  if (!rawHeader || typeof rawHeader !== 'object' || Array.isArray(rawHeader)) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }

  const header = rawHeader as Record<string, unknown>;
  if (header.alg !== 'RS256' && header.alg !== 'ES256') {
    throw new MelaraAuthVerificationError('unsupported_alg', errorMessage('unsupportedAlg'));
  }
  if (header.crit !== undefined) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }
  if (
    header.typ !== undefined &&
    (typeof header.typ !== 'string' || !ALLOWED_JWT_TYPES.has(header.typ.toLowerCase()))
  ) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }
  if (!signatureSeg) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }

  let signatureBytes: Uint8Array<ArrayBuffer>;
  try {
    signatureBytes = fromBase64Url(signatureSeg);
  } catch (cause) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'), { cause });
  }

  if (header.alg === 'ES256' && signatureBytes.length !== 64) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }

  const kid = typeof header.kid === 'string' && header.kid.length > 0 ? header.kid : '__default__';
  return {
    alg: header.alg,
    kid,
    headerSeg,
    payloadSeg,
    signatureBytes,
  };
}

async function verifyJwsAndDecodePayload(
  envelope: ParsedJwsEnvelope,
  keyEntry: ImportedJwkEntry,
): Promise<Record<string, unknown>> {
  const signingInput = encodeUtf8(`${envelope.headerSeg}.${envelope.payloadSeg}`);
  const verified = await crypto.subtle.verify(
    envelope.alg === 'RS256' ? { name: 'RSASSA-PKCS1-v1_5' } : { name: 'ECDSA', hash: 'SHA-256' },
    keyEntry.key,
    envelope.signatureBytes,
    signingInput,
  );

  if (!verified) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }

  let rawClaims: unknown;
  try {
    rawClaims = decodeBase64UrlJson(envelope.payloadSeg);
  } catch (cause) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'), { cause });
  }

  if (!rawClaims || typeof rawClaims !== 'object' || Array.isArray(rawClaims)) {
    throw new MelaraAuthVerificationError('invalid_jwt', errorMessage('invalidJwt'));
  }
  return rawClaims as Record<string, unknown>;
}

function validateAudienceAndAzp(
  claims: Record<string, unknown>,
  expectedClientId: string,
): string[] {
  let audList: string[];
  if (typeof claims.aud === 'string' && claims.aud.length > 0) {
    audList = [claims.aud];
  } else if (
    Array.isArray(claims.aud) &&
    claims.aud.length > 0 &&
    claims.aud.every((item): item is string => typeof item === 'string' && item.length > 0)
  ) {
    audList = claims.aud;
  } else {
    throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
  }

  if (audList.includes('melara-api') || claims.azp === 'melara-api') {
    throw new MelaraAuthVerificationError('forbidden_audience', errorMessage('forbiddenAudience'));
  }
  if (!audList.includes(expectedClientId)) {
    throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
  }
  if (audList.length > 1 && claims.azp !== expectedClientId) {
    throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
  }
  if (claims.azp !== undefined && claims.azp !== expectedClientId) {
    throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
  }
  return audList;
}

function validateTimestampsAndNonce(
  claims: Record<string, unknown>,
  verifyOptions: VerifyIdTokenOptions,
  nowFn: () => number,
): { readonly exp: number; readonly iat: number } {
  const nowSec = verifyOptions.nowSeconds ?? Math.floor(nowFn() / 1000);
  const skew = Math.min(
    MAX_CLOCK_SKEW_SECONDS,
    Math.max(0, verifyOptions.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS),
  );

  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
    throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
  }
  if (typeof claims.iat !== 'number' || !Number.isFinite(claims.iat)) {
    throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
  }
  if (nowSec >= claims.exp + skew || claims.iat > nowSec + skew || claims.iat > claims.exp) {
    throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
  }
  if (claims.nbf !== undefined) {
    if (
      typeof claims.nbf !== 'number' ||
      !Number.isFinite(claims.nbf) ||
      nowSec + skew < claims.nbf
    ) {
      throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
    }
  }

  if (verifyOptions.expectedNonce !== undefined) {
    if (
      typeof claims.nonce !== 'string' ||
      claims.nonce.length === 0 ||
      !constantTimeEqual(claims.nonce, verifyOptions.expectedNonce)
    ) {
      throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
    }
  }
  return { exp: claims.exp, iat: claims.iat };
}

function buildVerifiedTokenResult(
  claims: Record<string, unknown>,
  sub: string,
  iss: string,
  audList: string[],
  exp: number,
  iat: number,
): MelaraVerifiedIdToken {
  return Object.freeze({
    sub,
    iss,
    aud: typeof claims.aud === 'string' ? claims.aud : Object.freeze([...audList]),
    exp,
    iat,
    ...(typeof claims.nbf === 'number' ? { nbf: claims.nbf } : {}),
    ...(typeof claims.nonce === 'string' ? { nonce: claims.nonce } : {}),
    ...(typeof claims.azp === 'string' ? { azp: claims.azp } : {}),
    ...(typeof claims.email === 'string' ? { email: claims.email } : {}),
    ...(typeof claims.email_verified === 'boolean'
      ? { email_verified: claims.email_verified }
      : {}),
    ...(typeof claims.name === 'string' ? { name: claims.name } : {}),
    ...(typeof claims.given_name === 'string' ? { given_name: claims.given_name } : {}),
    ...(typeof claims.family_name === 'string' ? { family_name: claims.family_name } : {}),
    ...(typeof claims.picture === 'string' ? { picture: claims.picture } : {}),
    claims: Object.freeze({ ...claims }),
  });
}

export function createJwksVerifier(options: JwksVerifierOptions): JwksVerifier {
  const jwksUrl = assertSafeOAuthUrl(options.jwksUri).toString();
  const fetchImpl = options.fetch ?? globalThis.fetch;
  const cacheTtlMs = Math.max(
    MIN_JWKS_REFRESH_COOLDOWN_MS,
    options.cacheTtlMs ?? DEFAULT_JWKS_CACHE_TTL_MS,
  );
  const refreshCooldownMs = Math.max(
    MIN_JWKS_REFRESH_COOLDOWN_MS,
    options.refreshCooldownMs ?? MIN_JWKS_REFRESH_COOLDOWN_MS,
  );
  const nowFn = options.now ?? Date.now;

  let keyMap = new Map<string, ImportedJwkEntry>();
  let hasFetched = false;
  let lastFetchedAtMs = -Infinity;
  let expiresAtMs = -Infinity;

  async function refreshKeys(): Promise<void> {
    const fetchedAt = nowFn();
    let response: Response;
    try {
      response = await fetchNoRedirect(fetchImpl, jwksUrl, {
        method: 'GET',
        headers: { accept: 'application/json' },
      });
    } catch (cause) {
      if (cause instanceof MelaraAuthError) {
        throw cause;
      }
      throw new MelaraAuthError('jwks_fetch_failed', errorMessage('jwksFetchFailed'), 502, {
        cause,
      });
    }

    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      throw new MelaraAuthError('jwks_fetch_failed', errorMessage('jwksFetchFailed'), 502);
    }

    const parsed = await readBoundedJson(response, {
      errorCode: 'jwks_fetch_failed',
      errorKey: 'jwksFetchFailed',
      status: 502,
    });

    if (
      !parsed ||
      typeof parsed !== 'object' ||
      !Array.isArray((parsed as { keys?: unknown }).keys)
    ) {
      throw new MelaraAuthError('jwks_fetch_failed', errorMessage('jwksFetchFailed'), 502);
    }

    const rawKeys = (parsed as { keys: unknown[] }).keys;
    const nextMap = new Map<string, ImportedJwkEntry>();
    for (const item of rawKeys) {
      if (!item || typeof item !== 'object') {
        continue;
      }
      const imported = await importSanitizedPublicKey(item as Record<string, unknown>);
      if (imported) {
        nextMap.set(imported.kid, imported.entry);
      }
    }

    if (fetchedAt >= lastFetchedAtMs) {
      keyMap = nextMap;
      hasFetched = true;
      lastFetchedAtMs = fetchedAt;
      expiresAtMs = fetchedAt + cacheTtlMs;
    }
  }

  async function resolveKey(kid: string, alg: AllowedJwsAlg): Promise<ImportedJwkEntry> {
    const nowMs = nowFn();
    if (!hasFetched || nowMs >= expiresAtMs) {
      await refreshKeys();
    }

    let found = keyMap.get(kid);
    if (!found && nowMs - lastFetchedAtMs >= refreshCooldownMs) {
      await refreshKeys();
      found = keyMap.get(kid);
    }

    if (!found) {
      throw new MelaraAuthVerificationError('unknown_kid', errorMessage('unknownKeyId'));
    }
    if (found.alg !== alg) {
      throw new MelaraAuthVerificationError('unsupported_alg', errorMessage('unsupportedAlg'));
    }
    return found;
  }

  return {
    clearCache(): void {
      keyMap.clear();
      hasFetched = false;
      lastFetchedAtMs = -Infinity;
      expiresAtMs = -Infinity;
    },

    async verifyIdToken(
      idToken: string,
      verifyOptions: VerifyIdTokenOptions,
    ): Promise<MelaraVerifiedIdToken> {
      validateIssuer(verifyOptions.issuer);
      if (
        typeof verifyOptions.clientId !== 'string' ||
        verifyOptions.clientId.trim().length === 0
      ) {
        throw new MelaraAuthConfigError('missing_client_id', errorMessage('missingClientId'));
      }
      const expectedClientId = verifyOptions.clientId.trim();

      const envelope = parseJwsEnvelope(idToken);
      const keyEntry = await resolveKey(envelope.kid, envelope.alg);
      const claims = await verifyJwsAndDecodePayload(envelope, keyEntry);

      if (claims.iss !== verifyOptions.issuer) {
        throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
      }

      if (
        typeof claims.sub !== 'string' ||
        claims.sub.trim().length === 0 ||
        claims.sub.length > 255
      ) {
        throw new MelaraAuthVerificationError('invalid_claims', errorMessage('invalidClaims'));
      }

      const audList = validateAudienceAndAzp(claims, expectedClientId);
      const { exp, iat } = validateTimestampsAndNonce(claims, verifyOptions, nowFn);
      return buildVerifiedTokenResult(claims, claims.sub, claims.iss, audList, exp, iat);
    },
  };
}

export async function verifyIdToken(
  idToken: string,
  options: VerifyIdTokenOptions & {
    readonly jwksUri: string;
    readonly fetch?: typeof fetch;
    readonly refreshCooldownMs?: number;
  },
): Promise<MelaraVerifiedIdToken> {
  const verifier = createJwksVerifier({
    jwksUri: options.jwksUri,
    fetch: options.fetch,
    refreshCooldownMs: options.refreshCooldownMs,
  });
  return verifier.verifyIdToken(idToken, options);
}
