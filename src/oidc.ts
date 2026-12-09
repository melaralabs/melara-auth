import { encodeUtf8, randomBase64Url, sha256Bytes, toBase64Url } from './crypto';
import { MelaraAuthConfigError, MelaraAuthError, MelaraAuthVerificationError } from './errors';
import { errorMessage, type MelaraAuthErrorKey } from './locales';
import type {
  BuildAuthorizationUrlInput,
  MelaraOidcDiscoveryDocument,
  MelaraTokenSet,
} from './types';

export const DEFAULT_IDENTITY_SCOPES = ['openid', 'profile', 'email'] as const;

const ALLOWED_IDENTITY_SCOPES = new Set<string>(DEFAULT_IDENTITY_SCOPES);
const PKCE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]+$/;
const AUDIENCE_AUTH_PARAMS = new Set(['audience', 'resource']);
const RESERVED_AUTH_PARAMS = new Set([
  'response_type',
  'client_id',
  'redirect_uri',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
]);
const DISCOVERY_CACHE_MAX = 64;
const DEFAULT_DISCOVERY_TTL_MS = 300_000;
export const MAX_AUTH_JSON_BYTES = 262_144;

export interface CachedDiscoveryEntry {
  readonly document: MelaraOidcDiscoveryDocument;
  readonly expiresAtMs: number;
  readonly generation: number;
}

const defaultDiscoveryCache = new Map<string, CachedDiscoveryEntry>();
let discoveryCacheGeneration = 0;

function encodeOAuthFormComponent(value: string): string {
  return encodeURIComponent(value)
    .replace(/!/g, '%21')
    .replace(/'/g, '%27')
    .replace(/\(/g, '%28')
    .replace(/\)/g, '%29')
    .replace(/\*/g, '%2A')
    .replace(/%20/g, '+');
}

export async function readBoundedJson(
  response: Response,
  options: {
    readonly maxBytes?: number;
    readonly errorCode: string;
    readonly errorKey: MelaraAuthErrorKey;
    readonly status: number;
    readonly errorOverrides?: ErrorOverrides;
  },
): Promise<unknown> {
  const maxBytes = options.maxBytes ?? MAX_AUTH_JSON_BYTES;
  const contentLength = response.headers.get('content-length');
  if (contentLength !== null) {
    const parsedLen = Number(contentLength);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      void response.body?.cancel().catch(() => {});
      throw new MelaraAuthError(
        options.errorCode,
        errorMessage('responseTooLarge', options.errorOverrides),
        options.status,
      );
    }
  }

  let rawText: string;
  if (response.body) {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new MelaraAuthError(
              options.errorCode,
              errorMessage('responseTooLarge', options.errorOverrides),
              options.status,
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    rawText = new TextDecoder().decode(merged);
  } else {
    rawText = await response.text();
    if (encodeUtf8(rawText).byteLength > maxBytes) {
      throw new MelaraAuthError(
        options.errorCode,
        errorMessage('responseTooLarge', options.errorOverrides),
        options.status,
      );
    }
  }

  try {
    return JSON.parse(rawText) as unknown;
  } catch (cause) {
    throw new MelaraAuthError(
      options.errorCode,
      errorMessage(options.errorKey, options.errorOverrides),
      options.status,
      { cause },
    );
  }
}

type ErrorOverrides = Partial<Record<MelaraAuthErrorKey, string>>;

function isLoopbackHostname(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '127.0.0.1' ||
    hostname === '[::1]' ||
    hostname === '::1'
  );
}

export function assertSafeOAuthUrl(rawUrl: string, errorOverrides?: ErrorOverrides): URL {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    throw new MelaraAuthConfigError(
      'missing_issuer',
      errorMessage('missingIssuer', errorOverrides),
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch (cause) {
    throw new MelaraAuthConfigError(
      'missing_issuer',
      errorMessage('missingIssuer', errorOverrides),
      { cause },
    );
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new MelaraAuthConfigError(
      'insecure_issuer',
      errorMessage('insecureIssuer', errorOverrides),
    );
  }
  if (parsed.protocol === 'https:') {
    return parsed;
  }
  if (parsed.protocol === 'http:' && isLoopbackHostname(parsed.hostname)) {
    return parsed;
  }
  throw new MelaraAuthConfigError(
    'insecure_issuer',
    errorMessage('insecureIssuer', errorOverrides),
  );
}

export function validateIssuer(rawIssuer: string, errorOverrides?: ErrorOverrides): URL {
  const parsed = assertSafeOAuthUrl(rawIssuer, errorOverrides);
  if (!/^https?:\/\/[^/]/i.test(rawIssuer) || /[\s\\?#]/.test(rawIssuer)) {
    throw new MelaraAuthConfigError(
      'missing_issuer',
      errorMessage('missingIssuer', errorOverrides),
    );
  }
  return parsed;
}

function rewriteOriginIfMatching(
  endpoint: string,
  publicOrigin: string,
  internalOrigin: string | undefined,
  errorOverrides?: ErrorOverrides,
): string {
  const validated = assertSafeOAuthUrl(endpoint, errorOverrides);
  if (!internalOrigin || validated.origin !== publicOrigin) {
    return validated.toString();
  }
  return `${internalOrigin}${validated.pathname}${validated.search}`;
}

const DEFAULT_UPSTREAM_TIMEOUT_MS = 15_000;

export async function fetchNoRedirect(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  errorOverrides?: ErrorOverrides,
): Promise<Response> {
  const signal =
    init.signal ??
    (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
      ? AbortSignal.timeout(DEFAULT_UPSTREAM_TIMEOUT_MS)
      : undefined);
  const response = await fetchImpl(url, {
    ...init,
    ...(signal !== undefined ? { signal } : {}),
    redirect: 'manual',
  });
  if (response.status >= 300 && response.status < 400) {
    void response.body?.cancel().catch(() => {});
    throw new MelaraAuthVerificationError(
      'redirect_refused',
      errorMessage('redirectRefused', errorOverrides),
    );
  }
  return response;
}

export function generateCodeVerifier(byteLength = 32): string {
  if (!Number.isInteger(byteLength) || byteLength < 32 || byteLength > 96) {
    throw new MelaraAuthConfigError('invalid_pkce_length', errorMessage('invalidPkceLength'));
  }
  return randomBase64Url(byteLength);
}

export async function computeS256Challenge(codeVerifier: string): Promise<string> {
  if (
    typeof codeVerifier !== 'string' ||
    codeVerifier.length < 43 ||
    codeVerifier.length > 128 ||
    !PKCE_VERIFIER_PATTERN.test(codeVerifier)
  ) {
    throw new MelaraAuthConfigError('invalid_pkce_verifier', errorMessage('invalidPkceVerifier'));
  }
  const digest = await sha256Bytes(encodeUtf8(codeVerifier));
  return toBase64Url(digest);
}

export function generateState(byteLength = 32): string {
  return randomBase64Url(byteLength);
}

export function generateNonce(byteLength = 32): string {
  return randomBase64Url(byteLength);
}

export function resolveIdentityScopes(
  rawScopes: readonly string[] | undefined = DEFAULT_IDENTITY_SCOPES,
  errorOverrides?: ErrorOverrides,
): string[] {
  const resolvedScopes: string[] = [];
  for (const item of rawScopes) {
    for (const token of item.split(/\s+/)) {
      const trimmed = token.trim();
      if (!trimmed) {
        continue;
      }
      if (trimmed === 'melara-api' || trimmed.includes('melara-api')) {
        throw new MelaraAuthConfigError(
          'forbidden_audience',
          errorMessage('forbiddenAudience', errorOverrides),
        );
      }
      if (!ALLOWED_IDENTITY_SCOPES.has(trimmed)) {
        throw new MelaraAuthConfigError(
          'forbidden_scope',
          errorMessage('forbiddenScope', errorOverrides),
        );
      }
      if (!resolvedScopes.includes(trimmed)) {
        resolvedScopes.push(trimmed);
      }
    }
  }

  if (!resolvedScopes.includes('openid')) {
    throw new MelaraAuthConfigError(
      'forbidden_scope',
      errorMessage('forbiddenScope', errorOverrides),
    );
  }
  return resolvedScopes;
}

export function buildAuthorizationUrl(input: BuildAuthorizationUrlInput): string {
  const authEndpoint = assertSafeOAuthUrl(input.authorizationEndpoint);
  const redirectUri = assertSafeOAuthUrl(input.redirectUri);

  if (typeof input.clientId !== 'string' || input.clientId.trim().length === 0) {
    throw new MelaraAuthConfigError('missing_client_id', errorMessage('missingClientId'));
  }
  if (
    typeof input.state !== 'string' ||
    input.state.trim().length === 0 ||
    typeof input.nonce !== 'string' ||
    input.nonce.trim().length === 0 ||
    typeof input.codeChallenge !== 'string' ||
    input.codeChallenge.trim().length === 0
  ) {
    throw new MelaraAuthConfigError('invalid_auth_request', errorMessage('invalidAuthRequest'));
  }

  const hasAudienceValue =
    (typeof input.audience === 'string' && input.audience.trim().length > 0) ||
    (Array.isArray(input.audience) && input.audience.length > 0);
  if (hasAudienceValue) {
    throw new MelaraAuthConfigError('forbidden_audience', errorMessage('forbiddenAudience'));
  }

  if (input.extraParams) {
    for (const key of Object.keys(input.extraParams)) {
      const normalizedKey = key.trim().toLowerCase();
      if (AUDIENCE_AUTH_PARAMS.has(normalizedKey)) {
        throw new MelaraAuthConfigError('forbidden_audience', errorMessage('forbiddenAudience'));
      }
      if (RESERVED_AUTH_PARAMS.has(normalizedKey)) {
        throw new MelaraAuthConfigError('invalid_auth_request', errorMessage('reservedAuthParam'));
      }
    }
  }

  const resolvedScopes = resolveIdentityScopes(input.scopes);

  const url = new URL(authEndpoint.toString());
  for (const key of new Set(url.searchParams.keys())) {
    const normalizedKey = key.trim().toLowerCase();
    if (AUDIENCE_AUTH_PARAMS.has(normalizedKey) || RESERVED_AUTH_PARAMS.has(normalizedKey)) {
      url.searchParams.delete(key);
    }
  }
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', input.clientId.trim());
  url.searchParams.set('redirect_uri', redirectUri.toString());
  url.searchParams.set('scope', resolvedScopes.join(' '));
  url.searchParams.set('state', input.state);
  url.searchParams.set('nonce', input.nonce);
  url.searchParams.set('code_challenge', input.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (input.prompt && input.prompt.trim().length > 0) {
    url.searchParams.set('prompt', input.prompt.trim());
  }
  if (input.extraParams) {
    for (const [key, value] of Object.entries(input.extraParams)) {
      url.searchParams.set(key, value);
    }
  }
  return url.toString();
}

export function clearOidcDiscoveryCache(): void {
  discoveryCacheGeneration += 1;
  defaultDiscoveryCache.clear();
}

export async function discoverOidcConfiguration(
  issuer: string,
  options?: {
    readonly internalUrl?: string;
    readonly fetch?: typeof fetch;
    readonly ttlMs?: number;
    readonly now?: () => number;
    readonly errorLabels?: ErrorOverrides;
    readonly cache?: Map<string, CachedDiscoveryEntry>;
  },
): Promise<MelaraOidcDiscoveryDocument> {
  const errorOverrides = options?.errorLabels;
  const issuerUrl = validateIssuer(issuer, errorOverrides);
  const internalOrigin = options?.internalUrl
    ? assertSafeOAuthUrl(options.internalUrl, errorOverrides).origin
    : undefined;

  const fetchImpl = options?.fetch ?? globalThis.fetch;
  const discoveryCache = options?.cache ?? defaultDiscoveryCache;
  const cacheKey = `${issuer}|${internalOrigin ?? ''}`;
  const nowMs = options?.now ? options.now() : Date.now();
  const cached = discoveryCache.get(cacheKey);
  if (cached && cached.generation === discoveryCacheGeneration && nowMs < cached.expiresAtMs) {
    return cached.document;
  }

  const discoveryBase = `${internalOrigin ?? issuerUrl.origin}${issuerUrl.pathname.replace(/\/+$/, '')}`;
  const discoveryUrl = `${discoveryBase}/.well-known/openid-configuration`;

  let response: Response;
  try {
    response = await fetchNoRedirect(
      fetchImpl,
      discoveryUrl,
      {
        method: 'GET',
        headers: { accept: 'application/json' },
      },
      errorOverrides,
    );
  } catch (cause) {
    if (cause instanceof MelaraAuthError) {
      throw cause;
    }
    throw new MelaraAuthError(
      'discovery_failed',
      errorMessage('discoveryFailed', errorOverrides),
      502,
      { cause },
    );
  }

  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    throw new MelaraAuthError(
      'discovery_failed',
      errorMessage('discoveryFailed', errorOverrides),
      502,
    );
  }

  const body = await readBoundedJson(response, {
    errorCode: 'discovery_failed',
    errorKey: 'discoveryFailed',
    status: 502,
    errorOverrides,
  });

  if (!body || typeof body !== 'object') {
    throw new MelaraAuthError(
      'discovery_failed',
      errorMessage('discoveryFailed', errorOverrides),
      502,
    );
  }

  const record = body as Record<string, unknown>;
  if (record.issuer !== issuer) {
    throw new MelaraAuthVerificationError(
      'issuer_mismatch',
      errorMessage('issuerMismatch', errorOverrides),
    );
  }

  if (
    typeof record.authorization_endpoint !== 'string' ||
    typeof record.token_endpoint !== 'string' ||
    typeof record.jwks_uri !== 'string'
  ) {
    throw new MelaraAuthError(
      'discovery_failed',
      errorMessage('discoveryFailed', errorOverrides),
      502,
    );
  }

  const publicOrigin = issuerUrl.origin;
  const fromDocument = (endpoint: string, internal?: string): string => {
    try {
      return rewriteOriginIfMatching(endpoint, publicOrigin, internal, errorOverrides);
    } catch (cause) {
      throw new MelaraAuthError(
        'discovery_failed',
        errorMessage('discoveryFailed', errorOverrides),
        502,
        { cause },
      );
    }
  };
  const authEndpoint = fromDocument(record.authorization_endpoint);
  const tokenEndpoint = fromDocument(record.token_endpoint, internalOrigin);
  const jwksUri = fromDocument(record.jwks_uri, internalOrigin);
  const userinfoEndpoint =
    typeof record.userinfo_endpoint === 'string'
      ? fromDocument(record.userinfo_endpoint, internalOrigin)
      : undefined;
  const revocationEndpoint =
    typeof record.revocation_endpoint === 'string'
      ? fromDocument(record.revocation_endpoint, internalOrigin)
      : undefined;
  const endSessionEndpoint =
    typeof record.end_session_endpoint === 'string'
      ? fromDocument(record.end_session_endpoint)
      : undefined;

  const document: MelaraOidcDiscoveryDocument = Object.freeze({
    issuer,
    authorization_endpoint: authEndpoint,
    token_endpoint: tokenEndpoint,
    jwks_uri: jwksUri,
    ...(userinfoEndpoint ? { userinfo_endpoint: userinfoEndpoint } : {}),
    ...(revocationEndpoint ? { revocation_endpoint: revocationEndpoint } : {}),
    ...(endSessionEndpoint ? { end_session_endpoint: endSessionEndpoint } : {}),
  });

  const ttlMs = Math.max(0, options?.ttlMs ?? DEFAULT_DISCOVERY_TTL_MS);
  if (ttlMs > 0) {
    if (discoveryCache.size >= DISCOVERY_CACHE_MAX) {
      const oldestKey = discoveryCache.keys().next().value;
      if (oldestKey !== undefined) {
        discoveryCache.delete(oldestKey);
      }
    }
    discoveryCache.set(cacheKey, {
      document,
      expiresAtMs: nowMs + ttlMs,
      generation: discoveryCacheGeneration,
    });
  }

  return document;
}

export async function exchangeAuthorizationCode(input: {
  readonly tokenEndpoint: string;
  readonly clientId: string;
  readonly clientSecret?: string;
  readonly tokenEndpointAuthMethod?: 'client_secret_post' | 'client_secret_basic' | 'none';
  readonly code: string;
  readonly redirectUri: string;
  readonly codeVerifier: string;
  readonly fetch?: typeof fetch;
  readonly errorLabels?: ErrorOverrides;
}): Promise<MelaraTokenSet> {
  const errorOverrides = input.errorLabels;
  const tokenUrl = assertSafeOAuthUrl(input.tokenEndpoint, errorOverrides).toString();
  const redirectUrl = assertSafeOAuthUrl(input.redirectUri, errorOverrides).toString();

  if (typeof input.clientId !== 'string' || input.clientId.trim().length === 0) {
    throw new MelaraAuthConfigError(
      'missing_client_id',
      errorMessage('missingClientId', errorOverrides),
    );
  }
  if (
    typeof input.code !== 'string' ||
    input.code.trim().length === 0 ||
    typeof input.codeVerifier !== 'string' ||
    input.codeVerifier.trim().length === 0
  ) {
    throw new MelaraAuthVerificationError(
      'token_exchange_failed',
      errorMessage('tokenExchangeFailed', errorOverrides),
    );
  }

  const params = new URLSearchParams();
  params.set('grant_type', 'authorization_code');
  params.set('code', input.code);
  params.set('redirect_uri', redirectUrl);
  params.set('code_verifier', input.codeVerifier);
  params.set('client_id', input.clientId.trim());

  const headers: Record<string, string> = {
    accept: 'application/json',
    'content-type': 'application/x-www-form-urlencoded',
  };

  const authMethod =
    input.tokenEndpointAuthMethod ?? (input.clientSecret ? 'client_secret_post' : 'none');

  if (authMethod === 'client_secret_post') {
    if (input.clientSecret) {
      params.set('client_secret', input.clientSecret);
    }
  } else if (authMethod === 'client_secret_basic') {
    if (typeof input.clientSecret !== 'string' || input.clientSecret.trim().length === 0) {
      throw new MelaraAuthConfigError(
        'missing_client_secret',
        errorMessage('missingClientSecret', errorOverrides),
      );
    }
    const basicRaw = `${encodeOAuthFormComponent(input.clientId.trim())}:${encodeOAuthFormComponent(input.clientSecret)}`;
    headers.authorization = `Basic ${btoa(basicRaw)}`;
  }

  const fetchImpl = input.fetch ?? globalThis.fetch;
  let response: Response;
  try {
    response = await fetchNoRedirect(
      fetchImpl,
      tokenUrl,
      {
        method: 'POST',
        headers,
        body: params.toString(),
      },
      errorOverrides,
    );
  } catch (cause) {
    if (cause instanceof MelaraAuthError) {
      throw cause;
    }
    throw new MelaraAuthVerificationError(
      'token_exchange_failed',
      errorMessage('tokenExchangeFailed', errorOverrides),
      { cause },
    );
  }

  if (!response.ok) {
    void response.body?.cancel().catch(() => {});
    throw new MelaraAuthVerificationError(
      'token_exchange_failed',
      errorMessage('tokenExchangeFailed', errorOverrides),
    );
  }

  let data: unknown;
  try {
    data = await readBoundedJson(response, {
      errorCode: 'token_exchange_failed',
      errorKey: 'tokenExchangeFailed',
      status: 401,
      errorOverrides,
    });
  } catch (cause) {
    throw new MelaraAuthVerificationError(
      'token_exchange_failed',
      cause instanceof MelaraAuthError
        ? cause.message
        : errorMessage('tokenExchangeFailed', errorOverrides),
      { cause },
    );
  }

  if (!data || typeof data !== 'object') {
    throw new MelaraAuthVerificationError(
      'token_exchange_failed',
      errorMessage('tokenExchangeFailed', errorOverrides),
    );
  }

  const tokenObj = data as Record<string, unknown>;
  if (
    typeof tokenObj.access_token !== 'string' ||
    tokenObj.access_token.length === 0 ||
    typeof tokenObj.id_token !== 'string' ||
    tokenObj.id_token.length === 0
  ) {
    throw new MelaraAuthVerificationError(
      'token_exchange_failed',
      errorMessage('tokenExchangeFailed', errorOverrides),
    );
  }

  return Object.freeze({
    accessToken: tokenObj.access_token,
    idToken: tokenObj.id_token,
    tokenType: typeof tokenObj.token_type === 'string' ? tokenObj.token_type : 'Bearer',
    ...(typeof tokenObj.refresh_token === 'string' ? { refreshToken: tokenObj.refresh_token } : {}),
    ...(typeof tokenObj.expires_in === 'number' && Number.isFinite(tokenObj.expires_in)
      ? { expiresIn: tokenObj.expires_in }
      : {}),
    ...(typeof tokenObj.scope === 'string' ? { scope: tokenObj.scope } : {}),
  });
}
