import { decodeUtf8, encodeUtf8, fromBase64Url, randomBase64Url, toBase64Url } from './crypto';
import { MelaraAuthConfigError, MelaraAuthVerificationError } from './errors';
import { errorMessage } from './locales';
import type { MelaraSessionData, MelaraUser } from './types';

const MIN_SESSION_SECRET_LENGTH = 32;
export const DEFAULT_SESSION_TTL_SECONDS = 60 * 60 * 24 * 7;

const HKDF_SALT = encodeUtf8('melara-auth-hkdf-salt-v1');
const SESSION_KEY_PURPOSE = 'melara-auth-session-v1';
const OAUTH_STATE_KEY_PURPOSE = 'melara-auth-oauth-state-v1';
const DERIVED_KEY_CACHE_MAX = 32;

const derivedKeyCache = new Map<string, CryptoKey>();

export interface SealedOAuthStatePayload {
  readonly v: 1;
  readonly state: string;
  readonly nonce: string;
  readonly codeVerifier: string;
  readonly redirectUri: string;
  readonly returnTo: string;
  readonly iat: number;
  readonly exp: number;
}

export function assertValidSessionSecret(sessionSecret: string | undefined): string {
  if (typeof sessionSecret !== 'string' || sessionSecret.length < MIN_SESSION_SECRET_LENGTH) {
    throw new MelaraAuthConfigError('short_session_secret', errorMessage('shortSessionSecret'));
  }
  return sessionSecret;
}

function assertValidCookieName(cookieName: string): string {
  if (typeof cookieName !== 'string' || cookieName.trim().length === 0) {
    throw new MelaraAuthConfigError('invalid_cookie_name', errorMessage('invalidCookieName'));
  }
  return cookieName.trim();
}

async function deriveAesGcmKey(secret: string, purpose: string): Promise<CryptoKey> {
  const cacheKey = `${purpose}:${secret}`;
  const existing = derivedKeyCache.get(cacheKey);
  if (existing) {
    return existing;
  }

  const baseKey = await crypto.subtle.importKey('raw', encodeUtf8(secret), 'HKDF', false, [
    'deriveKey',
  ]);
  const derived = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: HKDF_SALT,
      info: encodeUtf8(purpose),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );

  if (!derivedKeyCache.has(cacheKey) && derivedKeyCache.size >= DERIVED_KEY_CACHE_MAX) {
    const oldest = derivedKeyCache.keys().next().value;
    if (oldest !== undefined) {
      derivedKeyCache.delete(oldest);
    }
  }
  derivedKeyCache.set(cacheKey, derived);
  return derived;
}

async function sealPayload(
  payload: unknown,
  options: {
    readonly secret: string;
    readonly cookieName: string;
    readonly purpose: string;
  },
): Promise<string> {
  const secret = assertValidSessionSecret(options.secret);
  const cookieName = assertValidCookieName(options.cookieName);
  const key = await deriveAesGcmKey(secret, options.purpose);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const additionalData = encodeUtf8(`v1:${cookieName}`);
  const plaintext = encodeUtf8(JSON.stringify(payload));
  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData,
      tagLength: 128,
    },
    key,
    plaintext,
  );
  return `v1.${toBase64Url(iv)}.${toBase64Url(new Uint8Array(encrypted))}`;
}

async function unsealPayload(
  token: string,
  options: {
    readonly secret: string;
    readonly previousSecrets?: readonly string[];
    readonly cookieName: string;
    readonly purpose: string;
  },
): Promise<Record<string, unknown>> {
  const primarySecret = assertValidSessionSecret(options.secret);
  const cookieName = assertValidCookieName(options.cookieName);

  if (typeof token !== 'string' || token.length === 0) {
    throw new MelaraAuthVerificationError('invalid_session', errorMessage('invalidSession'));
  }

  const segments = token.split('.');
  if (segments.length !== 3 || segments[0] !== 'v1' || !segments[1] || !segments[2]) {
    throw new MelaraAuthVerificationError('invalid_session', errorMessage('invalidSession'));
  }

  let iv: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    iv = fromBase64Url(segments[1]);
    ciphertext = fromBase64Url(segments[2]);
  } catch (cause) {
    throw new MelaraAuthVerificationError('invalid_session', errorMessage('invalidSession'), {
      cause,
    });
  }

  if (iv.length !== 12 || ciphertext.length <= 16) {
    throw new MelaraAuthVerificationError('invalid_session', errorMessage('invalidSession'));
  }

  const additionalData = encodeUtf8(`v1:${cookieName}`);
  const candidateSecrets = [
    primarySecret,
    ...(options.previousSecrets ?? []).filter(
      (item) =>
        typeof item === 'string' &&
        item.length >= MIN_SESSION_SECRET_LENGTH &&
        item !== primarySecret,
    ),
  ];

  for (const secret of candidateSecrets) {
    try {
      const key = await deriveAesGcmKey(secret, options.purpose);
      const plaintextBuffer = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv,
          additionalData,
          tagLength: 128,
        },
        key,
        ciphertext,
      );
      const parsed: unknown = JSON.parse(decodeUtf8(new Uint8Array(plaintextBuffer)));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {}
  }

  throw new MelaraAuthVerificationError('invalid_session', errorMessage('invalidSession'));
}

export async function sealSession(
  user: MelaraUser,
  options: {
    readonly sessionSecret: string;
    readonly cookieName: string;
    readonly ttlSeconds?: number;
    readonly nowSeconds?: number;
    readonly csrfToken?: string;
  },
): Promise<{ readonly token: string; readonly session: MelaraSessionData }> {
  assertValidSessionSecret(options.sessionSecret);
  if (!user || typeof user.sub !== 'string' || user.sub.trim().length === 0) {
    throw new MelaraAuthConfigError('invalid_session_user', errorMessage('invalidSessionUser'));
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const ttl = Math.max(1, Math.floor(options.ttlSeconds ?? DEFAULT_SESSION_TTL_SECONDS));
  const csrf =
    options.csrfToken && options.csrfToken.length >= 32 ? options.csrfToken : randomBase64Url(32);

  const normalizedUser: MelaraUser = Object.freeze({
    id: user.id || user.sub,
    sub: user.sub,
    email: user.email ?? null,
    emailVerified: Boolean(user.emailVerified),
    name: user.name ?? null,
    picture: user.picture ?? null,
    role: user.role || 'member',
  });

  const session: MelaraSessionData = Object.freeze({
    v: 1,
    user: normalizedUser,
    iat: nowSec,
    exp: nowSec + ttl,
    csrf,
  });

  const token = await sealPayload(session, {
    secret: options.sessionSecret,
    cookieName: options.cookieName,
    purpose: SESSION_KEY_PURPOSE,
  });

  return { token, session };
}

export async function unsealSession(
  token: string,
  options: {
    readonly sessionSecret: string;
    readonly previousSessionSecrets?: readonly string[];
    readonly cookieName: string;
    readonly nowSeconds?: number;
  },
): Promise<MelaraSessionData> {
  const payload = await unsealPayload(token, {
    secret: options.sessionSecret,
    previousSecrets: options.previousSessionSecrets,
    cookieName: options.cookieName,
    purpose: SESSION_KEY_PURPOSE,
  });

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (
    payload.v !== 1 ||
    typeof payload.iat !== 'number' ||
    !Number.isFinite(payload.iat) ||
    typeof payload.exp !== 'number' ||
    !Number.isFinite(payload.exp) ||
    nowSec >= payload.exp ||
    payload.iat > payload.exp ||
    typeof payload.csrf !== 'string' ||
    payload.csrf.length < 16 ||
    !payload.user ||
    typeof payload.user !== 'object'
  ) {
    throw new MelaraAuthVerificationError('invalid_session', errorMessage('invalidSession'));
  }

  const rawUser = payload.user as Record<string, unknown>;
  if (typeof rawUser.sub !== 'string' || rawUser.sub.trim().length === 0) {
    throw new MelaraAuthVerificationError('invalid_session', errorMessage('invalidSession'));
  }

  const user: MelaraUser = Object.freeze({
    id: typeof rawUser.id === 'string' && rawUser.id.length > 0 ? rawUser.id : rawUser.sub,
    sub: rawUser.sub,
    email: typeof rawUser.email === 'string' ? rawUser.email : null,
    emailVerified: rawUser.emailVerified === true,
    name: typeof rawUser.name === 'string' ? rawUser.name : null,
    picture: typeof rawUser.picture === 'string' ? rawUser.picture : null,
    role: typeof rawUser.role === 'string' && rawUser.role.length > 0 ? rawUser.role : 'member',
  });

  return Object.freeze({
    v: 1,
    user,
    iat: payload.iat,
    exp: payload.exp,
    csrf: payload.csrf,
  });
}

export async function sealOAuthState(
  payload: SealedOAuthStatePayload,
  options: {
    readonly sessionSecret: string;
    readonly cookieName: string;
  },
): Promise<string> {
  return sealPayload(payload, {
    secret: options.sessionSecret,
    cookieName: options.cookieName,
    purpose: OAUTH_STATE_KEY_PURPOSE,
  });
}

export async function unsealOAuthState(
  token: string,
  options: {
    readonly sessionSecret: string;
    readonly previousSessionSecrets?: readonly string[];
    readonly cookieName: string;
    readonly nowSeconds?: number;
  },
): Promise<SealedOAuthStatePayload> {
  const payload = await unsealPayload(token, {
    secret: options.sessionSecret,
    previousSecrets: options.previousSessionSecrets,
    cookieName: options.cookieName,
    purpose: OAUTH_STATE_KEY_PURPOSE,
  });

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (
    payload.v !== 1 ||
    typeof payload.state !== 'string' ||
    payload.state.length === 0 ||
    typeof payload.nonce !== 'string' ||
    payload.nonce.length === 0 ||
    typeof payload.codeVerifier !== 'string' ||
    payload.codeVerifier.length === 0 ||
    typeof payload.redirectUri !== 'string' ||
    payload.redirectUri.length === 0 ||
    typeof payload.returnTo !== 'string' ||
    payload.returnTo.length === 0 ||
    typeof payload.iat !== 'number' ||
    !Number.isFinite(payload.iat) ||
    typeof payload.exp !== 'number' ||
    !Number.isFinite(payload.exp) ||
    nowSec >= payload.exp ||
    payload.iat > payload.exp
  ) {
    throw new MelaraAuthVerificationError('csrf_mismatch', errorMessage('csrfMismatch'));
  }

  return Object.freeze({
    v: 1,
    state: payload.state,
    nonce: payload.nonce,
    codeVerifier: payload.codeVerifier,
    redirectUri: payload.redirectUri,
    returnTo: payload.returnTo,
    iat: payload.iat,
    exp: payload.exp,
  });
}
