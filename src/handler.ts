import { constantTimeEqual } from './crypto';
import {
  DEFAULT_MELARA_ISSUER_ORIGIN,
  matchesAdminIdentity,
  readEnvValue,
  resolveAdminIdentityMatchers,
  resolveValidatedPublicOrigin,
} from './env';
import { MelaraAuthConfigError, MelaraAuthCsrfError, MelaraAuthError } from './errors';
import { createJwksVerifier } from './jwks';
import { errorMessage, type MelaraAuthErrorKey } from './locales';
import {
  assertSafeOAuthUrl,
  buildAuthorizationUrl,
  type CachedDiscoveryEntry,
  computeS256Challenge,
  discoverOidcConfiguration,
  exchangeAuthorizationCode,
  generateCodeVerifier,
  generateNonce,
  generateState,
  validateIssuer,
} from './oidc';
import { normalizeBasePath, sanitizeReturnTo, stripReturnError, withReturnError } from './paths';
import {
  assertValidSessionSecret,
  DEFAULT_SESSION_TTL_SECONDS,
  type SealedOAuthStatePayload,
  sealOAuthState,
  sealSession,
  unsealOAuthState,
  unsealSession,
} from './session';
import type {
  JwksVerifier,
  MelaraAuthOptions,
  MelaraSessionData,
  MelaraUser,
  MelaraUserRole,
  MelaraVerifiedIdToken,
} from './types';

const DEFAULT_STATE_TTL_SECONDS = 600;
const MAX_CONSUMED_STATES = 4096;
const HTTPS_SESSION_COOKIE = '__Host-melara_session';
const LOCAL_SESSION_COOKIE = 'melara_session';
const HTTPS_STATE_COOKIE = '__Host-melara_oauth_state';
const LOCAL_STATE_COOKIE = 'melara_oauth_state';

type ErrorOverrides = Partial<Record<MelaraAuthErrorKey, string>> | undefined;

export interface MelaraAuthSharedState {
  readonly consumedStates: Map<string, number>;
  readonly inFlightStates: Set<string>;
  readonly jwksVerifiers: Map<string, JwksVerifier>;
  readonly discoveryCache: Map<string, CachedDiscoveryEntry>;
}

export function createMelaraAuthSharedState(): MelaraAuthSharedState {
  return {
    consumedStates: new Map<string, number>(),
    inFlightStates: new Set<string>(),
    jwksVerifiers: new Map<string, JwksVerifier>(),
    discoveryCache: new Map<string, CachedDiscoveryEntry>(),
  };
}

function parseCookieHeader(cookieHeader: string | null | undefined): Map<string, string> {
  const cookies = new Map<string, string>();
  if (!cookieHeader) {
    return cookies;
  }
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) {
      continue;
    }
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) {
      continue;
    }
    const name = trimmed.slice(0, eqIndex).trim();
    const value = trimmed.slice(eqIndex + 1).trim();
    if (name && !cookies.has(name)) {
      cookies.set(name, value);
    }
  }
  return cookies;
}

function serializeCookie(
  name: string,
  value: string,
  options: {
    readonly maxAgeSeconds: number;
    readonly isHttps: boolean;
    readonly partitioned?: boolean;
  },
): string {
  const secure = options.isHttps || name.startsWith('__Host-') || name.startsWith('__Secure-');
  const maxAge = Math.max(0, Math.floor(options.maxAgeSeconds));
  if (options.partitioned && secure) {
    return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=None; Secure; Partitioned`;
  }
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    'cache-control': 'no-store',
    'content-type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  return new Response(JSON.stringify(body), { status, headers });
}

interface ResolvedSessionConfig {
  readonly sessionSecret: string;
  readonly previousSessionSecrets: readonly string[];
  readonly sessionCookieName?: string;
  readonly nowSeconds: number;
  readonly errorLabels?: Partial<Record<MelaraAuthErrorKey, string>>;
}

interface ResolvedOAuthEndpoints {
  readonly rawIssuer: string;
  readonly rawClientId: string;
  readonly clientSecret: string | undefined;
  readonly internalUrl: string | undefined;
}

function resolveSessionConfig(
  options: MelaraAuthOptions | undefined,
  env: Readonly<Record<string, unknown>> | undefined,
): ResolvedSessionConfig {
  const rawSecret =
    options?.sessionSecret ??
    readEnvValue('MELARA_SESSION_SECRET', options?.env, env) ??
    readEnvValue('APP_SESSION_SECRET', options?.env, env);
  const sessionSecret = assertValidSessionSecret(rawSecret);
  const nowMs = options?.now ? options.now() : Date.now();
  return {
    sessionSecret,
    previousSessionSecrets: options?.previousSessionSecrets ?? [],
    sessionCookieName: options?.sessionCookieName,
    nowSeconds: Math.floor(nowMs / 1000),
    errorLabels: options?.labels?.errors,
  };
}

function resolveOAuthEndpoints(
  options: MelaraAuthOptions | undefined,
  env: Readonly<Record<string, unknown>> | undefined,
  errorLabels: ErrorOverrides,
): ResolvedOAuthEndpoints {
  const rawIssuer =
    options?.issuer ??
    readEnvValue('MELARA_ISSUER', options?.env, env) ??
    readEnvValue('MELARA_HYDRA_ISSUER', options?.env, env) ??
    // Sign-in is served on the API host, so the shared API address names the default issuer.
    DEFAULT_MELARA_ISSUER_ORIGIN;
  validateIssuer(rawIssuer, errorLabels);

  const rawClientId = options?.clientId ?? readEnvValue('MELARA_CLIENT_ID', options?.env, env);
  if (!rawClientId) {
    throw new MelaraAuthConfigError(
      'missing_client_id',
      errorMessage('missingClientId', errorLabels),
    );
  }

  const internalUrl =
    options?.internalUrl ?? readEnvValue('MELARA_HYDRA_INTERNAL_URL', options?.env, env);
  if (internalUrl) {
    assertSafeOAuthUrl(internalUrl, errorLabels);
  }

  return {
    rawIssuer,
    rawClientId,
    clientSecret: options?.clientSecret ?? readEnvValue('MELARA_CLIENT_SECRET', options?.env, env),
    internalUrl,
  };
}

function resolvePublicOrigin(
  options: MelaraAuthOptions | undefined,
  env: Readonly<Record<string, unknown>> | undefined,
): string | undefined {
  return resolveValidatedPublicOrigin(
    options?.publicUrl,
    options?.env,
    env,
    options?.labels?.errors,
  );
}

export async function readSessionFromLookup(
  getCookie: (name: string) => string | undefined,
  knownHttps: boolean | undefined,
  options?: MelaraAuthOptions,
  env?: Readonly<Record<string, unknown>>,
): Promise<MelaraSessionData | null> {
  const cfg = resolveSessionConfig(options, env);
  let resolvedHttps = knownHttps;
  if (resolvedHttps === undefined) {
    const publicOrigin = resolvePublicOrigin(options, env);
    if (publicOrigin) {
      resolvedHttps = publicOrigin.startsWith('https:');
    }
  }
  const candidateNames = cfg.sessionCookieName
    ? [cfg.sessionCookieName]
    : resolvedHttps === true
      ? [HTTPS_SESSION_COOKIE]
      : resolvedHttps === false
        ? [LOCAL_SESSION_COOKIE]
        : [HTTPS_SESSION_COOKIE, LOCAL_SESSION_COOKIE];

  for (const cookieName of candidateNames) {
    const rawToken = getCookie(cookieName);
    if (!rawToken) {
      continue;
    }
    try {
      return await unsealSession(rawToken, {
        sessionSecret: cfg.sessionSecret,
        previousSessionSecrets: cfg.previousSessionSecrets,
        cookieName,
        nowSeconds: cfg.nowSeconds,
      });
    } catch (err) {
      if (err instanceof MelaraAuthConfigError) {
        throw err;
      }
    }
  }
  return null;
}

async function handleSessionRoute(
  request: Request,
  env: Readonly<Record<string, unknown>> | undefined,
  readSession: (
    req: Request,
    runtimeEnv?: Readonly<Record<string, unknown>>,
  ) => Promise<MelaraSessionData | null>,
): Promise<Response> {
  if (request.method !== 'GET') {
    return jsonResponse({ error: 'method_not_allowed' }, 405, { allow: 'GET' });
  }
  const session = await readSession(request, env);
  if (!session || session.user.role === 'blocked') {
    return jsonResponse(
      { authenticated: false, user: null, csrfToken: null, expiresAt: null },
      200,
    );
  }
  return jsonResponse(
    {
      authenticated: true,
      user: session.user,
      csrfToken: session.csrf,
      expiresAt: session.exp,
    },
    200,
  );
}

function verifyLogoutSameOrigin(request: Request, expectedOrigin: string): boolean | null {
  const originHeader = request.headers.get('origin');
  if (originHeader !== null) {
    return originHeader === expectedOrigin;
  }
  const refererHeader = request.headers.get('referer');
  if (refererHeader !== null) {
    try {
      return new URL(refererHeader).origin === expectedOrigin;
    } catch {
      return false;
    }
  }
  return null;
}

async function handleLogoutRoute(params: {
  readonly request: Request;
  readonly publicOrigin: string;
  readonly env: Readonly<Record<string, unknown>> | undefined;
  readonly sessionCookieName: string;
  readonly isHttps: boolean;
  readonly partitionedCookies: boolean;
  readonly errorLabels: ErrorOverrides;
  readonly readSession: (
    req: Request,
    runtimeEnv?: Readonly<Record<string, unknown>>,
  ) => Promise<MelaraSessionData | null>;
}): Promise<Response> {
  const {
    request,
    publicOrigin,
    env,
    sessionCookieName,
    isHttps,
    partitionedCookies,
    errorLabels,
    readSession,
  } = params;
  if (request.method !== 'POST') {
    return jsonResponse({ error: 'method_not_allowed' }, 405, { allow: 'POST' });
  }

  const rejectCsrf = () =>
    jsonResponse(
      {
        error: 'logout_csrf_failed',
        message: errorMessage('logoutCsrfFailed', errorLabels),
      },
      403,
    );

  const sameOriginCheck = verifyLogoutSameOrigin(request, publicOrigin);
  if (sameOriginCheck === false) {
    return rejectCsrf();
  }

  const csrfHeader = request.headers.get('x-melara-csrf');
  const activeSession = await readSession(request, env);
  if (activeSession) {
    if (csrfHeader !== null) {
      if (!constantTimeEqual(csrfHeader, activeSession.csrf)) {
        return rejectCsrf();
      }
    } else if (sameOriginCheck !== true) {
      return rejectCsrf();
    }
  } else if (sameOriginCheck !== true) {
    return rejectCsrf();
  }

  const headers = new Headers({
    'cache-control': 'no-store',
    'content-type': 'application/json; charset=utf-8',
  });
  headers.append(
    'set-cookie',
    serializeCookie(sessionCookieName, '', {
      maxAgeSeconds: 0,
      isHttps,
      partitioned: partitionedCookies,
    }),
  );
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
}

async function handleLoginRoute(params: {
  readonly request: Request;
  readonly requestUrl: URL;
  readonly publicOrigin: string;
  readonly basePath: string;
  readonly stateCookieName: string;
  readonly isHttps: boolean;
  readonly sessionCfg: ResolvedSessionConfig;
  readonly endpoints: ResolvedOAuthEndpoints;
  readonly sharedState: MelaraAuthSharedState;
  readonly options: MelaraAuthOptions | undefined;
  readonly errorLabels: ErrorOverrides;
}): Promise<Response> {
  const {
    request,
    requestUrl,
    publicOrigin,
    basePath,
    stateCookieName,
    isHttps,
    sessionCfg,
    endpoints,
    sharedState,
    options,
    errorLabels,
  } = params;
  if (request.method !== 'GET') {
    return jsonResponse({ error: 'method_not_allowed' }, 405, { allow: 'GET' });
  }

  const discovery = await discoverOidcConfiguration(endpoints.rawIssuer, {
    internalUrl: endpoints.internalUrl,
    fetch: options?.fetch,
    ttlMs: options?.discoveryTtlMs,
    now: options?.now,
    errorLabels,
    cache: sharedState.discoveryCache,
  });

  const redirectUri = options?.redirectUri ?? `${publicOrigin}${basePath}/callback`;
  const state = generateState();
  const nonce = generateNonce();
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = await computeS256Challenge(codeVerifier);
  const returnTo = stripReturnError(sanitizeReturnTo(requestUrl.searchParams.get('returnTo')));
  const stateTtl = Math.max(60, Math.floor(options?.stateTtlSeconds ?? DEFAULT_STATE_TTL_SECONDS));

  const sealedState = await sealOAuthState(
    {
      v: 1,
      state,
      nonce,
      codeVerifier,
      redirectUri,
      returnTo,
      iat: sessionCfg.nowSeconds,
      exp: sessionCfg.nowSeconds + stateTtl,
    },
    {
      sessionSecret: sessionCfg.sessionSecret,
      cookieName: stateCookieName,
    },
  );

  const authorizationUrl = buildAuthorizationUrl({
    authorizationEndpoint: discovery.authorization_endpoint,
    clientId: endpoints.rawClientId,
    redirectUri,
    state,
    nonce,
    codeChallenge,
    scopes: options?.scopes,
  });

  const headers = new Headers({
    'cache-control': 'no-store',
    location: authorizationUrl,
  });
  headers.append(
    'set-cookie',
    serializeCookie(stateCookieName, sealedState, {
      maxAgeSeconds: stateTtl,
      isHttps,
      partitioned: options?.partitionedCookies === true,
    }),
  );
  return new Response(null, { status: 302, headers });
}

function buildAuthenticatedUser(
  verified: MelaraVerifiedIdToken,
  options: MelaraAuthOptions | undefined,
  env: Readonly<Record<string, unknown>> | undefined,
): MelaraUser {
  const matchers = resolveAdminIdentityMatchers({
    adminEmails: [...(options?.adminEmails ?? []), ...(options?.roles?.adminEmails ?? [])],
    adminSubList: [...(options?.adminSubList ?? []), ...(options?.roles?.adminSubList ?? [])],
    optionsEnv: options?.env,
    runtimeEnv: env,
  });

  const normalizedEmail =
    typeof verified.email === 'string' && verified.email.trim().length > 0
      ? verified.email.trim()
      : null;
  const emailVerified = verified.email_verified === true;
  const defaultRole: MelaraUserRole = options?.roles?.defaultRole ?? 'member';
  const isPromotedAdmin = matchesAdminIdentity(
    {
      sub: verified.sub,
      email: normalizedEmail,
      emailVerified,
    },
    matchers,
  );

  return Object.freeze({
    id: verified.sub,
    sub: verified.sub,
    email: normalizedEmail,
    emailVerified,
    name:
      typeof verified.name === 'string' && verified.name.trim().length > 0
        ? verified.name.trim()
        : null,
    picture:
      typeof verified.picture === 'string' && verified.picture.trim().length > 0
        ? verified.picture.trim()
        : null,
    role: isPromotedAdmin ? 'admin' : defaultRole,
  });
}

function pruneConsumedStates(consumedStates: Map<string, number>, nowSec: number): void {
  for (const [key, exp] of consumedStates) {
    if (exp <= nowSec) {
      consumedStates.delete(key);
    }
  }
  while (consumedStates.size >= MAX_CONSUMED_STATES) {
    const oldest = consumedStates.keys().next().value;
    if (oldest === undefined) {
      break;
    }
    consumedStates.delete(oldest);
  }
}

async function verifyAndConsumeCallbackState(params: {
  readonly request: Request;
  readonly requestUrl: URL;
  readonly stateCookieName: string;
  readonly sessionCfg: ResolvedSessionConfig;
  readonly sharedState: MelaraAuthSharedState;
  readonly options: MelaraAuthOptions | undefined;
  readonly errorLabels: ErrorOverrides;
  readonly rejectCallback: (code: string, message: string, status: number) => Response;
  readonly redirectBack: (location: string) => Response;
}): Promise<
  | { readonly codeParam: string; readonly statePayload: SealedOAuthStatePayload }
  | { readonly errorResponse: Response }
> {
  const {
    request,
    requestUrl,
    stateCookieName,
    sessionCfg,
    sharedState,
    options,
    errorLabels,
    rejectCallback,
    redirectBack,
  } = params;

  const stateParam = requestUrl.searchParams.get('state');
  const codeParam = requestUrl.searchParams.get('code');
  const cookies = parseCookieHeader(request.headers.get('cookie'));
  const rawStateCookie = cookies.get(stateCookieName);

  if (!stateParam || !rawStateCookie) {
    return {
      errorResponse: rejectCallback(
        'csrf_mismatch',
        errorMessage('csrfMismatch', errorLabels),
        403,
      ),
    };
  }

  let statePayload: SealedOAuthStatePayload;
  try {
    statePayload = await unsealOAuthState(rawStateCookie, {
      sessionSecret: sessionCfg.sessionSecret,
      previousSessionSecrets: sessionCfg.previousSessionSecrets,
      cookieName: stateCookieName,
      nowSeconds: sessionCfg.nowSeconds,
    });
  } catch (err) {
    if (err instanceof MelaraAuthConfigError) {
      throw err;
    }
    return {
      errorResponse: rejectCallback(
        'csrf_mismatch',
        errorMessage('csrfMismatch', errorLabels),
        403,
      ),
    };
  }

  if (!constantTimeEqual(stateParam, statePayload.state)) {
    return {
      errorResponse: rejectCallback(
        'csrf_mismatch',
        errorMessage('csrfMismatch', errorLabels),
        403,
      ),
    };
  }

  pruneConsumedStates(sharedState.consumedStates, sessionCfg.nowSeconds);
  if (
    sharedState.consumedStates.has(statePayload.state) ||
    sharedState.inFlightStates.has(statePayload.state)
  ) {
    return {
      errorResponse: rejectCallback(
        'csrf_mismatch',
        errorMessage('csrfMismatch', errorLabels),
        403,
      ),
    };
  }
  sharedState.inFlightStates.add(statePayload.state);
  try {
    if (options?.onConsumeState) {
      const permitted = await options.onConsumeState(statePayload.state, statePayload.exp);
      if (!permitted) {
        return {
          errorResponse: rejectCallback(
            'csrf_mismatch',
            errorMessage('csrfMismatch', errorLabels),
            403,
          ),
        };
      }
    }
    sharedState.consumedStates.set(statePayload.state, statePayload.exp);
  } finally {
    sharedState.inFlightStates.delete(statePayload.state);
  }

  const providerError = requestUrl.searchParams.get('error');
  if (providerError) {
    const shown = providerError === 'access_denied' ? 'access_denied' : 'sign_in_failed';
    return { errorResponse: redirectBack(withReturnError(statePayload.returnTo, shown)) };
  }

  if (!codeParam || codeParam.trim().length === 0) {
    return {
      errorResponse: rejectCallback(
        'missing_code',
        errorMessage('tokenExchangeFailed', errorLabels),
        400,
      ),
    };
  }

  return { codeParam, statePayload };
}

function getOrCreateJwksVerifier(
  sharedState: MelaraAuthSharedState,
  jwksUri: string,
  options: MelaraAuthOptions | undefined,
): JwksVerifier {
  const cacheKey = `${jwksUri}|${options?.jwksCooldownMs ?? ''}`;
  const existing = sharedState.jwksVerifiers.get(cacheKey);
  if (existing) {
    return existing;
  }
  const created = createJwksVerifier({
    jwksUri,
    fetch: options?.fetch,
    refreshCooldownMs: options?.jwksCooldownMs,
    now: options?.now,
  });
  sharedState.jwksVerifiers.set(cacheKey, created);
  return created;
}

async function handleCallbackRoute(params: {
  readonly request: Request;
  readonly requestUrl: URL;
  readonly env: Readonly<Record<string, unknown>> | undefined;
  readonly sessionCookieName: string;
  readonly stateCookieName: string;
  readonly isHttps: boolean;
  readonly sessionCfg: ResolvedSessionConfig;
  readonly endpoints: ResolvedOAuthEndpoints;
  readonly sharedState: MelaraAuthSharedState;
  readonly options: MelaraAuthOptions | undefined;
  readonly errorLabels: ErrorOverrides;
}): Promise<Response> {
  const {
    request,
    requestUrl,
    env,
    sessionCookieName,
    stateCookieName,
    isHttps,
    sessionCfg,
    endpoints,
    sharedState,
    options,
    errorLabels,
  } = params;

  if (request.method !== 'GET') {
    return jsonResponse({ error: 'method_not_allowed' }, 405, { allow: 'GET' });
  }

  const clearStateHeader = serializeCookie(stateCookieName, '', {
    maxAgeSeconds: 0,
    isHttps,
    partitioned: options?.partitionedCookies === true,
  });

  const rejectCallback = (code: string, message: string, status: number): Response => {
    const headers = new Headers({
      'cache-control': 'no-store',
      'content-type': 'application/json; charset=utf-8',
    });
    headers.append('set-cookie', clearStateHeader);
    return new Response(JSON.stringify({ error: code, message }), { status, headers });
  };

  const redirectBack = (location: string): Response => {
    const headers = new Headers({ 'cache-control': 'no-store', location });
    headers.append('set-cookie', clearStateHeader);
    return new Response(null, { status: 303, headers });
  };

  const stateCheck = await verifyAndConsumeCallbackState({
    request,
    requestUrl,
    stateCookieName,
    sessionCfg,
    sharedState,
    options,
    errorLabels,
    rejectCallback,
    redirectBack,
  });
  if ('errorResponse' in stateCheck) {
    return stateCheck.errorResponse;
  }

  const { codeParam, statePayload } = stateCheck;
  let melaraAnswered = false;
  try {
    const discovery = await discoverOidcConfiguration(endpoints.rawIssuer, {
      internalUrl: endpoints.internalUrl,
      fetch: options?.fetch,
      ttlMs: options?.discoveryTtlMs,
      now: options?.now,
      errorLabels,
      cache: sharedState.discoveryCache,
    });

    const tokens = await exchangeAuthorizationCode({
      tokenEndpoint: discovery.token_endpoint,
      clientId: endpoints.rawClientId,
      clientSecret: endpoints.clientSecret,
      tokenEndpointAuthMethod: options?.tokenEndpointAuthMethod,
      code: codeParam,
      redirectUri: statePayload.redirectUri,
      codeVerifier: statePayload.codeVerifier,
      fetch: options?.fetch,
      errorLabels,
    });

    const verifier = getOrCreateJwksVerifier(sharedState, discovery.jwks_uri, options);
    const verified = await verifier.verifyIdToken(tokens.idToken, {
      issuer: discovery.issuer,
      clientId: endpoints.rawClientId,
      expectedNonce: statePayload.nonce,
      clockSkewSeconds: options?.clockSkewSeconds,
      nowSeconds: sessionCfg.nowSeconds,
    });
    melaraAnswered = true;

    const baseUser = buildAuthenticatedUser(verified, options, env);
    const resolvedUser = options?.resolveUser
      ? await options.resolveUser(baseUser, {
          idToken: verified,
          tokens,
          request,
        })
      : baseUser;

    if (resolvedUser.role === 'blocked') {
      return rejectCallback('forbidden', errorMessage('forbidden', errorLabels), 403);
    }

    const safeReturnTo = sanitizeReturnTo(statePayload.returnTo);
    if (options?.onAuthenticated) {
      await options.onAuthenticated({
        request,
        user: resolvedUser,
        idToken: verified,
        tokens,
        returnTo: safeReturnTo,
      });
    }

    const sessionTtl = Math.max(
      60,
      Math.floor(options?.sessionTtlSeconds ?? DEFAULT_SESSION_TTL_SECONDS),
    );
    const { token: sessionToken } = await sealSession(resolvedUser, {
      sessionSecret: sessionCfg.sessionSecret,
      cookieName: sessionCookieName,
      ttlSeconds: sessionTtl,
      nowSeconds: sessionCfg.nowSeconds,
    });

    const headers = new Headers({
      'cache-control': 'no-store',
      location: safeReturnTo,
    });
    headers.append('set-cookie', clearStateHeader);
    headers.append(
      'set-cookie',
      serializeCookie(sessionCookieName, sessionToken, {
        maxAgeSeconds: sessionTtl,
        isHttps,
        partitioned: options?.partitionedCookies === true,
      }),
    );
    return new Response(null, { status: 303, headers });
  } catch (err) {
    if (err instanceof MelaraAuthConfigError) {
      throw err;
    }
    if (err instanceof MelaraAuthCsrfError || err instanceof MelaraAuthError) {
      return melaraAnswered
        ? rejectCallback(err.code, err.message, err.status)
        : redirectBack(withReturnError(statePayload.returnTo, 'sign_in_failed'));
    }
    throw err;
  }
}

export function createMelaraAuthHandler(
  options?: MelaraAuthOptions,
  sharedState: MelaraAuthSharedState = createMelaraAuthSharedState(),
): {
  handleRequest(
    request: Request,
    env?: Readonly<Record<string, unknown>>,
  ): Promise<Response | null>;
  readSession(
    requestOrHeaders: Request | Headers | string,
    env?: Readonly<Record<string, unknown>>,
  ): Promise<MelaraSessionData | null>;
} {
  async function readSession(
    requestOrHeaders: Request | Headers | string,
    env?: Readonly<Record<string, unknown>>,
  ): Promise<MelaraSessionData | null> {
    if (requestOrHeaders instanceof Request) {
      const reqUrl = new URL(requestOrHeaders.url);
      const cookies = parseCookieHeader(requestOrHeaders.headers.get('cookie'));
      const publicOrigin = resolvePublicOrigin(options, env) ?? reqUrl.origin;
      return readSessionFromLookup(
        (name) => cookies.get(name),
        publicOrigin.startsWith('https:'),
        options,
        env,
      );
    }
    const cookieHeader =
      requestOrHeaders instanceof Headers ? requestOrHeaders.get('cookie') : requestOrHeaders;
    const cookies = parseCookieHeader(cookieHeader);
    return readSessionFromLookup((name) => cookies.get(name), undefined, options, env);
  }

  async function handleRequest(
    request: Request,
    env?: Readonly<Record<string, unknown>>,
  ): Promise<Response | null> {
    const requestUrl = new URL(request.url);
    const basePath = normalizeBasePath(options?.basePath);
    const pathname = requestUrl.pathname;

    const isLogin = pathname === `${basePath}/login`;
    const isCallback = pathname === `${basePath}/callback`;
    const isSession = pathname === `${basePath}/session`;
    const isLogout = pathname === `${basePath}/logout`;
    const isProviders = pathname === `${basePath}/providers`;

    if (!isLogin && !isCallback && !isSession && !isLogout && !isProviders) {
      return null;
    }

    const errorLabels = options?.labels?.errors;
    if (isProviders) {
      if (request.method !== 'GET') {
        return jsonResponse({ error: 'method_not_allowed' }, 405, { allow: 'GET' });
      }
      let melara = false;
      try {
        resolveSessionConfig(options, env);
        resolveOAuthEndpoints(options, env, errorLabels);
        resolvePublicOrigin(options, env);
        melara = true;
      } catch {}
      return jsonResponse({ melara, emailOtp: false, password: false, guest: false }, 200);
    }
    const publicOrigin = resolvePublicOrigin(options, env) ?? requestUrl.origin;
    const isHttps = publicOrigin.startsWith('https:');
    const sessionCookieName =
      options?.sessionCookieName ?? (isHttps ? HTTPS_SESSION_COOKIE : LOCAL_SESSION_COOKIE);
    const stateCookieName =
      options?.stateCookieName ?? (isHttps ? HTTPS_STATE_COOKIE : LOCAL_STATE_COOKIE);

    if (isSession) {
      return handleSessionRoute(request, env, readSession);
    }

    if (isLogout) {
      return handleLogoutRoute({
        request,
        publicOrigin,
        env,
        sessionCookieName,
        isHttps,
        partitionedCookies: options?.partitionedCookies === true,
        errorLabels,
        readSession,
      });
    }

    assertSafeOAuthUrl(publicOrigin, errorLabels);
    const sessionCfg = resolveSessionConfig(options, env);
    const endpoints = resolveOAuthEndpoints(options, env, errorLabels);

    if (isLogin) {
      return handleLoginRoute({
        request,
        requestUrl,
        publicOrigin,
        basePath,
        stateCookieName,
        isHttps,
        sessionCfg,
        endpoints,
        sharedState,
        options,
        errorLabels,
      });
    }

    return handleCallbackRoute({
      request,
      requestUrl,
      env,
      sessionCookieName,
      stateCookieName,
      isHttps,
      sessionCfg,
      endpoints,
      sharedState,
      options,
      errorLabels,
    });
  }

  return {
    handleRequest,
    readSession,
  };
}
