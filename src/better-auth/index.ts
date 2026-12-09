import {
  DEFAULT_MELARA_ISSUER_ORIGIN,
  matchesAdminIdentity,
  readEnvValue,
  resolveAdminIdentityMatchers,
  resolveValidatedPublicOrigin,
} from '../env';
import { MelaraAuthConfigError } from '../errors';
import { normalizeExistingAuthEmail } from '../input';
import { DEFAULT_MELARA_AUTH_LABELS, errorMessage, type MelaraAuthErrorKey } from '../locales';
import { assertSafeOAuthUrl, resolveIdentityScopes, validateIssuer } from '../oidc';
import { normalizeBasePath } from '../paths';

export const MELARA_BETTER_AUTH_PROVIDER_ID = 'melara' as const;
export const MELARA_BETTER_AUTH_DEFAULT_BASE_PATH = '/api/auth' as const;
export const MELARA_BETTER_AUTH_CALLBACK_PATH = '/api/auth/callback/melara' as const;

const PROVIDER_ID_PATTERN = /^[a-z0-9-]+$/;

type ErrorOverrides = Partial<Record<MelaraAuthErrorKey, string>>;

export type MelaraBetterAuthEnv = Readonly<Record<string, string | undefined>>;

export interface MelaraBetterAuthRawProfile {
  readonly id?: string | number | null | undefined;
  readonly sub?: string | number | null | undefined;
  readonly email?: string | null | undefined;
  readonly email_verified?: boolean | string | null | undefined;
  readonly emailVerified?: boolean | string | null | undefined;
  readonly name?: string | null | undefined;
  readonly picture?: string | null | undefined;
  readonly image?: string | null | undefined;
  readonly [key: string]: unknown;
}

export interface MelaraBetterAuthMappedUser {
  readonly id?: never;
  readonly name?: string | undefined;
  readonly email?: string | null | undefined;
  readonly image?: string | undefined;
  readonly emailVerified?: boolean;
  readonly role: 'admin' | 'member';
  readonly [key: string]: unknown;
}

export interface MelaraBetterAuthOwnerOptions {
  readonly providerId?: string;
  readonly ownerSub?: string;
  readonly ownerEmail?: string;
  readonly adminSubList?: readonly string[];
  readonly adminEmails?: readonly string[];
  readonly env?: Readonly<Record<string, unknown>>;
  readonly runtimeBindings?: Readonly<Record<string, unknown>>;
}

export interface MelaraBetterAuthProviderOptions extends MelaraBetterAuthOwnerOptions {
  readonly name?: string;
  readonly issuer?: string;
  readonly internalUrl?: string;
  readonly publicUrl?: string;
  readonly basePath?: string;
  readonly discoveryUrl?: string;
  readonly redirectURI?: string;
  readonly redirectUri?: string;
  readonly clientId?: string;
  readonly clientSecret?: string;
  readonly allowPublicClient?: boolean;
  readonly authentication?: 'basic' | 'post';
  readonly scopes?: readonly string[];
  readonly pkce?: boolean;
  readonly requireIdTokenVerification?: boolean;
  readonly requireEmailVerification?: boolean;
  readonly overrideUserInfo?: boolean;
  readonly disableImplicitSignUp?: boolean;
  readonly disableSignUp?: boolean;
  readonly disableProviderLogout?: boolean;
  readonly postLogoutRedirectURI?: string;
  readonly labels?: {
    readonly errors?: ErrorOverrides;
  };
}

export interface MelaraBetterAuthProviderConfig {
  providerId: string;
  name: string;
  discoveryUrl: string;
  requireIdTokenVerification: boolean;
  authorizationUrl: string;
  tokenUrl: string;
  userInfoUrl: string;
  endSessionEndpoint: string;
  clientId: string;
  clientSecret?: string | undefined;
  tokenEndpointAuth?: { method: 'none' } | undefined;
  authentication?: 'basic' | 'post' | undefined;
  scopes: string[];
  pkce: boolean;
  redirectURI?: string | undefined;
  requireEmailVerification: boolean;
  overrideUserInfo?: boolean | undefined;
  disableImplicitSignUp?: boolean | undefined;
  disableSignUp?: boolean | undefined;
  disableProviderLogout?: boolean | undefined;
  postLogoutRedirectURI?: string | undefined;
  mapProfileToUser: (profile: MelaraBetterAuthRawProfile) => MelaraBetterAuthMappedUser;
}

export interface MelaraBetterAuthHandlerOptions {
  readonly basePath?: string;
  readonly providerId?: string;
}

export interface MelaraBetterAuthEndpointContext {
  readonly params?: Readonly<Record<string, unknown>>;
  readonly context?: {
    readonly internalAdapter?: {
      findUserById?(userId: string): Promise<(Record<string, unknown> & { id: string }) | null>;
      updateUser?(
        userId: string,
        data: Record<string, unknown>,
      ): Promise<Record<string, unknown> | null>;
    };
  };
}

export interface MelaraBetterAuthDatabaseHooks {
  readonly user: {
    readonly create: {
      readonly before: (
        user: Record<string, unknown>,
        context: MelaraBetterAuthEndpointContext | null,
      ) => Promise<{ readonly data: Record<string, unknown> } | undefined>;
    };
  };
  readonly account: {
    readonly create: {
      readonly after: (
        account: Record<string, unknown>,
        context: MelaraBetterAuthEndpointContext | null,
      ) => Promise<void>;
    };
  };
}

export interface MelaraBetterAuthPlugin {
  readonly id: 'melara-owner-role';
  init: () => {
    readonly options: {
      readonly databaseHooks: MelaraBetterAuthDatabaseHooks;
    };
  };
}

function resolveProviderId(rawId: string | undefined, errorLabels?: ErrorOverrides): string {
  if (rawId === undefined) {
    return MELARA_BETTER_AUTH_PROVIDER_ID;
  }
  const trimmed = rawId.trim();
  if (!trimmed || !PROVIDER_ID_PATTERN.test(trimmed)) {
    throw new MelaraAuthConfigError(
      'invalid_provider_id',
      errorMessage('invalidProviderId', errorLabels),
    );
  }
  return trimmed;
}

function resolveOptionalConfigValue(
  explicitValue: string | undefined,
  envKey: string,
  options?: Pick<MelaraBetterAuthProviderOptions, 'env' | 'runtimeBindings'>,
): string | undefined {
  if (explicitValue !== undefined) {
    const trimmed = explicitValue.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  return readEnvValue(envKey, options?.env, options?.runtimeBindings);
}

function resolveOwnerMatchers(options?: MelaraBetterAuthOwnerOptions) {
  const ownerSub = resolveOptionalConfigValue(options?.ownerSub, 'MELARA_OWNER_SUB', options);
  const ownerEmail = resolveOptionalConfigValue(options?.ownerEmail, 'MELARA_OWNER_EMAIL', options);
  return resolveAdminIdentityMatchers({
    adminEmails: options?.adminEmails,
    adminSubList: options?.adminSubList,
    extraEmails: [ownerEmail],
    extraSubs: [ownerSub],
    optionsEnv: options?.env,
    runtimeEnv: options?.runtimeBindings,
  });
}

function extractSubject(profile: MelaraBetterAuthRawProfile): string {
  const raw = profile.sub ?? profile.id;
  if (typeof raw === 'string') {
    return raw.trim();
  }
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return String(raw);
  }
  return '';
}

function extractVerifiedBoolean(profile: MelaraBetterAuthRawProfile): boolean {
  if (profile.email_verified === false || profile.emailVerified === false) {
    return false;
  }
  return profile.email_verified === true || profile.emailVerified === true;
}

function extractSafeImageUrl(profile: MelaraBetterAuthRawProfile): string | undefined {
  const candidate =
    typeof profile.picture === 'string' && profile.picture.trim().length > 0
      ? profile.picture.trim()
      : typeof profile.image === 'string' && profile.image.trim().length > 0
        ? profile.image.trim()
        : undefined;
  if (!candidate) {
    return undefined;
  }
  try {
    return assertSafeOAuthUrl(candidate).toString();
  } catch {
    return undefined;
  }
}

function validatePostLogoutRedirect(
  rawUrl: string | undefined,
  errorLabels: ErrorOverrides | undefined,
): string | undefined {
  if (!rawUrl || rawUrl.trim().length === 0) {
    return undefined;
  }
  return assertSafeOAuthUrl(rawUrl.trim(), errorLabels).toString();
}

export function buildMelaraBetterAuthCallbackPath(
  basePath?: string,
  providerId: string = MELARA_BETTER_AUTH_PROVIDER_ID,
): string {
  return `${normalizeBasePath(basePath)}/callback/${resolveProviderId(providerId)}`;
}

export function isMelaraOwnerIdentity(
  identity: {
    readonly sub?: string | null;
    readonly email?: string | null;
    readonly emailVerified?: boolean;
  },
  options?: MelaraBetterAuthOwnerOptions,
): boolean {
  return matchesAdminIdentity(identity, resolveOwnerMatchers(options));
}

export function mapMelaraProfileToUser(
  profile: MelaraBetterAuthRawProfile,
  options?: MelaraBetterAuthOwnerOptions,
): MelaraBetterAuthMappedUser {
  const sub = extractSubject(profile);
  const rawEmail =
    typeof profile.email === 'string' && profile.email.trim().length > 0
      ? (normalizeExistingAuthEmail(profile.email) ?? undefined)
      : undefined;
  const emailVerified = extractVerifiedBoolean(profile);
  const name =
    typeof profile.name === 'string' && profile.name.trim().length > 0
      ? profile.name.trim()
      : rawEmail
        ? rawEmail.split('@')[0]
        : DEFAULT_MELARA_AUTH_LABELS.ui.defaultUserName;
  const image = extractSafeImageUrl(profile);
  const role: 'admin' | 'member' = isMelaraOwnerIdentity(
    {
      sub,
      email: rawEmail ?? null,
      emailVerified,
    },
    options,
  )
    ? 'admin'
    : 'member';

  return {
    name,
    ...(rawEmail !== undefined ? { email: rawEmail } : {}),
    emailVerified,
    ...(image !== undefined ? { image } : {}),
    role,
  };
}

export function createMelaraBetterAuthProvider(
  options?: MelaraBetterAuthProviderOptions,
): MelaraBetterAuthProviderConfig | null {
  const errorLabels = options?.labels?.errors;
  const providerId = resolveProviderId(options?.providerId, errorLabels);
  const scopes = resolveIdentityScopes(options?.scopes, errorLabels);

  const rawIssuer =
    resolveOptionalConfigValue(options?.issuer, 'MELARA_ISSUER', options) ??
    readEnvValue('MELARA_HYDRA_ISSUER', options?.env, options?.runtimeBindings) ??
    DEFAULT_MELARA_ISSUER_ORIGIN;
  const issuerUrl = validateIssuer(rawIssuer, errorLabels);
  const issuerPath = issuerUrl.pathname.replace(/\/+$/, '');
  const publicIssuerBase = `${issuerUrl.origin}${issuerPath}`;

  const rawInternalUrl = resolveOptionalConfigValue(
    options?.internalUrl,
    'MELARA_HYDRA_INTERNAL_URL',
    options,
  );
  const serverIssuerBase = rawInternalUrl
    ? `${assertSafeOAuthUrl(rawInternalUrl, errorLabels).origin}${issuerPath}`
    : publicIssuerBase;

  const publicOrigin = resolveValidatedPublicOrigin(
    options?.publicUrl,
    options?.env,
    options?.runtimeBindings,
    errorLabels,
  );
  const explicitRedirect =
    options?.redirectURI ??
    options?.redirectUri ??
    readEnvValue('MELARA_REDIRECT_URI', options?.env, options?.runtimeBindings);
  const redirectURI = explicitRedirect
    ? assertSafeOAuthUrl(explicitRedirect, errorLabels).toString()
    : publicOrigin
      ? `${publicOrigin}${buildMelaraBetterAuthCallbackPath(options?.basePath, providerId)}`
      : undefined;

  const discoveryUrl = options?.discoveryUrl
    ? assertSafeOAuthUrl(options.discoveryUrl, errorLabels).toString()
    : `${serverIssuerBase}/.well-known/openid-configuration`;

  const postLogoutRedirectURI = validatePostLogoutRedirect(
    options?.postLogoutRedirectURI,
    errorLabels,
  );

  const clientId = resolveOptionalConfigValue(options?.clientId, 'MELARA_CLIENT_ID', options);
  const clientSecret = resolveOptionalConfigValue(
    options?.clientSecret,
    'MELARA_CLIENT_SECRET',
    options,
  );

  if (!clientId || (!clientSecret && options?.allowPublicClient !== true)) {
    return null;
  }

  const pkce = options?.pkce ?? true;
  if (!pkce) {
    throw new MelaraAuthConfigError('pkce_required', errorMessage('pkceRequired', errorLabels));
  }

  return {
    providerId,
    name: options?.name?.trim() || 'Melara',
    discoveryUrl,
    requireIdTokenVerification: options?.requireIdTokenVerification ?? true,
    authorizationUrl: `${publicIssuerBase}/oauth2/auth`,
    tokenUrl: `${serverIssuerBase}/oauth2/token`,
    userInfoUrl: `${serverIssuerBase}/userinfo`,
    endSessionEndpoint: `${publicIssuerBase}/oauth2/sessions/logout`,
    clientId,
    ...(clientSecret ? { clientSecret } : {}),
    ...(clientSecret
      ? { authentication: options?.authentication ?? ('post' as const) }
      : { tokenEndpointAuth: { method: 'none' as const } }),
    scopes,
    pkce: true,
    ...(redirectURI ? { redirectURI } : {}),
    requireEmailVerification: options?.requireEmailVerification ?? true,
    ...(options?.overrideUserInfo !== undefined
      ? { overrideUserInfo: options.overrideUserInfo }
      : {}),
    ...(options?.disableImplicitSignUp !== undefined
      ? { disableImplicitSignUp: options.disableImplicitSignUp }
      : {}),
    ...(options?.disableSignUp !== undefined ? { disableSignUp: options.disableSignUp } : {}),
    ...(options?.disableProviderLogout !== undefined
      ? { disableProviderLogout: options.disableProviderLogout }
      : {}),
    ...(postLogoutRedirectURI ? { postLogoutRedirectURI } : {}),
    mapProfileToUser: (profile) => mapMelaraProfileToUser(profile, options),
  };
}

export function createMelaraBetterAuthConfig(
  options?: MelaraBetterAuthProviderOptions,
): MelaraBetterAuthProviderConfig[] {
  const provider = createMelaraBetterAuthProvider(options);
  return provider ? [provider] : [];
}

export function createMelaraBetterAuthDatabaseHooks(
  options?: MelaraBetterAuthOwnerOptions,
): MelaraBetterAuthDatabaseHooks {
  const providerId = resolveProviderId(options?.providerId);
  return {
    user: {
      create: {
        before: async (user, context) => {
          if (context?.params?.id !== providerId) {
            return undefined;
          }
          const emailVerified = user.emailVerified === true;
          const email = typeof user.email === 'string' ? user.email : null;
          if (!isMelaraOwnerIdentity({ email, emailVerified }, options)) {
            return undefined;
          }
          return {
            data: {
              ...user,
              role: 'admin',
            },
          };
        },
      },
    },
    account: {
      create: {
        after: async (account, context) => {
          if (account.providerId !== providerId) {
            return;
          }
          const userId = typeof account.userId === 'string' ? account.userId : '';
          const accountId = typeof account.accountId === 'string' ? account.accountId : '';
          const internalAdapter = context?.context?.internalAdapter;
          if (!userId || !internalAdapter?.findUserById || !internalAdapter?.updateUser) {
            return;
          }
          const existingUser = await internalAdapter.findUserById(userId);
          if (!existingUser || !('role' in existingUser) || existingUser.role === 'admin') {
            return;
          }
          const matched = isMelaraOwnerIdentity(
            {
              sub: accountId,
              email: typeof existingUser.email === 'string' ? existingUser.email : null,
              emailVerified: existingUser.emailVerified === true,
            },
            options,
          );
          if (!matched) {
            return;
          }
          await internalAdapter.updateUser(existingUser.id, { role: 'admin' });
        },
      },
    },
  };
}

export function createMelaraBetterAuthPlugin(
  options?: MelaraBetterAuthOwnerOptions,
): MelaraBetterAuthPlugin {
  return {
    id: 'melara-owner-role',
    init: () => ({
      options: {
        databaseHooks: createMelaraBetterAuthDatabaseHooks(options),
      },
    }),
  };
}

export function normalizeMelaraBetterAuthRequest(
  request: Request,
  options?: MelaraBetterAuthHandlerOptions,
): Request {
  if (request.method !== 'GET' && request.method !== 'POST') {
    return request;
  }
  const basePath = normalizeBasePath(options?.basePath);
  const providerId = resolveProviderId(options?.providerId);
  const url = new URL(request.url);
  const bareCallbackPath = `${basePath}/callback`;
  const legacyOAuth2CallbackPath = `${basePath}/oauth2/callback/${providerId}`;
  if (url.pathname !== bareCallbackPath && url.pathname !== legacyOAuth2CallbackPath) {
    return request;
  }
  url.pathname = `${basePath}/callback/${providerId}`;
  if (request.method === 'POST' && request.body !== null) {
    const init: RequestInit & { duplex: 'half' } = {
      method: request.method,
      headers: request.headers,
      body: request.body,
      signal: request.signal,
      duplex: 'half',
    };
    return new Request(url.toString(), init);
  }
  return new Request(url.toString(), request);
}

export function createMelaraBetterAuthHandler<TResponse extends Response = Response>(
  handler: (request: Request) => Promise<TResponse> | TResponse,
  options?: MelaraBetterAuthHandlerOptions,
): (request: Request) => Promise<TResponse> | TResponse {
  const normalizedOptions: MelaraBetterAuthHandlerOptions = {
    basePath: normalizeBasePath(options?.basePath),
    providerId: resolveProviderId(options?.providerId),
  };
  return (request) => handler(normalizeMelaraBetterAuthRequest(request, normalizedOptions));
}
