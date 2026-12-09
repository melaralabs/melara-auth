import type { MelaraAuthLabels, MelaraAuthUiLabels } from './locales';

export type MelaraUserRole = 'admin' | 'member' | 'blocked' | (string & {});

export interface MelaraUser {
  readonly id: string;
  readonly sub: string;
  readonly email: string | null;
  readonly emailVerified: boolean;
  readonly name: string | null;
  readonly picture: string | null;
  readonly role: MelaraUserRole;
}

export interface MelaraOidcDiscoveryDocument {
  readonly issuer: string;
  readonly authorization_endpoint: string;
  readonly token_endpoint: string;
  readonly jwks_uri: string;
  readonly userinfo_endpoint?: string;
  readonly revocation_endpoint?: string;
  readonly end_session_endpoint?: string;
}

export interface MelaraVerifiedIdToken {
  readonly sub: string;
  readonly iss: string;
  readonly aud: string | readonly string[];
  readonly exp: number;
  readonly iat: number;
  readonly nbf?: number;
  readonly nonce?: string;
  readonly azp?: string;
  readonly email?: string;
  readonly email_verified?: boolean;
  readonly name?: string;
  readonly given_name?: string;
  readonly family_name?: string;
  readonly picture?: string;
  readonly claims: Readonly<Record<string, unknown>>;
}

export interface MelaraTokenSet {
  readonly accessToken: string;
  readonly idToken: string;
  readonly refreshToken?: string;
  readonly expiresIn?: number;
  readonly tokenType: string;
  readonly scope?: string;
}

export interface MelaraSessionData {
  readonly v: 1;
  readonly user: MelaraUser;
  readonly iat: number;
  readonly exp: number;
  readonly csrf: string;
}

export interface MelaraRoleConfig {
  readonly adminSubList?: readonly string[];
  readonly adminEmails?: readonly string[];
  readonly defaultRole?: MelaraUserRole;
}

export interface MelaraAuthenticatedEvent {
  readonly request: Request;
  readonly user: MelaraUser;
  readonly idToken: MelaraVerifiedIdToken;
  readonly tokens: MelaraTokenSet;
  readonly returnTo: string;
}

export interface MelaraAuthOptions {
  readonly issuer?: string;
  readonly internalUrl?: string;
  readonly clientId?: string;
  readonly clientSecret?: string;
  readonly tokenEndpointAuthMethod?: 'client_secret_post' | 'client_secret_basic' | 'none';
  readonly sessionSecret?: string;
  readonly previousSessionSecrets?: readonly string[];
  readonly redirectUri?: string;
  readonly publicUrl?: string;
  readonly basePath?: string;
  readonly scopes?: readonly string[];
  readonly sessionCookieName?: string;
  readonly stateCookieName?: string;
  readonly partitionedCookies?: boolean;
  readonly sessionTtlSeconds?: number;
  readonly stateTtlSeconds?: number;
  readonly discoveryTtlMs?: number;
  readonly jwksCooldownMs?: number;
  readonly clockSkewSeconds?: number;
  readonly adminSubList?: readonly string[];
  readonly adminEmails?: readonly string[];
  readonly roles?: MelaraRoleConfig;
  readonly env?: Readonly<Record<string, unknown>>;
  readonly fetch?: typeof fetch;
  readonly now?: () => number;
  readonly labels?: Partial<{
    readonly ui: Partial<MelaraAuthUiLabels>;
    readonly errors: Partial<MelaraAuthLabels['errors']>;
  }>;
  readonly onConsumeState?: (state: string, expiresAtSeconds: number) => Promise<boolean> | boolean;
  readonly resolveUser?: (
    baseUser: MelaraUser,
    context: {
      readonly idToken: MelaraVerifiedIdToken;
      readonly tokens: MelaraTokenSet;
      readonly request: Request;
    },
  ) => Promise<MelaraUser> | MelaraUser;
  readonly onAuthenticated?: (event: MelaraAuthenticatedEvent) => Promise<void> | void;
}

export interface BuildAuthorizationUrlInput {
  readonly authorizationEndpoint: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly state: string;
  readonly nonce: string;
  readonly codeChallenge: string;
  readonly scopes?: readonly string[];
  readonly audience?: string | readonly string[];
  readonly prompt?: string;
  readonly extraParams?: Readonly<Record<string, string>>;
}

export interface VerifyIdTokenOptions {
  readonly issuer: string;
  readonly clientId: string;
  readonly expectedNonce?: string;
  readonly clockSkewSeconds?: number;
  readonly nowSeconds?: number;
}

export interface JwksVerifierOptions {
  readonly jwksUri: string;
  readonly fetch?: typeof fetch;
  readonly cacheTtlMs?: number;
  readonly refreshCooldownMs?: number;
  readonly now?: () => number;
}

export interface JwksVerifier {
  verifyIdToken(idToken: string, options: VerifyIdTokenOptions): Promise<MelaraVerifiedIdToken>;
  clearCache(): void;
}
