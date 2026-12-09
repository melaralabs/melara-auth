import en from './en.json';

export interface MelaraAuthUiLabels {
  readonly signInButton: string;
  readonly signingInButton: string;
  readonly signOutButton: string;
  readonly markLabel: string;
  readonly openSignIn: string;
  readonly loadingMethods: string;
  readonly loadingAccount: string;
  readonly methodsUnavailable: string;
  readonly noMethods: string;
  readonly melaraUnavailable: string;
  readonly retry: string;
  readonly methodGroup: string;
  readonly passwordMethod: string;
  readonly codeMethod: string;
  readonly email: string;
  readonly password: string;
  readonly displayName: string;
  readonly code: string;
  readonly sendCode: string;
  readonly verifyCode: string;
  readonly changeEmail: string;
  readonly createAccount: string;
  readonly guestButton: string;
  readonly working: string;
  readonly invalidEmail: string;
  readonly invalidPassword: string;
  readonly invalidDisplayName: string;
  readonly invalidCode: string;
  readonly invalidCredentials: string;
  readonly emailInUse: string;
  readonly accountBlocked: string;
  readonly codeLimited: string;
  readonly tooManyAttempts: string;
  readonly invalidOrExpiredCode: string;
  readonly requestFailed: string;
  readonly account: string;
  readonly guestRole: string;
  readonly memberRole: string;
  readonly adminRole: string;
  readonly upgradeGuest: string;
  readonly close: string;
  readonly signOutError: string;
  readonly defaultUserName: string;
}

export type MelaraAuthErrorKey =
  | 'missingIssuer'
  | 'insecureIssuer'
  | 'invalidPublicUrl'
  | 'missingClientId'
  | 'missingClientSecret'
  | 'pkceRequired'
  | 'invalidProviderId'
  | 'responseTooLarge'
  | 'shortSessionSecret'
  | 'forbiddenAudience'
  | 'forbiddenScope'
  | 'redirectRefused'
  | 'discoveryFailed'
  | 'issuerMismatch'
  | 'tokenExchangeFailed'
  | 'jwksFetchFailed'
  | 'invalidJwt'
  | 'unsupportedAlg'
  | 'unknownKeyId'
  | 'invalidClaims'
  | 'csrfMismatch'
  | 'logoutCsrfFailed'
  | 'invalidSession'
  | 'unauthorized'
  | 'forbidden'
  | 'missingAuthContext'
  | 'invalidBase64Url'
  | 'nonCanonicalBase64Url'
  | 'invalidRandomLength'
  | 'invalidPkceLength'
  | 'invalidPkceVerifier'
  | 'invalidAuthRequest'
  | 'reservedAuthParam'
  | 'invalidCookieName'
  | 'invalidSessionUser'
  | 'signOutFailed';

export interface MelaraAuthLabels {
  readonly ui: MelaraAuthUiLabels;
  readonly errors: Readonly<Record<MelaraAuthErrorKey, string>>;
}

export const DEFAULT_MELARA_AUTH_LABELS: MelaraAuthLabels = en;

export function resolveUiLabels(overrides?: Partial<MelaraAuthUiLabels>): MelaraAuthUiLabels {
  if (!overrides) {
    return DEFAULT_MELARA_AUTH_LABELS.ui;
  }
  const merged: Record<string, string> = { ...DEFAULT_MELARA_AUTH_LABELS.ui };
  for (const [key, value] of Object.entries(overrides)) {
    if (value !== undefined) {
      merged[key] = value;
    }
  }
  return merged as unknown as MelaraAuthUiLabels;
}

export function errorMessage(
  key: MelaraAuthErrorKey,
  overrides?: Partial<Record<MelaraAuthErrorKey, string>>,
): string {
  return overrides?.[key] ?? DEFAULT_MELARA_AUTH_LABELS.errors[key];
}
