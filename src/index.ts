export {
  MelaraAuthConfigError,
  MelaraAuthCsrfError,
  MelaraAuthError,
  MelaraAuthVerificationError,
} from './errors';
export { createMelaraAuthHandler } from './handler';
export {
  isAuthDisplayName,
  isAuthPassword,
  normalizeAuthCode,
  normalizeAuthEmail,
  normalizeExistingAuthEmail,
} from './input';
export { createJwksVerifier, verifyIdToken } from './jwks';
export {
  DEFAULT_MELARA_AUTH_LABELS,
  type MelaraAuthErrorKey,
  type MelaraAuthLabels,
  type MelaraAuthUiLabels,
  resolveUiLabels,
} from './locales';
export {
  buildAuthorizationUrl,
  clearOidcDiscoveryCache,
  computeS256Challenge,
  DEFAULT_IDENTITY_SCOPES,
  discoverOidcConfiguration,
  exchangeAuthorizationCode,
  generateCodeVerifier,
  generateNonce,
  generateState,
} from './oidc';
export { sanitizeReturnTo } from './paths';
export { sealSession, unsealSession } from './session';
export type {
  BuildAuthorizationUrlInput,
  JwksVerifier,
  JwksVerifierOptions,
  MelaraAuthenticatedEvent,
  MelaraAuthOptions,
  MelaraOidcDiscoveryDocument,
  MelaraRoleConfig,
  MelaraSessionData,
  MelaraTokenSet,
  MelaraUser,
  MelaraUserRole,
  MelaraVerifiedIdToken,
  VerifyIdTokenOptions,
} from './types';
