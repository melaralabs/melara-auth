import sdkEndpoints from '../endpoints.json';
import { constantTimeEqual } from './crypto';
import { MelaraAuthConfigError } from './errors';
import { errorMessage, type MelaraAuthErrorKey } from './locales';
import { assertSafeOAuthUrl } from './oidc';

export const DEFAULT_MELARA_ISSUER_ORIGIN = new URL(sdkEndpoints.baseUrl).origin;

function readGlobalEnv(key: string): string | undefined {
  const proc = (
    globalThis as {
      process?: { env?: Readonly<Record<string, string | undefined>> };
    }
  ).process;
  const val = proc?.env?.[key];
  return typeof val === 'string' && val.trim().length > 0 ? val.trim() : undefined;
}

export function readEnvValue(
  key: string,
  optionsEnv?: Readonly<Record<string, unknown>>,
  runtimeEnv?: Readonly<Record<string, unknown>>,
): string | undefined {
  const fromRuntime = runtimeEnv?.[key];
  if (typeof fromRuntime === 'string' && fromRuntime.trim().length > 0) {
    return fromRuntime.trim();
  }
  const fromOptions = optionsEnv?.[key];
  if (typeof fromOptions === 'string' && fromOptions.trim().length > 0) {
    return fromOptions.trim();
  }
  return readGlobalEnv(key);
}

export function splitCsv(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

export function resolveValidatedPublicOrigin(
  explicitPublicUrl: string | undefined,
  optionsEnv: Readonly<Record<string, unknown>> | undefined,
  runtimeEnv: Readonly<Record<string, unknown>> | undefined,
  errorLabels?: Partial<Record<MelaraAuthErrorKey, string>>,
): string | undefined {
  const raw = explicitPublicUrl ?? readEnvValue('MELARA_PUBLIC_URL', optionsEnv, runtimeEnv);
  if (!raw) {
    return undefined;
  }
  try {
    const url = assertSafeOAuthUrl(raw, errorLabels);
    if (url.pathname !== '/' || url.search) {
      throw new Error('invalid_public_url');
    }
    return url.origin;
  } catch (cause) {
    throw new MelaraAuthConfigError(
      'invalid_public_url',
      errorMessage('invalidPublicUrl', errorLabels),
      { cause },
    );
  }
}

export interface AdminMatchersInput {
  readonly adminEmails?: readonly string[];
  readonly adminSubList?: readonly string[];
  readonly extraEmails?: readonly (string | undefined)[];
  readonly extraSubs?: readonly (string | undefined)[];
  readonly optionsEnv?: Readonly<Record<string, unknown>>;
  readonly runtimeEnv?: Readonly<Record<string, unknown>>;
}

export interface AdminIdentityMatchers {
  readonly emails: ReadonlySet<string>;
  readonly subs: readonly string[];
}

export function resolveAdminIdentityMatchers(input: AdminMatchersInput): AdminIdentityMatchers {
  const emails = new Set<string>(
    [
      ...(input.adminEmails ?? []),
      ...(input.extraEmails ?? []).filter((value): value is string => Boolean(value)),
      ...splitCsv(readEnvValue('MELARA_ADMIN_EMAILS', input.optionsEnv, input.runtimeEnv)),
      ...splitCsv(readEnvValue('OWNER_EMAIL', input.optionsEnv, input.runtimeEnv)),
    ]
      .map((email) => email.trim().toLowerCase())
      .filter((email) => email.length > 0),
  );
  const subSet = new Set<string>(
    [
      ...(input.adminSubList ?? []),
      ...(input.extraSubs ?? []).filter((value): value is string => Boolean(value)),
      ...splitCsv(readEnvValue('MELARA_ADMIN_SUBS', input.optionsEnv, input.runtimeEnv)),
    ]
      .map((sub) => sub.trim())
      .filter((sub) => sub.length > 0),
  );
  return {
    emails,
    subs: [...subSet],
  };
}

export function matchesAdminIdentity(
  identity: {
    readonly sub?: string | null;
    readonly email?: string | null;
    readonly emailVerified?: boolean;
  },
  matchers: AdminIdentityMatchers,
): boolean {
  const sub = typeof identity.sub === 'string' ? identity.sub.trim() : '';
  if (sub && matchers.subs.some((candidate) => constantTimeEqual(sub, candidate))) {
    return true;
  }
  if (identity.emailVerified !== true || typeof identity.email !== 'string') {
    return false;
  }
  const normalizedEmail = identity.email.trim().toLowerCase();
  return normalizedEmail.length > 0 && matchers.emails.has(normalizedEmail);
}
