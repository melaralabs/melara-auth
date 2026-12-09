const DEFAULT_BASE_PATH = '/api/auth';
const RETURN_TO_SENTINEL_ORIGIN = 'https://melara-return-check.invalid';
const RETURN_TO_DECODE_ROUNDS = 3;
const RETURN_ERROR_PARAM = 'melara_error';

export function normalizeBasePath(rawBasePath?: string): string {
  if (!rawBasePath || rawBasePath.trim().length === 0) {
    return DEFAULT_BASE_PATH;
  }
  const trimmed = rawBasePath.trim();
  const withLeading = trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
  if (withLeading.startsWith('//') || /[?#]/.test(withLeading)) {
    return DEFAULT_BASE_PATH;
  }
  const safePath = sanitizeReturnTo(withLeading).replace(/\/+$/, '');
  return safePath || DEFAULT_BASE_PATH;
}

export function buildLoginHref(
  loginPath: string,
  returnTo: string | undefined,
  location: Pick<URL, 'pathname' | 'search' | 'hash'> | undefined,
): string {
  const target =
    returnTo !== undefined
      ? returnTo
      : location
        ? `${location.pathname}${location.search}${location.hash}`
        : '/';
  const separator = loginPath.includes('?') ? '&' : '?';
  return `${loginPath}${separator}returnTo=${encodeURIComponent(sanitizeReturnTo(target))}`;
}

// A redirect target must stay a same-origin path after resolving dot segments and
// after percent-decoding, so each decoded form is checked until it stops changing.
function pathLeavesOrigin(pathname: string): boolean {
  let current = pathname;
  for (let round = 0; round <= RETURN_TO_DECODE_ROUNDS; round += 1) {
    if (current.includes('\\')) {
      return true;
    }
    const resolved = new URL(current, RETURN_TO_SENTINEL_ORIGIN);
    if (resolved.origin !== RETURN_TO_SENTINEL_ORIGIN || resolved.pathname.startsWith('//')) {
      return true;
    }
    let decoded: string;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      return round === 0;
    }
    if (decoded === current) {
      return false;
    }
    current = decoded;
  }
  return true;
}

export function sanitizeReturnTo(raw: string | null | undefined): string {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) {
    return '/';
  }
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\')) {
    return '/';
  }
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return '/';
    }
  }
  try {
    const parsed = new URL(raw, RETURN_TO_SENTINEL_ORIGIN);
    if (parsed.origin !== RETURN_TO_SENTINEL_ORIGIN || pathLeavesOrigin(parsed.pathname)) {
      return '/';
    }
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return '/';
  }
}

export type MelaraReturnError = 'access_denied' | 'sign_in_failed';

export function stripReturnError(returnTo: string): string {
  const target = new URL(returnTo, RETURN_TO_SENTINEL_ORIGIN);
  if (!target.searchParams.has(RETURN_ERROR_PARAM)) {
    return returnTo;
  }
  target.searchParams.delete(RETURN_ERROR_PARAM);
  return `${target.pathname}${target.search}${target.hash}`;
}

export function withReturnError(returnTo: string, error: MelaraReturnError): string {
  const target = new URL(sanitizeReturnTo(returnTo), RETURN_TO_SENTINEL_ORIGIN);
  const query = target.search ? `${target.search}&` : '?';
  return `${target.pathname}${query}${RETURN_ERROR_PARAM}=${error}${target.hash}`;
}
