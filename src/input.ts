const EMAIL_PATTERN =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const LEGACY_EMAIL_PATTERN = /^[^\s@\p{Cc}]+@[^\s@\p{Cc}]+\.[^\s@\p{Cc}]+$/u;
const SINGLE_LINE = /^[^\p{Cc}\p{Zl}\p{Zp}]*$/u;

export function normalizeAuthEmail(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const email = value.trim().toLowerCase();
  return email.length <= 254 && EMAIL_PATTERN.test(email) ? email : null;
}

export function normalizeExistingAuthEmail(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const email = value.trim().toLowerCase();
  return email.length <= 254 && LEGACY_EMAIL_PATTERN.test(email) ? email : null;
}

export function isAuthPassword(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length >= 8 &&
    value.length <= 128 &&
    !!value.trim() &&
    !/[\r\n]/.test(value)
  );
}

export function isAuthDisplayName(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 80 && SINGLE_LINE.test(value);
}

export function normalizeAuthCode(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const code = value.trim();
  return /^\d{6}$/.test(code) ? code : null;
}
