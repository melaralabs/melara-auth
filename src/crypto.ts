import { errorMessage } from './locales';

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/;

export function encodeUtf8(value: string): Uint8Array<ArrayBuffer> {
  return new Uint8Array(utf8Encoder.encode(value));
}

export function decodeUtf8(bytes: Uint8Array): string {
  return utf8Decoder.decode(bytes);
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const slice = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  if (!BASE64URL_PATTERN.test(input) || input.length % 4 === 1) {
    throw new Error(errorMessage('invalidBase64Url'));
  }
  const remainder = input.length % 4;
  const padded = remainder === 0 ? input : `${input}${'='.repeat(4 - remainder)}`;
  const binary = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  const output = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    output[i] = binary.charCodeAt(i);
  }
  if (toBase64Url(output) !== input) {
    throw new Error(errorMessage('nonCanonicalBase64Url'));
  }
  return output;
}

export function decodeBase64UrlJson(segment: string): unknown {
  const bytes = fromBase64Url(segment);
  return JSON.parse(decodeUtf8(bytes));
}

function randomBytes(byteLength: number): Uint8Array<ArrayBuffer> {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 128) {
    throw new RangeError(errorMessage('invalidRandomLength'));
  }
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function randomBase64Url(byteLength = 32): string {
  return toBase64Url(randomBytes(byteLength));
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(data));
  return new Uint8Array(digest);
}

export function constantTimeEqual(left: string, right: string): boolean {
  const leftBytes = encodeUtf8(left);
  const rightBytes = encodeUtf8(right);
  const maxLength = Math.max(leftBytes.length, rightBytes.length, 1);
  let diff = leftBytes.length ^ rightBytes.length;
  const leftMod = Math.max(leftBytes.length, 1);
  const rightMod = Math.max(rightBytes.length, 1);
  for (let i = 0; i < maxLength; i += 1) {
    diff |= (leftBytes[i % leftMod] ?? 0) ^ (rightBytes[i % rightMod] ?? 0);
  }
  return diff === 0;
}
