import { describe, expect, it } from 'vitest';
import endpoints from '../endpoints.json';
import { createMelaraAuthHandler } from './handler';

const apiOrigin = new URL(endpoints.baseUrl).origin;

async function firstFetchedUrl(env: Record<string, unknown>): Promise<string | undefined> {
  const seen: string[] = [];
  const handler = createMelaraAuthHandler({
    clientId: 'app-123',
    sessionSecret: 'x'.repeat(32),
    fetch: async (input) => {
      seen.push(input instanceof Request ? input.url : String(input));
      return new Response('{}', { status: 500 });
    },
  });
  await handler
    .handleRequest(new Request('https://app.example/api/auth/login'), env)
    .catch(() => null);
  return seen[0];
}

describe('@melara/auth default issuer', () => {
  it('defaults to the origin of the shared SDK API address, which serves sign-in', async () => {
    expect(new URL(apiOrigin).protocol).toBe('https:');
    expect(await firstFetchedUrl({})).toBe(`${apiOrigin}/.well-known/openid-configuration`);
  });

  it('lets MELARA_ISSUER override the default issuer', async () => {
    expect(await firstFetchedUrl({ MELARA_ISSUER: 'https://issuer.example' })).toBe(
      'https://issuer.example/.well-known/openid-configuration',
    );
  });

  it('lets MELARA_HYDRA_ISSUER override the default issuer', async () => {
    expect(await firstFetchedUrl({ MELARA_HYDRA_ISSUER: 'https://hydra.example' })).toBe(
      'https://hydra.example/.well-known/openid-configuration',
    );
  });
});
