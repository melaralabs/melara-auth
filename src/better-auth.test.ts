import { describe, expect, it, vi } from 'vitest';
import {
  buildMelaraBetterAuthCallbackPath,
  createMelaraBetterAuthConfig,
  createMelaraBetterAuthDatabaseHooks,
  createMelaraBetterAuthHandler,
  createMelaraBetterAuthPlugin,
  createMelaraBetterAuthProvider,
  isMelaraOwnerIdentity,
  MELARA_BETTER_AUTH_CALLBACK_PATH,
  MELARA_BETTER_AUTH_PROVIDER_ID,
  mapMelaraProfileToUser,
  normalizeMelaraBetterAuthRequest,
} from './better-auth';
import { MelaraAuthConfigError } from './errors';

describe('@melara/auth/better-auth provider & interop', () => {
  it('builds a valid PKCE genericOAuth provider config from runtimeBindings', () => {
    const provider = createMelaraBetterAuthProvider({
      runtimeBindings: {
        MELARA_ISSUER: 'https://id.melara.example/',
        MELARA_CLIENT_ID: 'app-client-123',
        MELARA_CLIENT_SECRET: 'app-secret-456',
        MELARA_PUBLIC_URL: 'https://notes.example.com',
        MELARA_OWNER_SUB: 'owner-sub-1',
        MELARA_OWNER_EMAIL: 'Owner@Example.com',
      },
    });

    expect(provider).not.toBeNull();
    expect(provider).toMatchObject({
      providerId: MELARA_BETTER_AUTH_PROVIDER_ID,
      name: 'Melara',
      discoveryUrl: 'https://id.melara.example/.well-known/openid-configuration',
      requireIdTokenVerification: true,
      authorizationUrl: 'https://id.melara.example/oauth2/auth',
      tokenUrl: 'https://id.melara.example/oauth2/token',
      userInfoUrl: 'https://id.melara.example/userinfo',
      endSessionEndpoint: 'https://id.melara.example/oauth2/sessions/logout',
      clientId: 'app-client-123',
      clientSecret: 'app-secret-456',
      authentication: 'post',
      scopes: ['openid', 'profile', 'email'],
      pkce: true,
      redirectURI: 'https://notes.example.com/api/auth/callback/melara',
      requireEmailVerification: true,
    });
  });

  it('honors MELARA_REDIRECT_URI, internalUrl, and loopback HTTP issuers', () => {
    const provider = createMelaraBetterAuthProvider({
      issuer: 'http://localhost:4444',
      internalUrl: 'http://127.0.0.1:4444',
      clientId: 'dev-client',
      clientSecret: 'dev-secret',
      runtimeBindings: {
        MELARA_REDIRECT_URI: 'https://preview.example.test/api/auth/callback',
      },
    });

    expect(provider).not.toBeNull();
    expect(provider?.authorizationUrl).toBe('http://localhost:4444/oauth2/auth');
    expect(provider?.discoveryUrl).toBe('http://127.0.0.1:4444/.well-known/openid-configuration');
    expect(provider?.tokenUrl).toBe('http://127.0.0.1:4444/oauth2/token');
    expect(provider?.userInfoUrl).toBe('http://127.0.0.1:4444/userinfo');
    expect(provider?.endSessionEndpoint).toBe('http://localhost:4444/oauth2/sessions/logout');
    expect(provider?.redirectURI).toBe('https://preview.example.test/api/auth/callback');
  });

  it('degrades gracefully when MELARA_CLIENT_ID or MELARA_CLIENT_SECRET is unset', () => {
    expect(
      createMelaraBetterAuthProvider({
        env: {},
        runtimeBindings: {},
      }),
    ).toBeNull();
    expect(
      createMelaraBetterAuthConfig({
        env: {},
        runtimeBindings: {},
      }),
    ).toEqual([]);
    expect(
      createMelaraBetterAuthProvider({
        env: { MELARA_CLIENT_ID: 'only-id' },
      }),
    ).toBeNull();

    const publicClient = createMelaraBetterAuthProvider({
      clientId: 'public-pkce-client',
      allowPublicClient: true,
    });
    expect(publicClient?.clientId).toBe('public-pkce-client');
    expect(publicClient?.clientSecret).toBeUndefined();
    expect(publicClient?.tokenEndpointAuth).toEqual({ method: 'none' });
  });

  it('maps OIDC profiles, elevates only verified owner identities, and strips unsafe image URLs', () => {
    const ownerOpts = {
      runtimeBindings: {
        MELARA_OWNER_SUB: 'owner-sub-99',
        MELARA_OWNER_EMAIL: 'Admin@App.Test',
      },
    };

    const bySub = mapMelaraProfileToUser(
      {
        sub: 'owner-sub-99',
        email: 'other@app.test',
        email_verified: false,
        name: 'App Creator',
        picture: 'https://cdn.example.test/avatar.png',
      },
      ownerOpts,
    );
    expect(bySub).toEqual({
      name: 'App Creator',
      email: 'other@app.test',
      emailVerified: false,
      image: 'https://cdn.example.test/avatar.png',
      role: 'admin',
    });
    expect('id' in bySub).toBe(false);

    const byVerifiedEmail = mapMelaraProfileToUser(
      {
        sub: 'different-sub',
        email: '  admin@app.test  ',
        email_verified: true,
        picture: 'javascript:alert(1)',
      },
      ownerOpts,
    );
    expect(byVerifiedEmail).toEqual({
      name: 'admin',
      email: 'admin@app.test',
      emailVerified: true,
      role: 'admin',
    });

    const unverifiedSpoof = mapMelaraProfileToUser(
      {
        sub: 'attacker-sub',
        email: 'admin@app.test',
        email_verified: false,
        emailVerified: true,
      },
      ownerOpts,
    );
    expect(unverifiedSpoof.emailVerified).toBe(false);
    expect(unverifiedSpoof.role).toBe('member');

    const regularMember = mapMelaraProfileToUser(
      {
        sub: 'member-sub-1',
        email: 'member@app.test',
        email_verified: true,
        name: 'Regular Member',
      },
      ownerOpts,
    );
    expect(regularMember.role).toBe('member');
    expect(
      isMelaraOwnerIdentity(
        { sub: 'attacker-sub', email: 'admin@app.test', emailVerified: false },
        ownerOpts,
      ),
    ).toBe(false);
  });

  it('elevates Better Auth owner role via hooks/plugin only for verified Melara logins', async () => {
    const hooks = createMelaraBetterAuthDatabaseHooks({
      ownerSub: 'owner-sub-1',
      ownerEmail: 'creator@example.com',
    });
    const plugin = createMelaraBetterAuthPlugin({
      ownerSub: 'owner-sub-1',
      ownerEmail: 'creator@example.com',
    });
    expect(plugin.id).toBe('melara-owner-role');
    expect(typeof plugin.init().options.databaseHooks.account.create.after).toBe('function');

    expect(
      await hooks.user.create.before(
        { email: 'creator@example.com', emailVerified: true },
        { params: {} },
      ),
    ).toBeUndefined();

    expect(
      await hooks.user.create.before(
        { email: 'CREATOR@EXAMPLE.COM', emailVerified: true },
        { params: { id: 'melara' } },
      ),
    ).toEqual({
      data: {
        email: 'CREATOR@EXAMPLE.COM',
        emailVerified: true,
        role: 'admin',
      },
    });

    expect(
      await hooks.user.create.before(
        { email: 'creator@example.com', emailVerified: false },
        { params: { id: 'melara' } },
      ),
    ).toBeUndefined();

    const updateUser = vi.fn(async () => null);
    const findUserById = vi.fn(async (id: string) => ({
      id,
      email: 'alt@example.com',
      emailVerified: false,
      role: 'user',
    }));
    await hooks.account.create.after(
      { providerId: 'melara', accountId: 'owner-sub-1', userId: 'u-1' },
      { context: { internalAdapter: { findUserById, updateUser } } },
    );
    expect(updateUser).toHaveBeenCalledWith('u-1', { role: 'admin' });

    updateUser.mockClear();
    await hooks.account.create.after(
      { providerId: 'github', accountId: 'owner-sub-1', userId: 'u-1' },
      { context: { internalAdapter: { findUserById, updateUser } } },
    );
    await hooks.account.create.after(
      { providerId: 'melara', accountId: 'stranger-sub', userId: 'u-1' },
      { context: { internalAdapter: { findUserById, updateUser } } },
    );
    expect(updateUser).not.toHaveBeenCalled();
  });

  it('rejects insecure issuers, credentials in URLs, forbidden scopes, and bad redirect URIs (D1089)', () => {
    const invalidConfigs = [
      { issuer: 'http://remote.example.com', clientId: 'c1', clientSecret: 's1' },
      { issuer: 'javascript:alert(1)', clientId: 'c1', clientSecret: 's1' },
      { issuer: 'https://user:pass@id.melara.example', clientId: 'c1', clientSecret: 's1' },
      { issuer: 'https://id.melara.example?next=evil', clientId: 'c1', clientSecret: 's1' },
      { issuer: 'https://id.melara.example#frag', clientId: 'c1', clientSecret: 's1' },
      { publicUrl: 'https://app.example.com/nested', clientId: 'c1', clientSecret: 's1' },
      { redirectURI: 'http://remote.example.com/callback', clientId: 'c1', clientSecret: 's1' },
      { postLogoutRedirectURI: '/signed-out', clientId: 'c1', clientSecret: 's1' },
      { postLogoutRedirectURI: '//evil.example/out', clientId: 'c1', clientSecret: 's1' },
      {
        postLogoutRedirectURI: 'http://remote.example.com/out',
        clientId: 'c1',
        clientSecret: 's1',
      },
      { postLogoutRedirectURI: 'javascript:alert(1)', clientId: 'c1', clientSecret: 's1' },
      { scopes: ['openid', 'melara-api'], clientId: 'c1', clientSecret: 's1' },
      { scopes: ['profile'], clientId: 'c1', clientSecret: 's1' },
      { pkce: false, clientId: 'c1', clientSecret: 's1' },
      { providerId: '../bad', clientId: 'c1', clientSecret: 's1' },
    ];

    for (const bad of invalidConfigs) {
      expect(() => createMelaraBetterAuthProvider(bad)).toThrow(MelaraAuthConfigError);
    }

    const withLogoutRedirect = createMelaraBetterAuthProvider({
      clientId: 'c1',
      clientSecret: 's1',
      postLogoutRedirectURI: 'https://notes.example.com/signed-out',
    });
    expect(withLogoutRedirect?.postLogoutRedirectURI).toBe('https://notes.example.com/signed-out');

    const withLocalLogoutRedirect = createMelaraBetterAuthProvider({
      clientId: 'c1',
      clientSecret: 's1',
      postLogoutRedirectURI: 'http://localhost:3000/signed-out',
    });
    expect(withLocalLogoutRedirect?.postLogoutRedirectURI).toBe('http://localhost:3000/signed-out');
  });

  it('normalizes legacy and bare callback paths cleanly without touching other Better Auth routes', async () => {
    expect(MELARA_BETTER_AUTH_CALLBACK_PATH).toBe('/api/auth/callback/melara');
    expect(buildMelaraBetterAuthCallbackPath('/custom-auth/')).toBe('/custom-auth/callback/melara');

    const nativeCallback = new Request(
      'https://app.example.com/api/auth/callback/melara?code=abc&state=xyz',
    );
    expect(normalizeMelaraBetterAuthRequest(nativeCallback)).toBe(nativeCallback);

    const otherProvider = new Request(
      'https://app.example.com/api/auth/callback/google?code=abc&state=xyz',
    );
    expect(normalizeMelaraBetterAuthRequest(otherProvider)).toBe(otherProvider);

    const bareCallback = new Request('https://app.example.com/api/auth/callback?code=c1&state=s1', {
      headers: { cookie: 'a=1' },
    });
    const rewrittenBare = normalizeMelaraBetterAuthRequest(bareCallback);
    expect(rewrittenBare).not.toBe(bareCallback);
    expect(new URL(rewrittenBare.url).pathname).toBe('/api/auth/callback/melara');
    expect(new URL(rewrittenBare.url).search).toBe('?code=c1&state=s1');
    expect(rewrittenBare.headers.get('cookie')).toBe('a=1');

    const legacyCallback = new Request(
      'https://app.example.com/api/auth/oauth2/callback/melara?code=c2&state=s2',
    );
    const seenPaths: string[] = [];
    const wrapped = createMelaraBetterAuthHandler((req) => {
      seenPaths.push(new URL(req.url).pathname + new URL(req.url).search);
      return new Response('ok');
    });
    await wrapped(legacyCallback);
    expect(seenPaths).toEqual(['/api/auth/callback/melara?code=c2&state=s2']);

    const deleteBare = new Request('https://app.example.com/api/auth/callback', {
      method: 'DELETE',
    });
    expect(normalizeMelaraBetterAuthRequest(deleteBare)).toBe(deleteBare);
  });
});
