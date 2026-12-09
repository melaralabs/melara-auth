# @melara/auth

English | [Русский](https://github.com/melaralabs/melara-auth/blob/main/README.ru.md)

Official Sign in with Melara library for web and server applications. Built purely on Web-Standard `fetch` and Web Crypto (`crypto.subtle`) with zero runtime npm dependencies, so it runs identically in Node.js 22+, Edge runtimes, Workers, Bun, and Deno.

```bash
npm install @melara/auth
```

## Security model

- **Identity only**: Requests OpenID Connect identity scopes (`openid`, `profile`, `email`) and forbids API credit audiences (`melara-api`), so signing in never grants access to spend a visitor's Melara credits.
- **PKCE `S256` and browser-bound state**: Every login flow generates a cryptographic `code_verifier`, `state`, and OIDC `nonce` sealed inside an `HttpOnly; SameSite=Lax` cookie to prevent login CSRF and session fixation.
- **Asymmetric JWKS verification**: Verifies `RS256` and `ES256` signatures, `iss`, `aud`, `exp`, `iat`, and `nonce` directly with `crypto.subtle`, with key-rotation refresh protection.
- **Stateless `AES-GCM` sessions**: Derives encryption keys with `HKDF-SHA256` from a `>= 32` character `sessionSecret` and binds the cookie name as Additional Authenticated Data (`AAD`), with `Origin` and double-submit CSRF verification on `POST /logout`.

An HTTPS cross-site draft preview can enable `partitionedCookies: true` to set
`SameSite=None; Secure; Partitioned` cookies in an embedded frame. Direct tabs
and published apps use `SameSite=Lax` by default.

## Environment variables

Create an OAuth client in your Melara Account Settings and configure:

- `MELARA_ISSUER` (optional): overrides the built-in Melara issuer URL. Use the exact issuer string from discovery, including a trailing slash when present. HTTPS is required except on loopback during local development.
- `MELARA_CLIENT_ID`: Your OAuth client ID.
- `MELARA_CLIENT_SECRET`: Your OAuth client secret (optional only for public PKCE clients).
- `MELARA_SESSION_SECRET`: Random secret of at least 32 characters used to seal session cookies.
- `MELARA_PUBLIC_URL` (or the `publicUrl` option): the address visitors use, such as `https://app.example.com`. Set it when your server sits behind a proxy and sees a different address or plain HTTP.

## Hono quick start

```ts
import { Hono } from 'hono';
import { melaraAuth, requireRole, requireUser, type MelaraHonoEnv } from '@melara/auth/hono';

const app = new Hono<MelaraHonoEnv>();

app.use(
  '/api/auth/*',
  melaraAuth({
    adminEmails: ['admin@example.com'],
  }),
);

app.get('/api/me', requireUser(), (c) => {
  return c.json({ user: c.get('melaraUser') });
});

app.get('/api/admin/audit', requireRole(['admin']), (c) => {
  return c.json({ ok: true, actor: c.get('melaraUser').sub });
});
```

Mounted routes under `/api/auth`:

- **Sign-in methods** (`GET`): Lists the methods enabled by local configuration. The drop-in panel uses this endpoint.
- `GET /api/auth/login`: Starts PKCE sign-in and redirects to Melara.
- `GET /api/auth/callback`: Validates state cookie, exchanges code, verifies ID token, and sets the session cookie.
- `GET /api/auth/session`: Returns `{ authenticated, user, csrfToken, expiresAt }`.
- `POST /api/auth/logout`: Verifies CSRF and clears the session cookie.

The callback returns the visitor to the starting page with
`?melara_error=access_denied` after cancellation or
`?melara_error=sign_in_failed` when sign-in fails. The host page reads those
two values, shows a localized message, and removes the parameter once handled.

## Next.js App Router

In `app/api/auth/[...melara]/route.ts`:

```ts
import { createMelaraNextHandlers } from '@melara/auth/next';

export const { GET, POST } = createMelaraNextHandlers({
  basePath: '/api/auth',
});
```

Read the signed-in user in a Server Component or Route Handler without extra runtime dependencies:

```ts
import { getMelaraServerSession } from '@melara/auth/next';

export async function loadCurrentUser(request: Request) {
  const session = await getMelaraServerSession(request);
  return session?.user ?? null;
}
```

## React components

Mount `MelaraAuthProvider` once and place the account trigger in the app shell:

```tsx
import { AccountMenu, MelaraAuthProvider } from '@melara/auth/react';

export function App() {
  return (
    <MelaraAuthProvider basePath='/api/auth'>
      <AccountMenu theme='auto' />
    </MelaraAuthProvider>
  );
}
```

`AccountMenu` opens an accessible dialog and shows the signed-in account with a
sign-out action. Pass `onOpenAuth` to open your own sign-in surface and
`menuItems` to add links or actions. To render a form directly, place
`<AppAuthPanel />` inside `MelaraAuthProvider`.

The panel discovers available methods from the auth methods endpoint under
`basePath`. The Hono and Next.js adapters enable Sign in with Melara. Build's
`add_auth` backend can also enable password, email code and guest sessions.
Password and code success refresh the auth context before `onAuthenticated(user)`.
Set the app's auth path on `MelaraAuthProvider`. An `AppAuthPanel` rendered
on its own can set its own `basePath`.
Use `onGuestAuthenticated(user)` and pass a server-verified guest as
`guestUser` when restoring a guest after reload.

Both components accept `theme` (`light`, `dark` or `auto`), `showGuest`,
`defaultMode` (`password` or `otp`), `initialProviders` (to skip client-side
discovery on SSR), `className`, `style`, and `returnTo` (a same-origin path for
Melara sign-in). To show why Sign in with Melara is unavailable, pass
`showMelaraUnavailable`. Override any key in `MelaraAuthUiLabels` through
`labels` on `MelaraAuthProvider` or the component. `SignInWithMelaraButton`
(with optional custom `children`), `useMelaraAuth()`, `useMelaraUser()`,
`useMelaraAuthStatus()`, and `useMelaraAuthActions()` remain available for
custom interfaces.

### Headless primitives (`@melara/auth/react/primitives`)

For custom design systems (including Tailwind CSS and shadcn/ui), import the
unstyled composable primitives `AuthPanel` and `AccountMenu` from
`@melara/auth/react/primitives`. Every primitive emits semantic `data-*` state
attributes (`data-status`, `data-mode`, `data-busy`, `data-invalid`,
`data-open`, `data-loading`) and accepts `className`, `style`, and Base UI-style
`render` props (`render={<Button />}` or `render={(props, state) => ...}`):

```tsx
import { AuthPanel } from '@melara/auth/react/primitives';

export function CustomSignIn() {
  return (
    <AuthPanel.Root
      className='grid gap-3'
      initialProviders={{ melara: true, emailOtp: true, password: true, guest: false }}
    >
      <AuthPanel.MelaraButton className='btn-primary' />
      <AuthPanel.MethodSwitch />
      <AuthPanel.Form className='grid gap-2'>
        <AuthPanel.EmailInput className='input' />
        <AuthPanel.PasswordInput className='input' />
        <AuthPanel.Submit className='btn' />
      </AuthPanel.Form>
      <AuthPanel.Error className='text-destructive' />
    </AuthPanel.Root>
  );
}
```

## Better Auth integration

When an application uses Better Auth for sessions, accounts, or plugins, add Sign in with Melara through the `genericOAuth` plugin using `@melara/auth/better-auth`:

```ts
import { betterAuth } from 'better-auth';
import { genericOAuth } from 'better-auth/plugins/generic-oauth';
import {
  createMelaraBetterAuthConfig,
  createMelaraBetterAuthHandler,
  createMelaraBetterAuthPlugin,
} from '@melara/auth/better-auth';

export const auth = betterAuth({
  plugins: [
    createMelaraBetterAuthPlugin(),
    genericOAuth({
      config: createMelaraBetterAuthConfig(),
    }),
  ],
});

export const handleAuthRequest = createMelaraBetterAuthHandler((req) => auth.handler(req));
```

If `MELARA_CLIENT_ID` or `MELARA_CLIENT_SECRET` is unset, `createMelaraBetterAuthConfig()` returns `[]` so email/password and other configured sign-in methods keep booting cleanly.

## Core API (`@melara/auth`)

For custom frameworks, import the building blocks directly from `@melara/auth`:

- `discoverOidcConfiguration`
- `generateCodeVerifier`, `computeS256Challenge`, `buildAuthorizationUrl`, `exchangeAuthorizationCode`
- `createJwksVerifier`, `verifyIdToken`
- `sealSession`, `unsealSession`
- `createMelaraAuthHandler`

## License

Apache-2.0
