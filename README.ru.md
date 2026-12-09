# @melara/auth

[English](https://github.com/melaralabs/melara-auth/blob/main/README.md) | Русский

Официальная библиотека «Войти через Melara» для веб- и серверных приложений. Построена исключительно на веб-стандартах `fetch` и Web Crypto (`crypto.subtle`) без runtime-зависимостей npm, поэтому одинаково работает в Node.js 22+, Edge-рантаймах, Workers, Bun и Deno.

```bash
npm install @melara/auth
```

## Модель безопасности

- **Только идентификация:** запрашиваются только OIDC-области профиля (`openid`, `profile`, `email`) и запрещены аудитории списания баланса (`melara-api`), поэтому вход никогда не дает приложению доступ к трате кредитов пользователя Melara.
- **PKCE `S256` и привязанное к браузеру состояние:** каждый вход генерирует криптографические `code_verifier`, `state` и OIDC `nonce`, запечатанные в cookie `HttpOnly; SameSite=Lax` для защиты от login-CSRF и фиксации сессии.
- **Асимметричная проверка JWKS:** подписи `RS256` и `ES256`, а также поля `iss`, `aud`, `exp`, `iat` и `nonce` проверяются напрямую через `crypto.subtle` с поддержкой ротации ключей.
- **Stateless-сессии `AES-GCM`:** ключи шифрования выводятся через `HKDF-SHA256` из `sessionSecret` длиной от 32 символов, имя cookie привязывается как `AAD`, а `POST /logout` защищен проверкой `Origin` и double-submit CSRF.

Для HTTPS-предпросмотра во встроенном фрейме можно включить `partitionedCookies: true`, чтобы устанавливать cookie `SameSite=None; Secure; Partitioned`. Прямые вкладки и опубликованные приложения по умолчанию используют `SameSite=Lax`.

## Переменные окружения

Создайте OAuth-клиент в настройках аккаунта Melara и задайте:

- `MELARA_ISSUER` (опционально): переопределяет встроенный URL издателя Melara. Указывайте точную строку `issuer` из discovery (включая завершающий `/`, если он есть). Требуется HTTPS (кроме loopback при локальной разработке).
- `MELARA_CLIENT_ID`: идентификатор вашего OAuth-клиента.
- `MELARA_CLIENT_SECRET`: секрет OAuth-клиента (опционален только для публичных PKCE-клиентов).
- `MELARA_SESSION_SECRET`: случайный секрет длиной не менее 32 символов для шифрования cookie сессии.
- `MELARA_PUBLIC_URL` (или опция `publicUrl`): публичный адрес приложения (например, `https://app.example.com`). Задайте его, если сервер работает за прокси и видит другой адрес или HTTP.

## Быстрый старт с Hono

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

Подключаемые маршруты под `/api/auth`:

- **Способы входа** (`GET`): возвращает доступные методы входа по локальной конфигурации. Используется готовой панелью входа.
- `GET /api/auth/login`: запускает PKCE-вход и перенаправляет на Melara.
- `GET /api/auth/callback`: проверяет cookie состояния, обменивает код на токены, валидирует ID-токен и устанавливает cookie сессии.
- `GET /api/auth/session`: возвращает `{ authenticated, user, csrfToken, expiresAt }`.
- `POST /api/auth/logout`: проверяет CSRF и очищает cookie сессии.

При отмене входа callback возвращает пользователя на исходную страницу с `?melara_error=access_denied`, а при ошибке входа с `?melara_error=sign_in_failed`. Страница может показать локализованное сообщение и очистить параметр из URL.

## Next.js App Router

В `app/api/auth/[...melara]/route.ts`:

```ts
import { createMelaraNextHandlers } from '@melara/auth/next';

export const { GET, POST } = createMelaraNextHandlers({
  basePath: '/api/auth',
});
```

Чтение текущей сессии в Server Component или Route Handler без дополнительных зависимостей:

```ts
import { getMelaraServerSession } from '@melara/auth/next';

export async function loadCurrentUser(request: Request) {
  const session = await getMelaraServerSession(request);
  return session?.user ?? null;
}
```

## Компоненты React

Смонтируйте `MelaraAuthProvider` один раз и разместите меню аккаунта в интерфейсе приложения:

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

`AccountMenu` открывает доступный диалог с данными текущего аккаунта и кнопкой выхода. Передайте `onOpenAuth`, чтобы открывать собственный экран входа, и `menuItems` для добавления ссылок и действий. Чтобы отобразить форму напрямую, разместите `<AppAuthPanel />` внутри `MelaraAuthProvider`.

Панель определяет доступные способы входа через эндпоинт методов под `basePath`. Адаптеры Hono и Next.js включают «Войти через Melara». Бэкенд `add_auth` в Melara Build может также включать вход по паролю, коду на email и гостевые сессии. После успешного входа по паролю или коду контекст сессии обновляется перед вызовом `onAuthenticated(user)`. Для гостевых сессий используйте `onGuestAuthenticated(user)` и передавайте подтвержденного сервером гостя через `guestUser` после перезагрузки.

Оба компонента принимают `theme` (`light`, `dark` или `auto`), `showGuest`, `defaultMode` (`password` или `otp`), `initialProviders` (для отключения клиентского запроса при SSR), `className`, `style` и `returnTo` (путь того же origin). Чтобы показать причину недоступности входа через Melara, передайте `showMelaraUnavailable`. Любую строку из `MelaraAuthUiLabels` можно переопределить через `labels`. Для собственных интерфейсов также доступны `SignInWithMelaraButton`, `useMelaraAuth()`, `useMelaraUser()`, `useMelaraAuthStatus()` и `useMelaraAuthActions()`.

### Headless-примитивы (`@melara/auth/react/primitives`)

Для собственных дизайн-систем (включая Tailwind CSS и shadcn/ui) импортируйте нестилизованные составные примитивы `AuthPanel` и `AccountMenu` из `@melara/auth/react/primitives`. Каждый примитив выставляет семантические `data-*` атрибуты состояния (`data-status`, `data-mode`, `data-busy`, `data-invalid`, `data-open`, `data-loading`) и поддерживает `className`, `style` и prop `render` (`render={<Button />}` или `render={(props, state) => ...}`):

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

## Интеграция с Better Auth

Если приложение использует Better Auth для сессий, аккаунтов или плагинов, подключите «Войти через Melara» через плагин `genericOAuth` из `@melara/auth/better-auth`:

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

Если `MELARA_CLIENT_ID` или `MELARA_CLIENT_SECRET` не заданы, `createMelaraBetterAuthConfig()` возвращает `[]`, поэтому остальные способы входа продолжают работать без ошибок.

## Базовое API (`@melara/auth`)

Для произвольных фреймворков импортируйте базовые функции напрямую из `@melara/auth`:

- `discoverOidcConfiguration`
- `generateCodeVerifier`, `computeS256Challenge`, `buildAuthorizationUrl`, `exchangeAuthorizationCode`
- `createJwksVerifier`, `verifyIdToken`
- `sealSession`, `unsealSession`
- `createMelaraAuthHandler`

## Лицензия

Apache-2.0
