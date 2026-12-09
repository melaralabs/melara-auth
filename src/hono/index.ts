import { createMelaraAuthHandler, createMelaraAuthSharedState } from '../handler';
import { errorMessage, type MelaraAuthErrorKey } from '../locales';
import type { MelaraAuthOptions, MelaraSessionData, MelaraUser, MelaraUserRole } from '../types';

export interface MelaraHonoVariables {
  melaraUser: MelaraUser;
  melaraSession: MelaraSessionData;
  user: MelaraUser;
}

export interface MelaraHonoEnv {
  Bindings: Record<string, unknown>;
  Variables: MelaraHonoVariables;
}

export interface MelaraHonoRequestContext {
  readonly req: { readonly raw: Request };
  readonly env?: unknown;
}

export interface MelaraHonoContext extends MelaraHonoRequestContext {
  get(key: 'melaraSession'): MelaraSessionData | undefined;
  set(key: 'melaraSession', value: MelaraSessionData): void;
  set(key: 'melaraUser', value: MelaraUser): void;
  set(key: 'user', value: MelaraUser): void;
}

export type MelaraHonoAuthMiddleware = <C extends MelaraHonoRequestContext>(
  c: C,
  next: () => Promise<void>,
) => Promise<Response | undefined>;

export type MelaraHonoGuardMiddleware = <C extends MelaraHonoContext>(
  c: C,
  next: () => Promise<void>,
) => Promise<Response | undefined>;

export type MelaraHonoOptions =
  | MelaraAuthOptions
  | ((env: Readonly<Record<string, unknown>>) => MelaraAuthOptions);

function resolveHonoEnv(c: MelaraHonoRequestContext): Readonly<Record<string, unknown>> {
  const raw = c.env;
  if (raw && typeof raw === 'object') {
    return raw as Readonly<Record<string, unknown>>;
  }
  return {};
}

function jsonGuardError(error: string, message: string, status: 401 | 403): Response {
  return new Response(JSON.stringify({ error, message }), {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-type': 'application/json; charset=utf-8',
    },
  });
}

function createHandlerResolver(options?: MelaraHonoOptions) {
  const sharedState = createMelaraAuthSharedState();
  const staticHandler =
    typeof options === 'function' ? null : createMelaraAuthHandler(options, sharedState);

  return (c: MelaraHonoRequestContext) => {
    const env = resolveHonoEnv(c);
    if (staticHandler) {
      return {
        handler: staticHandler,
        env,
        errorLabels: options && typeof options !== 'function' ? options.labels?.errors : undefined,
      };
    }
    const resolvedOptions = (
      options as (e: Readonly<Record<string, unknown>>) => MelaraAuthOptions
    )(env);
    return {
      handler: createMelaraAuthHandler(resolvedOptions, sharedState),
      env,
      errorLabels: resolvedOptions.labels?.errors,
    };
  };
}

async function authenticateHonoRequest(
  c: MelaraHonoContext,
  resolve: ReturnType<typeof createHandlerResolver>,
): Promise<
  | {
      readonly session: MelaraSessionData;
      readonly errorLabels: Partial<Record<MelaraAuthErrorKey, string>> | undefined;
    }
  | { readonly response: Response }
> {
  const { handler, env, errorLabels } = resolve(c);
  const existing = c.get('melaraSession');
  const session = existing ?? (await handler.readSession(c.req.raw, env));
  if (!session) {
    return {
      response: jsonGuardError('unauthorized', errorMessage('unauthorized', errorLabels), 401),
    };
  }
  if (session.user.role === 'blocked') {
    return {
      response: jsonGuardError('forbidden', errorMessage('forbidden', errorLabels), 403),
    };
  }
  return { session, errorLabels };
}

function setHonoSessionVariables(c: MelaraHonoContext, session: MelaraSessionData): void {
  c.set('melaraSession', session);
  c.set('melaraUser', session.user);
  c.set('user', session.user);
}

export function melaraAuth(options?: MelaraHonoOptions): MelaraHonoAuthMiddleware {
  const resolve = createHandlerResolver(options);
  return async (c, next) => {
    const { handler, env } = resolve(c);
    const response = await handler.handleRequest(c.req.raw, env);
    if (response) {
      return response;
    }
    await next();
    return undefined;
  };
}

export function requireUser(options?: MelaraHonoOptions): MelaraHonoGuardMiddleware {
  const resolve = createHandlerResolver(options);
  return async (c, next) => {
    const auth = await authenticateHonoRequest(c, resolve);
    if ('response' in auth) {
      return auth.response;
    }
    setHonoSessionVariables(c, auth.session);
    await next();
    return undefined;
  };
}

export function requireRole(
  roles: MelaraUserRole | readonly MelaraUserRole[],
  options?: MelaraHonoOptions,
): MelaraHonoGuardMiddleware {
  const allowedRoles = new Set(Array.isArray(roles) ? roles : [roles]);
  const resolve = createHandlerResolver(options);
  return async (c, next) => {
    const auth = await authenticateHonoRequest(c, resolve);
    if ('response' in auth) {
      return auth.response;
    }
    if (!allowedRoles.has(auth.session.user.role)) {
      return jsonGuardError('forbidden', errorMessage('forbidden', auth.errorLabels), 403);
    }
    setHonoSessionVariables(c, auth.session);
    await next();
    return undefined;
  };
}
