import { createMelaraAuthHandler, readSessionFromLookup } from '../handler';
import { normalizeBasePath } from '../paths';
import type { MelaraAuthOptions, MelaraSessionData } from '../types';

export interface CookieStoreReader {
  get(name: string): { readonly value: string } | undefined;
}

export interface MelaraNextHandlers {
  GET(request: Request): Promise<Response>;
  POST(request: Request): Promise<Response>;
  handlers: {
    login(request: Request): Promise<Response>;
    callback(request: Request): Promise<Response>;
    logout(request: Request): Promise<Response>;
    session(request: Request): Promise<Response>;
    providers(request: Request): Promise<Response>;
  };
}

function rewriteRoutePath(request: Request, targetPath: string): Request {
  const url = new URL(request.url);
  if (url.pathname === targetPath) {
    return request;
  }
  url.pathname = targetPath;
  if (request.method !== 'GET' && request.method !== 'HEAD' && request.body !== null) {
    const init: RequestInit & { duplex: 'half' } = {
      method: request.method,
      headers: request.headers,
      body: request.body,
      signal: request.signal,
      duplex: 'half',
    };
    return new Request(url.toString(), init);
  }
  return new Request(url.toString(), request);
}

export function createMelaraNextHandlers(options?: MelaraAuthOptions): MelaraNextHandlers {
  const handler = createMelaraAuthHandler(options);
  const basePath = normalizeBasePath(options?.basePath);

  const dispatch = async (request: Request): Promise<Response> => {
    const response = await handler.handleRequest(request);
    if (response) {
      return response;
    }
    return new Response(JSON.stringify({ error: 'not_found' }), {
      status: 404,
      headers: {
        'cache-control': 'no-store',
        'content-type': 'application/json; charset=utf-8',
      },
    });
  };

  return {
    GET: dispatch,
    POST: dispatch,
    handlers: {
      login: (request) => dispatch(rewriteRoutePath(request, `${basePath}/login`)),
      callback: (request) => dispatch(rewriteRoutePath(request, `${basePath}/callback`)),
      logout: (request) => dispatch(rewriteRoutePath(request, `${basePath}/logout`)),
      session: (request) => dispatch(rewriteRoutePath(request, `${basePath}/session`)),
      providers: (request) => dispatch(rewriteRoutePath(request, `${basePath}/providers`)),
    },
  };
}

export async function getMelaraServerSession(
  requestOrCookies: Request | Headers | CookieStoreReader | string,
  options?: MelaraAuthOptions,
): Promise<MelaraSessionData | null> {
  if (
    requestOrCookies instanceof Request ||
    requestOrCookies instanceof Headers ||
    typeof requestOrCookies === 'string'
  ) {
    const handler = createMelaraAuthHandler(options);
    return handler.readSession(requestOrCookies);
  }
  return readSessionFromLookup((name) => requestOrCookies.get(name)?.value, undefined, options);
}
