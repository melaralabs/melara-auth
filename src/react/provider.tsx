'use client';

import {
  type ButtonHTMLAttributes,
  type CSSProperties,
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { MelaraAuthConfigError } from '../errors';
import { errorMessage, type MelaraAuthUiLabels, resolveUiLabels } from '../locales';
import { buildLoginHref, normalizeBasePath } from '../paths';
import type { MelaraUser } from '../types';
import { MELARA_SCALE, type MelaraButtonVariant, type MelaraScaleTheme } from './scale';

export type { MelaraButtonVariant };
export type MelaraButtonTheme = MelaraScaleTheme;
export type MelaraAuthStatus = 'loading' | 'authenticated' | 'unauthenticated';

export interface MelaraAuthActionsValue {
  readonly labels: MelaraAuthUiLabels;
  readonly basePath: string;
  signIn(returnTo?: string): void;
  signOut(): Promise<void>;
  refresh(): Promise<void>;
}

export interface MelaraAuthStatusValue {
  readonly status: MelaraAuthStatus;
  readonly error: Error | null;
}

export interface MelaraAuthContextValue extends MelaraAuthStatusValue {
  readonly user: MelaraUser | null;
  readonly csrfToken: string | null;
  readonly labels: MelaraAuthUiLabels;
  signIn(returnTo?: string): void;
  signOut(): Promise<void>;
  refresh(): Promise<void>;
}

export interface MelaraAuthProviderProps {
  readonly children: ReactNode;
  readonly basePath?: string;
  readonly initialUser?: MelaraUser | null;
  readonly initialCsrfToken?: string | null;
  readonly labels?: Partial<MelaraAuthUiLabels>;
  readonly fetch?: typeof fetch;
  readonly navigate?: (url: string) => void;
  readonly onSignedOut?: () => void;
}

export interface SignInWithMelaraButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  readonly theme?: MelaraButtonTheme;
  readonly variant?: MelaraButtonVariant;
  readonly returnTo?: string;
  readonly loginPath?: string;
  readonly labels?: Partial<MelaraAuthUiLabels>;
  readonly loading?: boolean;
  readonly navigate?: (url: string) => void;
}

interface ProviderContext extends MelaraAuthContextValue {
  readonly basePath: string;
  readonly fetch: typeof fetch;
  readonly navigate: (url: string) => void;
}

export const MelaraAuthContext = createContext<ProviderContext | null>(null);
const MelaraAuthUserContext = createContext<MelaraUser | null | undefined>(undefined);
const MelaraAuthStatusContext = createContext<MelaraAuthStatusValue | null>(null);
const MelaraAuthActionsContext = createContext<MelaraAuthActionsValue | null>(null);

export interface AppAuthUser {
  readonly id: string;
  readonly sub: string | null;
  readonly email: string | null;
  readonly displayName: string;
  readonly avatarUrl: string | null;
  readonly authProvider: 'melara' | 'email' | 'password' | 'guest';
  readonly role: 'admin' | 'member' | 'blocked';
  readonly createdAt: number;
  readonly lastSeenAt: number;
}

function asSessionUser(user: AppAuthUser | MelaraUser, emailVerified: boolean): MelaraUser {
  if (!('displayName' in user)) {
    return user;
  }
  return {
    id: user.id,
    sub: user.sub ?? user.id,
    email: user.email,
    emailVerified,
    name: user.displayName,
    picture: user.avatarUrl,
    role: user.role,
  };
}

function defaultNavigate(url: string): void {
  if (typeof window !== 'undefined' && window.location) {
    window.location.assign(url);
  }
}

export function MelaraAuthProvider(props: MelaraAuthProviderProps): ReactNode {
  const basePath = normalizeBasePath(props.basePath);
  const hasInitialUser = props.initialUser !== undefined;
  const initialUserId = props.initialUser?.id ?? null;
  const hasInitialCsrf = Boolean(props.initialCsrfToken);
  const [user, setUser] = useState<MelaraUser | null>(props.initialUser ?? null);
  const [csrfToken, setCsrfToken] = useState<string | null>(props.initialCsrfToken ?? null);
  const [status, setStatus] = useState<MelaraAuthStatus>(
    hasInitialUser ? (props.initialUser ? 'authenticated' : 'unauthenticated') : 'loading',
  );
  const [error, setError] = useState<Error | null>(null);

  const labels = useMemo(() => resolveUiLabels(props.labels), [props.labels]);
  const fetchImpl = props.fetch ?? globalThis.fetch;
  const navigateImpl = props.navigate ?? defaultNavigate;

  const mountedRef = useRef(true);
  const refreshSeqRef = useRef(0);
  const refreshAbortRef = useRef<AbortController | null>(null);
  const csrfTokenRef = useRef<string | null>(csrfToken);
  csrfTokenRef.current = csrfToken;
  const onSignedOutRef = useRef(props.onSignedOut);
  onSignedOutRef.current = props.onSignedOut;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      refreshAbortRef.current?.abort();
      refreshAbortRef.current = null;
    };
  }, []);

  const refresh = useCallback(async () => {
    refreshAbortRef.current?.abort();
    const controller = new AbortController();
    refreshAbortRef.current = controller;
    const seq = ++refreshSeqRef.current;

    try {
      const response = await fetchImpl(`${basePath}/session`, {
        method: 'GET',
        credentials: 'same-origin',
        headers: { accept: 'application/json' },
        signal: controller.signal,
      });
      if (!mountedRef.current || seq !== refreshSeqRef.current) {
        return;
      }
      if (!response.ok) {
        if (response.status === 401 || response.status === 403) {
          setUser(null);
          setCsrfToken(null);
          setStatus('unauthenticated');
          setError(null);
          return;
        }
        setError(new Error(errorMessage('invalidSession')));
        setStatus((prev) => (prev === 'loading' ? 'unauthenticated' : prev));
        return;
      }
      const data = (await response.json()) as {
        authenticated?: boolean;
        user?: AppAuthUser | MelaraUser | null;
        emailVerified?: boolean;
        csrfToken?: string | null;
      };
      if (!mountedRef.current || seq !== refreshSeqRef.current) {
        return;
      }
      if (data.authenticated && data.user) {
        setUser(asSessionUser(data.user, data.emailVerified === true));
        setCsrfToken(data.csrfToken ?? null);
        setStatus('authenticated');
      } else {
        setUser(null);
        setCsrfToken(null);
        setStatus('unauthenticated');
      }
      setError(null);
    } catch (err) {
      if (controller.signal.aborted || !mountedRef.current || seq !== refreshSeqRef.current) {
        return;
      }
      setError(err instanceof Error ? err : new Error(String(err)));
      setStatus((prev) => (prev === 'loading' ? 'unauthenticated' : prev));
    }
  }, [basePath, fetchImpl]);

  useEffect(() => {
    if (!hasInitialUser || (initialUserId !== null && !hasInitialCsrf)) {
      void refresh();
    }
  }, [hasInitialUser, initialUserId, hasInitialCsrf, refresh]);

  const signIn = useCallback(
    (returnTo?: string) => {
      navigateImpl(
        buildLoginHref(
          `${basePath}/login`,
          returnTo,
          typeof window === 'undefined' ? undefined : window.location,
        ),
      );
    },
    [basePath, navigateImpl],
  );

  const signOut = useCallback(async () => {
    const headers: Record<string, string> = { accept: 'application/json' };
    if (csrfTokenRef.current) {
      headers['x-melara-csrf'] = csrfTokenRef.current;
    }
    const response = await fetchImpl(`${basePath}/logout`, {
      method: 'POST',
      credentials: 'same-origin',
      headers,
    });
    if (!response.ok && response.status !== 401) {
      throw new Error(errorMessage('signOutFailed'));
    }
    if (mountedRef.current) {
      setUser(null);
      setCsrfToken(null);
      setStatus('unauthenticated');
      setError(null);
    }
    onSignedOutRef.current?.();
  }, [basePath, fetchImpl]);

  const statusValue = useMemo<MelaraAuthStatusValue>(() => ({ status, error }), [status, error]);

  const actionsValue = useMemo<MelaraAuthActionsValue>(
    () => ({
      labels,
      basePath,
      signIn,
      signOut,
      refresh,
    }),
    [basePath, labels, refresh, signIn, signOut],
  );

  const contextValue = useMemo<ProviderContext>(
    () => ({
      user,
      status,
      csrfToken,
      error,
      labels,
      basePath,
      fetch: fetchImpl,
      navigate: navigateImpl,
      signIn,
      signOut,
      refresh,
    }),
    [
      basePath,
      csrfToken,
      error,
      fetchImpl,
      labels,
      navigateImpl,
      refresh,
      signIn,
      signOut,
      status,
      user,
    ],
  );

  return (
    <MelaraAuthContext.Provider value={contextValue}>
      <MelaraAuthActionsContext.Provider value={actionsValue}>
        <MelaraAuthStatusContext.Provider value={statusValue}>
          <MelaraAuthUserContext.Provider value={user}>
            {props.children}
          </MelaraAuthUserContext.Provider>
        </MelaraAuthStatusContext.Provider>
      </MelaraAuthActionsContext.Provider>
    </MelaraAuthContext.Provider>
  );
}

export function useMelaraAuth(): MelaraAuthContextValue {
  const ctx = useContext(MelaraAuthContext);
  if (!ctx) {
    throw new MelaraAuthConfigError('missing_auth_context', errorMessage('missingAuthContext'));
  }
  return ctx;
}

export function useMelaraUser(): MelaraUser | null {
  const user = useContext(MelaraAuthUserContext);
  if (user === undefined) {
    throw new MelaraAuthConfigError('missing_auth_context', errorMessage('missingAuthContext'));
  }
  return user;
}

export function useMelaraAuthStatus(): MelaraAuthStatusValue {
  const status = useContext(MelaraAuthStatusContext);
  if (!status) {
    throw new MelaraAuthConfigError('missing_auth_context', errorMessage('missingAuthContext'));
  }
  return status;
}

export function useMelaraAuthActions(): MelaraAuthActionsValue {
  const actions = useContext(MelaraAuthActionsContext);
  if (!actions) {
    throw new MelaraAuthConfigError('missing_auth_context', errorMessage('missingAuthContext'));
  }
  return actions;
}

function MelaraMonochromeMark(props: {
  readonly tileColor: string;
  readonly glyphColor: string;
}): ReactNode {
  const box = MELARA_SCALE.size.markBox;
  return (
    <svg
      width={box}
      height={box}
      viewBox='0 0 24 24'
      fill='none'
      aria-hidden='true'
      focusable='false'
      style={{ flexShrink: 0, display: 'block' }}
    >
      <rect
        x='1'
        y='1'
        width='22'
        height='22'
        rx={MELARA_SCALE.size.markTileRadius}
        fill={props.tileColor}
      />
      <path
        d='M6.25 16.75V9.1h2.15v1.18c.54-.84 1.38-1.36 2.48-1.36 1.12 0 1.95.48 2.38 1.4.62-.9 1.52-1.4 2.66-1.4 1.82 0 2.98 1.16 2.98 3.12v4.71h-2.25v-4.32c0-1.08-.52-1.68-1.44-1.68-.94 0-1.56.66-1.56 1.76v4.24h-2.22v-4.32c0-1.08-.52-1.68-1.44-1.68-.94 0-1.56.66-1.56 1.76v4.24H6.25Z'
        fill={props.glyphColor}
      />
    </svg>
  );
}

export function SignInWithMelaraButton(props: SignInWithMelaraButtonProps): ReactNode {
  const {
    theme = 'auto',
    variant = 'default',
    returnTo,
    loginPath,
    labels: propLabels,
    loading = false,
    navigate,
    onClick,
    disabled,
    style,
    type = 'button',
    children,
    ...restButtonProps
  } = props;

  const ctx = useContext(MelaraAuthContext);
  const mergedLabels = useMemo(
    () =>
      resolveUiLabels({
        ...(ctx ? ctx.labels : undefined),
        ...propLabels,
      }),
    [ctx, propLabels],
  );

  const isIcon = variant === 'icon';
  const tokens =
    variant === 'brand-light'
      ? MELARA_SCALE.themes.light
      : variant === 'brand-dark'
        ? MELARA_SCALE.themes.dark
        : MELARA_SCALE.themes[theme];
  const isBrandedFill =
    variant === 'branded' || variant === 'brand-light' || variant === 'brand-dark';
  const backgroundColor =
    variant === 'minimal'
      ? MELARA_SCALE.surface.transparent
      : isBrandedFill
        ? tokens.markTile
        : tokens.surface;
  const color = isBrandedFill ? tokens.markGlyph : tokens.ink;
  const border =
    variant === 'minimal' || isBrandedFill
      ? `${MELARA_SCALE.stroke.none} solid ${MELARA_SCALE.surface.transparent}`
      : `${MELARA_SCALE.stroke.hairline} solid ${tokens.border}`;
  const markTileColor = isBrandedFill ? tokens.markGlyph : tokens.markTile;
  const markGlyphColor = isBrandedFill ? tokens.markTile : tokens.markGlyph;
  const isDisabled = Boolean(disabled || loading);

  const buttonStyle: CSSProperties = {
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: MELARA_SCALE.space.xs,
    minHeight: MELARA_SCALE.size.controlHeight,
    ...(isIcon ? { width: MELARA_SCALE.size.controlHeight } : undefined),
    paddingInline: isIcon ? MELARA_SCALE.stroke.none : MELARA_SCALE.space.md,
    paddingBlock: MELARA_SCALE.space.xs,
    borderRadius: MELARA_SCALE.radius.control,
    border,
    backgroundColor,
    color,
    colorScheme: tokens.colorScheme,
    fontFamily: MELARA_SCALE.typography.family,
    fontSize: MELARA_SCALE.typography.bodySize,
    fontWeight: MELARA_SCALE.typography.weightMedium,
    lineHeight: MELARA_SCALE.typography.lineHeight,
    cursor: isDisabled ? 'not-allowed' : 'pointer',
    opacity: isDisabled ? MELARA_SCALE.opacity.disabled : MELARA_SCALE.opacity.interactive,
    transition: `opacity ${MELARA_SCALE.motion.fast}`,
    ...style,
  };

  return (
    <button
      {...restButtonProps}
      type={type}
      disabled={isDisabled}
      aria-label={
        restButtonProps['aria-label'] ??
        (isIcon
          ? loading
            ? mergedLabels.signingInButton
            : mergedLabels.signInButton
          : undefined)
      }
      aria-busy={loading ? true : undefined}
      data-melara-theme={
        variant === 'brand-light'
          ? 'light'
          : variant === 'brand-dark'
            ? 'dark'
            : theme
      }
      data-melara-variant={variant}
      data-loading={loading ? '' : undefined}
      style={buttonStyle}
      onClick={(event) => {
        onClick?.(event);
        if (event.defaultPrevented || isDisabled) {
          return;
        }
        if (loginPath || navigate || !ctx) {
          const nav = navigate ?? ctx?.navigate ?? defaultNavigate;
          nav(
            buildLoginHref(
              loginPath ?? `${ctx?.basePath ?? '/api/auth'}/login`,
              returnTo,
              typeof window === 'undefined' ? undefined : window.location,
            ),
          );
          return;
        }
        ctx.signIn(returnTo);
      }}
    >
      {children ??
        (isIcon ? (
          <MelaraMonochromeMark tileColor={markTileColor} glyphColor={markGlyphColor} />
        ) : (
          <>
            <MelaraMonochromeMark tileColor={markTileColor} glyphColor={markGlyphColor} />
            <span>{loading ? mergedLabels.signingInButton : mergedLabels.signInButton}</span>
          </>
        ))}
    </button>
  );
}
