'use client';

import {
  type ButtonHTMLAttributes,
  createContext,
  type DialogHTMLAttributes,
  type FieldsetHTMLAttributes,
  type FormEvent,
  type FormHTMLAttributes,
  type HTMLAttributes,
  type InputHTMLAttributes,
  type KeyboardEvent,
  type ReactEventHandler,
  type ReactNode,
  type Ref,
  type RefObject,
  type SyntheticEvent,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';
import { MelaraAuthConfigError } from '../errors';
import {
  isAuthDisplayName,
  isAuthPassword,
  normalizeAuthCode,
  normalizeAuthEmail,
  normalizeExistingAuthEmail,
} from '../input';
import { errorMessage, type MelaraAuthUiLabels, resolveUiLabels } from '../locales';
import { buildLoginHref, normalizeBasePath } from '../paths';
import type { MelaraUser } from '../types';
import {
  type AppAuthUser,
  MelaraAuthContext,
  MelaraAuthProvider,
  type MelaraAuthProviderProps,
  useMelaraAuth,
  useMelaraAuthActions,
  useMelaraAuthStatus,
  useMelaraUser,
} from './provider';
import { composeRefs, type RenderProp, renderElement } from './render';

export type { AppAuthUser, MelaraAuthProviderProps, RenderProp };
export {
  MelaraAuthProvider,
  useMelaraAuth,
  useMelaraAuthActions,
  useMelaraAuthStatus,
  useMelaraUser,
};

export type AppAuthMode = 'password' | 'otp';

export interface AuthProviders {
  readonly melara: boolean;
  readonly emailOtp: boolean;
  readonly password?: boolean;
  readonly guest: boolean;
}

export type AuthPanelStatus = 'loading' | 'ready' | 'error';
export type AuthFieldName = 'email' | 'password' | 'displayName' | 'code';

export interface AuthPanelState {
  readonly status: AuthPanelStatus;
  readonly mode: AppAuthMode;
  readonly registering: boolean;
  readonly codeEmail: string | null;
  readonly busy: boolean;
  readonly errorKey: keyof MelaraAuthUiLabels | null;
  readonly invalidField: AuthFieldName | null;
  readonly providers: AuthProviders | null;
  readonly formEnabled: boolean;
  readonly guestEnabled: boolean;
  readonly hasMethods: boolean;
}

export interface AuthPanelContextValue extends AuthPanelState {
  readonly id: string;
  readonly errorId: string;
  readonly basePath: string;
  readonly returnTo?: string;
  readonly labels: MelaraAuthUiLabels;
  readonly showMelaraUnavailable: boolean;
  readonly email: string;
  readonly setEmail: (value: string) => void;
  readonly setPreferredMode: (mode: AppAuthMode) => void;
  readonly setRegistering: (value: boolean) => void;
  readonly setCodeEmail: (value: string | null) => void;
  readonly clearError: () => void;
  readonly retryDiscovery: () => void;
  readonly triggerMelaraSignIn: () => void;
  readonly submitGuest: () => Promise<void>;
  readonly handleFormSubmit: (event: FormEvent<HTMLFormElement>) => void;
  readonly emailInputRef: RefObject<HTMLInputElement | null>;
  readonly passwordInputRef: RefObject<HTMLInputElement | null>;
  readonly displayNameInputRef: RefObject<HTMLInputElement | null>;
  readonly codeInputRef: RefObject<HTMLInputElement | null>;
}

const AuthPanelContext = createContext<AuthPanelContextValue | null>(null);

export function useAuthPanel(): AuthPanelContextValue {
  const ctx = useContext(AuthPanelContext);
  if (!ctx) {
    throw new MelaraAuthConfigError('missing_auth_context', errorMessage('missingAuthContext'));
  }
  return ctx;
}

const ERROR_LABEL_MAP: ReadonlyMap<string, keyof MelaraAuthUiLabels> = new Map([
  ['invalid_email', 'invalidEmail'],
  ['invalid_password', 'invalidPassword'],
  ['invalid_display_name', 'invalidDisplayName'],
  ['invalid_credentials', 'invalidCredentials'],
  ['email_in_use', 'emailInUse'],
  ['account_blocked', 'accountBlocked'],
  ['code_request_limited', 'codeLimited'],
  ['too_many_attempts', 'tooManyAttempts'],
  ['invalid_or_expired_code', 'invalidOrExpiredCode'],
]);

function invalidFieldForError(key: keyof MelaraAuthUiLabels | null): AuthFieldName | null {
  switch (key) {
    case 'invalidEmail':
    case 'emailInUse':
      return 'email';
    case 'invalidPassword':
    case 'invalidCredentials':
      return 'password';
    case 'invalidDisplayName':
      return 'displayName';
    case 'invalidCode':
    case 'invalidOrExpiredCode':
      return 'code';
    default:
      return null;
  }
}

export interface AuthPanelRootProps extends Omit<HTMLAttributes<HTMLElement>, 'children'> {
  readonly basePath?: string;
  readonly returnTo?: string;
  readonly labels?: Partial<MelaraAuthUiLabels>;
  readonly onAuthenticated?: (user: AppAuthUser) => void;
  readonly onGuestAuthenticated?: (user: AppAuthUser) => void;
  readonly showGuest?: boolean;
  readonly showMelaraUnavailable?: boolean;
  readonly defaultMode?: AppAuthMode;
  readonly initialProviders?: AuthProviders;
  readonly render?: RenderProp<
    HTMLAttributes<HTMLElement> & Record<string, unknown>,
    AuthPanelState
  >;
  readonly children?: ReactNode;
}

function defaultNavigate(url: string): void {
  if (typeof window !== 'undefined' && window.location) {
    window.location.assign(url);
  }
}

export function AuthPanelRoot({
  basePath: pathOverride,
  returnTo,
  labels: overrides,
  onAuthenticated,
  onGuestAuthenticated,
  showGuest = true,
  showMelaraUnavailable = false,
  defaultMode = 'password',
  initialProviders,
  render,
  children,
  ...restProps
}: AuthPanelRootProps): ReactNode {
  const auth = useContext(MelaraAuthContext);
  const labels = useMemo(
    () => resolveUiLabels({ ...auth?.labels, ...overrides }),
    [auth?.labels, overrides],
  );
  const basePath = auth?.basePath ?? normalizeBasePath(pathOverride);
  const fetchImpl = auth?.fetch ?? globalThis.fetch;
  const id = useId();
  const errorId = `${id}-error`;

  const [attempt, setAttempt] = useState(0);
  const [discovery, setDiscovery] = useState<AuthProviders | 'failed' | null>(
    initialProviders ?? null,
  );
  const [preferredMode, setPreferredModeState] = useState<AppAuthMode>(defaultMode);
  const [registering, setRegisteringState] = useState(false);
  const [codeEmail, setCodeEmailState] = useState<string | null>(null);
  const [email, setEmailState] = useState('');
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState<keyof MelaraAuthUiLabels | null>(null);

  const mountedRef = useRef(true);
  const submitAbortRef = useRef<AbortController | null>(null);
  const emailInputRef = useRef<HTMLInputElement | null>(null);
  const passwordInputRef = useRef<HTMLInputElement | null>(null);
  const displayNameInputRef = useRef<HTMLInputElement | null>(null);
  const codeInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      submitAbortRef.current?.abort();
      submitAbortRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (initialProviders && attempt === 0) {
      setDiscovery(initialProviders);
      return undefined;
    }
    const controller = new AbortController();
    setDiscovery(null);
    void (async () => {
      try {
        const response = await fetchImpl(`${basePath}/providers`, {
          credentials: 'same-origin',
          headers: { accept: 'application/json' },
          signal: controller.signal,
        });
        if (!response.ok) {
          throw new Error();
        }
        const providers = (await response.json()) as AuthProviders | null;
        if (
          !providers ||
          typeof providers.melara !== 'boolean' ||
          typeof providers.emailOtp !== 'boolean' ||
          typeof providers.guest !== 'boolean' ||
          (providers.password !== undefined && typeof providers.password !== 'boolean')
        ) {
          throw new Error();
        }
        if (!controller.signal.aborted && mountedRef.current) {
          setDiscovery(providers);
        }
      } catch {
        if (!controller.signal.aborted && mountedRef.current) {
          setDiscovery('failed');
        }
      }
    })();
    return () => controller.abort();
  }, [attempt, basePath, fetchImpl, initialProviders]);

  const focusField = useCallback((field: AuthFieldName | null) => {
    const map: Record<AuthFieldName, RefObject<HTMLInputElement | null>> = {
      email: emailInputRef,
      password: passwordInputRef,
      displayName: displayNameInputRef,
      code: codeInputRef,
    };
    if (field) {
      map[field].current?.focus();
    }
  }, []);

  const reportError = useCallback(
    (key: keyof MelaraAuthUiLabels) => {
      setErrorKey(key);
      focusField(invalidFieldForError(key));
    },
    [focusField],
  );

  const submit = useCallback(
    async (path: string, body: object, requestedCodeFor?: string) => {
      submitAbortRef.current?.abort();
      const controller = new AbortController();
      submitAbortRef.current = controller;

      setErrorKey(null);
      setBusy(true);
      try {
        const response = await fetchImpl(`${basePath}/${path}`, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { accept: 'application/json', 'content-type': 'application/json' },
          body: JSON.stringify(body),
          signal: controller.signal,
        });
        const result = (await response.json()) as { error?: string; user?: AppAuthUser };
        if (controller.signal.aborted || !mountedRef.current) {
          return;
        }
        if (!response.ok) {
          const mapped = ERROR_LABEL_MAP.get(result.error ?? '') ?? 'requestFailed';
          reportError(mapped);
        } else if (requestedCodeFor) {
          setCodeEmailState(requestedCodeFor);
        } else if (result.user && path === 'guest') {
          onGuestAuthenticated?.(result.user);
        } else if (result.user) {
          await auth?.refresh();
          if (mountedRef.current) {
            onAuthenticated?.(result.user);
          }
        } else {
          setErrorKey('requestFailed');
        }
      } catch {
        if (!controller.signal.aborted && mountedRef.current) {
          setErrorKey('requestFailed');
        }
      } finally {
        if (mountedRef.current && submitAbortRef.current === controller) {
          submitAbortRef.current = null;
          setBusy(false);
        }
      }
    },
    [auth, basePath, fetchImpl, onAuthenticated, onGuestAuthenticated, reportError],
  );

  const mode: AppAuthMode =
    discovery && discovery !== 'failed' && !discovery.password
      ? 'otp'
      : discovery && discovery !== 'failed' && !discovery.emailOtp
        ? 'password'
        : preferredMode;

  const handleFormSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      if (busy) {
        return;
      }
      const fields = new FormData(event.currentTarget);
      const address =
        codeEmail && mode === 'otp'
          ? codeEmail
          : mode === 'password' && !registering
            ? normalizeExistingAuthEmail(email)
            : normalizeAuthEmail(email);
      if (!address) {
        reportError('invalidEmail');
        return;
      }
      if (mode === 'otp') {
        if (!codeEmail) {
          void submit('otp/request', { email: address }, address);
          return;
        }
        const code = normalizeAuthCode(fields.get('code'));
        if (!code) {
          reportError('invalidCode');
          return;
        }
        void submit('otp/verify', { email: address, code });
        return;
      }
      const password = fields.get('password');
      if (!isAuthPassword(password)) {
        reportError('invalidPassword');
        return;
      }
      const displayName = fields.get('displayName');
      if (registering && !isAuthDisplayName(displayName)) {
        reportError('invalidDisplayName');
        return;
      }
      void submit(registering ? 'password/register' : 'password/login', {
        email: address,
        password,
        ...(registering ? { displayName } : {}),
      });
    },
    [busy, codeEmail, email, mode, registering, reportError, submit],
  );

  const triggerMelaraSignIn = useCallback(() => {
    if (busy) {
      return;
    }
    if (auth) {
      auth.signIn(returnTo);
      return;
    }
    defaultNavigate(
      buildLoginHref(
        `${basePath}/login`,
        returnTo,
        typeof window === 'undefined' ? undefined : window.location,
      ),
    );
  }, [auth, basePath, busy, returnTo]);

  const providers = discovery !== 'failed' ? discovery : null;
  const guestEnabled = Boolean(showGuest && providers?.guest);
  const formEnabled = Boolean(providers?.password || providers?.emailOtp);
  const hasMethods = Boolean(providers?.melara || formEnabled || guestEnabled);
  const status: AuthPanelStatus =
    discovery === null ? 'loading' : discovery === 'failed' ? 'error' : 'ready';
  const invalidField = invalidFieldForError(errorKey);

  const state: AuthPanelState = useMemo(
    () => ({
      status,
      mode,
      registering,
      codeEmail,
      busy,
      errorKey,
      invalidField,
      providers,
      formEnabled,
      guestEnabled,
      hasMethods,
    }),
    [
      busy,
      codeEmail,
      errorKey,
      formEnabled,
      guestEnabled,
      hasMethods,
      invalidField,
      mode,
      providers,
      registering,
      status,
    ],
  );

  const ctxValue: AuthPanelContextValue = useMemo(
    () => ({
      ...state,
      id,
      errorId,
      basePath,
      returnTo,
      labels,
      showMelaraUnavailable,
      email,
      setEmail: (value: string) => {
        setEmailState(value);
        setErrorKey(null);
      },
      setPreferredMode: (nextMode: AppAuthMode) => {
        setPreferredModeState(nextMode);
        setCodeEmailState(null);
        setErrorKey(null);
      },
      setRegistering: (value: boolean) => {
        setRegisteringState(value);
        setErrorKey(null);
      },
      setCodeEmail: (value: string | null) => {
        setCodeEmailState(value);
        setErrorKey(null);
      },
      clearError: () => setErrorKey(null),
      retryDiscovery: () => setAttempt((prev) => prev + 1),
      triggerMelaraSignIn,
      submitGuest: () => submit('guest', {}),
      handleFormSubmit,
      emailInputRef,
      passwordInputRef,
      displayNameInputRef,
      codeInputRef,
    }),
    [
      basePath,
      email,
      errorId,
      handleFormSubmit,
      id,
      labels,
      returnTo,
      showMelaraUnavailable,
      state,
      submit,
      triggerMelaraSignIn,
    ],
  );

  const sectionProps: HTMLAttributes<HTMLElement> & Record<string, unknown> = {
    'aria-label': labels.methodGroup,
    'data-status': status,
    'data-mode': mode,
    'data-busy': busy ? '' : undefined,
    'data-loading': status === 'loading' ? '' : undefined,
    'data-invalid': errorKey ? '' : undefined,
    ...restProps,
    children,
  };

  return (
    <AuthPanelContext.Provider value={ctxValue}>
      {renderElement('section', render, sectionProps, state)}
    </AuthPanelContext.Provider>
  );
}

export interface AuthPanelFormProps extends FormHTMLAttributes<HTMLFormElement> {
  readonly render?: RenderProp<
    FormHTMLAttributes<HTMLFormElement> & Record<string, unknown>,
    AuthPanelState
  >;
}

export function AuthPanelForm({ render, onSubmit, ...restProps }: AuthPanelFormProps): ReactNode {
  const ctx = useAuthPanel();
  if (!ctx.formEnabled) {
    return null;
  }
  const formProps: FormHTMLAttributes<HTMLFormElement> & Record<string, unknown> = {
    noValidate: true,
    'data-mode': ctx.mode,
    'data-busy': ctx.busy ? '' : undefined,
    'data-invalid': ctx.errorKey ? '' : undefined,
    ...restProps,
    onSubmit: (event) => {
      onSubmit?.(event);
      if (!event.defaultPrevented) {
        ctx.handleFormSubmit(event);
      }
    },
  };
  return renderElement('form', render, formProps, ctx);
}

export interface AuthPanelMethodSwitchProps extends FieldsetHTMLAttributes<HTMLFieldSetElement> {
  readonly render?: RenderProp<
    FieldsetHTMLAttributes<HTMLFieldSetElement> & Record<string, unknown>,
    AuthPanelState
  >;
  readonly optionClassName?: string;
}

export function AuthPanelMethodSwitch({
  render,
  optionClassName,
  children,
  ...restProps
}: AuthPanelMethodSwitchProps): ReactNode {
  const ctx = useAuthPanel();
  if (!(ctx.providers?.password && ctx.providers.emailOtp)) {
    return null;
  }
  const content = children ?? (
    <>
      <legend>{ctx.labels.methodGroup}</legend>
      {(['password', 'otp'] as const).map((option) => (
        <label
          key={option}
          className={optionClassName}
          data-checked={ctx.mode === option ? '' : undefined}
        >
          <input
            type='radio'
            name={`${ctx.id}-method`}
            checked={ctx.mode === option}
            disabled={ctx.busy}
            onChange={() => ctx.setPreferredMode(option)}
          />
          {option === 'password' ? ctx.labels.passwordMethod : ctx.labels.codeMethod}
        </label>
      ))}
    </>
  );
  const props: FieldsetHTMLAttributes<HTMLFieldSetElement> & Record<string, unknown> = {
    'data-mode': ctx.mode,
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    children: content,
  };
  return renderElement('fieldset', render, props, ctx);
}

export interface AuthPanelInputProps extends InputHTMLAttributes<HTMLInputElement> {
  readonly ref?: Ref<HTMLInputElement>;
  readonly render?: RenderProp<
    InputHTMLAttributes<HTMLInputElement> & Record<string, unknown>,
    AuthPanelState
  >;
}

export function AuthPanelEmailInput({
  render,
  onChange,
  disabled,
  ref: callerRef,
  ...restProps
}: AuthPanelInputProps): ReactNode {
  const ctx = useAuthPanel();
  const isInvalid = ctx.invalidField === 'email';
  const inputProps: InputHTMLAttributes<HTMLInputElement> & Record<string, unknown> = {
    type: 'email',
    name: 'email',
    autoComplete: 'email',
    required: true,
    maxLength: 254,
    value: ctx.mode === 'otp' ? (ctx.codeEmail ?? ctx.email) : ctx.email,
    readOnly: ctx.mode === 'otp' && ctx.codeEmail !== null,
    disabled: Boolean(disabled || ctx.busy),
    'aria-invalid': isInvalid ? true : undefined,
    'aria-describedby': isInvalid ? ctx.errorId : undefined,
    'data-invalid': isInvalid ? '' : undefined,
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    ref: composeRefs(ctx.emailInputRef, callerRef),
    onChange: (event) => {
      ctx.setEmail(event.currentTarget.value);
      onChange?.(event);
    },
  };
  return renderElement('input', render, inputProps, ctx);
}

export function AuthPanelDisplayNameInput({
  render,
  onChange,
  disabled,
  ref: callerRef,
  ...restProps
}: AuthPanelInputProps): ReactNode {
  const ctx = useAuthPanel();
  if (!(ctx.mode === 'password' && ctx.registering)) {
    return null;
  }
  const isInvalid = ctx.invalidField === 'displayName';
  const inputProps: InputHTMLAttributes<HTMLInputElement> & Record<string, unknown> = {
    name: 'displayName',
    autoComplete: 'nickname',
    maxLength: 80,
    disabled: Boolean(disabled || ctx.busy),
    'aria-invalid': isInvalid ? true : undefined,
    'aria-describedby': isInvalid ? ctx.errorId : undefined,
    'data-invalid': isInvalid ? '' : undefined,
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    ref: composeRefs(ctx.displayNameInputRef, callerRef),
    onChange: (event) => {
      ctx.clearError();
      onChange?.(event);
    },
  };
  return renderElement('input', render, inputProps, ctx);
}

export function AuthPanelPasswordInput({
  render,
  onChange,
  disabled,
  ref: callerRef,
  ...restProps
}: AuthPanelInputProps): ReactNode {
  const ctx = useAuthPanel();
  if (ctx.mode !== 'password') {
    return null;
  }
  const isInvalid = ctx.invalidField === 'password';
  const inputProps: InputHTMLAttributes<HTMLInputElement> & Record<string, unknown> = {
    name: 'password',
    type: 'password',
    required: true,
    minLength: 8,
    maxLength: 128,
    autoComplete: ctx.registering ? 'new-password' : 'current-password',
    disabled: Boolean(disabled || ctx.busy),
    'aria-invalid': isInvalid ? true : undefined,
    'aria-describedby': isInvalid ? ctx.errorId : undefined,
    'data-invalid': isInvalid ? '' : undefined,
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    ref: composeRefs(ctx.passwordInputRef, callerRef),
    onChange: (event) => {
      ctx.clearError();
      onChange?.(event);
    },
  };
  return renderElement('input', render, inputProps, ctx);
}

export function AuthPanelCodeInput({
  render,
  onChange,
  disabled,
  ref: callerRef,
  ...restProps
}: AuthPanelInputProps): ReactNode {
  const ctx = useAuthPanel();
  if (!(ctx.mode === 'otp' && ctx.codeEmail)) {
    return null;
  }
  const isInvalid = ctx.invalidField === 'code';
  const inputProps: InputHTMLAttributes<HTMLInputElement> & Record<string, unknown> = {
    name: 'code',
    inputMode: 'numeric',
    autoComplete: 'one-time-code',
    pattern: '[0-9]{6}',
    required: true,
    maxLength: 6,
    disabled: Boolean(disabled || ctx.busy),
    'aria-invalid': isInvalid ? true : undefined,
    'aria-describedby': isInvalid ? ctx.errorId : undefined,
    'data-invalid': isInvalid ? '' : undefined,
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    ref: composeRefs(ctx.codeInputRef, callerRef),
    onChange: (event) => {
      ctx.clearError();
      onChange?.(event);
    },
  };
  return renderElement('input', render, inputProps, ctx);
}

export interface AuthPanelButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  readonly render?: RenderProp<
    ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown>,
    AuthPanelState
  >;
}

export function AuthPanelSubmit({
  render,
  disabled,
  children,
  ...restProps
}: AuthPanelButtonProps): ReactNode {
  const ctx = useAuthPanel();
  const defaultLabel =
    ctx.mode === 'otp'
      ? ctx.codeEmail
        ? ctx.labels.verifyCode
        : ctx.labels.sendCode
      : ctx.registering
        ? ctx.labels.createAccount
        : ctx.labels.openSignIn;
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'submit',
    disabled: Boolean(disabled || ctx.busy),
    'data-busy': ctx.busy ? '' : undefined,
    'data-mode': ctx.mode,
    ...restProps,
    children: children ?? defaultLabel,
  };
  return renderElement('button', render, props, ctx);
}

export function AuthPanelModeToggle({
  render,
  disabled,
  onClick,
  children,
  ...restProps
}: AuthPanelButtonProps): ReactNode {
  const ctx = useAuthPanel();
  if (!(ctx.mode === 'password' || ctx.codeEmail)) {
    return null;
  }
  const defaultLabel =
    ctx.mode === 'otp'
      ? ctx.labels.changeEmail
      : ctx.registering
        ? ctx.labels.openSignIn
        : ctx.labels.createAccount;
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'button',
    disabled: Boolean(disabled || ctx.busy),
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    onClick: (event) => {
      onClick?.(event);
      if (event.defaultPrevented) {
        return;
      }
      if (ctx.mode === 'password') {
        ctx.setRegistering(!ctx.registering);
      } else {
        ctx.setCodeEmail(null);
      }
    },
    children: children ?? defaultLabel,
  };
  return renderElement('button', render, props, ctx);
}

export function AuthPanelGuestButton({
  render,
  disabled,
  onClick,
  children,
  ...restProps
}: AuthPanelButtonProps): ReactNode {
  const ctx = useAuthPanel();
  if (!ctx.guestEnabled) {
    return null;
  }
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'button',
    disabled: Boolean(disabled || ctx.busy),
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    onClick: (event) => {
      onClick?.(event);
      if (!event.defaultPrevented) {
        void ctx.submitGuest();
      }
    },
    children: children ?? ctx.labels.guestButton,
  };
  return renderElement('button', render, props, ctx);
}

export function AuthPanelMelaraButton({
  render,
  disabled,
  onClick,
  children,
  ...restProps
}: AuthPanelButtonProps): ReactNode {
  const ctx = useAuthPanel();
  if (!ctx.providers?.melara) {
    return null;
  }
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'button',
    disabled: Boolean(disabled || ctx.busy),
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    onClick: (event) => {
      onClick?.(event);
      if (!event.defaultPrevented) {
        ctx.triggerMelaraSignIn();
      }
    },
    children: children ?? ctx.labels.signInButton,
  };
  return renderElement('button', render, props, ctx);
}

export function AuthPanelRetryButton({
  render,
  onClick,
  children,
  ...restProps
}: AuthPanelButtonProps): ReactNode {
  const ctx = useAuthPanel();
  if (ctx.status !== 'error') {
    return null;
  }
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'button',
    ...restProps,
    onClick: (event) => {
      onClick?.(event);
      if (!event.defaultPrevented) {
        ctx.retryDiscovery();
      }
    },
    children: children ?? ctx.labels.retry,
  };
  return renderElement('button', render, props, ctx);
}

export interface AuthPanelErrorProps extends HTMLAttributes<HTMLSpanElement> {
  readonly render?: RenderProp<
    HTMLAttributes<HTMLSpanElement> & Record<string, unknown>,
    AuthPanelState
  >;
}

export function AuthPanelError({ render, children, ...restProps }: AuthPanelErrorProps): ReactNode {
  const ctx = useAuthPanel();
  const message =
    ctx.status === 'error'
      ? ctx.labels.methodsUnavailable
      : ctx.errorKey
        ? ctx.labels[ctx.errorKey]
        : null;
  if (!message && !children) {
    return null;
  }
  const props: HTMLAttributes<HTMLSpanElement> & Record<string, unknown> = {
    id: ctx.errorId,
    role: 'alert',
    'data-invalid': '',
    ...restProps,
    children: children ?? message,
  };
  return renderElement('span', render, props, ctx);
}

export function AuthPanelStatusMessage({
  render,
  children,
  ...restProps
}: AuthPanelErrorProps): ReactNode {
  const ctx = useAuthPanel();
  let message: string | null = null;
  if (ctx.status === 'loading') {
    message = ctx.labels.loadingMethods;
  } else if (ctx.busy) {
    message = ctx.labels.working;
  } else if (ctx.providers && !ctx.providers.melara && ctx.showMelaraUnavailable) {
    message = ctx.labels.melaraUnavailable;
  } else if (ctx.providers && !ctx.hasMethods && !ctx.showMelaraUnavailable) {
    message = ctx.labels.noMethods;
  }
  if (!message && !children) {
    return null;
  }
  const props: HTMLAttributes<HTMLSpanElement> & Record<string, unknown> = {
    role: 'status',
    'data-status': ctx.status,
    'data-busy': ctx.busy ? '' : undefined,
    ...restProps,
    children: children ?? message,
  };
  return renderElement('span', render, props, ctx);
}

export const AuthPanel = {
  Root: AuthPanelRoot,
  Status: AuthPanelStatusMessage,
  RetryButton: AuthPanelRetryButton,
  MelaraButton: AuthPanelMelaraButton,
  MethodSwitch: AuthPanelMethodSwitch,
  Form: AuthPanelForm,
  EmailInput: AuthPanelEmailInput,
  DisplayNameInput: AuthPanelDisplayNameInput,
  PasswordInput: AuthPanelPasswordInput,
  CodeInput: AuthPanelCodeInput,
  Submit: AuthPanelSubmit,
  ModeToggle: AuthPanelModeToggle,
  GuestButton: AuthPanelGuestButton,
  Error: AuthPanelError,
} as const;

export function sanitizeAvatarSource(value: string | null | undefined): string | undefined {
  if (!value) {
    return undefined;
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return undefined;
    }
  }
  if (value.startsWith('/') && !value.startsWith('//') && !value.includes('\\')) {
    return value;
  }
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.username && !url.password) {
      return url.href;
    }
  } catch {}
  return undefined;
}

export interface AccountMenuState {
  readonly user: MelaraUser | AppAuthUser | null;
  readonly isGuest: boolean;
  readonly status: 'loading' | 'authenticated' | 'unauthenticated';
  readonly menuOpen: boolean;
  readonly dialogOpen: boolean;
  readonly signingOut: boolean;
  readonly signOutFailed: boolean;
  readonly displayName: string;
  readonly avatarUrl: string | undefined;
  readonly initials: string;
}

export interface AccountMenuContextValue extends AccountMenuState {
  readonly labels: MelaraAuthUiLabels;
  readonly menuId: string;
  readonly titleId: string;
  readonly hasCustomOpenAuth: boolean;
  readonly triggerRef: RefObject<HTMLButtonElement | null>;
  readonly dialogRef: RefObject<HTMLDialogElement | null>;
  readonly setMenuOpen: (open: boolean) => void;
  readonly closeMenu: (restoreFocus?: boolean) => void;
  readonly setDialogOpen: (open: boolean) => void;
  readonly openAuth: () => void;
  readonly signOut: () => Promise<void>;
  readonly handleAuthenticated: (member: AppAuthUser) => void;
  readonly handleGuestAuthenticated: (member: AppAuthUser) => void;
}

const AccountMenuContext = createContext<AccountMenuContextValue | null>(null);

export function useAccountMenu(): AccountMenuContextValue {
  const ctx = useContext(AccountMenuContext);
  if (!ctx) {
    throw new MelaraAuthConfigError('missing_auth_context', errorMessage('missingAuthContext'));
  }
  return ctx;
}

export interface AccountMenuRootProps extends Omit<HTMLAttributes<HTMLDivElement>, 'children'> {
  readonly ref?: Ref<HTMLDivElement>;
  readonly guestUser?: AppAuthUser | null;
  readonly labels?: Partial<MelaraAuthUiLabels>;
  readonly onOpenAuth?: () => void;
  readonly onAuthenticated?: (user: AppAuthUser) => void;
  readonly onGuestAuthenticated?: (user: AppAuthUser) => void;
  readonly render?: RenderProp<
    HTMLAttributes<HTMLDivElement> & Record<string, unknown>,
    AccountMenuState
  >;
  readonly children?: ReactNode;
}

export function AccountMenuRoot({
  guestUser,
  labels: propLabels,
  onOpenAuth,
  onAuthenticated,
  onGuestAuthenticated,
  render,
  onKeyDown,
  ref: callerRef,
  children,
  ...restProps
}: AccountMenuRootProps): ReactNode {
  const auth = useMelaraAuth();
  const labels = useMemo(
    () => resolveUiLabels({ ...auth.labels, ...propLabels }),
    [auth.labels, propLabels],
  );
  const [menuOpen, setMenuOpen] = useState(false);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [localGuest, setLocalGuest] = useState<AppAuthUser | null>(null);
  const [signedOutGuest, setSignedOutGuest] = useState<string | null>(null);
  const [signingOut, setSigningOut] = useState(false);
  const [signOutFailed, setSignOutFailed] = useState(false);

  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const mountedRef = useRef(true);
  const menuId = useId();
  const titleId = useId();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const guest = localGuest ?? (guestUser?.id !== signedOutGuest ? (guestUser ?? null) : null);
  const user = auth.user ?? guest;
  const isGuest = !auth.user && Boolean(guest);
  const rawName = auth.user ? auth.user.name : guest?.displayName;
  const displayName = rawName || user?.email || (isGuest ? labels.guestRole : labels.account);
  const avatarUrl = sanitizeAvatarSource(auth.user ? auth.user.picture : guest?.avatarUrl);
  const initials = displayName
    .split(/\s+/u)
    .slice(0, 2)
    .map((word) => Array.from(word)[0] ?? '')
    .join('')
    .toLocaleUpperCase();

  useEffect(() => {
    const node = dialogRef.current;
    if (!node) {
      return;
    }
    if (dialogOpen && !node.open && typeof node.showModal === 'function') {
      node.showModal();
    }
    if ((!dialogOpen || auth.user) && node.open && typeof node.close === 'function') {
      node.close();
    }
  }, [auth.user, dialogOpen]);

  useEffect(() => {
    if (!menuOpen || typeof document === 'undefined') {
      return undefined;
    }
    const handlePointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (target && rootRef.current && !rootRef.current.contains(target)) {
        setMenuOpen(false);
      }
    };
    document.addEventListener('pointerdown', handlePointerDown);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
    };
  }, [menuOpen]);

  const closeMenu = useCallback((restoreFocus = true) => {
    setMenuOpen(false);
    if (restoreFocus) {
      triggerRef.current?.focus();
    }
  }, []);

  const openAuth = useCallback(() => {
    setMenuOpen(false);
    if (onOpenAuth) {
      onOpenAuth();
    } else {
      setDialogOpen(true);
    }
  }, [onOpenAuth]);

  const signOut = useCallback(async () => {
    setSigningOut(true);
    setSignOutFailed(false);
    try {
      await auth.signOut();
      if (!mountedRef.current) {
        return;
      }
      setSignedOutGuest(guest?.id ?? null);
      setLocalGuest(null);
      closeMenu(true);
    } catch {
      if (mountedRef.current) {
        setSignOutFailed(true);
      }
    } finally {
      if (mountedRef.current) {
        setSigningOut(false);
      }
    }
  }, [auth, closeMenu, guest?.id]);

  const handleAuthenticated = useCallback(
    (member: AppAuthUser) => {
      setLocalGuest(null);
      setSignedOutGuest(guest?.id ?? null);
      setDialogOpen(false);
      onAuthenticated?.(member);
    },
    [guest?.id, onAuthenticated],
  );

  const handleGuestAuthenticated = useCallback(
    (member: AppAuthUser) => {
      setLocalGuest(member);
      setDialogOpen(false);
      onGuestAuthenticated?.(member);
    },
    [onGuestAuthenticated],
  );

  const state: AccountMenuState = useMemo(
    () => ({
      user,
      isGuest,
      status: auth.status,
      menuOpen,
      dialogOpen,
      signingOut,
      signOutFailed,
      displayName,
      avatarUrl,
      initials,
    }),
    [
      auth.status,
      avatarUrl,
      dialogOpen,
      displayName,
      initials,
      isGuest,
      menuOpen,
      signOutFailed,
      signingOut,
      user,
    ],
  );

  const ctxValue: AccountMenuContextValue = useMemo(
    () => ({
      ...state,
      labels,
      menuId,
      titleId,
      hasCustomOpenAuth: Boolean(onOpenAuth),
      triggerRef,
      dialogRef,
      setMenuOpen,
      closeMenu,
      setDialogOpen,
      openAuth,
      signOut,
      handleAuthenticated,
      handleGuestAuthenticated,
    }),
    [
      closeMenu,
      handleAuthenticated,
      handleGuestAuthenticated,
      labels,
      menuId,
      onOpenAuth,
      openAuth,
      signOut,
      state,
      titleId,
    ],
  );

  const rootProps: HTMLAttributes<HTMLDivElement> & Record<string, unknown> = {
    role: 'group',
    'aria-label': labels.account,
    'data-status': auth.status,
    'data-open': menuOpen ? '' : undefined,
    'data-dialog-open': dialogOpen ? '' : undefined,
    'data-guest': isGuest ? '' : undefined,
    'data-signing-out': signingOut ? '' : undefined,
    ...restProps,
    ref: composeRefs(rootRef, callerRef),
    onKeyDown: (event: KeyboardEvent<HTMLDivElement>) => {
      onKeyDown?.(event);
      if (!event.defaultPrevented && event.key === 'Escape' && menuOpen) {
        event.stopPropagation();
        closeMenu(true);
      }
    },
    children,
  };

  return (
    <AccountMenuContext.Provider value={ctxValue}>
      {renderElement('div', render, rootProps, state)}
    </AccountMenuContext.Provider>
  );
}

export interface AccountMenuTriggerProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  readonly ref?: Ref<HTMLButtonElement>;
  readonly render?: RenderProp<
    ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown>,
    AccountMenuState
  >;
}

export function AccountMenuTrigger({
  render,
  onClick,
  ref: callerRef,
  children,
  ...restProps
}: AccountMenuTriggerProps): ReactNode {
  const ctx = useAccountMenu();
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'button',
    'aria-expanded': ctx.user ? ctx.menuOpen : undefined,
    'aria-controls': ctx.user && ctx.menuOpen ? ctx.menuId : undefined,
    'aria-haspopup': !ctx.user && !ctx.hasCustomOpenAuth ? 'dialog' : undefined,
    'data-open': ctx.menuOpen ? '' : undefined,
    'data-status': ctx.status,
    ...restProps,
    ref: composeRefs(ctx.triggerRef, callerRef),
    onClick: (event) => {
      onClick?.(event);
      if (event.defaultPrevented) {
        return;
      }
      if (ctx.user) {
        ctx.setMenuOpen(!ctx.menuOpen);
      } else {
        ctx.openAuth();
      }
    },
    children: children ?? (ctx.user ? ctx.displayName : ctx.labels.openSignIn),
  };
  return renderElement('button', render, props, ctx);
}

export interface AccountMenuContentProps extends HTMLAttributes<HTMLElement> {
  readonly render?: RenderProp<
    HTMLAttributes<HTMLElement> & Record<string, unknown>,
    AccountMenuState
  >;
}

export function AccountMenuContent({
  render,
  children,
  ...restProps
}: AccountMenuContentProps): ReactNode {
  const ctx = useAccountMenu();
  if (!(ctx.user && ctx.menuOpen)) {
    return null;
  }
  const props: HTMLAttributes<HTMLElement> & Record<string, unknown> = {
    id: ctx.menuId,
    'aria-label': ctx.labels.account,
    'data-open': '',
    ...restProps,
    children,
  };
  return renderElement('section', render, props, ctx);
}

export interface AccountMenuCloseButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  readonly target?: 'menu' | 'dialog';
  readonly render?: RenderProp<
    ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown>,
    AccountMenuState
  >;
}

export function AccountMenuCloseButton({
  target = 'menu',
  render,
  onClick,
  children,
  ...restProps
}: AccountMenuCloseButtonProps): ReactNode {
  const ctx = useAccountMenu();
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'button',
    ...restProps,
    onClick: (event) => {
      onClick?.(event);
      if (event.defaultPrevented) {
        return;
      }
      if (target === 'dialog') {
        ctx.setDialogOpen(false);
      } else {
        ctx.closeMenu(true);
      }
    },
    children: children ?? ctx.labels.close,
  };
  return renderElement('button', render, props, ctx);
}

export function AccountMenuSignOut({
  render,
  disabled,
  onClick,
  children,
  ...restProps
}: AccountMenuTriggerProps): ReactNode {
  const ctx = useAccountMenu();
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'button',
    disabled: Boolean(disabled || ctx.signingOut),
    'data-busy': ctx.signingOut ? '' : undefined,
    ...restProps,
    onClick: (event) => {
      onClick?.(event);
      if (!event.defaultPrevented) {
        void ctx.signOut();
      }
    },
    children: children ?? ctx.labels.signOutButton,
  };
  return renderElement('button', render, props, ctx);
}

export function AccountMenuSignOutError({
  render,
  children,
  ...restProps
}: HTMLAttributes<HTMLSpanElement> & {
  readonly render?: RenderProp<
    HTMLAttributes<HTMLSpanElement> & Record<string, unknown>,
    AccountMenuState
  >;
}): ReactNode {
  const ctx = useAccountMenu();
  if (!ctx.signOutFailed) {
    return null;
  }
  const props: HTMLAttributes<HTMLSpanElement> & Record<string, unknown> = {
    role: 'alert',
    'data-invalid': '',
    ...restProps,
    children: children ?? ctx.labels.signOutError,
  };
  return renderElement('span', render, props, ctx);
}

export function AccountMenuUpgradeGuestButton({
  render,
  onClick,
  children,
  ...restProps
}: AccountMenuTriggerProps): ReactNode {
  const ctx = useAccountMenu();
  if (!ctx.isGuest) {
    return null;
  }
  const props: ButtonHTMLAttributes<HTMLButtonElement> & Record<string, unknown> = {
    type: 'button',
    ...restProps,
    onClick: (event) => {
      onClick?.(event);
      if (!event.defaultPrevented) {
        ctx.openAuth();
      }
    },
    children: children ?? ctx.labels.upgradeGuest,
  };
  return renderElement('button', render, props, ctx);
}

export interface AccountMenuDialogProps extends DialogHTMLAttributes<HTMLDialogElement> {
  readonly ref?: Ref<HTMLDialogElement>;
  readonly onClose?: ReactEventHandler<HTMLDialogElement>;
  readonly render?: RenderProp<
    DialogHTMLAttributes<HTMLDialogElement> & Record<string, unknown>,
    AccountMenuState
  >;
}

export function AccountMenuDialog({
  render,
  onClose,
  ref: callerRef,
  children,
  ...restProps
}: AccountMenuDialogProps): ReactNode {
  const ctx = useAccountMenu();
  if (ctx.hasCustomOpenAuth) {
    return null;
  }
  const props: DialogHTMLAttributes<HTMLDialogElement> & Record<string, unknown> = {
    'aria-labelledby': ctx.titleId,
    'data-open': ctx.dialogOpen ? '' : undefined,
    ...restProps,
    ref: composeRefs(ctx.dialogRef, callerRef),
    onClose: (event: SyntheticEvent<HTMLDialogElement>) => {
      ctx.setDialogOpen(false);
      ctx.triggerRef.current?.focus();
      onClose?.(event);
    },
    children: ctx.dialogOpen ? children : null,
  };
  return renderElement('dialog', render, props, ctx);
}

export const AccountMenu = {
  Root: AccountMenuRoot,
  Trigger: AccountMenuTrigger,
  Content: AccountMenuContent,
  CloseButton: AccountMenuCloseButton,
  UpgradeGuestButton: AccountMenuUpgradeGuestButton,
  SignOut: AccountMenuSignOut,
  SignOutError: AccountMenuSignOutError,
  Dialog: AccountMenuDialog,
} as const;
