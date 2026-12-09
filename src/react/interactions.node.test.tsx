// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createRef } from 'react';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { AccountMenu } from './AccountMenu';
import { AppAuthPanel } from './AppAuthPanel';
import {
  AccountMenu as AccountMenuPrimitives,
  AuthPanel,
  useMelaraAuthActions,
  useMelaraAuthStatus,
  useMelaraUser,
} from './primitives';
import { MelaraAuthProvider, SignInWithMelaraButton, useMelaraAuth } from './provider';

beforeAll(() => {
  if (!HTMLDialogElement.prototype.showModal) {
    HTMLDialogElement.prototype.showModal = function showModal() {
      this.open = true;
    };
  }
  if (!HTMLDialogElement.prototype.close) {
    HTMLDialogElement.prototype.close = function close() {
      if (this.open) {
        this.open = false;
        this.dispatchEvent(new Event('close'));
      }
    };
  }
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const otpProviders = () => Response.json({ melara: false, emailOtp: true, guest: false });

describe('real-DOM AppAuthPanel, MelaraAuthProvider, and AccountMenu interactions', () => {
  it('retries provider discovery when the visitor clicks Retry', async () => {
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 503 }))
      .mockImplementation(otpProviders);
    vi.stubGlobal('fetch', fetchImpl);

    render(<AppAuthPanel />);
    const retryBtn = await screen.findByRole('button', { name: 'Try again' });
    fireEvent.click(retryBtn);

    await screen.findByLabelText('Email address');
    expect(fetchImpl.mock.calls.map(([url]) => url)).toEqual([
      '/api/auth/providers',
      '/api/auth/providers',
    ]);
  });

  it('signs in, refreshes the session, and signs out under the provider path with stable signOut ref', async () => {
    const basePath = '/app/api/auth';
    const user = {
      id: 'member',
      sub: 'member',
      name: 'Member',
      email: 'member@example.com',
      emailVerified: true,
      picture: null,
      role: 'member' as const,
    };
    const fetchImpl = vi
      .fn()
      .mockImplementationOnce(() =>
        Response.json({ melara: false, emailOtp: false, password: true, guest: false }),
      )
      .mockImplementationOnce(() => Response.json({ user }))
      .mockImplementationOnce(() =>
        Response.json({ authenticated: true, user, csrfToken: 'fixture-csrf' }),
      )
      .mockImplementationOnce(() => Response.json({ ok: true }));

    const signOutRefs: Array<() => Promise<void>> = [];
    function SessionProbe() {
      const auth = useMelaraAuth();
      const splitUser = useMelaraUser();
      const splitStatus = useMelaraAuthStatus();
      const splitActions = useMelaraAuthActions();
      signOutRefs.push(splitActions.signOut);
      return (
        <div>
          <span data-testid='probe-email'>{splitUser?.email ?? 'none'}</span>
          <span data-testid='probe-status'>{splitStatus.status}</span>
          <button type='button' onClick={() => void auth.signOut()}>
            Trigger Sign Out
          </button>
        </div>
      );
    }

    render(
      <MelaraAuthProvider basePath={basePath} initialUser={null} fetch={fetchImpl}>
        <AppAuthPanel basePath='/other/api/auth' />
        <SessionProbe />
      </MelaraAuthProvider>,
    );

    const emailInput = await screen.findByLabelText('Email address');
    const passwordInput = screen.getByLabelText('Password');
    fireEvent.change(emailInput, { target: { value: user.email } });
    fireEvent.change(passwordInput, { target: { value: 'fixture valid password' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    await waitFor(() => {
      expect(screen.getByTestId('probe-email').textContent).toBe(user.email);
      expect(screen.getByTestId('probe-status').textContent).toBe('authenticated');
    });

    fireEvent.click(screen.getByRole('button', { name: 'Trigger Sign Out' }));
    await waitFor(() => {
      expect(screen.getByTestId('probe-status').textContent).toBe('unauthenticated');
    });

    expect(fetchImpl.mock.calls.map(([url]) => url)).toEqual(
      ['providers', 'password/login', 'session', 'logout'].map((route) => `${basePath}/${route}`),
    );
    expect(fetchImpl.mock.calls[3]?.[1]?.headers).toMatchObject({
      'x-melara-csrf': 'fixture-csrf',
    });
    expect(new Set(signOutRefs).size).toBe(1);
  });

  it('locks inputs while busy, shows readOnly OTP address, validates with focus/aria-invalid, and clears error on edit', async () => {
    let finishRequest!: (response: Response) => void;
    const fetchImpl = vi
      .fn()
      .mockImplementationOnce(otpProviders)
      .mockImplementationOnce(
        () =>
          new Promise<Response>((resolve) => {
            finishRequest = resolve;
          }),
      )
      .mockResolvedValue(Response.json({ user: { id: 'member' } }));
    vi.stubGlobal('fetch', fetchImpl);

    render(<AppAuthPanel />);
    const emailInput = (await screen.findByLabelText('Email address')) as HTMLInputElement;
    const form = emailInput.closest('form')!;
    expect(form.noValidate).toBe(true);

    fireEvent.change(emailInput, { target: { value: 'not-an-email' } });
    fireEvent.submit(form);

    const alert = await screen.findByRole('alert');
    expect(alert.id).toBeTruthy();
    expect(emailInput.getAttribute('aria-invalid')).toBe('true');
    expect(emailInput.getAttribute('aria-describedby')).toBe(alert.id);
    expect(document.activeElement).toBe(emailInput);

    fireEvent.change(emailInput, { target: { value: 'Member@example.com' } });
    expect(screen.queryByRole('alert')).toBeNull();

    fireEvent.submit(form);
    expect(emailInput.disabled).toBe(true);

    finishRequest(Response.json({ ok: true }));
    const codeInput = (await screen.findByLabelText('Six-digit code')) as HTMLInputElement;
    expect(emailInput.readOnly).toBe(true);
    expect(emailInput.value).toBe('member@example.com');

    fireEvent.change(codeInput, { target: { value: '123456' } });
    fireEvent.submit(form);

    await waitFor(() => {
      expect(fetchImpl).toHaveBeenCalledTimes(3);
    });
    expect(JSON.parse(String(fetchImpl.mock.calls[2]?.[1]?.body))).toEqual({
      email: 'member@example.com',
      code: '123456',
    });
  });

  it('preserves existing session and reports error on transient 5xx during refresh, and clears cleanly on 401 logout', async () => {
    const user = {
      id: 'u1',
      sub: 'u1',
      email: 'active@example.com',
      emailVerified: true,
      name: 'Active User',
      picture: null,
      role: 'member' as const,
    };
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(new Response('gateway down', { status: 503 }))
      .mockResolvedValueOnce(new Response('expired', { status: 401 }));

    function Probe() {
      const auth = useMelaraAuth();
      return (
        <div>
          <span data-testid='u'>{auth.user?.email ?? 'none'}</span>
          <span data-testid='s'>{auth.status}</span>
          <span data-testid='e'>{auth.error ? 'err' : 'ok'}</span>
          <button type='button' onClick={() => void auth.refresh()}>
            Refresh
          </button>
          <button type='button' onClick={() => void auth.signOut()}>
            SignOut
          </button>
        </div>
      );
    }

    render(
      <MelaraAuthProvider initialUser={user} initialCsrfToken='tok' fetch={fetchImpl}>
        <Probe />
      </MelaraAuthProvider>,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => {
      expect(screen.getByTestId('e').textContent).toBe('err');
    });
    expect(screen.getByTestId('u').textContent).toBe('active@example.com');
    expect(screen.getByTestId('s').textContent).toBe('authenticated');

    fireEvent.click(screen.getByRole('button', { name: 'SignOut' }));
    await waitFor(() => {
      expect(screen.getByTestId('s').textContent).toBe('unauthenticated');
      expect(screen.getByTestId('u').textContent).toBe('none');
    });
  });

  it('handles AccountMenu popover Close button, Escape focus restore, outside click, unsafe avatar rejection, and dialog trigger a11y', async () => {
    const signedOutRender = render(
      <MelaraAuthProvider initialUser={null}>
        <AccountMenu
          initialProviders={{ melara: true, emailOtp: false, password: false, guest: false }}
        />
      </MelaraAuthProvider>,
    );
    const signInTrigger = screen.getByRole('button', { name: 'Sign in' });
    expect(signInTrigger.getAttribute('aria-haspopup')).toBe('dialog');
    expect(signInTrigger.getAttribute('aria-expanded')).toBeNull();
    fireEvent.click(signInTrigger);
    expect(await screen.findByRole('button', { name: 'Close' })).toBeTruthy();
    signedOutRender.unmount();

    const user = {
      id: 'u2',
      sub: 'u2',
      email: 'alice@example.com',
      emailVerified: true,
      name: 'Alice Example',
      picture: '/avatar\nnewline.png',
      role: 'admin' as const,
    };
    const fetchImpl = vi.fn().mockResolvedValue(Response.json({ ok: true }));

    render(
      <MelaraAuthProvider initialUser={user} initialCsrfToken='csrf1' fetch={fetchImpl}>
        <div data-testid='outside'>Outside area</div>
        <AccountMenu />
      </MelaraAuthProvider>,
    );

    const trigger = screen.getByRole('button', { name: /Alice Example/ });
    expect(trigger.querySelector('img')).toBeNull();

    fireEvent.click(trigger);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    const closeBtn = screen.getByRole('button', { name: 'Close' });
    fireEvent.click(closeBtn);
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);

    fireEvent.click(trigger);
    fireEvent.keyDown(trigger, { key: 'Escape' });
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(trigger);

    fireEvent.click(trigger);
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeTruthy();
    fireEvent.pointerDown(screen.getByTestId('outside'));
    expect(screen.queryByRole('button', { name: 'Sign out' })).toBeNull();
  });

  it('supports headless @melara/auth/react/primitives with initialProviders, render prop, data-* attrs, and SignInWithMelaraButton children', () => {
    const fetchImpl = vi.fn();
    vi.stubGlobal('fetch', fetchImpl);

    const { container } = render(
      <MelaraAuthProvider initialUser={null} fetch={fetchImpl}>
        <AuthPanel.Root
          className='custom-panel'
          initialProviders={{ melara: true, emailOtp: true, password: true, guest: true }}
        >
          <AuthPanel.MelaraButton
            className='melara-trigger'
            render={(props, state) => <button {...props} data-custom-mode={state.mode} />}
          />
          <AuthPanel.MethodSwitch />
          <AuthPanel.Form>
            <AuthPanel.EmailInput className='email-field' />
            <AuthPanel.PasswordInput className='pw-field' />
            <AuthPanel.Submit className='submit-btn' />
          </AuthPanel.Form>
          <AuthPanel.GuestButton className='guest-btn' />
          <AuthPanel.Error />
        </AuthPanel.Root>
        <AccountMenuPrimitives.Root className='headless-menu'>
          <AccountMenuPrimitives.Trigger
            render={<button type='button' className='render-el-trigger' />}
          />
        </AccountMenuPrimitives.Root>
        <SignInWithMelaraButton loading>Custom Child Content</SignInWithMelaraButton>
      </MelaraAuthProvider>,
    );

    expect(fetchImpl).not.toHaveBeenCalled();

    const section = container.querySelector('section.custom-panel') as HTMLElement;
    expect(section).toBeTruthy();
    expect(section.getAttribute('data-status')).toBe('ready');
    expect(section.getAttribute('data-mode')).toBe('password');
    expect(section.getAttribute('style')).toBeNull();

    const melaraBtn = container.querySelector('button.melara-trigger') as HTMLButtonElement;
    expect(melaraBtn.getAttribute('data-custom-mode')).toBe('password');

    const fieldset = container.querySelector('fieldset');
    expect(fieldset).toBeTruthy();
    expect(fieldset?.querySelector('legend')?.textContent).toBe('Sign-in method');

    const renderElTrigger = container.querySelector('button.render-el-trigger');
    expect(renderElTrigger?.textContent).toBe('Sign in');

    const customButton = screen.getByRole('button', { name: 'Custom Child Content' });
    expect(customButton.hasAttribute('data-loading')).toBe(true);
    expect(customButton.querySelector('title')).toBeNull();
  });

  it('aborts in-flight submit cleanly on unmount and preserves mounted standalone returnTo paths', () => {
    let seenSignal: AbortSignal | undefined;
    const fetchImpl = vi.fn().mockImplementationOnce(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>(() => {
          seenSignal = init?.signal ?? undefined;
        }),
    );
    vi.stubGlobal('fetch', fetchImpl);

    const view = render(
      <AppAuthPanel
        initialProviders={{ melara: false, emailOtp: false, password: false, guest: true }}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Continue as guest' }));
    expect(seenSignal?.aborted).toBe(false);
    view.unmount();
    expect(seenSignal?.aborted).toBe(true);

    const navigate = vi.fn();
    render(
      <MelaraAuthProvider basePath='/portal/api/auth' initialUser={null} navigate={navigate}>
        <SignInWithMelaraButton returnTo='/portal/orders/123?sort=asc#items' />
      </MelaraAuthProvider>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Sign in with Melara' }));
    const login = new URL(String(navigate.mock.calls[0]?.[0]), 'https://preview.example.test');
    expect(login.pathname).toBe('/portal/api/auth/login');
    expect(login.searchParams.get('returnTo')).toBe('/portal/orders/123?sort=asc#items');
  });

  it('composes caller refs and render-element refs without breaking internal refs or dialog onClose', () => {
    const emailRef = createRef<HTMLInputElement>();
    const renderInputRef = createRef<HTMLInputElement>();
    const dialogRef = createRef<HTMLDialogElement>();
    const triggerRef = createRef<HTMLButtonElement>();
    const onClose = vi.fn();

    render(
      <MelaraAuthProvider initialUser={null}>
        <AuthPanel.Root
          initialProviders={{ melara: false, emailOtp: true, password: false, guest: false }}
        >
          <AuthPanel.Form>
            <AuthPanel.EmailInput ref={emailRef} aria-label='Email address' />
            <AuthPanel.Submit>Send code</AuthPanel.Submit>
          </AuthPanel.Form>
        </AuthPanel.Root>
        <AuthPanel.Root
          initialProviders={{ melara: false, emailOtp: true, password: false, guest: false }}
        >
          <AuthPanel.Form>
            <AuthPanel.EmailInput render={<input ref={renderInputRef} aria-label='Render email' />} />
            <AuthPanel.Submit>Submit render</AuthPanel.Submit>
          </AuthPanel.Form>
        </AuthPanel.Root>
        <AccountMenuPrimitives.Root>
          <AccountMenuPrimitives.Trigger ref={triggerRef}>Sign in</AccountMenuPrimitives.Trigger>
          <AccountMenuPrimitives.Dialog ref={dialogRef} onClose={onClose}>
            <div>Dialog body</div>
          </AccountMenuPrimitives.Dialog>
        </AccountMenuPrimitives.Root>
      </MelaraAuthProvider>,
    );

    expect(emailRef.current).toBeInstanceOf(HTMLInputElement);
    expect(renderInputRef.current).toBeInstanceOf(HTMLInputElement);
    expect(triggerRef.current).toBeInstanceOf(HTMLButtonElement);
    expect(dialogRef.current).toBeInstanceOf(HTMLDialogElement);

    fireEvent.click(screen.getByRole('button', { name: 'Send code' }));
    expect(document.activeElement).toBe(emailRef.current);

    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(dialogRef.current?.open).toBe(true);
    dialogRef.current?.close();
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(document.activeElement).toBe(triggerRef.current);
  });
});
