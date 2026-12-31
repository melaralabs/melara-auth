import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { resolveUiLabels } from '../locales';
import { AccountMenu, AppAuthPanel, MelaraAuthProvider, SignInWithMelaraButton } from './index';

describe('drop-in authentication components', () => {
  it('announces provider discovery with inherited and local labels', () => {
    const html = renderToStaticMarkup(
      <MelaraAuthProvider labels={{ loadingMethods: 'Inherited loading' }}>
        <AppAuthPanel theme='dark' labels={{ loadingMethods: 'Local loading' }} />
        <AppAuthPanel />
      </MelaraAuthProvider>,
    );
    expect(html).toContain('role="status"');
    expect(html).toContain('data-melara-theme="dark"');
    expect(html).toContain('Local loading');
    expect(html).toContain('Inherited loading');
  });

  it('renders a signed-out dialog trigger and a signed-in admin disclosure', () => {
    const signedOut = renderToStaticMarkup(
      <MelaraAuthProvider initialUser={null}>
        <AccountMenu labels={{ openSignIn: 'Open sign-in' }} />
      </MelaraAuthProvider>,
    );
    expect(signedOut).toContain('aria-haspopup="dialog"');
    expect(signedOut).toContain('Open sign-in');
    const signedIn = renderToStaticMarkup(
      <MelaraAuthProvider
        initialUser={{
          id: 'member-id',
          sub: 'member-sub',
          email: 'member@example.com',
          emailVerified: true,
          name: 'Test Member',
          picture: null,
          role: 'admin',
        }}
      >
        <AccountMenu labels={{ adminRole: 'App owner' }} />
      </MelaraAuthProvider>,
    );
    expect(signedIn).toContain('aria-expanded="false"');
    expect(signedIn).toContain('Test Member');
    expect(signedIn).toContain('App owner');
  });

  it('retains defaults for every omitted label and allows localized auth errors', () => {
    const labels = resolveUiLabels({ invalidCredentials: 'Credenciales inválidas' });
    expect(labels.invalidCredentials).toBe('Credenciales inválidas');
    expect(labels.signOutButton).toBe('Sign out');
    expect(resolveUiLabels().invalidCredentials).toBeTruthy();
  });

  it('renders all SignInWithMelaraButton variants with icon aria-label fallback', () => {
    const variants = [
      'default',
      'minimal',
      'branded',
      'icon',
      'brand-light',
      'brand-dark',
    ] as const;
    for (const variant of variants) {
      const html = renderToStaticMarkup(
        <SignInWithMelaraButton
          variant={variant}
          theme='auto'
          labels={{ signInButton: 'Enter' }}
        />,
      );
      expect(html).toContain(`data-melara-variant="${variant}"`);
      if (variant === 'icon') {
        expect(html).toContain('aria-label="Enter"');
        expect(html).not.toContain('<span>Enter</span>');
      } else {
        expect(html).toContain('<span>Enter</span>');
      }
      if (variant === 'minimal') {
        expect(html).toContain('background-color:transparent');
      }
      if (variant === 'brand-light') {
        expect(html).toContain('background-color:#0a0a0a');
        expect(html).toContain('color:#ffffff');
      }
      if (variant === 'brand-dark') {
        expect(html).toContain('background-color:#ffffff');
        expect(html).toContain('color:#0a0a0a');
      }
    }
    const customIcon = renderToStaticMarkup(
      <SignInWithMelaraButton variant='icon' aria-label='Custom sign in' />,
    );
    expect(customIcon).toContain('aria-label="Custom sign in"');

    const loadingIcon = renderToStaticMarkup(
      <SignInWithMelaraButton
        variant='icon'
        loading
        labels={{ signInButton: 'Enter', signingInButton: 'Entering...' }}
      />,
    );
    expect(loadingIcon).toContain('aria-label="Entering..."');
    expect(loadingIcon).toContain('aria-busy="true"');

    const brandLight = renderToStaticMarkup(
      <SignInWithMelaraButton variant='brand-light' theme='auto' />,
    );
    expect(brandLight).toContain('data-melara-theme="light"');
    const brandDark = renderToStaticMarkup(
      <SignInWithMelaraButton variant='brand-dark' theme='auto' />,
    );
    expect(brandDark).toContain('data-melara-theme="dark"');
    const defaultAuto = renderToStaticMarkup(
      <SignInWithMelaraButton variant='default' theme='auto' />,
    );
    expect(defaultAuto).toContain('data-melara-theme="auto"');
  });
});
