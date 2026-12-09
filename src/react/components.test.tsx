import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { resolveUiLabels } from '../locales';
import { AccountMenu, AppAuthPanel, MelaraAuthProvider } from './index';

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
});
