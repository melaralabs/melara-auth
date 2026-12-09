'use client';

import { type CSSProperties, type ReactNode, useContext } from 'react';
import type { MelaraAuthUiLabels } from '../locales';
import { type AppAuthMode, AuthPanel, type AuthProviders, useAuthPanel } from './primitives';
import { type AppAuthUser, MelaraAuthContext, SignInWithMelaraButton } from './provider';
import { authStyles, type MelaraScaleTheme } from './scale';

export type { AppAuthMode, AuthProviders };

export interface AppAuthPanelProps {
  readonly basePath?: string;
  readonly theme?: MelaraScaleTheme;
  readonly returnTo?: string;
  readonly labels?: Partial<MelaraAuthUiLabels>;
  readonly onAuthenticated?: (user: AppAuthUser) => void;
  readonly onGuestAuthenticated?: (user: AppAuthUser) => void;
  readonly showGuest?: boolean;
  readonly showMelaraUnavailable?: boolean;
  readonly defaultMode?: AppAuthMode;
  readonly initialProviders?: AuthProviders;
  readonly className?: string;
  readonly style?: CSSProperties;
}

function AppAuthPanelInner({
  theme,
  returnTo,
}: {
  readonly theme: MelaraScaleTheme;
  readonly returnTo?: string;
}): ReactNode {
  const auth = useContext(MelaraAuthContext);
  const ctx = useAuthPanel();
  const styles = authStyles(theme);

  return (
    <>
      {ctx.status === 'loading' && <AuthPanel.Status />}
      {ctx.status === 'error' && (
        <>
          <AuthPanel.Error />
          <AuthPanel.RetryButton style={styles.control} />
        </>
      )}
      {ctx.providers && !ctx.providers.melara && ctx.showMelaraUnavailable && (
        <span>{ctx.labels.melaraUnavailable}</span>
      )}
      {ctx.providers && !ctx.hasMethods && !ctx.showMelaraUnavailable && (
        <span role='status'>{ctx.labels.noMethods}</span>
      )}
      {ctx.providers?.melara && (
        <SignInWithMelaraButton
          theme={theme}
          returnTo={returnTo}
          loginPath={auth ? undefined : `${ctx.basePath}/login`}
          labels={ctx.labels}
          disabled={ctx.busy}
        />
      )}
      <AuthPanel.MethodSwitch style={styles.fieldset} />
      <AuthPanel.Form key={ctx.mode} style={styles.stack}>
        <label htmlFor={`${ctx.id}-email`} style={styles.stack}>
          {ctx.labels.email}
          <AuthPanel.EmailInput id={`${ctx.id}-email`} style={styles.control} />
        </label>
        {ctx.mode === 'password' && (
          <>
            {ctx.registering && (
              <label htmlFor={`${ctx.id}-display-name`} style={styles.stack}>
                {ctx.labels.displayName}
                <AuthPanel.DisplayNameInput id={`${ctx.id}-display-name`} style={styles.control} />
              </label>
            )}
            <label htmlFor={`${ctx.id}-password`} style={styles.stack}>
              {ctx.labels.password}
              <AuthPanel.PasswordInput
                id={`${ctx.id}-password`}
                key={String(ctx.registering)}
                style={styles.control}
              />
            </label>
          </>
        )}
        {ctx.mode === 'otp' && ctx.codeEmail && (
          <label htmlFor={`${ctx.id}-code`} style={styles.stack}>
            {ctx.labels.code}
            <AuthPanel.CodeInput id={`${ctx.id}-code`} style={styles.control} />
          </label>
        )}
        <div style={styles.row}>
          <AuthPanel.Submit style={styles.control} />
          <AuthPanel.ModeToggle style={styles.control} />
        </div>
      </AuthPanel.Form>
      <AuthPanel.GuestButton style={styles.control} />
      {ctx.busy && <span role='status'>{ctx.labels.working}</span>}
      {ctx.status !== 'error' && ctx.errorKey && <AuthPanel.Error />}
    </>
  );
}

export function AppAuthPanel({
  basePath,
  theme = 'auto',
  returnTo,
  labels,
  onAuthenticated,
  onGuestAuthenticated,
  showGuest = true,
  showMelaraUnavailable = false,
  defaultMode = 'password',
  initialProviders,
  className,
  style,
}: AppAuthPanelProps): ReactNode {
  const styles = authStyles(theme);

  return (
    <AuthPanel.Root
      basePath={basePath}
      returnTo={returnTo}
      labels={labels}
      onAuthenticated={onAuthenticated}
      onGuestAuthenticated={onGuestAuthenticated}
      showGuest={showGuest}
      showMelaraUnavailable={showMelaraUnavailable}
      defaultMode={defaultMode}
      initialProviders={initialProviders}
      data-melara-theme={theme}
      className={className}
      style={{ ...styles.panel, ...styles.stack, ...style }}
    >
      <AppAuthPanelInner theme={theme} returnTo={returnTo} />
    </AuthPanel.Root>
  );
}
