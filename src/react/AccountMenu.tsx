'use client';

import type { CSSProperties, ReactNode } from 'react';
import { AppAuthPanel, type AppAuthPanelProps } from './AppAuthPanel';
import { AccountMenu as AccountMenuPrimitives, useAccountMenu } from './primitives';
import type { AppAuthUser } from './provider';
import { authStyles, type MelaraScaleTheme } from './scale';

export interface AccountMenuProps extends AppAuthPanelProps {
  readonly guestUser?: AppAuthUser | null;
  readonly onOpenAuth?: () => void;
  readonly menuItems?: ReactNode;
  readonly className?: string;
  readonly style?: CSSProperties;
}

function AccountMenuInner({
  theme,
  menuItems,
  panel,
}: {
  readonly theme: MelaraScaleTheme;
  readonly menuItems?: ReactNode;
  readonly panel: AppAuthPanelProps;
}): ReactNode {
  const ctx = useAccountMenu();
  const styles = authStyles(theme);

  return (
    <>
      {ctx.status === 'loading' && !ctx.user ? (
        <span role='status'>{ctx.labels.loadingAccount}</span>
      ) : (
        <AccountMenuPrimitives.Trigger style={{ ...styles.control, ...styles.row }}>
          {ctx.user ? (
            <>
              {ctx.avatarUrl ? (
                <img
                  src={ctx.avatarUrl}
                  referrerPolicy='no-referrer'
                  alt=''
                  style={styles.avatar}
                />
              ) : (
                <span aria-hidden='true' style={styles.avatar}>
                  {ctx.initials}
                </span>
              )}
              <span style={styles.text}>{ctx.displayName}</span>
              {ctx.user.role === 'admin' && (
                <span style={styles.badge}>{ctx.labels.adminRole}</span>
              )}
            </>
          ) : (
            ctx.labels.openSignIn
          )}
        </AccountMenuPrimitives.Trigger>
      )}
      <AccountMenuPrimitives.Content style={{ ...styles.panel, ...styles.stack }}>
        <div style={styles.row}>
          {ctx.user?.email && <span style={styles.text}>{ctx.user.email}</span>}
          <AccountMenuPrimitives.CloseButton target='menu' style={styles.control} />
        </div>
        {!ctx.isGuest && ctx.user?.role === 'member' && <span>{ctx.labels.memberRole}</span>}
        {ctx.isGuest && (
          <>
            <span>{ctx.labels.guestRole}</span>
            <AccountMenuPrimitives.UpgradeGuestButton style={styles.control} />
          </>
        )}
        {menuItems}
        <AccountMenuPrimitives.SignOut style={styles.control} />
        <AccountMenuPrimitives.SignOutError />
      </AccountMenuPrimitives.Content>
      <AccountMenuPrimitives.Dialog style={styles.panel}>
        <div style={styles.stack}>
          <div style={styles.row}>
            <strong id={ctx.titleId}>{ctx.labels.openSignIn}</strong>
            <AccountMenuPrimitives.CloseButton target='dialog' style={styles.control} />
          </div>
          <AppAuthPanel
            {...panel}
            showGuest={ctx.isGuest ? false : panel.showGuest}
            onAuthenticated={ctx.handleAuthenticated}
            onGuestAuthenticated={ctx.handleGuestAuthenticated}
          />
        </div>
      </AccountMenuPrimitives.Dialog>
    </>
  );
}

export function AccountMenu({
  guestUser,
  onOpenAuth,
  menuItems,
  className,
  style,
  ...panel
}: AccountMenuProps): ReactNode {
  const theme = panel.theme ?? 'auto';
  const styles = authStyles(theme);

  return (
    <AccountMenuPrimitives.Root
      guestUser={guestUser}
      labels={panel.labels}
      onOpenAuth={onOpenAuth}
      onAuthenticated={panel.onAuthenticated}
      onGuestAuthenticated={panel.onGuestAuthenticated}
      data-melara-theme={theme}
      className={className}
      style={{ ...styles.stack, ...style }}
    >
      <AccountMenuInner theme={theme} menuItems={menuItems} panel={panel} />
    </AccountMenuPrimitives.Root>
  );
}
