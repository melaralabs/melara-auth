import type { CSSProperties } from 'react';

export type MelaraScaleTheme = 'light' | 'dark' | 'auto';
export type MelaraButtonVariant =
  | 'default'
  | 'minimal'
  | 'branded'
  | 'icon'
  | 'brand-light'
  | 'brand-dark';

interface MelaraThemeTokens {
  readonly surface: string;
  readonly ink: string;
  readonly border: string;
  readonly markTile: string;
  readonly markGlyph: string;
  readonly colorScheme: 'light' | 'dark' | 'light dark';
}

export const MELARA_SCALE = {
  space: {
    xs: '0.5rem',
    sm: '0.75rem',
    md: '1rem',
  },
  size: {
    controlHeight: '2.5rem',
    markBox: 22,
    markTileRadius: 5,
  },
  radius: {
    control: '0.5rem',
  },
  stroke: {
    hairline: '1px',
    none: '0',
  },
  surface: {
    transparent: 'transparent',
  },
  opacity: {
    interactive: 1,
    disabled: 0.6,
  },
  typography: {
    family: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
    bodySize: '0.875rem',
    weightMedium: 500,
    lineHeight: 1.25,
  },
  motion: {
    fast: '140ms ease',
  },
  themes: {
    light: {
      surface: '#ffffff',
      ink: '#0a0a0a',
      border: 'rgba(10, 10, 10, 0.16)',
      markTile: '#0a0a0a',
      markGlyph: '#ffffff',
      colorScheme: 'light',
    },
    dark: {
      surface: '#141414',
      ink: '#ffffff',
      border: 'rgba(255, 255, 255, 0.2)',
      markTile: '#ffffff',
      markGlyph: '#0a0a0a',
      colorScheme: 'dark',
    },
    auto: {
      surface: 'light-dark(#ffffff, #141414)',
      ink: 'light-dark(#0a0a0a, #ffffff)',
      border: 'light-dark(rgba(10, 10, 10, 0.16), rgba(255, 255, 255, 0.2))',
      markTile: 'light-dark(#0a0a0a, #ffffff)',
      markGlyph: 'light-dark(#ffffff, #0a0a0a)',
      colorScheme: 'light dark',
    },
  } satisfies Record<MelaraScaleTheme, MelaraThemeTokens>,
} as const;

export interface AuthStyleSheet {
  readonly panel: CSSProperties;
  readonly control: CSSProperties;
  readonly stack: CSSProperties;
  readonly row: CSSProperties;
  readonly avatar: CSSProperties;
  readonly text: CSSProperties;
  readonly badge: CSSProperties;
  readonly fieldset: CSSProperties;
}

const styleCache = new Map<MelaraScaleTheme, AuthStyleSheet>();

export function authStyles(theme: MelaraScaleTheme): AuthStyleSheet {
  const cached = styleCache.get(theme);
  if (cached) {
    return cached;
  }
  const { space, size, radius, stroke, typography, themes } = MELARA_SCALE;
  const { surface, ink, border, colorScheme } = themes[theme];
  const container: CSSProperties = {
    colorScheme,
    backgroundColor: surface,
    color: ink,
    fontFamily: typography.family,
    fontSize: typography.bodySize,
    lineHeight: typography.lineHeight,
  };
  const panel: CSSProperties = {
    ...container,
    padding: space.md,
    border: `${stroke.hairline} solid ${border}`,
    borderRadius: radius.control,
  };
  const control: CSSProperties = {
    ...container,
    boxSizing: 'border-box',
    minHeight: size.controlHeight,
    paddingInline: space.sm,
    border: `${stroke.hairline} solid ${border}`,
    borderRadius: radius.control,
  };
  const stack: CSSProperties = { display: 'grid', gap: space.sm, minWidth: 'min-content' };
  const row: CSSProperties = {
    display: 'flex',
    alignItems: 'center',
    flexWrap: 'wrap',
    gap: space.xs,
  };
  const avatar: CSSProperties = {
    display: 'inline-grid',
    placeItems: 'center',
    width: size.controlHeight,
    height: size.controlHeight,
    borderRadius: radius.control,
    backgroundColor: themes[theme].markTile,
    color: themes[theme].markGlyph,
    objectFit: 'cover',
  };
  const text: CSSProperties = { overflowWrap: 'anywhere' };
  const badge: CSSProperties = {
    border: `${stroke.hairline} solid ${border}`,
    borderRadius: radius.control,
    paddingInline: space.xs,
    fontWeight: typography.weightMedium,
  };
  const fieldset: CSSProperties = {
    border: 0,
    margin: 0,
    padding: 0,
    ...row,
  };
  const sheet: AuthStyleSheet = Object.freeze({
    panel,
    control,
    stack,
    row,
    avatar,
    text,
    badge,
    fieldset,
  });
  styleCache.set(theme, sheet);
  return sheet;
}
