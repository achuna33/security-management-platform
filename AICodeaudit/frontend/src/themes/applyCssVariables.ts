import type { SkinId, ThemeTokens } from './types';

export function applyCssVariables(skinId: SkinId, tokens: ThemeTokens): void {
  const root = document.documentElement;
  root.setAttribute('data-skin', skinId);
  root.style.colorScheme = tokens.mode;

  const vars: Record<string, string> = {
    '--color-primary': tokens.color.primary,
    '--color-primary-hover': tokens.color.primaryHover,
    '--color-secondary': tokens.color.secondary,
    '--color-bg-page': tokens.color.bg.page,
    '--color-bg-surface': tokens.color.bg.surface,
    '--color-bg-elevated': tokens.color.bg.elevated,
    '--color-bg-overlay': tokens.color.bg.overlay,
    '--color-text-primary': tokens.color.text.primary,
    '--color-text-secondary': tokens.color.text.secondary,
    '--color-text-inverse': tokens.color.text.inverse,
    '--color-border-default': tokens.color.border.default,
    '--color-border-subtle': tokens.color.border.subtle,
    '--color-status-error': tokens.color.status.error,
    '--color-status-warning': tokens.color.status.warning,
    '--color-status-success': tokens.color.status.success,
    '--color-status-info': tokens.color.status.info,
    '--effect-glass-blur': tokens.effect.glassBlur,
    '--effect-shadow-sm': tokens.effect.shadowSm,
    '--effect-shadow-md': tokens.effect.shadowMd,
    '--effect-gradient-primary': tokens.effect.gradientPrimary,
    '--effect-gradient-bg': tokens.effect.gradientBg,
    '--effect-gradient-accent': tokens.effect.gradientAccent,
    '--radius-sm': `${tokens.radius.sm}px`,
    '--radius-md': `${tokens.radius.md}px`,
    '--radius-lg': `${tokens.radius.lg}px`,
    '--code-bg': tokens.code.bg,
  };

  Object.entries(vars).forEach(([key, value]) => {
    root.style.setProperty(key, value);
  });
}

export function readStoredSkinId(): SkinId | null {
  try {
    const stored = localStorage.getItem('ui.skin');
    if (stored === 'default-light' || stored === 'default-dark' || stored === 'soft-light') {
      return stored;
    }
  } catch {
    // ignore
  }
  return null;
}

export function persistSkinId(skinId: SkinId): void {
  try {
    localStorage.setItem('ui.skin', skinId);
  } catch {
    // ignore
  }
}
