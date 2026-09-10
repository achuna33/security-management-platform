import type { SkinId, ThemeTokens } from './types';

function hexToRgba(hex: string, alpha: number): string {
  const normalized = hex.replace('#', '');
  if (normalized.length !== 6) return hex;
  const r = parseInt(normalized.slice(0, 2), 16);
  const g = parseInt(normalized.slice(2, 4), 16);
  const b = parseInt(normalized.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

export function applyCssVariables(skinId: SkinId, tokens: ThemeTokens): void {
  const root = document.documentElement;
  root.setAttribute('data-skin', skinId);
  root.style.colorScheme = tokens.mode;

  const gridLine =
    tokens.mode === 'dark' ? 'rgba(255, 255, 255, 0.045)' : hexToRgba(tokens.color.primary, 0.05);

  const vars: Record<string, string> = {
    '--color-primary': tokens.color.primary,
    '--color-primary-hover': tokens.color.primaryHover,
    '--color-secondary': tokens.color.secondary,
    '--color-bg-page': tokens.color.bg.page,
    '--color-bg-surface': tokens.color.bg.surface,
    '--color-bg-elevated': tokens.color.bg.elevated,
    '--color-bg-overlay': tokens.color.bg.overlay,
    '--color-bg-muted': tokens.color.bg.muted,
    '--color-text-primary': tokens.color.text.primary,
    '--color-text-secondary': tokens.color.text.secondary,
    '--color-text-tertiary': tokens.color.text.tertiary,
    '--color-text-inverse': tokens.color.text.inverse,
    '--color-border-default': tokens.color.border.default,
    '--color-border-subtle': tokens.color.border.subtle,
    '--color-status-error': tokens.color.status.error,
    '--color-status-warning': tokens.color.status.warning,
    '--color-status-success': tokens.color.status.success,
    '--color-status-info': tokens.color.status.info,
    '--color-risk-high-fg': tokens.color.risk.high.fg,
    '--color-risk-high-bg': tokens.color.risk.high.bg,
    '--color-risk-medium-fg': tokens.color.risk.medium.fg,
    '--color-risk-medium-bg': tokens.color.risk.medium.bg,
    '--color-risk-low-fg': tokens.color.risk.low.fg,
    '--color-risk-low-bg': tokens.color.risk.low.bg,
    '--color-interactive-selected-bg': tokens.color.interactive.selectedBg,
    '--color-interactive-selected-border': tokens.color.interactive.selectedBorder,
    '--color-interactive-hover-bg': tokens.color.interactive.hoverBg,
    '--effect-glass-blur': tokens.effect.glassBlur,
    '--effect-shadow-sm': tokens.effect.shadowSm,
    '--effect-shadow-md': tokens.effect.shadowMd,
    '--effect-gradient-primary': tokens.effect.gradientPrimary,
    '--effect-gradient-bg': tokens.effect.gradientBg,
    '--effect-gradient-accent': tokens.effect.gradientAccent,
    '--effect-focus-ring': hexToRgba(tokens.color.primary, 0.2),
    '--grid-line': gridLine,
    '--radius-sm': `${tokens.radius.sm}px`,
    '--radius-md': `${tokens.radius.md}px`,
    '--radius-lg': `${tokens.radius.lg}px`,
    '--code-bg': tokens.code.bg,
    '--scrollbar-thumb': tokens.mode === 'dark' ? '#39424f' : '#c6cdd8',
    '--scrollbar-thumb-hover': tokens.mode === 'dark' ? '#4a5464' : '#aab3c2',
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
