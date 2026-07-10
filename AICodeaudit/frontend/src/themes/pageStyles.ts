import type { CSSProperties } from 'react';
import type { ThemeTokens } from './types';

export interface PageStyles {
  pageTitle: CSSProperties;
  card: CSSProperties;
  chartPlaceholder: CSSProperties;
  link: CSSProperties;
  pageHeaderIcon: CSSProperties;
  statCard: (variant: 'primary' | 'secondary' | 'error' | 'success') => CSSProperties;
  statValue: CSSProperties;
  activeStatusTag: CSSProperties;
  inactiveStatusTag: CSSProperties;
}

function hexToRgba(hex: string, alpha: number): string {
  const normalized = hex.replace('#', '');
  if (normalized.length !== 6) return hex;
  const r = parseInt(normalized.slice(0, 2), 16);
  const g = parseInt(normalized.slice(2, 4), 16);
  const b = parseInt(normalized.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

export function getPageStyles(tokens: ThemeTokens): PageStyles {
  const { color, effect, radius } = tokens;

  const statVariants = {
    primary: color.primary,
    secondary: color.secondary,
    error: color.status.error,
    success: color.status.success,
  } as const;

  return {
    pageTitle: {
      fontWeight: 700,
      marginBottom: 32,
      color: color.text.primary,
      fontSize: 22,
      letterSpacing: 0.2,
    },
    card: {
      borderRadius: radius.lg,
      border: `1px solid ${color.border.default}`,
      boxShadow: effect.shadowSm,
    },
    chartPlaceholder: {
      width: '100%',
      height: 200,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      background: tokens.mode === 'dark' ? 'rgba(255,255,255,0.03)' : color.bg.muted,
      borderRadius: radius.sm,
    },
    link: {
      cursor: 'pointer',
      color: color.primary,
      fontWeight: 500,
      fontSize: 13,
    },
    pageHeaderIcon: {
      width: 40,
      height: 40,
      background: color.interactive.selectedBg,
      borderRadius: radius.md + 2,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      flexShrink: 0,
    },
    statCard: (variant) => {
      const base = statVariants[variant];
      return {
        background: `linear-gradient(135deg, ${hexToRgba(base, 0.1)} 0%, ${hexToRgba(base, 0.04)} 100%)`,
        border: `1px solid ${hexToRgba(base, 0.2)}`,
        borderRadius: radius.lg,
        boxShadow: effect.shadowSm,
      };
    },
    statValue: {
      fontSize: 32,
      fontWeight: 700,
      color: color.text.primary,
    },
    activeStatusTag: {
      fontSize: 11,
      padding: '2px 8px',
      borderRadius: 4,
      fontWeight: 500,
      color: color.status.success,
      background: tokens.mode === 'dark' ? 'rgba(34, 197, 94, 0.12)' : '#f6ffed',
      border: `1px solid ${tokens.mode === 'dark' ? 'rgba(34, 197, 94, 0.35)' : '#b7eb8f'}`,
    },
    inactiveStatusTag: {
      fontSize: 11,
      padding: '2px 8px',
      borderRadius: 4,
      fontWeight: 500,
      color: color.text.tertiary,
      background: color.bg.muted,
      border: `1px solid ${color.border.default}`,
    },
  };
}
