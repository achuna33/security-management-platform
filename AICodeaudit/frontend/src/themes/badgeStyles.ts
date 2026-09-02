import type { CSSProperties } from 'react';
import type { ThemeTokens } from './types';

export interface BadgeStyles {
  active: CSSProperties;
  inactive: CSSProperties;
  error: CSSProperties;
  link: CSSProperties;
  modalTitle: CSSProperties;
  statChip: CSSProperties;
  statChipSuccess: CSSProperties;
  statChipInfo: CSSProperties;
}

export function getBadgeStyles(tokens: ThemeTokens): BadgeStyles {
  const { color, mode } = tokens;
  return {
    active: {
      color: color.status.success,
      background: mode === 'dark' ? 'rgba(34, 197, 94, 0.12)' : '#f6ffed',
      border: `1px solid ${mode === 'dark' ? 'rgba(34, 197, 94, 0.35)' : '#b7eb8f'}`,
    },
    inactive: {
      color: color.text.tertiary,
      background: color.bg.muted,
      border: `1px solid ${color.border.default}`,
    },
    error: {
      color: color.risk.high.fg,
      background: color.risk.high.bg,
      border: `1px solid ${color.risk.high.border}`,
    },
    link: {
      cursor: 'pointer',
      color: color.primary,
      fontWeight: 500,
      fontSize: 13,
    },
    modalTitle: {
      fontWeight: 600,
      fontSize: 15,
      color: color.text.primary,
    },
    statChip: {
      display: 'inline-flex',
      alignItems: 'center',
      gap: 5,
      padding: '5px 14px',
      borderRadius: 20,
      background: color.bg.muted,
      border: `1px solid ${color.border.default}`,
      fontSize: 12,
      color: color.text.secondary,
    },
    statChipSuccess: {
      display: 'inline-flex',
      alignItems: 'center',
      gap: 5,
      padding: '5px 14px',
      borderRadius: 20,
      background: mode === 'dark' ? 'rgba(34, 197, 94, 0.12)' : '#f6ffed',
      border: `1px solid ${mode === 'dark' ? 'rgba(34, 197, 94, 0.35)' : '#b7eb8f'}`,
      fontSize: 12,
      color: color.text.secondary,
    },
    statChipInfo: {
      display: 'inline-flex',
      alignItems: 'center',
      gap: 5,
      padding: '5px 14px',
      borderRadius: 20,
      background: color.risk.low.bg,
      border: `1px solid ${color.risk.low.border}`,
      fontSize: 12,
      color: color.text.secondary,
    },
  };
}

export function badgeStyle(
  tokens: ThemeTokens,
  variant: 'active' | 'inactive' | 'error' | 'git' | 'svn' | 'default'
): CSSProperties {
  const bs = getBadgeStyles(tokens);
  if (variant === 'active') return bs.active;
  if (variant === 'inactive') return bs.inactive;
  if (variant === 'error') return bs.error;
  if (variant === 'git') {
    return {
      color: tokens.color.risk.low.fg,
      background: tokens.color.risk.low.bg,
      border: `1px solid ${tokens.color.risk.low.border}`,
    };
  }
  if (variant === 'svn') {
    return {
      color: tokens.color.secondary,
      background: tokens.mode === 'dark' ? 'rgba(168, 85, 247, 0.12)' : '#f5f3ff',
      border: `1px solid ${tokens.mode === 'dark' ? 'rgba(168, 85, 247, 0.35)' : '#ddd6fe'}`,
    };
  }
  return {
    color: tokens.color.text.secondary,
    background: tokens.color.bg.muted,
    border: `1px solid ${tokens.color.border.default}`,
  };
}
