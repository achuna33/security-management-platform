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

/**
 * 全局页面样式基线：紧凑页头（17px 标题）、扁平卡片、等宽数据数字。
 * 图表/占位统一使用「示波器网格」签名底纹。
 */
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

  const gridLine =
    tokens.mode === 'dark' ? 'rgba(255, 255, 255, 0.05)' : hexToRgba(color.primary, 0.05);

  return {
    pageTitle: {
      fontWeight: 600,
      marginTop: 0,
      marginBottom: 16,
      color: color.text.primary,
      fontSize: 26,
      letterSpacing: 0,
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
      backgroundImage: `linear-gradient(to right, ${gridLine} 1px, transparent 1px), linear-gradient(to bottom, ${gridLine} 1px, transparent 1px)`,
      backgroundSize: '24px 24px',
      backgroundColor: color.bg.muted,
      borderRadius: radius.sm,
    },
    link: {
      cursor: 'pointer',
      color: color.primary,
      fontWeight: 500,
      fontSize: 13,
    },
    pageHeaderIcon: {
      width: 36,
      height: 36,
      background: color.interactive.selectedBg,
      border: `1px solid ${color.interactive.selectedBorder}`,
      borderRadius: radius.sm,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      flexShrink: 0,
    },
    statCard: () => ({
      background: color.bg.surface,
      border: `1px solid ${color.border.default}`,
      borderRadius: radius.lg,
      boxShadow: effect.shadowSm,
    }),
    statValue: {
      fontSize: 26,
      fontWeight: 700,
      color: color.text.primary,
      fontFamily: 'var(--font-mono)',
      fontVariantNumeric: 'tabular-nums',
      letterSpacing: '-0.5px',
      lineHeight: 1.1,
    },
    activeStatusTag: {
      fontSize: 11,
      padding: '1px 8px',
      borderRadius: 4,
      fontWeight: 500,
      color: color.status.success,
      background: tokens.mode === 'dark' ? 'rgba(79, 174, 127, 0.12)' : '#F0FAF4',
      border: `1px solid ${tokens.mode === 'dark' ? 'rgba(79, 174, 127, 0.35)' : '#C8E8D5'}`,
    },
    inactiveStatusTag: {
      fontSize: 11,
      padding: '1px 8px',
      borderRadius: 4,
      fontWeight: 500,
      color: color.text.tertiary,
      background: color.bg.muted,
      border: `1px solid ${color.border.default}`,
    },
  };
}
