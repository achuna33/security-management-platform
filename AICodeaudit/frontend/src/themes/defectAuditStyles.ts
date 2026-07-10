import type { CSSProperties, HTMLAttributes } from 'react';
import type { ThemeTokens } from './types';
import { getRiskTagStyle } from './riskStyles';

export interface DefectAuditStyles {
  card: CSSProperties;
  innerCard: CSSProperties;
  cardHeader: CSSProperties;
  cardHeaderSm: CSSProperties;
  sectionLabel: CSSProperties;
  listPanel: CSSProperties;
  detailBox: CSSProperties;
  badgeActive: string;
  badgeInactive: string;
  statTotal: CSSProperties;
  statHigh: CSSProperties;
  statMedium: CSSProperties;
  statLow: CSSProperties;
  statLabel: CSSProperties;
  aiResultBox: CSSProperties;
  aiConclusionBox: CSSProperties;
  connectorLine: CSSProperties;
  emptyIconColor: string;
  riskTag: (level: 'high' | 'medium' | 'low') => CSSProperties;
  callChainNodeStyle: (opts: {
    isActivePrimary: boolean;
    isActiveSecondary: boolean;
    isEndpoint: boolean;
    endpointIndex: number;
  }) => CSSProperties;
  callChainBadge: (opts: { isEndpoint: boolean; index?: number }) => CSSProperties;
  lineHighlightProps: (role: 'primary' | 'secondary') => HTMLAttributes<HTMLElement>;
}

export function getDefectAuditStyles(tokens: ThemeTokens): DefectAuditStyles {
  const { color, effect, radius, code } = tokens;

  return {
    card: {
      borderRadius: radius.lg,
      border: `1px solid ${color.border.default}`,
      boxShadow: effect.shadowSm,
      marginBottom: 16,
    },
    innerCard: {
      borderRadius: radius.md + 2,
      border: `1px solid ${color.border.default}`,
      boxShadow: 'none',
      marginBottom: 16,
    },
    cardHeader: {
      borderBottom: `1px solid ${color.border.divider}`,
      padding: '14px 20px',
    },
    cardHeaderSm: {
      borderBottom: `1px solid ${color.border.divider}`,
      padding: '12px 16px',
    },
    sectionLabel: {
      fontSize: 12,
      color: color.text.tertiary,
      fontWeight: 500,
      letterSpacing: 0.3,
    },
    listPanel: {
      border: `1px solid ${color.border.default}`,
      borderRadius: radius.md + 2,
      overflow: 'hidden',
      background: color.bg.elevated,
    },
    detailBox: {
      borderRadius: radius.md + 2,
      border: `1px solid ${color.border.default}`,
      overflow: 'hidden',
      background: color.bg.elevated,
    },
    badgeActive: color.primary,
    badgeInactive: tokens.mode === 'dark' ? '#555566' : '#d9d9d9',
    statTotal: {
      background: color.bg.muted,
      borderRadius: radius.md + 2,
      padding: '16px 14px',
      border: `1px solid ${color.border.default}`,
      textAlign: 'center',
    },
    statHigh: {
      background: color.risk.high.bg,
      borderRadius: radius.md + 2,
      padding: '16px 14px',
      border: `1px solid ${color.risk.high.border}`,
      textAlign: 'center',
    },
    statMedium: {
      background: color.risk.medium.bg,
      borderRadius: radius.md + 2,
      padding: '16px 14px',
      border: `1px solid ${color.risk.medium.border}`,
      textAlign: 'center',
    },
    statLow: {
      background: color.risk.low.bg,
      borderRadius: radius.md + 2,
      padding: '16px 14px',
      border: `1px solid ${color.risk.low.border}`,
      textAlign: 'center',
    },
    statLabel: {
      fontSize: 12,
      color: color.text.tertiary,
      marginTop: 5,
    },
    aiResultBox: {
      borderRadius: radius.md + 2,
      padding: '14px 16px',
      background: color.interactive.selectedBg,
      border: `1px solid ${color.interactive.selectedBorder}`,
      fontSize: 13,
      color: color.text.primary,
      lineHeight: 1.8,
    },
    aiConclusionBox: {
      borderRadius: radius.md + 2,
      padding: '14px 16px',
      background: tokens.mode === 'dark' ? 'rgba(34, 197, 94, 0.12)' : '#f6ffed',
      border: `1px solid ${tokens.mode === 'dark' ? 'rgba(34, 197, 94, 0.35)' : '#b7eb8f'}`,
      fontSize: 13,
      color: color.text.primary,
      lineHeight: 1.8,
    },
    connectorLine: {
      width: 1,
      height: 8,
      background: tokens.mode === 'dark' ? '#555566' : '#d9d9d9',
      margin: '0 auto',
      marginLeft: 21,
    },
    emptyIconColor: tokens.mode === 'dark' ? '#555566' : '#d9d9d9',
    riskTag: (level) => {
      const label = level === 'high' ? '高风险' : level === 'medium' ? '中风险' : '低风险';
      return getRiskTagStyle(tokens, label);
    },
    callChainNodeStyle: ({ isActivePrimary, isActiveSecondary, isEndpoint, endpointIndex }) => {
      if (isActivePrimary) {
        const hl = code.lineHighlight.primary;
        return {
          border: `1px solid ${hl.border}`,
          background: hl.bg,
          boxShadow: `inset 3px 0 0 ${hl.inset}`,
        };
      }
      if (isActiveSecondary) {
        const hl = code.lineHighlight.secondary;
        return {
          border: `1px solid ${hl.border}`,
          background: hl.bg,
          boxShadow: `inset 3px 0 0 ${hl.inset}`,
        };
      }
      if (isEndpoint) {
        const risk = endpointIndex === 0 ? color.risk.high : color.risk.medium;
        return {
          border: `1px solid ${risk.border}`,
          background: risk.bg,
        };
      }
      return {
        border: `1px solid ${color.border.default}`,
        background: color.bg.muted,
      };
    },
    callChainBadge: ({ isEndpoint, index = 0 }) => {
      if (isEndpoint) {
        const risk = index === 0 ? color.risk.high : color.risk.medium;
        return { background: risk.bg, color: risk.fg };
      }
      return { background: color.risk.low.bg, color: color.risk.low.fg };
    },
    lineHighlightProps: (role) => {
      const hl = code.lineHighlight[role];
      return {
        style: {
          display: 'block',
          backgroundColor: hl.bg,
          borderLeft: `3px solid ${hl.border}`,
        },
        'data-line-highlight': role,
      } as HTMLAttributes<HTMLElement>;
    },
  };
}
