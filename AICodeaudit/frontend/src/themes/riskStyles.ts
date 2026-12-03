import type { CSSProperties } from 'react';
import { severityTokenKey } from '../utils/severityDisplay';
import type { ThemeTokens } from './types';

export type RiskLevel = 'high' | 'medium' | 'low';

/**
 * 严重度（CRITICAL / HIGH / MEDIUM / LOW，大小写与别名先归一）→ 标签样式。
 * 「严重」用独立的 critical 色阶，不再与「高危」共用一种颜色；未知严重度归低危色系。
 */
export function getSeverityTagStyle(tokens: ThemeTokens, severity?: string | null): CSSProperties {
  const r = tokens.color.risk[severityTokenKey(severity)];
  return {
    color: r.fg,
    background: r.bg,
    border: `1px solid ${r.border}`,
    borderRadius: 4,
  };
}

export function getRiskTagStyle(tokens: ThemeTokens, risk: string): CSSProperties {
  const level: RiskLevel =
    risk === '高风险' ? 'high' : risk === '中风险' ? 'medium' : 'low';
  const r = tokens.color.risk[level];
  return {
    color: r.fg,
    background: r.bg,
    border: `1px solid ${r.border}`,
    borderRadius: 4,
  };
}

export function getTypeTagStyle(tokens: ThemeTokens, color: string): CSSProperties {
  const level: RiskLevel =
    color === 'red' ? 'high' : color === 'orange' ? 'medium' : 'low';
  const r = tokens.color.risk[level];
  return {
    color: r.fg,
    background: r.bg,
    border: `1px solid ${r.border}`,
    borderRadius: 4,
  };
}
