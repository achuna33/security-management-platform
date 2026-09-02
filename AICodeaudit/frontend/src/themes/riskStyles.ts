import type { CSSProperties } from 'react';
import type { ThemeTokens } from './types';

export type RiskLevel = 'high' | 'medium' | 'low';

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
