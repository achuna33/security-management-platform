import type { ThemeTokens } from './types';

export function getDiffLineStyle(tokens: ThemeTokens, line: string): { bg: string; color: string } {
  const { color, mode } = tokens;
  if (line.startsWith('@@')) {
    return {
      bg: color.interactive.selectedBg,
      color: color.primary,
    };
  }
  if (line.startsWith('+') && !line.startsWith('+++')) {
    return {
      bg: mode === 'dark' ? 'rgba(34, 197, 94, 0.12)' : color.risk.low.bg,
      color: color.status.success,
    };
  }
  if (line.startsWith('-') && !line.startsWith('---')) {
    return {
      bg: color.risk.high.bg,
      color: color.risk.high.fg,
    };
  }
  return { bg: 'transparent', color: color.text.primary };
}

export function getDiffStatColor(tokens: ThemeTokens, kind: 'info' | 'add' | 'remove'): string {
  if (kind === 'add') return tokens.color.status.success;
  if (kind === 'remove') return tokens.color.status.error;
  return tokens.color.primary;
}
