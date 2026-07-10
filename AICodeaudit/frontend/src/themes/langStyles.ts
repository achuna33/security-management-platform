import type { CSSProperties } from 'react';
import type { ThemeTokens } from './types';

export function getLangBadgeStyle(tokens: ThemeTokens, lang: string): CSSProperties {
  const key = (lang || '').toLowerCase();
  const { color } = tokens;
  const base = (fg: string, bg: string, border: string): CSSProperties => ({
    color: fg,
    background: bg,
    border: `1px solid ${border}`,
  });

  const map: Record<string, CSSProperties> = {
    java: base(color.status.warning, color.risk.medium.bg, color.risk.medium.border),
    javascript: base(color.risk.low.fg, color.risk.low.bg, color.risk.low.border),
    typescript: base(color.primary, color.interactive.selectedBg, color.interactive.selectedBorder),
    python: base(color.status.success, tokens.mode === 'dark' ? 'rgba(34, 197, 94, 0.12)' : color.risk.low.bg, color.risk.low.border),
    'c#': base(color.secondary, tokens.mode === 'dark' ? 'rgba(168, 85, 247, 0.12)' : color.risk.low.bg, color.risk.low.border),
    cpp: base(color.status.error, color.risk.high.bg, color.risk.high.border),
    go: base(color.status.info, color.risk.low.bg, color.risk.low.border),
    php: base(color.secondary, color.interactive.selectedBg, color.interactive.selectedBorder),
  };

  return map[key] ?? {
    color: color.text.secondary,
    background: color.bg.muted,
    border: `1px solid ${color.border.default}`,
  };
}
