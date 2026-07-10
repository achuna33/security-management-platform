import type { ThemeTokens } from './types';

export interface AiAuditTokens {
  bg: string;
  bgPanel: string;
  bgSurface: string;
  bgHover: string;
  border: string;
  borderSub: string;
  text: string;
  textSub: string;
  textMuted: string;
  accent: string;
  accentDim: string;
  green: string;
  greenDim: string;
  orange: string;
  orangeDim: string;
  red: string;
  redDim: string;
  blue: string;
  blueDim: string;
  fontSans: string;
  fontMono: string;
  radius: string;
  radiusMd: string;
}

export function buildAiAuditTokens(tokens: ThemeTokens): AiAuditTokens {
  const { color, mode, radius } = tokens;
  const isDark = mode === 'dark';
  return {
    bg: color.bg.page,
    bgPanel: color.bg.surface,
    bgSurface: color.bg.elevated,
    bgHover: color.interactive.hoverBg,
    border: color.border.default,
    borderSub: color.border.subtle,
    text: color.text.primary,
    textSub: color.text.secondary,
    textMuted: color.text.tertiary,
    accent: color.primary,
    accentDim: isDark ? `${color.primary}33` : `${color.primary}22`,
    green: color.status.success,
    greenDim: color.risk.low.bg,
    orange: color.status.warning,
    orangeDim: isDark ? 'rgba(217, 119, 6, 0.12)' : '#fff7ed',
    red: color.status.error,
    redDim: color.risk.high.bg,
    blue: color.primary,
    blueDim: isDark ? 'rgba(37, 99, 235, 0.12)' : '#eff6ff',
    fontSans: `-apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif`,
    fontMono: `'JetBrains Mono', 'Fira Code', monospace`,
    radius: `${radius.sm}px`,
    radiusMd: `${radius.md}px`,
  };
}

export function buildAiAuditGlobalCss(T: AiAuditTokens): string {
  return `
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600&family=DM+Mono:wght@400;500&display=swap');
* { box-sizing: border-box; }
body { background: ${T.bg}; }
.audit-root { font-family: ${T.fontSans}; color: ${T.text}; background: ${T.bg}; min-height: 100vh; }
.audit-scroll::-webkit-scrollbar { width: 4px; }
.audit-scroll::-webkit-scrollbar-track { background: transparent; }
.audit-scroll::-webkit-scrollbar-thumb { background: ${T.border}; border-radius: 99px; }
@keyframes cur { 0%,100%{opacity:1} 50%{opacity:0} }
.cursor-blink { display:inline-block; width:2px; height:1em; background:${T.accent}; margin-left:2px; vertical-align:text-bottom; animation:cur 1s step-end infinite; }
.ant-select-selector { background: ${T.bgSurface} !important; border-color: ${T.border} !important; color: ${T.text} !important; border-radius: ${T.radius} !important; }
.ant-select-dropdown { background: ${T.bgPanel} !important; border: 1px solid ${T.border}; border-radius: ${T.radiusMd}; }
.ant-select-item { color: ${T.textSub} !important; font-family: ${T.fontMono}; font-size: 12px; }
.ant-select-item-option-selected { background: ${T.bgHover} !important; color: ${T.text} !important; }
.ant-select-item-option-active { background: ${T.bgHover} !important; }
.ant-select-arrow { color: ${T.textMuted} !important; }
.ant-select-clear { background: ${T.bgSurface} !important; color: ${T.textMuted} !important; }
.ant-select-selection-placeholder { color: ${T.textMuted} !important; font-family: ${T.fontMono}; font-size: 12px; }
.ant-select-selection-item { color: ${T.text} !important; font-family: ${T.fontMono}; font-size: 12px; }
.ant-progress-inner { background: ${T.bgSurface} !important; }
.ant-btn { border-radius: ${T.radius} !important; font-family: ${T.fontSans} !important; font-size: 12px !important; font-weight: 500 !important; }
.ant-btn-default { background: transparent !important; border-color: ${T.border} !important; color: ${T.textSub} !important; }
.ant-btn-default:hover { border-color: ${T.accent} !important; color: ${T.text} !important; }
.ant-btn-primary { background: ${T.accent} !important; border-color: ${T.accent} !important; color: #ffffff !important; }
.ant-btn-primary:hover { opacity: 0.88 !important; }
.ant-btn-primary:disabled { background: ${T.accentDim} !important; color: ${T.textMuted} !important; border-color: transparent !important; }
.ant-btn-dangerous { background: transparent !important; border-color: ${T.red} !important; color: ${T.red} !important; }
.ant-btn-dangerous:hover { background: ${T.redDim} !important; }
.ant-collapse { background: transparent !important; border: 1px solid ${T.border} !important; border-radius: ${T.radius} !important; }
.ant-collapse-header { background: ${T.bgSurface} !important; color: ${T.textSub} !important; font-size: 12px !important; font-weight: 500 !important; border-radius: ${T.radius} !important; }
.ant-collapse-content { background: ${T.bgPanel} !important; border-top: 1px solid ${T.border} !important; }
.ant-collapse-content-box { padding: 12px !important; }
.ant-input, .ant-input-textarea textarea { background: ${T.bgSurface} !important; border-color: ${T.border} !important; color: ${T.text} !important; border-radius: ${T.radius} !important; font-family: ${T.fontSans} !important; }
.ant-input:focus, .ant-input-textarea textarea:focus { border-color: ${T.textMuted} !important; box-shadow: none !important; }
.ant-input::placeholder, .ant-input-textarea textarea::placeholder { color: ${T.textMuted} !important; }
.ant-switch { background: ${T.border} !important; }
.ant-switch-checked { background: ${T.green} !important; }
.sidebar-section-title {
  font-family: ${T.fontMono};
  font-size: 10px;
  font-weight: 500;
  letter-spacing: 0.12em;
  text-transform: uppercase;
  color: ${T.textMuted};
  padding: 0 0 8px 0;
  margin: 0 0 8px 0;
  border-bottom: 1px solid ${T.borderSub};
}
`;
}
