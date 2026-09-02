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
html, body, #root { height: 100%; }
body { background: ${T.bg}; }
.audit-root {
  font-family: ${T.fontSans};
  color: ${T.text};
  background: ${T.bg};
  height: calc(100vh - 114px);
  min-height: 640px;
}
.audit-workbench {
  display: grid;
  grid-template-columns: minmax(280px, 320px) minmax(0, 1fr);
  height: 100%;
  min-height: 0;
  overflow: hidden;
}
.ai-audit-workbench-sidebar {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  overflow: hidden;
  background: ${T.bgPanel};
  border-right: 1px solid ${T.border};
}
.ai-audit-workbench-sidebar-inner {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 14px 14px 10px;
}
.ai-audit-workbench-sidebar-footer {
  flex-shrink: 0;
  border-top: 1px solid ${T.border};
  padding: 10px 14px 12px;
  background: ${T.bgSurface};
}
.audit-main {
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  background: linear-gradient(180deg, ${T.bg} 0%, ${T.bgPanel} 100%);
}
.audit-topbar {
  flex-shrink: 0;
  min-height: 66px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 14px 20px;
  border-bottom: 1px solid ${T.border};
  background: ${T.bgPanel};
  backdrop-filter: blur(10px);
}
.audit-topbar-title {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.audit-topbar-line {
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.audit-topbar-title-text {
  font-size: 18px;
  font-weight: 700;
  color: ${T.text};
  letter-spacing: 0;
}
.audit-topbar-subtext {
  font-size: 12px;
  color: ${T.textMuted};
  line-height: 1.5;
}
.audit-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid ${T.border};
  background: ${T.bgSurface};
  color: ${T.textSub};
  font-size: 11px;
  font-family: ${T.fontMono};
  white-space: nowrap;
}
.audit-pill--accent {
  border-color: ${T.accent};
  background: ${T.blueDim};
  color: ${T.text};
}
.audit-pill--success {
  border-color: ${T.green};
  background: ${T.greenDim};
  color: ${T.green};
}
.audit-pill--warn {
  border-color: ${T.orange};
  background: ${T.orangeDim};
  color: ${T.orange};
}
.audit-pill--danger {
  border-color: ${T.red};
  background: ${T.redDim};
  color: ${T.red};
}
.audit-content {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  padding: 16px 20px 0;
  gap: 14px;
}
.audit-summary-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
.audit-summary-card {
  min-width: 0;
  border: 1px solid ${T.border};
  border-radius: 10px;
  background: ${T.bgSurface};
  padding: 12px 14px;
}
.audit-summary-label {
  font-size: 11px;
  color: ${T.textMuted};
  font-family: ${T.fontMono};
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.audit-summary-value {
  margin-top: 8px;
  font-size: 15px;
  font-weight: 700;
  color: ${T.text};
  line-height: 1.35;
  word-break: break-word;
}
.audit-summary-sub {
  margin-top: 4px;
  font-size: 12px;
  color: ${T.textMuted};
  line-height: 1.5;
}
.audit-chat-stage {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 12px;
  overflow: hidden;
}
.audit-intro-panel {
  border: 1px solid ${T.border};
  border-radius: 12px;
  background: ${T.bgSurface};
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.audit-intro-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.audit-intro-title {
  font-size: 16px;
  font-weight: 700;
  color: ${T.text};
}
.audit-intro-subtitle {
  margin-top: 6px;
  font-size: 12px;
  color: ${T.textMuted};
  line-height: 1.6;
}
.audit-action-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.audit-action-chip {
  border: 1px solid ${T.border};
  background: ${T.bgPanel};
  color: ${T.textSub};
  border-radius: 999px;
  padding: 6px 12px;
  font-size: 12px;
  cursor: pointer;
  transition: all 0.15s ease;
}
.audit-action-chip:hover {
  border-color: ${T.accent};
  color: ${T.text};
  background: ${T.blueDim};
}
.audit-message-list {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  padding: 8px 4px 2px 0;
}
.audit-message-row {
  display: flex;
  gap: 10px;
  margin-bottom: 18px;
}
.audit-message-row.is-user {
  flex-direction: row-reverse;
}
.audit-message-badge {
  flex-shrink: 0;
  padding-top: 4px;
}
.audit-message-body {
  min-width: 0;
  max-width: min(920px, 100%);
}
.audit-message-body.is-user {
  margin-left: auto;
}
.audit-message-meta {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 6px;
  flex-wrap: wrap;
}
.audit-message-card {
  border-radius: 12px;
  border: 1px solid ${T.borderSub};
  padding: 12px 14px;
  font-size: 13px;
  line-height: 1.75;
  white-space: pre-wrap;
  word-break: break-word;
  color: ${T.text};
  background: ${T.bgSurface};
  box-shadow: 0 1px 0 rgba(15, 23, 42, 0.03);
}
.audit-message-card.is-user {
  background: ${T.blueDim};
  border-color: ${T.accentDim};
}
.audit-message-card.is-progress {
  background: ${T.orangeDim};
  border-color: ${T.orange}40;
}
.audit-message-card.is-system {
  background: ${T.bgPanel};
  color: ${T.textSub};
}
.audit-message-card.is-error {
  background: ${T.redDim};
  border-color: ${T.red}40;
}
.audit-message-thinking {
  margin-bottom: 10px;
  padding-bottom: 10px;
  border-bottom: 1px dashed ${T.border};
  color: ${T.textSub};
  font-size: 12px;
  line-height: 1.7;
  white-space: pre-wrap;
  word-break: break-word;
}
.audit-input-shell {
  flex-shrink: 0;
  padding: 0 20px 16px;
}
.audit-input-panel {
  border-top: 1px solid ${T.border};
  background: ${T.bgPanel};
  border-radius: 12px 12px 0 0;
  overflow: hidden;
  box-shadow: 0 -6px 24px rgba(15, 23, 42, 0.04);
}
.audit-progress-drawer {
  flex-shrink: 0;
  border-top: 1px solid ${T.borderSub};
  background: ${T.bgSurface};
  padding: 12px 18px 14px;
}
.audit-progress-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
}
.audit-progress-title {
  font-size: 11px;
  font-family: ${T.fontMono};
  letter-spacing: 0.08em;
  color: ${T.textMuted};
  text-transform: uppercase;
}
.audit-progress-body {
  border: 1px solid ${T.border};
  border-radius: 10px;
  background: ${T.bgPanel};
  padding: 10px 12px;
}
.audit-muted-box {
  border-radius: 10px;
  border: 1px solid ${T.border};
  background: ${T.bgSurface};
  padding: 10px 12px;
}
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
@media (max-width: 1360px) {
  .audit-workbench {
    grid-template-columns: 280px minmax(0, 1fr);
  }
  .audit-summary-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 900px) {
  .audit-workbench {
    grid-template-columns: 1fr;
    height: auto;
    min-height: 100%;
    overflow: visible;
  }
  .ai-audit-workbench-sidebar {
    order: 2;
    max-height: 360px;
    border-right: none;
    border-top: 1px solid ${T.border};
    border-bottom: 1px solid ${T.border};
  }
  .audit-main {
    order: 1;
    height: calc(100vh - 114px);
    min-height: 620px;
  }
  .audit-content {
    padding: 14px 14px 0;
  }
  .audit-input-shell {
    padding: 0 14px 14px;
  }
}
@media (max-width: 820px) {
  .audit-topbar {
    align-items: flex-start;
    padding: 12px 14px;
  }
  .audit-summary-grid {
    grid-template-columns: 1fr;
  }
  .audit-message-body {
    max-width: 100%;
  }
  .audit-message-row {
    gap: 8px;
  }
}
`;
}
