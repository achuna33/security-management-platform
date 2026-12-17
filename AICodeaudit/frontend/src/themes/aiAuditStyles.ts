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
  /* 左侧配置面板已收敛到项目配置页；选定项目后由会话面板占左列（多会话） */
  grid-template-columns: minmax(0, 1fr);
  height: 100%;
  min-height: 0;
  overflow: hidden;
}
.audit-workbench.with-session-panel {
  /* 2026-12-17 整改 C2：264px 下自动标题「批量审计 · 12-11 07:55」被截成「…07:…」，放宽到 304px */
  grid-template-columns: 304px minmax(0, 1fr);
}
.audit-session-panel {
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  border-right: 1px solid ${T.border};
  background: ${T.bgPanel};
  overflow: hidden;
}
.audit-session-panel-head {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 12px 12px 10px;
  border-bottom: 1px solid ${T.border};
}
.audit-session-panel-title {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 12px;
  font-weight: 700;
  font-family: ${T.fontMono};
  letter-spacing: 0.06em;
  color: ${T.text};
}
.audit-session-panel-count {
  padding: 1px 7px;
  border-radius: 999px;
  border: 1px solid ${T.border};
  font-size: 10px;
  color: ${T.textMuted};
}
.audit-session-list {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 10px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.audit-session-item {
  position: relative;
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 8px 8px 8px 10px;
  border: 1px solid ${T.border};
  border-radius: 8px;
  background: ${T.bgSurface};
  transition: border-color 0.15s ease, background 0.15s ease;
}
.audit-session-item:hover { border-color: ${T.textMuted}; }
.audit-session-item.is-active { border-left-width: 3px; }
.audit-session-item-main { min-width: 0; flex: 1; }
.audit-session-item-title {
  font-size: 12px;
  line-height: 1.5;
  color: ${T.text};
  /* 重命名后的长标题允许折到两行，再超出才省略 */
  display: -webkit-box;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  line-clamp: 2;
  overflow: hidden;
  word-break: break-word;
}
.audit-session-item-meta {
  margin-top: 2px;
  font-size: 10px;
  font-family: ${T.fontMono};
  color: ${T.textMuted};
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.audit-session-group-title {
  padding: 6px 2px 0;
  font-size: 10px;
  font-family: ${T.fontMono};
  letter-spacing: 0.06em;
  color: ${T.textMuted};
}
.audit-session-item-actions {
  display: inline-flex;
  align-items: center;
  flex-shrink: 0;
  opacity: 0.45;
  transition: opacity 0.15s ease;
}
.audit-session-item:hover .audit-session-item-actions { opacity: 1; }
.audit-session-item-actions .ant-btn { padding: 2px 4px; }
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
/* 顶栏右侧操作保持一行：窄窗口下由左侧的项目标签让行，而不是把按钮拆成两排；手机宽度才允许再折行 */
.audit-topbar-actions {
  flex: none;
}
@media (max-width: 560px) {
  .audit-topbar-actions {
    flex: 0 1 auto;
  }
}
.audit-topbar-title-text {
  font-size: 18px;
  font-weight: 700;
  color: ${T.text};
  letter-spacing: 0;
}
.audit-back-btn {
  flex-shrink: 0;
  margin-left: -7px;
  font-size: 12px;
  color: ${T.textMuted};
}
.audit-back-btn:hover {
  color: ${T.text};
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
.audit-markdown > :first-child { margin-top: 0; }
.audit-markdown > :last-child { margin-bottom: 0; }
.audit-markdown h1, .audit-markdown h2, .audit-markdown h3, .audit-markdown h4 {
  margin: 14px 0 8px;
  font-weight: 600;
  line-height: 1.4;
}
.audit-markdown h1 { font-size: 16px; }
.audit-markdown h2 { font-size: 14.5px; }
.audit-markdown h3 { font-size: 13.5px; }
.audit-markdown p { margin: 6px 0; }
.audit-markdown ul, .audit-markdown ol { margin: 6px 0; padding-left: 20px; }
.audit-markdown li { margin: 3px 0; }
.audit-markdown a { color: ${T.accent}; text-decoration: none; }
.audit-markdown a:hover { text-decoration: underline; }
.audit-markdown code {
  font-family: ${T.fontMono};
  font-size: 12px;
  padding: 1px 5px;
  border-radius: 4px;
  background: ${T.bgPanel};
  border: 1px solid ${T.borderSub};
}
.audit-markdown pre {
  margin: 8px 0;
  padding: 10px 12px;
  border-radius: ${T.radius};
  background: ${T.bgPanel};
  border: 1px solid ${T.borderSub};
  overflow-x: auto;
}
.audit-markdown pre code { background: none; border: none; padding: 0; }
.audit-markdown blockquote {
  margin: 8px 0;
  padding: 4px 12px;
  border-left: 3px solid ${T.borderSub};
  color: ${T.textSub};
}
.audit-markdown table {
  margin: 8px 0;
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  display: block;
  overflow-x: auto;
}
.audit-markdown th, .audit-markdown td {
  border: 1px solid ${T.borderSub};
  padding: 5px 10px;
  text-align: left;
  white-space: nowrap;
}
.audit-markdown th {
  font-family: ${T.fontMono};
  font-size: 10.5px;
  letter-spacing: 0.05em;
  color: ${T.textMuted};
  background: ${T.bgPanel};
}
.audit-markdown td { color: ${T.textSub}; }
.audit-markdown hr { border: none; border-top: 1px solid ${T.borderSub}; margin: 10px 0; }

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
  position: relative;
  border: 1px solid ${T.border};
  border-radius: 10px;
  background: ${T.bgSurface};
  padding: 7px 14px;
  display: flex;
  align-items: center;
}
.audit-intro-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  width: 100%;
}
.audit-intro-title {
  font-size: 12px;
  font-weight: 700;
  color: ${T.text};
  display: flex;
  align-items: center;
  gap: 8px;
}
.audit-intro-hint {
  font-size: 11px;
  font-weight: 500;
  color: ${T.textMuted};
}
.audit-intro-expand {
  position: absolute;
  top: 100%;
  left: -1px;
  right: -1px;
  z-index: 30;
  margin-top: 0;
  background: ${T.bgSurface};
  border: 1px solid ${T.border};
  border-top: none;
  border-radius: 0 0 12px 12px;
  box-shadow: 0 12px 24px rgba(0, 0, 0, 0.18);
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  opacity: 0;
  visibility: hidden;
  transform: translateY(-4px);
  transition: opacity 0.16s ease, transform 0.16s ease, visibility 0.16s;
  pointer-events: none;
}
.audit-intro-panel:hover .audit-intro-expand {
  opacity: 1;
  visibility: visible;
  transform: none;
  pointer-events: auto;
}
.audit-intro-subtitle {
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
@media (max-width: 1360px) {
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
  .audit-workbench.with-session-panel {
    grid-template-columns: 1fr;
  }
  .audit-session-panel {
    display: none;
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
