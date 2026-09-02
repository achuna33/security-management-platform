import type { ThemeTokens } from './types';

export function buildLoginStyles(tokens: ThemeTokens): string {
  const isDark = tokens.mode === 'dark';
  const inputBg = isDark ? 'rgba(248,250,252,0.96)' : tokens.color.bg.elevated;
  const inputColor = isDark ? '#0f172a' : tokens.color.text.primary;
  const inputBorder = isDark ? 'rgba(15,23,42,0.12)' : tokens.color.border.default;
  const placeholderColor = isDark ? 'rgba(15,23,42,0.38)' : tokens.color.text.secondary;
  const labelColor = isDark ? 'rgba(255,255,255,0.7)' : tokens.color.text.secondary;
  const checkboxText = isDark ? 'rgba(255,255,255,0.55)' : tokens.color.text.secondary;
  const iconColor = isDark ? 'rgba(0,140,180,0.75)' : `${tokens.color.primary}bb`;
  const passwordIconColor = isDark ? 'rgba(15,23,42,0.45)' : tokens.color.text.secondary;

  return `
@keyframes scanline {
  0%   { transform: translateY(-100%); }
  100% { transform: translateY(100vh); }
}
@keyframes glow-pulse {
  0%, 100% { opacity: 0.6; transform: scale(1); }
  50%       { opacity: 1;   transform: scale(1.06); }
}
@keyframes float-up {
  0%   { opacity: 0; transform: translateY(32px); }
  100% { opacity: 1; transform: translateY(0); }
}
.login-input .ant-input,
.login-input .ant-input-password .ant-input {
  background: ${inputBg} !important;
  border: 1px solid ${inputBorder} !important;
  color: ${inputColor} !important;
  caret-color: ${inputColor} !important;
  border-radius: 10px !important;
  height: 46px !important;
  font-size: 14px !important;
  padding-left: 14px !important;
  transition: border-color 0.3s, box-shadow 0.3s;
}
.login-input .ant-input::placeholder,
.login-input .ant-input-password .ant-input::placeholder {
  color: ${placeholderColor} !important;
}
.login-input .ant-input:focus,
.login-input .ant-input-focused,
.login-input .ant-input-password:focus-within .ant-input {
  border-color: ${tokens.color.primary} !important;
  box-shadow: 0 0 0 2px ${tokens.color.primary}38 !important;
}
.login-input .ant-input-affix-wrapper {
  background: ${inputBg} !important;
  border: 1px solid ${inputBorder} !important;
  border-radius: 10px !important;
  padding: 0 14px !important;
  height: 46px !important;
  transition: border-color 0.3s, box-shadow 0.3s;
}
.login-input .ant-input-affix-wrapper:focus-within {
  border-color: ${tokens.color.primary} !important;
  box-shadow: 0 0 0 2px ${tokens.color.primary}38 !important;
}
.login-input .ant-input-affix-wrapper .ant-input {
  border: none !important;
  box-shadow: none !important;
  height: 44px !important;
  background: transparent !important;
  color: ${inputColor} !important;
  caret-color: ${inputColor} !important;
}
.login-input .ant-input:-webkit-autofill,
.login-input .ant-input:-webkit-autofill:hover,
.login-input .ant-input:-webkit-autofill:focus,
.login-input .ant-input:-webkit-autofill:active {
  -webkit-text-fill-color: ${inputColor} !important;
  box-shadow: 0 0 0 1000px ${inputBg} inset !important;
  transition: background-color 99999s ease-out 0s;
}
.login-input .anticon { color: ${iconColor} !important; }
.login-input .ant-input-password-icon { color: ${passwordIconColor} !important; }
.login-input .ant-input-prefix { margin-right: 10px; }
.login-checkbox .ant-checkbox-inner {
  background: ${isDark ? 'rgba(255,255,255,0.05)' : tokens.color.bg.surface} !important;
  border-color: ${tokens.color.primary}55 !important;
  border-radius: 4px !important;
}
.login-checkbox .ant-checkbox-checked .ant-checkbox-inner {
  background: ${tokens.color.primary} !important;
  border-color: ${tokens.color.primary} !important;
}
.login-checkbox span { color: ${checkboxText} !important; font-size: 13px; }
.login-form-label .ant-form-item-label > label {
  color: ${labelColor} !important;
  font-size: 13px !important;
  font-weight: 500 !important;
}
@media (max-width: 860px) {
  .login-left-panel { display: none !important; }
}
`;
}
