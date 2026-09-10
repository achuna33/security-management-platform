import type { ThemeTokens } from './types';

/** 登录页控件样式：紧凑工作台规格（40px 控件高、6px 圆角、纯色 focus ring） */
export function buildLoginStyles(tokens: ThemeTokens): string {
  const isDark = tokens.mode === 'dark';
  const inputBg = tokens.color.bg.surface;
  const inputColor = tokens.color.text.primary;
  const inputBorder = tokens.color.border.default;
  const placeholderColor = tokens.color.text.tertiary;
  const labelColor = tokens.color.text.secondary;
  const checkboxText = tokens.color.text.secondary;
  const iconColor = tokens.color.text.tertiary;
  const passwordIconColor = tokens.color.text.tertiary;

  return `
.login-input .ant-input,
.login-input .ant-input-password .ant-input {
  background: ${inputBg} !important;
  border: 1px solid ${inputBorder} !important;
  color: ${inputColor} !important;
  caret-color: ${inputColor} !important;
  border-radius: 6px !important;
  height: 40px !important;
  font-size: 13.5px !important;
  padding-left: 12px !important;
  transition: border-color 0.2s, box-shadow 0.2s;
}
.login-input .ant-input::placeholder,
.login-input .ant-input-password .ant-input::placeholder {
  color: ${placeholderColor} !important;
}
.login-input .ant-input:focus,
.login-input .ant-input-focused,
.login-input .ant-input-password:focus-within .ant-input {
  border-color: ${tokens.color.primary} !important;
  box-shadow: 0 0 0 2px ${isDark ? 'rgba(74, 135, 184, 0.28)' : 'rgba(21, 80, 126, 0.16)'} !important;
}
.login-input .ant-input-affix-wrapper {
  background: ${inputBg} !important;
  border: 1px solid ${inputBorder} !important;
  border-radius: 6px !important;
  padding: 0 12px !important;
  height: 40px !important;
  transition: border-color 0.2s, box-shadow 0.2s;
}
.login-input .ant-input-affix-wrapper:focus-within {
  border-color: ${tokens.color.primary} !important;
  box-shadow: 0 0 0 2px ${isDark ? 'rgba(74, 135, 184, 0.28)' : 'rgba(21, 80, 126, 0.16)'} !important;
}
.login-input .ant-input-affix-wrapper .ant-input {
  border: none !important;
  box-shadow: none !important;
  height: 38px !important;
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
.login-input .ant-input-prefix { margin-right: 8px; }
.login-checkbox .ant-checkbox-inner {
  background: ${inputBg} !important;
  border-color: ${inputBorder} !important;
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
