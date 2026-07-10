import { theme as antdThemeAlgorithm, type ThemeConfig } from 'antd';
import type { ThemeTokens } from '../types';

export function toAntdTheme(tokens: ThemeTokens): ThemeConfig {
  return {
    algorithm:
      tokens.mode === 'dark'
        ? antdThemeAlgorithm.darkAlgorithm
        : antdThemeAlgorithm.defaultAlgorithm,
    token: {
      colorPrimary: tokens.color.primary,
      colorBgContainer: tokens.color.bg.surface,
      colorBgLayout: tokens.color.bg.page,
      colorBorder: tokens.color.border.default,
      colorBorderSecondary: tokens.color.border.subtle,
      colorText: tokens.color.text.primary,
      colorTextSecondary: tokens.color.text.secondary,
      borderRadius: tokens.radius.sm,
      borderRadiusLG: tokens.radius.lg,
      controlHeight: 38,
      colorError: tokens.color.status.error,
      colorWarning: tokens.color.status.warning,
      colorSuccess: tokens.color.status.success,
      colorInfo: tokens.color.status.info,
    },
    components: {
      Layout: {
        bodyBg: tokens.color.bg.page,
        headerBg: tokens.color.bg.elevated,
        siderBg: tokens.color.bg.elevated,
        triggerBg: tokens.color.bg.elevated,
      },
      Menu: {
        itemBg: 'transparent',
        subMenuItemBg: 'transparent',
      },
      Card: {
        colorBgContainer: tokens.color.bg.surface,
      },
    },
  };
}
