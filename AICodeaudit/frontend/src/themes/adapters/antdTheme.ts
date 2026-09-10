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
      colorLink: tokens.color.primary,
      colorBgContainer: tokens.color.bg.surface,
      colorBgLayout: tokens.color.bg.page,
      colorBorder: tokens.color.border.default,
      colorBorderSecondary: tokens.color.border.subtle,
      colorText: tokens.color.text.primary,
      colorTextSecondary: tokens.color.text.secondary,
      colorTextTertiary: tokens.color.text.tertiary,
      borderRadius: tokens.radius.sm,
      borderRadiusLG: tokens.radius.lg,
      controlHeight: 34,
      fontSize: 13.5,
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
        headerHeight: 56,
      },
      Menu: {
        itemBg: 'transparent',
        subMenuItemBg: 'transparent',
        itemHeight: 38,
        itemMarginInline: 8,
        itemBorderRadius: 6,
        activeBarHeight: 0,
        activeBarBorderWidth: 0,
        itemSelectedBg: tokens.color.interactive.selectedBg,
        itemSelectedColor: tokens.color.primary,
        itemColor: tokens.color.text.secondary,
        itemHoverColor: tokens.color.text.primary,
        groupTitleFontSize: 11,
      },
      Card: {
        colorBgContainer: tokens.color.bg.surface,
        paddingLG: 20,
      },
      Table: {
        headerBg: tokens.color.bg.muted,
        headerColor: tokens.color.text.secondary,
        headerSplitColor: 'transparent',
        rowHoverBg: tokens.color.interactive.hoverBg,
        cellPaddingBlock: 12,
        cellPaddingInline: 14,
        cellFontSize: 13,
      },
      Tag: {
        borderRadiusSM: 4,
      },
      Pagination: {
        itemSize: 30,
      },
    },
  };
}
