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
      controlHeight: 38,
      fontSize: 14,
      colorError: tokens.color.status.error,
      colorWarning: tokens.color.status.warning,
      colorSuccess: tokens.color.status.success,
      colorInfo: tokens.color.status.info,
      colorInfoBg: tokens.mode === 'light' ? '#EFF6FF' : tokens.color.interactive.selectedBg,
      colorInfoBorder: tokens.color.interactive.selectedBorder,
      colorSuccessBg: tokens.mode === 'light' ? '#F0FDF4' : tokens.color.bg.muted,
      colorSuccessBorder: tokens.mode === 'light' ? '#CCE9D6' : tokens.color.border.default,
      colorWarningBg: tokens.mode === 'light' ? '#FFFBEB' : tokens.color.bg.muted,
      colorWarningBorder: tokens.mode === 'light' ? '#F5E2B5' : tokens.color.border.default,
      colorErrorBg: tokens.color.risk.high.bg,
      colorErrorBorder: tokens.color.risk.high.border,
      fontFamily: '"Inter", -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif',
    },
    components: {
      Button: { fontWeight: 500, primaryShadow: '0 2px 3px rgba(37, 99, 235, 0.12)' },
      Tabs: { titleFontSize: 14, horizontalItemGutter: 28 },
      Layout: {
        bodyBg: tokens.color.bg.page,
        headerBg: tokens.color.bg.elevated,
        siderBg: tokens.color.bg.elevated,
        triggerBg: tokens.color.bg.elevated,
        headerHeight: 68,
      },
      Menu: {
        itemBg: 'transparent',
        subMenuItemBg: 'transparent',
        itemHeight: 44,
        itemMarginInline: 8,
        itemBorderRadius: 9,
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
        paddingLG: 24,
      },
      Table: {
        headerBg: tokens.color.bg.muted,
        headerColor: tokens.color.text.secondary,
        headerSplitColor: 'transparent',
        rowHoverBg: tokens.color.interactive.hoverBg,
        cellPaddingBlock: 16,
        cellPaddingInline: 18,
        cellFontSize: 13,
      },
      Tag: {
        borderRadiusSM: 4,
      },
      Alert: {
        // 通知条：中性底 + 发丝边框，语义色只保留在图标与左侧色条（见 global.css）
        colorInfoBg: tokens.color.bg.muted,
        colorInfoBorder: tokens.color.border.subtle,
        colorSuccessBg: tokens.color.bg.muted,
        colorSuccessBorder: tokens.color.border.subtle,
        colorWarningBg: tokens.color.bg.muted,
        colorWarningBorder: tokens.color.border.subtle,
        colorErrorBg: tokens.color.bg.muted,
        colorErrorBorder: tokens.color.border.subtle,
        defaultPadding: '10px 14px',
        withDescriptionPadding: '12px 16px',
        withDescriptionIconSize: 16,
      },
      Pagination: {
        itemSize: 30,
      },
    },
  };
}
