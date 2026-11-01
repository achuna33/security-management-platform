import { theme as antdThemeAlgorithm, type ThemeConfig } from 'antd';
import type { ThemeTokens } from '../types';

/** hex → rgba；深色皮肤的 rgba() 值原样透传 */
function hexToRgba(hex: string, alpha: number): string {
  if (!hex.startsWith('#')) return hex;
  const normalized = hex.slice(1);
  if (normalized.length !== 6) return hex;
  const r = parseInt(normalized.slice(0, 2), 16);
  const g = parseInt(normalized.slice(2, 4), 16);
  const b = parseInt(normalized.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

export function toAntdTheme(tokens: ThemeTokens): ThemeConfig {
  const isDark = tokens.mode === 'dark';
  // 按钮双层阴影 = 环境投影 + 品牌色柔光（纯色体系，不用渐变）
  const buttonAmbient = isDark ? '0 1px 2px rgba(0, 0, 0, 0.45)' : '0 1px 2px rgba(16, 24, 40, 0.08)';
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
      Button: {
        fontWeight: 500,
        paddingInline: 16,
        paddingInlineSM: 9,
        defaultShadow: 'none',
        defaultHoverBg: tokens.color.interactive.hoverBg,
        defaultActiveBg: tokens.color.interactive.selectedBg,
        primaryShadow: `${buttonAmbient}, 0 4px 12px -2px ${hexToRgba(tokens.color.primary, isDark ? 0.38 : 0.28)}`,
        dangerShadow: `${buttonAmbient}, 0 4px 12px -2px ${hexToRgba(tokens.color.status.error, isDark ? 0.38 : 0.28)}`,
      },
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
