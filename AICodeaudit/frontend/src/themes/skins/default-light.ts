import type { SkinDefinition } from '../types';

/**
 * 经典浅色 —— 审计工作台
 * 蓝色操作强调 + 中性灰白层次 + 清晰状态色；
 * 品牌/按钮/选中态全部纯色，不使用渐变。
 */
export const defaultLightSkin: SkinDefinition = {
  id: 'default-light',
  label: '经典浅色',
  description: '清爽明亮，适合日常办公',
  mode: 'light',
  tokens: {
    mode: 'light',
    color: {
      primary: '#2563EB',
      primaryHover: '#1D4ED8',
      secondary: '#64748B',
      bg: {
        page: '#F7F8FA',
        surface: '#FFFFFF',
        elevated: '#FFFFFF',
        overlay: 'rgba(15, 23, 32, 0.45)',
        muted: '#F8FAFC',
      },
      text: {
        primary: '#172033',
        secondary: '#647084',
        tertiary: '#7C8798',
        inverse: '#FFFFFF',
      },
      border: {
        default: '#E5E9F0',
        subtle: '#EDF0F4',
        divider: '#E5E9F0',
      },
      status: {
        error: '#C2413B',
        warning: '#B57509',
        success: '#2E7D4F',
        info: '#2D6E9E',
      },
      risk: {
        critical: { fg: '#912018', bg: '#FDEBE9', border: '#EEB4AE' },
        high: { fg: '#B42318', bg: '#FDF3F2', border: '#F2C6C2' },
        medium: { fg: '#AD6800', bg: '#FFF9EC', border: '#F2DCB6' },
        low: { fg: '#175C93', bg: '#F0F6FA', border: '#C2D6E4' },
      },
      accent: {
        warning: '#D9930D',
        success: '#37976A',
      },
      interactive: {
        selectedBg: '#EDF3FF',
        selectedBorder: '#D7E4FF',
        hoverBg: '#F5F8FF',
      },
    },
    effect: {
      glassBlur: 'blur(8px)',
      shadowSm: '0 1px 2px rgba(16, 24, 40, 0.05)',
      shadowMd: '0 4px 12px rgba(16, 24, 40, 0.08)',
      gradientPrimary: '#2563EB',
      gradientBg: '#F7F8FA',
      gradientAccent: 'none',
    },
    code: {
      theme: 'oneLight',
      bg: '#FAFBFC',
      lineHighlight: {
        primary: { bg: 'rgba(255, 200, 0, 0.22)', border: '#D9930D', inset: '#D9930D' },
        secondary: { bg: 'rgba(37, 99, 235, 0.12)', border: '#2563EB', inset: '#2563EB' },
      },
    },
    graph: {
      nodeBg: '#FFFFFF',
      edgeColor: '#2563EB',
      bg: '#F7F8FA',
      border: '#E5E9F0',
      panelBg: '#F8FAFC',
      gridColor: '#E9EEF3',
    },
    radius: {
      sm: 8,
      md: 10,
      lg: 14,
    },
  },
};
