import type { SkinDefinition } from '../types';

/**
 * 经典浅色 —— 「钢青工作台」
 * 低饱和钢青主色 + 冷灰白底 + 降饱和信号色，精密仪器气质；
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
      primary: '#15507E',
      primaryHover: '#1B6398',
      secondary: '#446A8A',
      bg: {
        page: '#F4F6F8',
        surface: '#FFFFFF',
        elevated: '#FFFFFF',
        overlay: 'rgba(15, 23, 32, 0.45)',
        muted: '#F7F9FB',
      },
      text: {
        primary: '#1D2530',
        secondary: '#556074',
        tertiary: '#8B94A5',
        inverse: '#FFFFFF',
      },
      border: {
        default: '#E4E9EF',
        subtle: '#EDF1F5',
        divider: '#E4E9EF',
      },
      status: {
        error: '#C2413B',
        warning: '#B57509',
        success: '#2E7D4F',
        info: '#2D6E9E',
      },
      risk: {
        high: { fg: '#B42318', bg: '#FDF3F2', border: '#F2C6C2' },
        medium: { fg: '#AD6800', bg: '#FFF9EC', border: '#F2DCB6' },
        low: { fg: '#175C93', bg: '#F0F6FA', border: '#C2D6E4' },
      },
      accent: {
        warning: '#D9930D',
        success: '#37976A',
      },
      interactive: {
        selectedBg: '#EAF1F7',
        selectedBorder: '#C5D9E8',
        hoverBg: '#F2F6F9',
      },
    },
    effect: {
      glassBlur: 'blur(8px)',
      shadowSm: '0 1px 2px rgba(16, 24, 40, 0.05)',
      shadowMd: '0 4px 12px rgba(16, 24, 40, 0.08)',
      gradientPrimary: '#15507E',
      gradientBg: '#F4F6F8',
      gradientAccent: 'none',
    },
    code: {
      theme: 'oneLight',
      bg: '#FAFBFC',
      lineHighlight: {
        primary: { bg: 'rgba(255, 200, 0, 0.22)', border: '#D9930D', inset: '#D9930D' },
        secondary: { bg: 'rgba(21, 80, 126, 0.12)', border: '#15507E', inset: '#15507E' },
      },
    },
    graph: {
      nodeBg: '#FFFFFF',
      edgeColor: '#15507E',
      bg: '#F4F6F8',
      border: '#E4E9EF',
      panelBg: '#F7F9FB',
      gridColor: '#E9EEF3',
    },
    radius: {
      sm: 6,
      md: 8,
      lg: 10,
    },
  },
};
