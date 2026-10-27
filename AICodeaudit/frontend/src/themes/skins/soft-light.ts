import type { SkinDefinition } from '../types';

/**
 * 柔和浅色 —— 「雾钢护眼」
 * 暖纸底 + 雾钢蓝主色的低对比护眼变体；品牌色相与经典浅色保持同族。
 */
export const softLightSkin: SkinDefinition = {
  id: 'soft-light',
  label: '柔和浅色',
  description: '低对比护眼风格',
  mode: 'light',
  tokens: {
    mode: 'light',
    color: {
      primary: '#4E7C97',
      primaryHover: '#5E8CA6',
      secondary: '#7A9AAE',
      bg: {
        page: '#F6F5F1',
        surface: '#FDFDFB',
        elevated: '#FFFFFF',
        overlay: 'rgba(40, 40, 30, 0.4)',
        muted: '#F4F3EE',
      },
      text: {
        primary: '#3E4550',
        secondary: '#6A7280',
        tertiary: '#9AA1AC',
        inverse: '#FFFFFF',
      },
      border: {
        default: '#E9E7E0',
        subtle: '#EFEDE7',
        divider: '#EBE9E3',
      },
      status: {
        error: '#BC4B44',
        warning: '#AC7A1E',
        success: '#4E8A63',
        info: '#4E7C97',
      },
      risk: {
        critical: { fg: '#8F3530', bg: '#F9EAE8', border: '#DFB5B0' },
        high: { fg: '#A8423B', bg: '#FBF1EF', border: '#E8C7C3' },
        medium: { fg: '#96702A', bg: '#FAF4E8', border: '#E6D6AE' },
        low: { fg: '#41708F', bg: '#EEF3F6', border: '#C4D8E2' },
      },
      accent: {
        warning: '#C89A3C',
        success: '#679D7D',
      },
      interactive: {
        selectedBg: '#EEF2F4',
        selectedBorder: '#D3DEE4',
        hoverBg: '#F4F6F7',
      },
    },
    effect: {
      glassBlur: 'blur(8px)',
      shadowSm: '0 1px 3px rgba(60, 60, 50, 0.05)',
      shadowMd: '0 3px 10px rgba(60, 60, 50, 0.07)',
      gradientPrimary: '#4E7C97',
      gradientBg: '#F6F5F1',
      gradientAccent: 'none',
    },
    code: {
      theme: 'ghcolors',
      bg: '#F7F6F2',
      lineHighlight: {
        primary: { bg: 'rgba(200, 154, 60, 0.18)', border: '#AC7A1E', inset: '#AC7A1E' },
        secondary: { bg: 'rgba(78, 124, 151, 0.14)', border: '#4E7C97', inset: '#4E7C97' },
      },
    },
    graph: {
      nodeBg: '#FDFDFB',
      edgeColor: '#4E7C97',
      bg: '#F6F5F1',
      border: '#E9E7E0',
      panelBg: '#FAF9F6',
      gridColor: '#ECEAE3',
    },
    radius: {
      sm: 6,
      md: 8,
      lg: 10,
    },
  },
};
