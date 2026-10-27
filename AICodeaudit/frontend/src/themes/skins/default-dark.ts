import type { SkinDefinition } from '../types';

/**
 * 科技深色 —— 「石墨钢青」
 * 石墨蓝黑底 + 钢青高亮，适合长时间审计；
 * 与浅色皮肤共享同一套钢青品牌色相，保持身份一致。
 */
export const defaultDarkSkin: SkinDefinition = {
  id: 'default-dark',
  label: '科技深色',
  description: '柔和深蓝灰界面，适合长时间审计',
  mode: 'dark',
  tokens: {
    mode: 'dark',
    color: {
      primary: '#4A87B8',
      primaryHover: '#5C97C6',
      secondary: '#6E93AE',
      bg: {
        page: '#14181F',
        surface: '#1B212B',
        elevated: '#1F2530',
        overlay: 'rgba(5, 9, 15, 0.6)',
        muted: '#242C38',
      },
      text: {
        primary: '#E6EBF2',
        secondary: '#A8B3C2',
        tertiary: '#7C879B',
        inverse: '#14181F',
      },
      border: {
        default: 'rgba(255, 255, 255, 0.10)',
        subtle: 'rgba(255, 255, 255, 0.07)',
        divider: 'rgba(255, 255, 255, 0.06)',
      },
      status: {
        error: '#DB5A52',
        warning: '#D9A03F',
        success: '#4FAE7F',
        info: '#5E9BD1',
      },
      risk: {
        critical: { fg: '#F5B8B2', bg: 'rgba(219, 90, 82, 0.20)', border: 'rgba(219, 90, 82, 0.45)' },
        high: { fg: '#F0918A', bg: 'rgba(219, 90, 82, 0.13)', border: 'rgba(219, 90, 82, 0.32)' },
        medium: { fg: '#E5B566', bg: 'rgba(217, 160, 63, 0.12)', border: 'rgba(217, 160, 63, 0.30)' },
        low: { fg: '#82B4DE', bg: 'rgba(94, 155, 209, 0.13)', border: 'rgba(94, 155, 209, 0.30)' },
      },
      accent: {
        warning: '#D9A03F',
        success: '#4FAE7F',
      },
      interactive: {
        selectedBg: 'rgba(74, 135, 184, 0.16)',
        selectedBorder: 'rgba(74, 135, 184, 0.38)',
        hoverBg: 'rgba(74, 135, 184, 0.10)',
      },
    },
    effect: {
      glassBlur: 'blur(8px)',
      shadowSm: '0 1px 2px rgba(0, 0, 0, 0.35)',
      shadowMd: '0 4px 14px rgba(0, 0, 0, 0.40)',
      gradientPrimary: '#4A87B8',
      gradientBg: '#14181F',
      gradientAccent: 'none',
    },
    code: {
      theme: 'vscDarkPlus',
      bg: '#1B212B',
      lineHighlight: {
        primary: { bg: 'rgba(217, 160, 63, 0.20)', border: '#D9A03F', inset: '#D9A03F' },
        secondary: { bg: 'rgba(74, 135, 184, 0.18)', border: '#4A87B8', inset: '#4A87B8' },
      },
    },
    graph: {
      nodeBg: '#1F2530',
      edgeColor: '#5C97C6',
      bg: '#14181F',
      border: 'rgba(255, 255, 255, 0.10)',
      panelBg: '#1B212B',
      gridColor: 'rgba(255, 255, 255, 0.06)',
    },
    radius: {
      sm: 6,
      md: 8,
      lg: 10,
    },
  },
};
