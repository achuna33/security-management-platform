import type { SkinDefinition } from '../types';

export const softLightSkin: SkinDefinition = {
  id: 'soft-light',
  label: '柔和浅色',
  description: '低对比护眼风格',
  mode: 'light',
  tokens: {
    mode: 'light',
    color: {
      primary: '#1677ff',
      primaryHover: '#4096ff',
      secondary: '#597ef7',
      bg: {
        page: '#f5f5f0',
        surface: 'rgba(252, 252, 248, 0.95)',
        elevated: 'rgba(255, 255, 252, 0.98)',
        overlay: 'rgba(0, 0, 0, 0.4)',
        muted: '#f5f5f0',
      },
      text: {
        primary: '#434343',
        secondary: '#666666',
        tertiary: '#999999',
        inverse: '#ffffff',
      },
      border: {
        default: '#ebebeb',
        subtle: 'rgba(0, 0, 0, 0.06)',
        divider: '#f0f0f0',
      },
      status: {
        error: '#e84749',
        warning: '#d48806',
        success: '#389e0d',
        info: '#1677ff',
      },
      risk: {
        high: { fg: '#a8071a', bg: '#fff2f0', border: '#ffccc7' },
        medium: { fg: '#ad6800', bg: '#fffbe6', border: '#ffe58f' },
        low: { fg: '#0958d9', bg: '#f0f5ff', border: '#adc6ff' },
      },
      accent: {
        warning: '#d48806',
        success: '#389e0d',
      },
      interactive: {
        selectedBg: '#f0f5ff',
        selectedBorder: '#adc6ff',
        hoverBg: '#f5f8ff',
      },
    },
    effect: {
      glassBlur: 'blur(10px)',
      shadowSm: '0 1px 3px rgba(0, 0, 0, 0.04)',
      shadowMd: '0 2px 16px rgba(0, 0, 0, 0.06)',
      gradientPrimary: 'linear-gradient(135deg, #1677ff 0%, #597ef7 100%)',
      gradientBg: 'linear-gradient(135deg, #fafaf5 0%, #f0f0eb 50%, #e8e8e3 100%)',
      gradientAccent:
        'radial-gradient(circle at 30% 40%, rgba(22, 119, 255, 0.04) 0%, transparent 50%), ' +
        'radial-gradient(circle at 70% 60%, rgba(89, 126, 247, 0.04) 0%, transparent 50%)',
    },
    code: {
      theme: 'ghcolors',
      bg: '#f6f8fa',
      lineHighlight: {
        primary: { bg: 'rgba(255, 200, 0, 0.2)', border: '#d48806', inset: '#d48806' },
        secondary: { bg: 'rgba(22, 119, 255, 0.15)', border: '#1677ff', inset: '#1677ff' },
      },
    },
    graph: {
      nodeBg: '#fcfcfc',
      edgeColor: '#1677ff',
      bg: '#f5f5f0',
      border: '#e8e8e3',
      panelBg: '#fafaf5',
      gridColor: '#e8e8e3',
    },
    radius: {
      sm: 6,
      md: 10,
      lg: 14,
    },
  },
};
