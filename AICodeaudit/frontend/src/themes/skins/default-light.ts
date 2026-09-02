import type { SkinDefinition } from '../types';

export const defaultLightSkin: SkinDefinition = {
  id: 'default-light',
  label: '经典浅色',
  description: '清爽明亮，适合日常办公',
  mode: 'light',
  tokens: {
    mode: 'light',
    color: {
      primary: '#2563eb',
      primaryHover: '#1d4ed8',
      secondary: '#0f766e',
      bg: {
        page: '#f6f8fc',
        surface: '#ffffff',
        elevated: '#ffffff',
        overlay: 'rgba(0, 0, 0, 0.45)',
        muted: '#fafbff',
      },
      text: {
        primary: '#1f2430',
        secondary: '#556074',
        tertiary: '#8b94a7',
        inverse: '#ffffff',
      },
      border: {
        default: '#edf1f8',
        subtle: '#eceff6',
        divider: '#edf1f8',
      },
      status: {
        error: '#ef4444',
        warning: '#f59e0b',
        success: '#22c55e',
        info: '#3b82f6',
      },
      risk: {
        high: { fg: '#cf1322', bg: '#fff1f0', border: '#ffa39e' },
        medium: { fg: '#d46b08', bg: '#fff7e6', border: '#ffd591' },
        low: { fg: '#0958d9', bg: '#e6f4ff', border: '#91caff' },
      },
      accent: {
        warning: '#fa8c16',
        success: '#52c41a',
      },
      interactive: {
        selectedBg: '#eaf2ff',
        selectedBorder: '#cfe2ff',
        hoverBg: '#f7f8ff',
      },
    },
    effect: {
      glassBlur: 'blur(10px)',
      shadowSm:
        '0 10px 28px rgba(31, 36, 48, 0.06), 0 1px 2px rgba(31, 36, 48, 0.04)',
      shadowMd:
        '0 14px 30px rgba(31, 36, 48, 0.09), 0 2px 6px rgba(31, 36, 48, 0.06)',
      gradientPrimary: 'linear-gradient(135deg, #2563eb 0%, #0f766e 100%)',
      gradientBg:
        'radial-gradient(1100px 500px at -10% -10%, rgba(37, 99, 235, 0.14), transparent 56%), ' +
        'radial-gradient(820px 420px at 110% 0%, rgba(15, 118, 110, 0.1), transparent 62%), ' +
        'radial-gradient(620px 300px at 45% 100%, rgba(37, 99, 235, 0.07), transparent 70%), ' +
        '#f6f8fc',
      gradientAccent:
        'radial-gradient(900px 420px at 0% 0%, rgba(37, 99, 235, 0.08), transparent 55%), ' +
        'radial-gradient(700px 380px at 100% 0%, rgba(15, 118, 110, 0.07), transparent 58%)',
    },
    code: {
      theme: 'oneLight',
      bg: '#fafafa',
      lineHighlight: {
        primary: { bg: 'rgba(255, 200, 0, 0.22)', border: '#faad14', inset: '#faad14' },
        secondary: { bg: 'rgba(105, 177, 255, 0.18)', border: '#1677ff', inset: '#1677ff' },
      },
    },
    graph: {
      nodeBg: '#ffffff',
      edgeColor: '#1890ff',
      bg: '#f5f5f5',
      border: '#e5e7eb',
      panelBg: '#f9fafb',
      gridColor: '#e5e7eb',
    },
    radius: {
      sm: 10,
      md: 14,
      lg: 16,
    },
  },
};
