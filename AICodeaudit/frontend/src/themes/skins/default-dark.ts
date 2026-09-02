import type { SkinDefinition } from '../types';

export const defaultDarkSkin: SkinDefinition = {
  id: 'default-dark',
  label: '科技深色',
  description: '柔和深蓝灰界面，适合长时间审计',
  mode: 'dark',
  tokens: {
    mode: 'dark',
    color: {
      primary: '#38bdf8',
      primaryHover: '#7dd3fc',
      secondary: '#818cf8',
      bg: {
        page: '#1a1f2e',
        surface: '#242b3d',
        elevated: '#2a3348',
        overlay: 'rgba(0, 0, 0, 0.55)',
        muted: '#2e3749',
      },
      text: {
        primary: '#e8ecf4',
        secondary: '#a8b0c0',
        tertiary: '#7a8499',
        inverse: '#1a1f2e',
      },
      border: {
        default: 'rgba(255, 255, 255, 0.14)',
        subtle: 'rgba(255, 255, 255, 0.10)',
        divider: 'rgba(255, 255, 255, 0.08)',
      },
      status: {
        error: '#ef4444',
        warning: '#f59e0b',
        success: '#22c55e',
        info: '#3b82f6',
      },
      risk: {
        high: { fg: '#ff7875', bg: 'rgba(255, 77, 79, 0.15)', border: 'rgba(255, 77, 79, 0.4)' },
        medium: { fg: '#ffc069', bg: 'rgba(250, 173, 20, 0.15)', border: 'rgba(250, 173, 20, 0.4)' },
        low: { fg: '#69b1ff', bg: 'rgba(22, 119, 255, 0.15)', border: 'rgba(22, 119, 255, 0.4)' },
      },
      accent: {
        warning: '#fa8c16',
        success: '#52c41a',
      },
      interactive: {
        selectedBg: 'rgba(56, 189, 248, 0.14)',
        selectedBorder: 'rgba(56, 189, 248, 0.38)',
        hoverBg: 'rgba(56, 189, 248, 0.10)',
      },
    },
    effect: {
      glassBlur: 'blur(8px)',
      shadowSm: '0 4px 16px rgba(0, 0, 0, 0.22)',
      shadowMd: '0 8px 28px rgba(0, 0, 0, 0.28)',
      gradientPrimary: 'linear-gradient(135deg, #38bdf8 0%, #6366f1 100%)',
      gradientBg:
        'radial-gradient(900px 480px at -8% -8%, rgba(56, 189, 248, 0.10), transparent 55%), ' +
        'radial-gradient(700px 400px at 108% 0%, rgba(99, 102, 241, 0.08), transparent 58%), ' +
        'linear-gradient(180deg, #1a1f2e 0%, #1e2433 50%, #222838 100%)',
      gradientAccent:
        'radial-gradient(circle at 20% 50%, rgba(56, 189, 248, 0.06) 0%, transparent 50%), ' +
        'radial-gradient(circle at 80% 20%, rgba(129, 140, 248, 0.06) 0%, transparent 50%), ' +
        'radial-gradient(circle at 40% 80%, rgba(34, 197, 94, 0.04) 0%, transparent 50%)',
    },
    code: {
      theme: 'vscDarkPlus',
      bg: '#242b3d',
      lineHighlight: {
        primary: { bg: 'rgba(250, 173, 20, 0.22)', border: '#faad14', inset: '#faad14' },
        secondary: { bg: 'rgba(56, 189, 248, 0.16)', border: '#38bdf8', inset: '#38bdf8' },
      },
    },
    graph: {
      nodeBg: '#2a3348',
      edgeColor: '#38bdf8',
      bg: '#1a1f2e',
      border: 'rgba(255, 255, 255, 0.14)',
      panelBg: '#242b3d',
      gridColor: 'rgba(255, 255, 255, 0.10)',
    },
    radius: {
      sm: 8,
      md: 12,
      lg: 16,
    },
  },
};
