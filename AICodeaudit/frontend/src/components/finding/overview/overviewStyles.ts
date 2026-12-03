import type { CSSProperties } from 'react';
import { useMemo } from 'react';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { ThemeTokens } from '../../../themes';

/**
 * 扫描概览 / 版本对比 / 待复核修复的视觉基线：审计工作台即精密仪器，数据是唯一装饰。
 * 无渐变、无阴影堆叠、无发光；颜色只取主题 token；计数一律等宽 + tabular-nums；区块之间 1px 分隔线。
 */

type StyleKey =
  | 'page'
  | 'section'
  | 'sectionHead'
  | 'index'
  | 'sectionTitle'
  | 'num'
  | 'numLarge'
  | 'numSmall'
  | 'muted'
  | 'tertiary'
  | 'inline'
  | 'bar'
  | 'cardGrid'
  | 'card'
  | 'cardDim'
  | 'row'
  | 'rowHead'
  | 'mono'
  | 'principle'
  | 'warn'
  | 'error'
  | 'tag'
  | 'link'
  | 'box'
  | 'boxCompact';

export type OverviewStyles = Record<StyleKey, CSSProperties>;

export const buildOverviewStyles = (tokens: ThemeTokens): OverviewStyles => {
  const mono = 'var(--font-mono, ui-monospace, monospace)';
  const text = tokens.color.text;
  const border = tokens.color.border;
  const tabular = { fontFamily: mono, fontVariantNumeric: 'tabular-nums' as const };
  return {
    page: { color: text.primary, fontSize: 13, lineHeight: 1.6 },
    section: { padding: '16px 0', borderBottom: `1px solid ${border.divider}` },
    sectionHead: { display: 'flex', alignItems: 'baseline', flexWrap: 'wrap', gap: 10, marginBottom: 8, minWidth: 0 },
    index: { ...tabular, fontSize: 12, color: text.tertiary },
    sectionTitle: { margin: 0, fontSize: 13, fontWeight: 600, color: text.primary },
    num: { ...tabular, fontWeight: 600, color: text.primary },
    numLarge: { fontSize: 24, lineHeight: 1.2 },
    numSmall: { fontSize: 12 },
    muted: { color: text.secondary, fontSize: 12 },
    tertiary: { color: text.tertiary, fontSize: 12 },
    inline: { display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8, minWidth: 0 },
    bar: { borderLeft: `1px solid ${border.divider}`, alignSelf: 'stretch', margin: '0 2px' },
    cardGrid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(300px, 1fr))', gap: 12 },
    card: {
      display: 'flex',
      flexDirection: 'column',
      gap: 6,
      minWidth: 0,
      padding: '12px 14px',
      border: `1px solid ${border.default}`,
      borderRadius: tokens.radius.md,
    },
    cardDim: { opacity: 0.55 },
    row: { display: 'flex', flexDirection: 'column', gap: 4, padding: '10px 0', borderBottom: `1px solid ${border.subtle}` },
    rowHead: { display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8, minWidth: 0 },
    mono: { ...tabular },
    principle: { color: text.secondary },
    warn: { color: tokens.color.status.warning },
    error: { color: tokens.color.status.error },
    tag: { margin: 0, fontSize: 11, lineHeight: '18px', borderRadius: 4 },
    link: { padding: 0, height: 'auto', fontSize: 12 },
    box: { border: `1px solid ${border.default}`, borderRadius: tokens.radius.md, padding: '12px 16px' },
    boxCompact: { padding: 0, border: 'none' },
  };
};

export function useOverviewStyles(): OverviewStyles {
  const tokens = useThemeTokens();
  return useMemo(() => buildOverviewStyles(tokens), [tokens]);
}
