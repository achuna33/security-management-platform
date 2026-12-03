/**
 * 队列子组件共用的样式常量（非组件）。
 *
 * 视觉约束：无渐变、无发光；等宽数字；颜色只取主题 token 与 antd Tag 预设色，不写死色值。
 * 表格行固定行高：两行内容（24 + 24 + 间距 4）加单元格上下内边距与底边框，虚拟滚动按它定位。
 */
import type { CSSProperties } from 'react';

/** 行内容区高度：两行控件各 24px，中间 4px。 */
export const ROW_BODY_HEIGHT = 52;
/** 整行高度：内容 + 单元格上下内边距（各 4）+ 底边框（1）。 */
export const ROW_HEIGHT = ROW_BODY_HEIGHT + 9;

export const COL_WIDTHS = {
  select: 44,
  main: 380,
  step: 148,
  verdict: 210,
  reach: 100,
  status: 184,
  assignee: 152,
  actions: 236,
} as const;

export const TABLE_WIDTH = Object.values(COL_WIDTHS).reduce((sum, width) => sum + width, 0);

/** 跨项目台账页的「项目」列宽度（QueueTable 的 showProject 打开时额外加上）。 */
export const PROJECT_COL_WIDTH = 152;

/** 单元格内的两行容器：固定高度，保证每一行等高。 */
export const rowBoxStyle: CSSProperties = {
  height: ROW_BODY_HEIGHT,
  display: 'flex',
  flexDirection: 'column',
  justifyContent: 'center',
  gap: 4,
  minWidth: 0,
  overflow: 'hidden',
};

export const lineStyle: CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  gap: 6,
  height: 24,
  minWidth: 0,
  overflow: 'hidden',
  flex: 'none',
};

/** 等宽字体：编号、位置、计数、日期。 */
export const MONO_FAMILY = 'var(--font-mono, ui-monospace, "SF Mono", Menlo, Consolas, monospace)';

export const monoStyle: CSSProperties = {
  fontFamily: MONO_FAMILY,
  fontVariantNumeric: 'tabular-nums',
};

/** 等宽数字（不等宽字体）：计数、百分比。 */
export const numericStyle: CSSProperties = {
  fontVariantNumeric: 'tabular-nums',
};

export const ellipsisStyle: CSSProperties = {
  minWidth: 0,
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
};

/** 每个单元格的 onCell：固定高度由内容保证，这里只负责裁切与垂直居中。 */
export const cellProps = () => ({
  onCell: (): { style: CSSProperties } => ({
    style: {
      paddingBlock: 4,
      paddingInline: 10,
      overflow: 'hidden',
      alignItems: 'center',
    },
  }),
});

export const subtleTextStyle = (color: string): CSSProperties => ({ color, fontSize: 12 });

export const linkButtonStyle: CSSProperties = {
  height: 24,
  padding: '0 6px',
};
