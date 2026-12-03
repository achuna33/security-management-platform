import React from 'react';
import { Tag, Tooltip, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { PathListItem, PathListSummary } from './pathListModel';

const { Text } = Typography;

const CIRCLED = ['①', '②', '③', '④', '⑤', '⑥', '⑦', '⑧', '⑨', '⑩', '⑪', '⑫', '⑬', '⑭', '⑮', '⑯', '⑰', '⑱', '⑲', '⑳'];
const MONO = 'var(--font-mono, ui-monospace, monospace)';

/**
 * 路径清单：每条调用链一行，两个独立通道并排——
 * 引擎通道（走通 / 断于第 N 跳 / 被净化切断，来自逐链证据）与 AI 通道（确认 / 已否决 / 存疑 / 待处理）。
 * 没有逐链证据时写「无逐链证据」，不猜。
 */
const PathList: React.FC<{
  items: PathListItem[];
  summary: PathListSummary;
  selectedPathKey: string | null;
  onSelect: (key: string) => void;
}> = ({ items, summary, selectedPathKey, onSelect }) => {
  const tokens = useThemeTokens();
  if (items.length === 0) return null;

  const tagStyle: React.CSSProperties = { margin: 0, fontSize: 11, lineHeight: '18px', flex: 'none' };

  return (
    <div style={{ marginBottom: 12 }}>
      <div style={{ fontSize: 12, color: tokens.color.text.tertiary, marginBottom: 4, fontVariantNumeric: 'tabular-nums' }}>
        {summary.note}
      </div>
      {items.map((item) => {
        const selected = item.key === selectedPathKey;
        return (
          <button
            key={item.key}
            type="button"
            onClick={() => onSelect(item.key)}
            title={`${item.label}｜点击在下方查看该路径的调用栈`}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              width: '100%',
              textAlign: 'left',
              padding: '5px 8px',
              borderRadius: 6,
              border: `1px solid ${selected ? tokens.color.interactive.selectedBorder : 'transparent'}`,
              background: selected ? tokens.color.interactive.selectedBg : 'transparent',
              cursor: 'pointer',
              color: 'inherit',
              font: 'inherit',
            }}
          >
            <span style={{ fontFamily: MONO, color: tokens.color.text.secondary, flex: 'none', width: 16, fontSize: 12 }}>
              {CIRCLED[item.index - 1] ?? `#${item.index}`}
            </span>
            <span
              style={{
                flex: 1,
                minWidth: 0,
                fontFamily: MONO,
                fontSize: 12,
                color: tokens.color.text.primary,
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {item.compactLabel || item.label}
            </span>
            <span style={{ fontSize: 11, color: tokens.color.text.tertiary, flex: 'none', fontVariantNumeric: 'tabular-nums' }}>
              {item.hopCount} 跳
            </span>
            {item.taintStatus ? (
              <Tooltip title={item.taintStatus.title ?? '引擎的逐链污点判定'}>
                <Tag color={item.taintStatus.color} style={tagStyle}>
                  {item.taintStatus.text}
                </Tag>
              </Tooltip>
            ) : (
              <Tooltip title="这条路径没有逐链污点证据，引擎未给出走通 / 断链判定">
                <Tag style={{ ...tagStyle, color: tokens.color.text.tertiary, borderColor: tokens.color.border.default }}>
                  无逐链证据
                </Tag>
              </Tooltip>
            )}
            {item.aiLabel ? (
              <Tooltip title="AI 对这条路径的处置结论，与引擎的走通 / 断链是两个独立通道">
                <Tag color={item.aiColor ?? undefined} style={tagStyle}>
                  AI {item.aiLabel}
                </Tag>
              </Tooltip>
            ) : (
              <Tooltip title="AI 尚未对这条路径单独给出处置结论">
                <Tag style={{ ...tagStyle, color: tokens.color.text.tertiary, borderColor: tokens.color.border.default }}>待处理</Tag>
              </Tooltip>
            )}
          </button>
        );
      })}
      <Text type="secondary" style={{ fontSize: 11, display: 'block', marginTop: 2 }}>
        无逐链证据的路径不代表走通，也不代表不可达。
      </Text>
    </div>
  );
};

export default PathList;
