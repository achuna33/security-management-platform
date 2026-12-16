import React from 'react';
import { Tag, Tooltip, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { pathBadge, type PathListItem, type PathListSummary } from './pathListModel';

const { Text } = Typography;

const MONO = 'var(--font-mono, ui-monospace, monospace)';

/**
 * 路径清单：每条调用图路径一行，两个独立通道并排——
 * 引擎通道（走通 / 断于第 N 跳 / 被净化切断，来自逐链证据）与 AI 通道（链处置：确认 / 已否决 / 存疑 / 待处理）。
 * 没有逐链证据时写「无逐链证据」，不猜；引擎对整条链路的判定写在清单头部，并注明没有分解到单条路径。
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
      {summary.truncated && (
        <div
          style={{ fontSize: 11, color: tokens.color.text.secondary, marginBottom: 4, fontVariantNumeric: 'tabular-nums' }}
          title="同一漏洞编号下的链路行一次最多列出 21 条（主链 + 20 条同级链）"
        >
          仅列出前 {summary.total} 条
          {summary.totalAvailable != null ? `（同漏洞编号共 ${summary.totalAvailable} 条链路行）` : '（还有未列出的链路行）'}
        </div>
      )}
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
              {pathBadge(item.index)}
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
              {item.hopCount} 节点
            </span>
            {item.taintStatus ? (
              <Tooltip title={item.taintStatus.title ?? '引擎的逐链污点判定'}>
                <Tag color={item.taintStatus.color} style={tagStyle}>
                  {item.taintStatus.text}
                </Tag>
              </Tooltip>
            ) : (
              <Tooltip
                title={
                  summary.engineOverall
                    ? `引擎没有对这条路径单独给出污点判定；上面的引擎整体结论（${summary.engineOverall}）针对整条链路，未分解到单条路径`
                    : '这条路径没有逐链污点证据，引擎未给出走通 / 断链判定'
                }
              >
                <Tag style={{ ...tagStyle, color: tokens.color.text.tertiary, borderColor: tokens.color.border.default }}>
                  无逐链证据
                </Tag>
              </Tooltip>
            )}
            {item.aiLabel ? (
              <Tooltip
                title={
                  item.aiInherited
                    ? '该判定继承自等价类代表链或经服务端复验的全局证据，非模型对本链的直接判定；来源与依据见链处置 note'
                    : item.aiFromUnit
                      ? '来自与这条路径对应的 AI 审计单元（逐路径审计结论）；链处置通道没有该链的判定记录，节点序列描述符有差异时按方法序列对应'
                      : '链处置里与这条路径节点序列一致的调用链的结论；与引擎的走通 / 断链是两个独立通道'
                }
              >
                <Tag color={item.aiColor ?? undefined} style={tagStyle}>
                  AI {item.aiLabel}
                  {item.aiInherited ? '·继承' : ''}
                  {item.aiFromUnit ? '·审计单元' : ''}
                </Tag>
              </Tooltip>
            ) : (
              <Tooltip
                title={
                  item.chainMatched
                    ? '链处置里对应的调用链尚未给出结论，AI 审计单元里也没有与这条路径对应的结论'
                    : '链处置与 AI 审计单元里都没有与这条路径节点序列一致的记录：可能是这条链没有进入 AI 审计，也可能是节点键形态不同；不强行匹配'
                }
              >
                <Tag style={{ ...tagStyle, color: tokens.color.text.tertiary, borderColor: tokens.color.border.default }}>AI 未判定</Tag>
              </Tooltip>
            )}
          </button>
        );
      })}
      {summary.withTaint < items.length && (
        <Text type="secondary" style={{ fontSize: 11, display: 'block', marginTop: 2 }}>
          无逐链证据的路径不代表走通，也不代表不可达。
          {summary.engineOverall ? '引擎整体结论针对整条链路，没有分解到单条路径。' : ''}
        </Text>
      )}
    </div>
  );
};

export default PathList;
