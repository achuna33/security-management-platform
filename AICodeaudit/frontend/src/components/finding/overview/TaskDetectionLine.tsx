import React from 'react';
import { Button, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';

export type TaskDetectionSummary = {
  /** 数字是否已就绪（范围加载完成且无错误）；未就绪时写"—"不补 0。 */
  ready: boolean;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
};

export type TaskDetectionLineProps = {
  summary: TaskDetectionSummary;
  /** 跳扫描概览（同源数字的另一端）。 */
  onOpenOverview?: () => void;
  /** 跳工作队列。 */
  onOpenQueue?: () => void;
  /** 折叠区里的口径说明（本行与概览同源；台账处置进度是另一口径）。 */
  scopeNote?: string;
};

/**
 * 工作台「检测结果摘要」的一行同源数字：N 与四档分布与扫描概览「本次扫描检出」
 * 读同一份台账范围（useFindingScope task 范围、source === 'task' 的行）。
 * 检测细节（用时、代码规模、类型分布、台账处置进度）收进可展开的折叠区。
 */
export default function TaskDetectionLine(props: TaskDetectionLineProps): React.JSX.Element {
  const { summary, onOpenOverview, onOpenQueue, scopeNote } = props;
  const tokens = useThemeTokens();
  const num = (value: number): string => (summary.ready ? String(value) : '—');
  return (
    <div data-testid="task-detection-line" style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', marginBottom: 8 }}>
      <Typography.Text style={{ fontSize: 13, color: tokens.color.text.primary }}>
        本次扫描检出 <span style={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>{num(summary.total)}</span> 个漏洞
      </Typography.Text>
      <Typography.Text type="secondary" style={{ fontSize: 12, fontVariantNumeric: 'tabular-nums' }}>
        （严重 {num(summary.critical)} · 高危 {num(summary.high)} · 中危 {num(summary.medium)} · 低危 {num(summary.low)}）
      </Typography.Text>
      {onOpenOverview && (
        <Button size="small" type="link" style={{ padding: 0, height: 'auto' }} onClick={onOpenOverview}>
          查看扫描概览
        </Button>
      )}
      {onOpenQueue && (
        <Button size="small" type="link" style={{ padding: 0, height: 'auto' }} onClick={onOpenQueue}>
          去工作队列
        </Button>
      )}
      {scopeNote && (
        <Typography.Text type="secondary" style={{ fontSize: 12, flexBasis: '100%' }}>
          {scopeNote}
        </Typography.Text>
      )}
    </div>
  );
}
