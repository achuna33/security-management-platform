import React from 'react';
import { Button, Checkbox, Popover, Tag, Tooltip, Typography } from 'antd';
import { CaretDownOutlined, CaretRightOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import { explainRank, notifyStatusShown } from '../../../utils/nextStep';
import { AiConclusionTag, NextStepTag, SeverityTag, StatusTag, SyncStatusTag, VerdictTag } from '../primitives';
import { findingLocation, pathSummary, reachLabel } from '../primitives/labels';
import { useQueueActionContext } from './queueActionContext';
import {
  aiConclusionStale,
  canSelectRow,
  findingNumber,
  overdueDays,
  rowHeadline,
  type QueueDisplayItem,
} from './queueModel';
import { ellipsisStyle, lineStyle, linkButtonStyle, monoStyle, numericStyle, rowBoxStyle } from './queueStyles';
import { DIVERGENT_HINT, NEEDS_HUMAN_HINT } from './queueVocabulary';
import type { QueueGroup } from './queueTypes';

/** 落点不是来自位置快照时，悬停说明它从哪来——不冒充完整落点。 */
const locationTooltip = (row: ScopeRow): string => {
  const location = findingLocation(row);
  if (location.exact) return location.text;
  if (location.text === '位置未记录') return '位置未记录';
  if (location.text === '入口巡检发现') return '入口巡检发现的问题没有文件路径';
  return '位置来自标题解析，没有文件路径';
};

/** 表头全选：作用于当前分组里所有可勾选的行（含折叠在修复点里的成员）。 */
export const SelectAllHeader: React.FC<{
  allSelected: boolean;
  someSelected: boolean;
  selectableCount: number;
  onSelectAll: (next: boolean) => void;
}> = ({ allSelected, someSelected, selectableCount, onSelectAll }) => (
  <Tooltip title={selectableCount > 0 ? `全选当前分组可勾选的 ${selectableCount} 条` : '当前分组没有可勾选的行'}>
    <Checkbox
      aria-label="全选当前分组"
      checked={allSelected && selectableCount > 0}
      indeterminate={someSelected && !allSelected}
      disabled={selectableCount === 0}
      onChange={(event) => onSelectAll(event.target.checked)}
    />
  </Tooltip>
);

/** 行勾选：有分歧与需人工判断两组禁选；修复点组行的勾选作用于整组成员。 */
export const RowSelectCell: React.FC<{
  item: QueueDisplayItem;
  selectedIds: ReadonlySet<number>;
  group: QueueGroup | null;
  onToggle: (ids: number[], next: boolean) => void;
}> = ({ item, selectedIds, group, onToggle }) => {
  if (item.kind === 'cluster') {
    const ids = item.rows.map((row) => row.id);
    const selectable = item.rows.filter((member) => canSelectRow(member, group).ok).map((member) => member.id);
    const selectedCount = ids.filter((id) => selectedIds.has(id)).length;
    return (
      <Tooltip title={selectable.length === 0 ? '需逐条判断' : `勾选这组修复点下的 ${ids.length} 条`}>
        <Checkbox
          aria-label="勾选整组修复点"
          checked={selectedCount === ids.length && ids.length > 0}
          indeterminate={selectedCount > 0 && selectedCount < ids.length}
          disabled={selectable.length === 0}
          onChange={(event) => onToggle(selectable, event.target.checked)}
        />
      </Tooltip>
    );
  }
  const check = canSelectRow(item.row, group);
  const checkbox = (
    <Checkbox
      aria-label="勾选"
      checked={selectedIds.has(item.row.id)}
      disabled={!check.ok}
      onChange={(event) => onToggle([item.row.id], event.target.checked)}
    />
  );
  return check.ok ? checkbox : <Tooltip title={check.reason}>{checkbox}</Tooltip>;
};

/** 主列：严重程度、标题、编号，副行是等宽落点、路径数与「为什么排在这」。修复点组行在这里展开/收起。 */
export const FindingMainCell: React.FC<{
  item: QueueDisplayItem;
  expanded: boolean;
  onToggleCluster: (clusterKey: string) => void;
}> = ({ item, expanded, onToggleCluster }) => {
  const tokens = useThemeTokens();
  const { openDrawer, showRankReason } = useQueueActionContext();
  const secondaryStyle = { color: tokens.color.text.secondary, fontSize: 12 };

  if (item.kind === 'cluster') {
    return (
      <div style={rowBoxStyle}>
        <div style={lineStyle}>
          <Tooltip title={expanded ? '收起成员' : '展开成员'}>
            <Button
              type="text"
              size="small"
              aria-label={`${expanded ? '收起' : '展开'} ${item.rows.length} 条 ${item.headline}`}
              icon={expanded ? <CaretDownOutlined /> : <CaretRightOutlined />}
              onClick={() => onToggleCluster(item.clusterKey)}
              style={{ width: 20, height: 20, minWidth: 20, padding: 0, flex: 'none' }}
            />
          </Tooltip>
          <SeverityTag severity={item.severity} />
          <span style={{ fontWeight: 600, ...ellipsisStyle }} title={item.headline}>
            {item.headline}
          </span>
          <span style={{ ...numericStyle, color: tokens.color.primary, flex: 'none' }}>×{item.rows.length}</span>
        </div>
        <div style={{ ...lineStyle, ...secondaryStyle }}>
          <span style={{ flex: 'none' }}>同一修复点：</span>
          <span style={{ ...monoStyle, ...ellipsisStyle }} title={item.fixPoint}>
            {item.fixPoint || '位置未记录'}
          </span>
        </div>
      </div>
    );
  }

  const row = item.row;
  const location = findingLocation(row);
  const paths = pathSummary(row.pathTotal, row.pathCompleted);
  const headline = rowHeadline(row);
  const fullTitle = (row.title || '').trim();
  const showFullTitle = fullTitle && fullTitle !== headline;
  const reasons = explainRank(row, row.step);

  return (
    <div style={{ ...rowBoxStyle, paddingLeft: item.indent ? 22 : 0 }}>
      <div style={lineStyle}>
        <SeverityTag severity={row.severity} />
        <Typography.Link
          ellipsis
          style={{ flex: '1 1 auto', minWidth: 0, fontSize: 13, fontWeight: 600, textAlign: 'left' }}
          title={showFullTitle ? fullTitle : undefined}
          onClick={() => openDrawer(row.id)}
        >
          {headline}
        </Typography.Link>
        <Typography.Text
          style={{ ...monoStyle, fontSize: 11, color: tokens.color.text.tertiary, flex: 'none' }}
          copyable={row.vulnNo ? { text: row.vulnNo, tooltips: false } : false}
        >
          {findingNumber(row)}
        </Typography.Text>
      </div>
      <div style={{ ...lineStyle, ...secondaryStyle }}>
        <Tooltip title={locationTooltip(row)}>
          <span style={{ ...monoStyle, ...ellipsisStyle, flex: '0 1 auto' }}>{location.text}</span>
        </Tooltip>
        {paths && <span style={{ flex: 'none', ...numericStyle }}>· {paths}</span>}
        {showRankReason && (
          <Popover
            trigger="click"
            placement="bottomLeft"
            title="为什么排在这"
            content={
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {reasons.map((reason) => (
                  <li key={reason}>{reason}</li>
                ))}
              </ul>
            }
          >
            <Button type="link" size="small" style={linkButtonStyle}>
              为什么排在这
            </Button>
          </Popover>
        )}
      </div>
    </div>
  );
};

/** 下一步：标签 + 该组的行内提示（有分歧、需人工判断没有主按钮，只提示人核对证据）。 */
export const NextStepCell: React.FC<{ row: ScopeRow }> = ({ row }) => {
  const tokens = useThemeTokens();
  const hint =
    row.step.step === 'divergent' ? DIVERGENT_HINT : row.step.step === 'needs_human' ? NEEDS_HUMAN_HINT : row.step.note;
  return (
    <div style={rowBoxStyle}>
      <div style={lineStyle}>
        <NextStepTag step={row.step.step} note={row.step.note} bucket={row.step.reasonBucket} />
      </div>
      {hint && (
        <div style={{ ...lineStyle, fontSize: 12, color: tokens.color.text.secondary }} title={hint}>
          <span style={ellipsisStyle}>{hint}</span>
        </div>
      )}
    </div>
  );
};

/** AI 结论与引擎判定并排：不一致是高亮信号，不用人工结论覆盖 AI 结论。 */
export const VerdictPairCell: React.FC<{ row: ScopeRow }> = ({ row }) => {
  const stale = aiConclusionStale(row);
  return (
    <div style={rowBoxStyle}>
      <div style={lineStyle}>
        <AiConclusionTag verdict={row.step.ai} />
        {stale && (
          <Tooltip
            title={`结论可能过期：此结论基于任务 #${row.aiAuditedTaskId} 的代码，该漏洞在任务 #${row.lastSeenTaskId} 再次报出`}
          >
            <Tag color="warning" style={{ margin: 0, fontSize: 11, lineHeight: '18px' }}>
              可能过期
            </Tag>
          </Tooltip>
        )}
      </div>
      <div style={lineStyle}>
        <VerdictTag verdict={row.step.engine} confidence={row.confidenceScore} />
      </div>
    </div>
  );
};

/** 可达性：未知就是未知，不写成「否」。 */
export const ReachCell: React.FC<{ row: ScopeRow }> = ({ row }) => {
  const tokens = useThemeTokens();
  const mark = (row.inputSourceMark || 'UNKNOWN').toUpperCase();
  return (
    <div style={rowBoxStyle}>
      <Tooltip
        title={
          mark === 'UNKNOWN'
            ? '未发现输入源：静态分析没有识别到输入源，不等于不可达'
            : mark === 'WEB'
              ? '污点数据源自 HTTP 请求面'
              : mark === 'NOT_APPLICABLE'
                ? '非污点型规则，不适用可达性'
                : '有输入源，但不是 Web 入口'
        }
      >
        <span style={{ fontSize: 12, color: tokens.color.text.primary, cursor: 'default' }}>{reachLabel(row.inputSourceMark)}</span>
      </Tooltip>
    </div>
  );
};

/** 处理状态；已确认时并排显示通报状态。 */
export const StatusCell: React.FC<{ row: ScopeRow }> = ({ row }) => {
  const status = row.status || 'open';
  return (
    <div style={rowBoxStyle}>
      <div style={lineStyle}>
        <StatusTag status={status} resolutionType={row.resolutionType} regressionCount={row.regressionCount} />
      </div>
      {status === 'confirmed' && notifyStatusShown(row) && (
        <div style={lineStyle}>
          <SyncStatusTag status={row.vulnOpsSyncStatus} error={row.vulnOpsLastSyncError} />
        </div>
      )}
    </div>
  );
};

/** 负责人与截止：逾期标红并写明天数。 */
export const AssigneeCell: React.FC<{ row: ScopeRow; today: Date }> = ({ row, today }) => {
  const tokens = useThemeTokens();
  const overdue = row.overdue ? overdueDays(row, today) : 0;
  return (
    <div style={rowBoxStyle}>
      <div style={lineStyle} title={row.assigneeName || undefined}>
        <span style={{ ...ellipsisStyle, fontSize: 12, color: row.assigneeName ? tokens.color.text.primary : tokens.color.text.tertiary }}>
          {row.assigneeName || '未指派'}
        </span>
      </div>
      <div style={{ ...lineStyle, ...monoStyle, fontSize: 12 }}>
        {row.dueDate ? (
          <>
            <span style={{ color: tokens.color.text.secondary }}>{row.dueDate.slice(0, 10)}</span>
            {overdue > 0 && (
              <span style={{ ...numericStyle, color: tokens.color.status.error, fontWeight: 600, flex: 'none' }}>逾期 {overdue} 天</span>
            )}
          </>
        ) : (
          <span style={{ color: tokens.color.text.tertiary }}>无截止日期</span>
        )}
      </div>
    </div>
  );
};
