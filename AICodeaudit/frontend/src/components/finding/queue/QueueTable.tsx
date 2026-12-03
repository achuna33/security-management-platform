import React, { useMemo } from 'react';
import { Button, Table, Tooltip, Typography } from 'antd';
import type { TablePaginationConfig } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { CaretDownOutlined, CaretRightOutlined } from '@ant-design/icons';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import {
  AssigneeCell,
  FindingMainCell,
  NextStepCell,
  ReachCell,
  RowSelectCell,
  SelectAllHeader,
  StatusCell,
  VerdictPairCell,
} from './QueueCells';
import RowActions from './RowActions';
import { useQueueActionContext } from './queueActionContext';
import { canSelectRow, type QueueDisplayItem } from './queueModel';
import { COL_WIDTHS, PROJECT_COL_WIDTH, TABLE_WIDTH, cellProps, ellipsisStyle, lineStyle, numericStyle, rowBoxStyle } from './queueStyles';
import type { QueueGroup } from './queueTypes';

type QueueTableProps = {
  items: QueueDisplayItem[];
  group: QueueGroup | null;
  selectedIds: ReadonlySet<number>;
  onToggle: (ids: number[], next: boolean) => void;
  onSelectAll: (next: boolean) => void;
  allSelected: boolean;
  someSelected: boolean;
  expandedClusterKeys: ReadonlySet<string>;
  onToggleCluster: (clusterKey: string) => void;
  /** 虚拟滚动区域高度（像素） */
  bodyHeight: number;
  today: Date;
  /** 分页模式下由服务端分页；客户端模式不分页（虚拟滚动） */
  pagination?: false | TablePaginationConfig;
  onChangePage?: (page: number) => void;
  /** 跨项目台账：显示「项目」列（主行项目名，副行系统名） */
  showProject?: boolean;
};

type ClusterItem = Extract<QueueDisplayItem, { kind: 'cluster' }>;

/** 修复点组行的说明列：只报条数，不替成员下结论。 */
const ClusterMeta: React.FC<{ item: ClusterItem }> = ({ item }) => {
  const tokens = useThemeTokens();
  return (
    <div style={rowBoxStyle}>
      <div style={{ ...lineStyle, fontSize: 12, color: tokens.color.text.secondary }}>
        <span style={numericStyle}>同一修复点 {item.rows.length} 条</span>
      </div>
      <div style={{ ...lineStyle, fontSize: 12, color: tokens.color.text.tertiary }}>展开后逐条可见</div>
    </div>
  );
};

/** 「项目」单元格：主行项目名，副行系统名；跨项目台账页专用。 */
const ProjectCell: React.FC<{ row: ScopeRow }> = ({ row }) => {
  const tokens = useThemeTokens();
  return (
    <div style={rowBoxStyle}>
      <div style={lineStyle} title={row.projectName || undefined}>
        <span
          style={{
            ...ellipsisStyle,
            fontSize: 12,
            color: row.projectName ? tokens.color.text.primary : tokens.color.text.tertiary,
          }}
        >
          {row.projectName || '未标注项目'}
        </span>
      </div>
      <div style={{ ...lineStyle, ...ellipsisStyle, fontSize: 12, color: tokens.color.text.secondary }} title={row.systemName || undefined}>
        {row.systemName || '—'}
      </div>
    </div>
  );
};

/** 修复点组行上的动作：批量确认 / 批量误报作用于展开的成员；没有处置权限时只能展开。 */
const ClusterActions: React.FC<{ item: ClusterItem; expanded: boolean; onToggle: (clusterKey: string) => void }> = ({ item, expanded, onToggle }) => {
  const { canDispose, requestAction } = useQueueActionContext();
  const small = { size: 'small' as const };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, height: 52, justifyContent: 'center' }}>
      <div style={lineStyle}>
        {canDispose && (
          <Button {...small} type="primary" onClick={() => requestAction('batch_confirm', item.rows)}>
            批量确认
          </Button>
        )}
        <Button
          {...small}
          type="text"
          icon={expanded ? <CaretDownOutlined /> : <CaretRightOutlined />}
          onClick={() => onToggle(item.clusterKey)}
          aria-label={expanded ? '收起成员' : '展开成员'}
        >
          {expanded ? '收起' : `展开 ${item.rows.length} 条`}
        </Button>
      </div>
      <div style={lineStyle}>
        {canDispose && (
          <Tooltip title="理由必填，并先抽前 5 条核对；作用于展开的成员">
            <Button {...small} danger onClick={() => requestAction('batch_false_positive', item.rows)}>
              批量误报…
            </Button>
          </Tooltip>
        )}
      </div>
    </div>
  );
};

const Blank: React.FC = () => <div style={rowBoxStyle} />;

/**
 * 队列表格：antd Table 开 `virtual`，行固定高度（两行内容），行里只有台账轻量字段——
 * 不取 AI 全文、不取代码。3000 条以内整表客户端虚拟滚动；分页模式由服务端分页。
 */
const QueueTable: React.FC<QueueTableProps> = ({
  items,
  group,
  selectedIds,
  onToggle,
  onSelectAll,
  allSelected,
  someSelected,
  expandedClusterKeys,
  onToggleCluster,
  bodyHeight,
  today,
  pagination = false,
  onChangePage,
  showProject = false,
}) => {
  const tokens = useThemeTokens();
  const selectableCount = useMemo(
    () => items.reduce((sum, item) => (item.kind === 'row' && canSelectRow(item.row, group).ok ? sum + 1 : sum), 0),
    [items, group]
  );

  const columns: ColumnsType<QueueDisplayItem> = useMemo(
    () => {
      const headerStyle = { fontSize: 12, color: tokens.color.text.secondary, fontWeight: 600 } as const;
      return [
      {
        key: 'select',
        width: COL_WIDTHS.select,
        fixed: 'left',
        title: (
          <SelectAllHeader
            allSelected={allSelected}
            someSelected={someSelected}
            selectableCount={selectableCount}
            onSelectAll={onSelectAll}
          />
        ),
        ...cellProps(),
        render: (_: unknown, item) => (
          <RowSelectCell item={item} selectedIds={selectedIds} group={group} onToggle={onToggle} />
        ),
      },
      {
        key: 'main',
        title: <span style={headerStyle}>漏洞</span>,
        width: COL_WIDTHS.main,
        fixed: 'left',
        ...cellProps(),
        render: (_: unknown, item) => (
          <FindingMainCell
            item={item}
            expanded={item.kind === 'cluster' && expandedClusterKeys.has(item.clusterKey)}
            onToggleCluster={onToggleCluster}
          />
        ),
      },
      ...(showProject
        ? [
            {
              key: 'project',
              title: <span style={headerStyle}>项目</span>,
              width: PROJECT_COL_WIDTH,
              ...cellProps(),
              render: (_: unknown, item) => (item.kind === 'row' ? <ProjectCell row={item.row as ScopeRow} /> : <Blank />),
            },
          ]
        : []),
      {
        key: 'step',
        title: <span style={headerStyle}>下一步</span>,
        width: COL_WIDTHS.step,
        ...cellProps(),
        render: (_: unknown, item) => (item.kind === 'row' ? <NextStepCell row={item.row} /> : <ClusterMeta item={item} />),
      },
      {
        key: 'verdict',
        title: <span style={headerStyle}>AI 结论 · 引擎判定</span>,
        width: COL_WIDTHS.verdict,
        ...cellProps(),
        render: (_: unknown, item) => (item.kind === 'row' ? <VerdictPairCell row={item.row} /> : <Blank />),
      },
      {
        key: 'reach',
        title: <span style={headerStyle}>可达性</span>,
        width: COL_WIDTHS.reach,
        ...cellProps(),
        render: (_: unknown, item) => (item.kind === 'row' ? <ReachCell row={item.row} /> : <Blank />),
      },
      {
        key: 'status',
        title: <span style={headerStyle}>处理状态 · 通报</span>,
        width: COL_WIDTHS.status,
        ...cellProps(),
        render: (_: unknown, item) => (item.kind === 'row' ? <StatusCell row={item.row} /> : <Blank />),
      },
      {
        key: 'assignee',
        title: <span style={headerStyle}>负责人 / 截止</span>,
        width: COL_WIDTHS.assignee,
        ...cellProps(),
        render: (_: unknown, item) => (item.kind === 'row' ? <AssigneeCell row={item.row} today={today} /> : <Blank />),
      },
      {
        key: 'actions',
        title: null,
        width: COL_WIDTHS.actions,
        fixed: 'right',
        ...cellProps(),
        render: (_: unknown, item) =>
          item.kind === 'cluster' ? (
            <ClusterActions
              item={item}
              expanded={expandedClusterKeys.has(item.clusterKey)}
              onToggle={onToggleCluster}
            />
          ) : (
            <RowActions row={item.row as ScopeRow} group={group} />
          ),
      },
      ];
    },
    [
      allSelected,
      someSelected,
      selectableCount,
      onSelectAll,
      selectedIds,
      group,
      onToggle,
      expandedClusterKeys,
      onToggleCluster,
      today,
      showProject,
      tokens,
    ]
  );

  return (
    <Table<QueueDisplayItem>
      rowKey="key"
      virtual
      columns={columns}
      dataSource={items}
      scroll={{ x: TABLE_WIDTH + (showProject ? PROJECT_COL_WIDTH : 0), y: Math.max(bodyHeight, 160) }}
      pagination={pagination}
      onChange={(pageConfig) => onChangePage?.(pageConfig.current ?? 1)}
      rowClassName={(item) => (item.kind === 'cluster' ? 'work-queue-cluster-row' : '')}
      locale={{ emptyText: <Typography.Text type="secondary">这一组没有符合条件的条目</Typography.Text> }}
    />
  );
};

export default QueueTable;
