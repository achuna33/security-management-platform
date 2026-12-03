import React from 'react';
import { AppstoreOutlined, PartitionOutlined, ReloadOutlined, UnorderedListOutlined } from '@ant-design/icons';
import { Button, Segmented, Select, Tag, Tooltip, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { QUEUE_SCOPE_LABELS, QUEUE_SORT_LABELS } from './queueVocabulary';
import type { GroupOption } from './queueModel';
import type { QueueScopeKind, QueueSortKey, QueueView } from './queueTypes';
import GroupMenu from './GroupMenu';

type QueueToolbarProps = {
  scope: QueueScopeKind;
  /** 没有当前扫描任务时，「本次扫描检出 + 待复核修复」不可选 */
  hasTaskId: boolean;
  onScopeChange: (scope: QueueScopeKind) => void;
  groupOptions: GroupOption[];
  groupKey: string;
  onGroupSelect: (option: GroupOption) => void;
  sort: QueueSortKey;
  onSortChange: (sort: QueueSortKey) => void;
  matrixOpen: boolean;
  onMatrixToggle: () => void;
  view: QueueView;
  onViewChange: (view: QueueView) => void;
  serverMode: boolean;
  loading: boolean;
  onReload: () => void;
  /** 右侧动作槽：通报、扫描概览等由页面按权限与范围提供 */
  actions?: React.ReactNode;
};

const SORT_OPTIONS = (Object.keys(QUEUE_SORT_LABELS) as QueueSortKey[]).map((value) => ({
  value,
  label: QUEUE_SORT_LABELS[value],
}));

/**
 * 队列头部：范围、分组、排序、判定矩阵开关、列表/看板切换。
 * 关键路径不超过 2 击：分组一键切换，排序一键切换。
 */
const QueueToolbar: React.FC<QueueToolbarProps> = ({
  scope,
  hasTaskId,
  onScopeChange,
  groupOptions,
  groupKey,
  onGroupSelect,
  sort,
  onSortChange,
  matrixOpen,
  onMatrixToggle,
  view,
  onViewChange,
  serverMode,
  loading,
  onReload,
  actions,
}) => {
  const tokens = useThemeTokens();

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <Typography.Title level={5} style={{ margin: 0, fontSize: 17, fontWeight: 600, color: tokens.color.text.primary }}>
          工作队列
        </Typography.Title>
        <Select<QueueScopeKind>
          aria-label="范围"
          value={scope}
          onChange={onScopeChange}
          style={{ width: 232 }}
          popupMatchSelectWidth={false}
          options={[
            {
              value: 'task',
              label: (
                <Tooltip title={hasTaskId ? undefined : '没有当前扫描任务，无法按本次扫描检出圈定范围'}>
                  <span>范围：{QUEUE_SCOPE_LABELS.task}</span>
                </Tooltip>
              ),
              disabled: !hasTaskId,
            },
            { value: 'all', label: `范围：${QUEUE_SCOPE_LABELS.all}` },
          ]}
        />
        <GroupMenu options={groupOptions} selectedKey={groupKey} onSelect={onGroupSelect} />
        <Select<QueueSortKey>
          aria-label="排序"
          value={sort}
          onChange={onSortChange}
          style={{ width: 148 }}
          popupMatchSelectWidth={false}
          options={SORT_OPTIONS}
          suffixIcon={<span style={{ color: tokens.color.text.tertiary, fontSize: 12, marginRight: 2 }}>排序</span>}
        />
        <Button
          icon={<PartitionOutlined />}
          type={matrixOpen ? 'primary' : 'default'}
          ghost={matrixOpen}
          onClick={onMatrixToggle}
          aria-expanded={matrixOpen}
        >
          判定矩阵
        </Button>
        <span style={{ flex: 1 }} />
        {serverMode && (
          <Tooltip title="范围超过 3000 条，筛选、排序与计数改由服务端完成，每页 100 条">
            <Tag color="warning" style={{ margin: 0, fontVariantNumeric: 'tabular-nums' }}>
              分页模式
            </Tag>
          </Tooltip>
        )}
        {actions}
        <Segmented<QueueView>
          value={view}
          onChange={(next) => onViewChange(next)}
          options={[
            { label: '列表', value: 'list', icon: <UnorderedListOutlined /> },
            { label: '看板', value: 'board', icon: <AppstoreOutlined /> },
          ]}
        />
        <Tooltip title="重新加载当前范围">
          <Button icon={<ReloadOutlined />} loading={loading} onClick={onReload} aria-label="刷新" />
        </Tooltip>
      </div>
    </div>
  );
};

export default QueueToolbar;
