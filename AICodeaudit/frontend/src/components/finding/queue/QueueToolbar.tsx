import React from 'react';
import { ReloadOutlined } from '@ant-design/icons';
import { Button, Select, Tag, Tooltip, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { QUEUE_SCOPE_LABELS, QUEUE_SORT_LABELS } from './queueVocabulary';
import type { GroupOption } from './queueModel';
import type { QueueScopeKind, QueueSortKey } from './queueTypes';
import GroupMenu from './GroupMenu';

type QueueToolbarProps = {
  scope: QueueScopeKind;
  /** 有当前扫描任务时，「全部台账」是临时切过去的：范围标签可以关掉，回到本次扫描检出 */
  hasTaskId: boolean;
  onScopeChange: (scope: QueueScopeKind) => void;
  groupOptions: GroupOption[];
  groupKey: string;
  onGroupSelect: (option: GroupOption) => void;
  sort: QueueSortKey;
  onSortChange: (sort: QueueSortKey) => void;
  /** 可选的排序方式（如只给「建议顺序」「严重程度」）；不给就用词表里的全部 */
  sortOptions?: ReadonlyArray<QueueSortKey>;
  loading: boolean;
  onReload: () => void;
  /** 右侧动作槽：通报、扫描概览等由页面按权限与范围提供 */
  actions?: React.ReactNode;
};

/**
 * 队列头部：分组、排序、刷新。
 * 范围不再常驻一个下拉：默认就是「本次扫描检出」，只有切到全部台账时才出现一个可关掉的标签
 * （入口在底栏「另有 N 条…」）。只有列表一种视图。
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
  sortOptions,
  loading,
  onReload,
  actions,
}) => {
  const tokens = useThemeTokens();
  const sortKeys = sortOptions ?? (Object.keys(QUEUE_SORT_LABELS) as QueueSortKey[]);
  const sortItems = sortKeys.map((value) => ({ value, label: QUEUE_SORT_LABELS[value] }));

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
      <Typography.Title level={5} style={{ margin: 0, fontSize: 17, fontWeight: 600, color: tokens.color.text.primary }}>
        工作队列
      </Typography.Title>
      {scope === 'all' && (
        <Tooltip
          title={
            hasTaskId
              ? '项目全部台账，含以前扫描报出的条目；关掉回到本次扫描检出'
              : '没有当前扫描任务，显示项目全部台账'
          }
        >
          <Tag
            closable={hasTaskId}
            onClose={(event) => {
              event.preventDefault();
              onScopeChange('task');
            }}
            style={{ margin: 0, fontSize: 12, lineHeight: '22px' }}
            data-testid="scope-chip"
          >
            范围：{QUEUE_SCOPE_LABELS.all}
          </Tag>
        </Tooltip>
      )}
      <GroupMenu options={groupOptions} selectedKey={groupKey} onSelect={onGroupSelect} />
      <Select<QueueSortKey>
        aria-label="排序"
        value={sort}
        onChange={onSortChange}
        style={{ width: 148 }}
        popupMatchSelectWidth={false}
        options={sortItems}
        suffixIcon={<span style={{ color: tokens.color.text.tertiary, fontSize: 12, marginRight: 2 }}>排序</span>}
      />
      <span style={{ flex: 1 }} />
      {/* 分页模式的说明只在队列上方的那条提示里说一次，这里不再挂一个重复的标签 */}
      {actions}
      <Tooltip title="重新加载当前范围">
        <Button icon={<ReloadOutlined />} loading={loading} onClick={onReload} aria-label="刷新" />
      </Tooltip>
    </div>
  );
};

export default QueueToolbar;
