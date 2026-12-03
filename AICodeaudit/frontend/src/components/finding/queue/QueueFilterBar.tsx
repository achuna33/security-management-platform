import React from 'react';
import { Button, Input, Select, Tag, Tooltip, Typography } from 'antd';
import { SearchOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { aiVerdictLabel, ENGINE_VERDICT_LABELS, type AiVerdict } from '../../../utils/nextStep';
import { severityLabel } from '../../../utils/severityDisplay';
import { VULNERABILITY_STATUS_OPTIONS } from '../../../utils/vulnerabilityStatus';
import { REACH_LABELS } from '../primitives/labels';
import { countActiveFilters } from './queueModel';
import { kindLabel, STALE_FILTER_SERVER_TIP, MATRIX_AI_ROWS } from './queueVocabulary';
import { numericStyle } from './queueStyles';
import type { QueueFilters } from './queueTypes';

export type AssigneeOption = { value: number; label: string };

type QueueFilterBarProps = {
  filters: QueueFilters;
  onChange: (next: QueueFilters) => void;
  assigneeOptions: AssigneeOption[];
  /** 分页模式：接口只收单值，多值筛选退化为单选 */
  serverMode: boolean;
  /** 筛选后条数；服务端模式下分页未回时可为 null */
  resultCount: number | null;
  totalCount: number;
  onClear: () => void;
  /** 项目筛选（跨项目台账页）：给了选项才出现这一项 */
  projectOptions?: Array<{ value: number; label: string }>;
};

type FilterSelectProps<T extends string | number> = {
  ariaLabel: string;
  placeholder: string;
  value: T[];
  options: Array<{ value: T; label: string; disabled?: boolean }>;
  onChange: (next: T[]) => void;
  single: boolean;
  width: number;
  disabled?: boolean;
  disabledTip?: string;
  searchable?: boolean;
};

const FilterSelect = <T extends string | number>({
  ariaLabel,
  placeholder,
  value,
  options,
  onChange,
  single,
  width,
  disabled,
  disabledTip,
  searchable,
}: FilterSelectProps<T>): React.ReactElement => {
  const common = {
    'aria-label': ariaLabel,
    placeholder,
    options,
    style: { width },
    disabled,
    popupMatchSelectWidth: false as const,
    allowClear: true,
    maxTagCount: 'responsive' as const,
  };
  const select = single ? (
    <Select<T>
      {...common}
      value={value[0]}
      showSearch={Boolean(searchable)}
      optionFilterProp="label"
      onChange={(next: T | undefined) => onChange(next == null ? [] : [next])}
    />
  ) : (
    <Select<T[]>
      {...common}
      mode="multiple"
      value={value}
      onChange={(next: T[]) => onChange(next ?? [])}
    />
  );
  if (disabled && disabledTip) {
    return <Tooltip title={disabledTip}>{select}</Tooltip>;
  }
  return select;
};

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const KINDS = ['sast', 'sca', 'llm', 'agent'];
const REACHES = Object.keys(REACH_LABELS);
/** 接口能按其筛选的 AI 结论分类值（与列表筛选口径一致）。 */
const SERVER_AI = ['vulnerable', 'not_vulnerable', 'uncertain', 'pending', 'unaudited'];
const UNASSIGNED = 0;

/** 可切换的小标签：激活时着色并计入「清除筛选」。 */
const FilterChip: React.FC<{
  label: string;
  checked: boolean;
  disabled?: boolean;
  disabledTip?: string;
  onToggle: (next: boolean) => void;
}> = ({ label, checked, disabled, disabledTip, onToggle }) => {
  const chip = (
    <Tag.CheckableTag checked={checked} disabled={disabled} onChange={onToggle} style={{ margin: 0, fontSize: 12 }}>
      {label}
    </Tag.CheckableTag>
  );
  if (disabled && disabledTip) {
    return <Tooltip title={disabledTip}>{chip}</Tooltip>;
  }
  return chip;
};

/**
 * 筛选条：严重程度 · 类型 · 位置关键字 · 负责人 · 处理状态 · AI 结论 · 可达性 ·
 * 「仅看结论可能过期」「仅看逾期」两个小标签（+ 跨项目页的项目筛选）。
 * 筛选只作用于客户端已加载的轻量行；分页模式下可达性与「结论可能过期」无法下传，如实禁用而不是静默忽略。
 */
const QueueFilterBar: React.FC<QueueFilterBarProps> = ({
  filters,
  onChange,
  assigneeOptions,
  serverMode,
  resultCount,
  totalCount,
  onClear,
  projectOptions,
}) => {
  const tokens = useThemeTokens();
  const patch = (next: Partial<QueueFilters>): void => onChange({ ...filters, ...next });
  const activeCount = countActiveFilters(filters);
  const aiValues = serverMode ? SERVER_AI : MATRIX_AI_ROWS;
  const allOptions = assigneeOptions;
  const assigneeSelectOptions = serverMode ? allOptions.filter((option) => option.value !== UNASSIGNED) : allOptions;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <span style={{ color: tokens.color.text.tertiary, fontSize: 12 }}>筛选</span>
        {projectOptions && projectOptions.length > 0 && (
          <FilterSelect<number>
            ariaLabel="项目"
            placeholder="项目"
            single={false}
            width={168}
            searchable
            value={filters.projectIds}
            options={projectOptions.map((option) => ({ value: option.value, label: option.label }))}
            onChange={(projectIds) => patch({ projectIds })}
          />
        )}
        <FilterSelect<string>
          ariaLabel="严重程度"
          placeholder="严重程度"
          single={serverMode}
          width={124}
          value={filters.severities}
          options={SEVERITIES.map((value) => ({ value, label: severityLabel(value) }))}
          onChange={(severities) => patch({ severities })}
        />
        <FilterSelect<string>
          ariaLabel="类型"
          placeholder="类型"
          single={serverMode}
          width={108}
          value={filters.kinds}
          options={KINDS.map((value) => ({ value, label: kindLabel(value) }))}
          onChange={(kinds) => patch({ kinds })}
        />
        <Input
          allowClear
          aria-label="位置关键字"
          placeholder="位置、方法或编号"
          prefix={<SearchOutlined style={{ color: tokens.color.text.tertiary }} />}
          value={filters.keyword}
          onChange={(event) => patch({ keyword: event.target.value })}
          style={{ width: 188 }}
        />
        <FilterSelect<number>
          ariaLabel="负责人"
          placeholder="负责人"
          single={serverMode}
          width={140}
          searchable
          value={filters.assigneeUserIds}
          options={assigneeSelectOptions}
          onChange={(assigneeUserIds) => patch({ assigneeUserIds })}
        />
        <FilterSelect<string>
          ariaLabel="处理状态"
          placeholder="处理状态"
          single={serverMode}
          width={124}
          value={filters.statuses}
          options={VULNERABILITY_STATUS_OPTIONS.map((option) => ({ value: option.key, label: option.label }))}
          onChange={(statuses) => patch({ statuses })}
        />
        <FilterSelect<string>
          ariaLabel="AI 结论"
          placeholder="AI 结论"
          single={serverMode}
          width={132}
          value={filters.aiVerdicts as string[]}
          options={aiValues.map((value) => ({ value, label: aiVerdictLabel(value as AiVerdict) }))}
          onChange={(aiVerdicts) => patch({ aiVerdicts: aiVerdicts as QueueFilters['aiVerdicts'] })}
        />
        <Tooltip title={serverMode ? '范围较大时已切换为分页模式，暂不支持按可达性筛选' : undefined}>
          <span>
            <FilterSelect<string>
              ariaLabel="可达性"
              placeholder="可达性"
              single={serverMode}
              width={124}
              value={filters.reaches}
              options={REACHES.map((value) => ({ value, label: REACH_LABELS[value] }))}
              onChange={(reaches) => patch({ reaches })}
              disabled={serverMode}
            />
          </span>
        </Tooltip>
        <FilterChip
          label="仅看结论可能过期"
          checked={filters.stale}
          disabled={serverMode}
          disabledTip={STALE_FILTER_SERVER_TIP}
          onToggle={(next) => patch({ stale: next })}
        />
        <FilterChip label="仅看逾期" checked={filters.overdue} onToggle={(next) => patch({ overdue: next })} />
        <span style={{ flex: 1 }} />
        <Typography.Text type="secondary" style={{ ...numericStyle, fontSize: 12 }}>
          {/* 分页模式下未加筛选时没有"筛选后"这个数（分组总数在表尾），不写"统计中"冒充还在算 */}
          {resultCount == null
            ? serverMode
              ? '未加筛选'
              : '统计中'
            : serverMode
              ? `筛选后 ${resultCount} 条`
              : `筛选后 ${resultCount} 条 / 共 ${totalCount} 条`}
        </Typography.Text>
        {activeCount > 0 && (
          <Button type="link" size="small" style={{ height: 24, padding: '0 6px' }} onClick={onClear}>
            清除筛选{activeCount > 1 ? `（${activeCount}）` : ''}
          </Button>
        )}
      </div>
      {filters.matrix && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
          <Tag color="blue" closable style={{ margin: 0 }} onClose={() => patch({ matrix: null })}>
            判定过滤：AI {aiVerdictLabel(filters.matrix.ai)} × 引擎 {ENGINE_VERDICT_LABELS[filters.matrix.engine]}
          </Tag>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            来自判定矩阵；只过滤当前列表
          </Typography.Text>
        </div>
      )}
    </div>
  );
};

export default QueueFilterBar;
