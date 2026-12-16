import React from 'react';
import { Button, Input, Select, Tag, Tooltip, Typography } from 'antd';
import { SearchOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { aiVerdictLabel, type AiVerdict } from '../../../utils/nextStep';
import { severityLabel } from '../../../utils/severityDisplay';
import { VULNERABILITY_STATUS_OPTIONS, vulnerabilityStatusLabel } from '../../../utils/vulnerabilityStatus';
import { REACH_LABELS } from '../primitives/labels';
import { countActiveFilters } from './queueModel';
import { AI_VERDICT_FILTER_VALUES, kindLabel, STALE_FILTER_SERVER_TIP } from './queueVocabulary';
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
  /**
   * 精简条（C12：单项目队列筛选 9 变 4）：只渲染 关键字 / 严重程度 / 负责人 / 逾期。
   * 其余筛选一旦有激活值（如概览「重审过期结论」带来的 stale、深链带来的 kinds）仍以
   * 可移除的标签显示——隐藏的激活筛选不能不可见，否则用户看不到行为什么被过滤掉。
   * 缺省（false）与旧版完整筛选条完全一致（跨项目台账用）。
   */
  simple?: boolean;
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

/** simple 模式下的隐藏激活筛选：完整筛选条里没有对应控件，但仍要可移除地显示出来。 */
type HiddenFilterChip = { key: string; label: string; onRemove: () => void };

/**
 * 筛选条：严重程度 · 来源 · 位置关键字 · 负责人 · 处理状态 · AI 结论 · 可达性 ·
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
  simple,
}) => {
  const tokens = useThemeTokens();
  const patch = (next: Partial<QueueFilters>): void => onChange({ ...filters, ...next });
  const activeCount = countActiveFilters(filters);
  const aiValues = serverMode ? SERVER_AI : AI_VERDICT_FILTER_VALUES;
  const allOptions = assigneeOptions;
  const assigneeSelectOptions = serverMode ? allOptions.filter((option) => option.value !== UNASSIGNED) : allOptions;

  // 右侧两件套（条数、清除）在精简 / 完整两种模式下共用，保证行为与文案一致
  const countText = (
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
  );
  const clearButton =
    activeCount > 0 ? (
      <Button type="link" size="small" style={{ height: 24, padding: '0 6px' }} onClick={onClear}>
        清除筛选{activeCount > 1 ? `（${activeCount}）` : ''}
      </Button>
    ) : null;

  if (simple) {
    // 精简条没有控件的筛选一旦有激活值，仍要以可移除标签出现（隐藏的激活筛选不能不可见）
    const projectLabels = (filters.projectIds || []).map(
      (id) => projectOptions?.find((option) => option.value === id)?.label ?? String(id)
    );
    const hiddenChips: HiddenFilterChip[] = [
      ...(filters.kinds.length > 0
        ? [{ key: 'kinds', label: `来源：${filters.kinds.map(kindLabel).join('、')}`, onRemove: () => patch({ kinds: [] }) }]
        : []),
      ...(filters.statuses.length > 0
        ? [
            {
              key: 'statuses',
              label: `处理状态：${filters.statuses.map(vulnerabilityStatusLabel).join('、')}`,
              onRemove: () => patch({ statuses: [] }),
            },
          ]
        : []),
      ...(filters.aiVerdicts.length > 0
        ? [
            {
              key: 'aiVerdicts',
              label: `AI 结论：${filters.aiVerdicts.map((value) => aiVerdictLabel(value as AiVerdict)).join('、')}`,
              onRemove: () => patch({ aiVerdicts: [] }),
            },
          ]
        : []),
      ...(filters.reaches.length > 0
        ? [
            {
              key: 'reaches',
              label: `可达性：${filters.reaches.map((value) => REACH_LABELS[value] ?? value).join('、')}`,
              onRemove: () => patch({ reaches: [] }),
            },
          ]
        : []),
      ...(filters.stale ? [{ key: 'stale', label: '仅看结论可能过期', onRemove: () => patch({ stale: false }) }] : []),
      ...(filters.projectIds.length > 0
        ? [{ key: 'projectIds', label: `项目：${projectLabels.join('、')}`, onRemove: () => patch({ projectIds: [] }) }]
        : []),
    ];
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ color: tokens.color.text.tertiary, fontSize: 12 }}>筛选</span>
          <Input
            allowClear
            aria-label="位置关键字"
            placeholder="位置、方法、编号、类型"
            prefix={<SearchOutlined style={{ color: tokens.color.text.tertiary }} />}
            value={filters.keyword}
            onChange={(event) => patch({ keyword: event.target.value })}
            style={{ width: 204 }}
          />
          <FilterSelect<string>
            ariaLabel="严重程度"
            placeholder="严重程度"
            single={serverMode}
            width={124}
            value={filters.severities}
            options={SEVERITIES.map((value) => ({ value, label: severityLabel(value) }))}
            onChange={(severities) => patch({ severities })}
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
          <FilterChip label="仅看逾期" checked={filters.overdue} onToggle={(next) => patch({ overdue: next })} />
          {hiddenChips.map((chip) => (
            <Tag key={chip.key} closable style={{ margin: 0 }} onClose={() => chip.onRemove()}>
              {chip.label}
            </Tag>
          ))}
          <span style={{ flex: 1 }} />
          {countText}
          {clearButton}
        </div>
      </div>
    );
  }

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
          ariaLabel="来源"
          placeholder="来源"
          single={serverMode}
          width={108}
          value={filters.kinds}
          options={KINDS.map((value) => ({ value, label: kindLabel(value) }))}
          onChange={(kinds) => patch({ kinds })}
        />
        <Input
          allowClear
          aria-label="位置关键字"
          placeholder="位置、方法、编号、类型"
          prefix={<SearchOutlined style={{ color: tokens.color.text.tertiary }} />}
          value={filters.keyword}
          onChange={(event) => patch({ keyword: event.target.value })}
          style={{ width: 204 }}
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
        {countText}
        {clearButton}
      </div>
    </div>
  );
};

export default QueueFilterBar;
