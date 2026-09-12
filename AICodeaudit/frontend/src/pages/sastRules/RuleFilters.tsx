/**
 * 规则中心筛选栏：关键词 / 语言 / 规则类型 / 严重级别 / 启用状态五维筛选。
 * 交互范式与 SystemManagement 一致：受控 searchParams + 重置按钮 + 已选筛选数徽标。
 */
import React from 'react';
import { Badge, Button, Input, Select, Space } from 'antd';
import { FilterOutlined, SearchOutlined } from '@ant-design/icons';
import type { RuleFilterParams, RuleLanguageCode } from '../../types/sastRule';
import { RULE_LANGUAGE_META, RULE_LANGUAGE_ORDER, SEVERITY_LEVELS } from './constants';

interface RuleFiltersProps {
  params: RuleFilterParams;
  ruleTypeOptions: { value: string; label: string }[];
  onChange: (patch: Partial<RuleFilterParams>) => void;
  onReset: () => void;
}

const RuleFilters: React.FC<RuleFiltersProps> = ({ params, ruleTypeOptions, onChange, onReset }) => {
  const activeFilterCount = [
    params.keyword.trim(),
    params.language,
    params.ruleType,
    params.severity,
    params.enabled,
  ].filter((value) => value !== '' && value != null).length;

  return (
    <Space wrap style={{ marginBottom: 16 }}>
      <Input
        allowClear
        prefix={<SearchOutlined style={{ color: 'rgba(0,0,0,0.35)' }} />}
        placeholder="规则名称 / 描述关键词"
        style={{ width: 240 }}
        value={params.keyword}
        onChange={(event) => onChange({ keyword: event.target.value })}
      />
      <Select
        allowClear
        placeholder="语言"
        style={{ width: 120 }}
        value={params.language || undefined}
        onChange={(value) => onChange({ language: (value ?? '') as RuleFilterParams['language'] })}
        options={RULE_LANGUAGE_ORDER.map((language: RuleLanguageCode) => ({
          value: language,
          label: RULE_LANGUAGE_META[language].label,
        }))}
      />
      <Select
        allowClear
        showSearch
        optionFilterProp="label"
        placeholder="规则类型"
        style={{ width: 170 }}
        value={params.ruleType || undefined}
        onChange={(value) => onChange({ ruleType: value ?? '' })}
        options={ruleTypeOptions}
      />
      <Select
        allowClear
        placeholder="严重级别"
        style={{ width: 120 }}
        value={params.severity || undefined}
        onChange={(value) => onChange({ severity: (value ?? '') as RuleFilterParams['severity'] })}
        options={SEVERITY_LEVELS.map((level) => ({ value: level.value, label: level.label }))}
      />
      <Select
        allowClear
        placeholder="启用状态"
        style={{ width: 110 }}
        value={params.enabled || undefined}
        onChange={(value) => onChange({ enabled: (value ?? '') as RuleFilterParams['enabled'] })}
        options={[
          { value: 'true', label: '启用' },
          { value: 'false', label: '停用' },
        ]}
      />
      <Badge count={activeFilterCount} size="small" offset={[-4, 0]}>
        <Button icon={<FilterOutlined />} onClick={onReset}>
          重置
        </Button>
      </Badge>
    </Space>
  );
};

export default RuleFilters;
