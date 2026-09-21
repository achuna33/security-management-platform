/**
 * 统一规则表格：Java / Go / PHP / JavaScript / C# / CodeQL 规则平铺展示。
 * 支持行内启停、行选择批量启停、按语言/严重级别/更新时间排序；
 * PHP / JavaScript / C# 种子规则编辑走轻量维护（由父级 onEdit 分发）。
 */
import React, { useState } from 'react';
import { Button, Popconfirm, Space, Switch, Table, Tag, Tooltip, Typography } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { DeleteOutlined, EditOutlined, EyeOutlined } from '@ant-design/icons';
import type { CodeQlRule, SastRule, UnifiedRuleRow, VulnerabilityType } from '../../types/sastRule';
import {
  GO_RULE_KEYS,
  RULE_LANGUAGE_META,
  RULE_LANGUAGE_ORDER,
  formatRuleTime,
  goRuleTypeLabel,
  isEngineSeedLanguage,
  normalizeSeverity,
  phpRuleTypeLabel,
  phpVulnTypeLabel,
  severityMeta,
} from './constants';

const { Text } = Typography;

interface RuleTableProps {
  rows: UnifiedRuleRow[];
  loading: boolean;
  vulnerabilityTypes: VulnerabilityType[];
  onToggleStatus: (row: UnifiedRuleRow, enabled: boolean) => void;
  onDelete: (row: UnifiedRuleRow) => void;
  onDetail: (row: UnifiedRuleRow) => void;
  onEdit: (row: UnifiedRuleRow) => void;
  onBulkToggle: (rows: UnifiedRuleRow[], enabled: boolean) => void;
}

const languageSortRank = (language: string): number => {
  const index = RULE_LANGUAGE_ORDER.indexOf(language as UnifiedRuleRow['language']);
  return index === -1 ? RULE_LANGUAGE_ORDER.length : index;
};

const severitySortRank = (severity?: string): number => {
  const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const index = order.indexOf(normalizeSeverity(severity));
  return index === -1 ? order.length : index;
};

const RuleTable: React.FC<RuleTableProps> = ({
  rows,
  loading,
  vulnerabilityTypes,
  onToggleStatus,
  onDelete,
  onDetail,
  onEdit,
  onBulkToggle,
}) => {
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([]);

  const selectedRows = rows.filter((row) => selectedRowKeys.includes(row.key));
  const clearSelection = () => setSelectedRowKeys([]);

  const renderRuleType = (row: UnifiedRuleRow) => {
    const raw = row.ruleType;
    if (raw == null || String(raw).trim() === '') {
      return <Tag>未设置</Tag>;
    }
    if (row.language === 'go') {
      return <Tag color="blue">{goRuleTypeLabel(raw)}</Tag>;
    }
    if (isEngineSeedLanguage(row.language)) {
      // 台账已按 ruleCode 映射为漏洞类型码；未收录的旧数据回退展示引擎种类
      const vulnLabel = phpVulnTypeLabel(raw);
      return vulnLabel ? (
        <Tag color="blue">{vulnLabel}</Tag>
      ) : (
        <Tag color="purple">{phpRuleTypeLabel(String(raw).toUpperCase())}</Tag>
      );
    }
    const known = vulnerabilityTypes.find((type) => type.typeName === raw);
    return known ? (
      <Tag color="blue">{known.typeDescription?.trim() || known.typeName}</Tag>
    ) : (
      <Tag>{raw}</Tag>
    );
  };

  const renderSeverity = (severity?: string) => {
    const meta = severityMeta(severity);
    if (meta) {
      return <Tag color={meta.color}>{meta.label}</Tag>;
    }
    return severity ? <Tag>{severity}</Tag> : <Tag>未设置</Tag>;
  };

  const renderPattern = (_: unknown, row: UnifiedRuleRow) => {
    if (row.kind === 'codeql') {
      const query = (row.rule as CodeQlRule).codeqlQuery || '';
      return (
        // flex + overflow 收敛单元格内容，避免文本横向溢出盖住相邻列按钮
        <div style={{ display: 'flex', alignItems: 'center', gap: 4, overflow: 'hidden' }}>
          <Tooltip title={query}>
            <Text code ellipsis style={{ maxWidth: 240, display: 'inline-block' }}>
              {query ? query.split('\n')[0].slice(0, 80) : '未配置'}
            </Text>
          </Tooltip>
          <Button
            type="link"
            size="small"
            style={{ padding: 0, height: 'auto', flexShrink: 0 }}
            onClick={() => onDetail(row)}
          >
            全文
          </Button>
        </div>
      );
    }
    const rule = row.rule as SastRule;
    if (row.language === 'go') {
      const isBuiltin = GO_RULE_KEYS.some((item) => item.value === rule.pattern);
      const sourceTag = isBuiltin ? (
        <Tag color="geekblue">内置</Tag>
      ) : (
        <Tag color="blue">自定义</Tag>
      );
      if (rule.methodSinkPattern && String(rule.methodSinkPattern).trim()) {
        return (
          <Space size={4}>
            {sourceTag}
            <Tooltip title={rule.methodSinkPattern}>
              <Text code ellipsis style={{ maxWidth: 240, display: 'inline-block' }}>
                {rule.methodSinkPattern}
              </Text>
            </Tooltip>
          </Space>
        );
      }
      if (isBuiltin) {
        const builtin = GO_RULE_KEYS.find((item) => item.value === rule.pattern)!;
        if (rule.defaultSinkPattern) {
          const patterns = String(rule.defaultSinkPattern).split('\n').filter(Boolean);
          return (
            <Tooltip title={patterns.join('\n')}>
              <Space size={4}>
                {sourceTag}
                <Tag>默认</Tag>
                <Text code>{patterns[0]}</Text>
                {patterns.length > 1 && <Text type="secondary">等 {patterns.length} 条</Text>}
              </Space>
            </Tooltip>
          );
        }
        if (builtin.taint) {
          return (
            <Tooltip title="内置检测器使用引擎默认 sink 正则">
              <Space size={4}>
                {sourceTag}
                <Text type="secondary">引擎默认</Text>
              </Space>
            </Tooltip>
          );
        }
        return (
          <Tooltip title="该检测器基于 AST 结构匹配（如 InsecureSkipVerify=true、凭证命名、算法调用），不使用污点 Sink 正则">
            <Space size={4}>
              {sourceTag}
              <Text type="secondary">AST 结构检测</Text>
            </Space>
          </Tooltip>
        );
      }
      return (
        <Space size={4}>
          {sourceTag}
          <Text type="secondary">未配置</Text>
        </Space>
      );
    }
    if (isEngineSeedLanguage(row.language)) {
      return (
        <Tooltip title={rule.pattern}>
          <Text code ellipsis style={{ maxWidth: 240, display: 'inline-block' }}>
            {rule.pattern || '未配置'}
          </Text>
        </Tooltip>
      );
    }
    const display = rule.methodSinkPattern || rule.pattern;
    return (
      <Tooltip title={display}>
        <Text code ellipsis style={{ maxWidth: 240, display: 'inline-block' }}>
          {display || '未配置'}
        </Text>
      </Tooltip>
    );
  };

  const columns: ColumnsType<UnifiedRuleRow> = [
    {
      title: '规则名称',
      dataIndex: 'ruleName',
      key: 'ruleName',
      width: 220,
      fixed: 'left',
      render: (text: string) => <Text strong>{text}</Text>,
    },
    {
      title: '语言',
      dataIndex: 'language',
      key: 'language',
      width: 90,
      sorter: (a, b) => languageSortRank(a.language) - languageSortRank(b.language),
      render: (language: string) => {
        const meta = RULE_LANGUAGE_META[language as UnifiedRuleRow['language']];
        return meta ? <Tag color={meta.tag}>{meta.label}</Tag> : <Tag>{language}</Tag>;
      },
    },
    {
      title: '规则类型',
      key: 'ruleType',
      width: 140,
      render: (_, row) => renderRuleType(row),
    },
    {
      title: '严重级别',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      sorter: (a, b) => severitySortRank(a.severity) - severitySortRank(b.severity),
      render: (severity: string) => renderSeverity(severity),
    },
    {
      title: 'Pattern / 规则键 / QL 摘要',
      key: 'pattern',
      width: 340,
      render: (pattern: unknown, row) => renderPattern(pattern, row),
    },
    {
      title: '描述',
      dataIndex: 'ruleDescription',
      key: 'ruleDescription',
      ellipsis: true,
      render: (text: string) => (
        <Tooltip title={text}>
          <Text type="secondary">{text}</Text>
        </Tooltip>
      ),
    },
    {
      title: '更新时间',
      dataIndex: 'updateTime',
      key: 'updateTime',
      width: 160,
      sorter: (a, b) => String(a.updateTime || '').localeCompare(String(b.updateTime || '')),
      render: (text: string) => <Text type="secondary">{formatRuleTime(text)}</Text>,
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 80,
      render: (enabled: boolean, row) => (
        <Switch checked={enabled} onChange={(checked) => onToggleStatus(row, checked)} />
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: 140,
      fixed: 'right',
      render: (_, row) => (
        <Space size={4}>
          <Tooltip title="详情">
            <Button icon={<EyeOutlined />} size="small" onClick={() => onDetail(row)} />
          </Tooltip>
          <Tooltip title={isEngineSeedLanguage(row.language) ? '维护（严重级别/描述）' : '编辑'}>
            <Button type="primary" icon={<EditOutlined />} size="small" onClick={() => onEdit(row)} />
          </Tooltip>
          <Popconfirm
            title="确认删除"
            description={
              row.kind === 'codeql' ? '确定要删除此 CodeQL 规则吗？' : '确定要删除此规则吗？'
            }
            onConfirm={() => onDelete(row)}
            okText="确认"
            cancelText="取消"
          >
            <Button danger icon={<DeleteOutlined />} size="small" />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  return (
    <div>
      {selectedRowKeys.length > 0 && (
        <div
          style={{
            marginBottom: 12,
            padding: '8px 12px',
            borderRadius: 8,
            display: 'flex',
            alignItems: 'center',
            gap: 12,
          }}
        >
          <Text>已选择 {selectedRowKeys.length} 条规则</Text>
          <Button size="small" onClick={() => { onBulkToggle(selectedRows, true); clearSelection(); }}>
            批量启用
          </Button>
          <Popconfirm
            title="确认批量停用"
            description={`将停用选中的 ${selectedRows.length} 条规则，确定继续吗？`}
            onConfirm={() => { onBulkToggle(selectedRows, false); clearSelection(); }}
            okText="确认"
            cancelText="取消"
          >
            <Button size="small" danger>
              批量停用
            </Button>
          </Popconfirm>
          <Button size="small" type="link" onClick={clearSelection}>
            取消选择
          </Button>
        </div>
      )}
      <Table<UnifiedRuleRow>
        columns={columns}
        dataSource={rows}
        rowKey="key"
        loading={loading}
        scroll={{ x: 1180 }}
        locale={{ emptyText: '暂无规则（可调整筛选条件或初始化默认规则）' }}
        rowSelection={{
          selectedRowKeys,
          onChange: setSelectedRowKeys,
        }}
        pagination={{
          pageSize: 10,
          showSizeChanger: true,
          showTotal: (total) => `共 ${total} 条规则`,
        }}
      />
    </div>
  );
};

export default RuleTable;
