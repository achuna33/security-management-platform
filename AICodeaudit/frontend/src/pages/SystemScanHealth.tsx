import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Input,
  InputNumber,
  Progress,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  AlertOutlined,
  CheckCircleOutlined,
  ClockCircleOutlined,
  ExclamationCircleOutlined,
  EyeOutlined,
  HistoryOutlined,
  ReloadOutlined,
  SearchOutlined,
  WarningOutlined,
} from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { get } from '../utils/api';
import { hasMenu } from '../utils/authz';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Text, Title } = Typography;

type SeverityCounts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  unknown: number;
};

type ScanHealthItem = {
  systemId: number;
  systemName: string;
  systemShortName?: string;
  businessLine?: string;
  businessLineId?: number;
  systemOwner?: string;
  repositoryUrl?: string;
  projectCount: number;
  mainLanguage?: string;
  latestProjectId?: number;
  latestProjectVersion?: string;
  lastSuccessfulTaskId?: number;
  lastSuccessfulScanAt?: string;
  lastScanAt?: string;
  lastScanTaskId?: number;
  lastScanStatus?: string;
  lastScanResult?: string;
  lastScanError?: string;
  lastScanProgressPercent?: number;
  daysSinceLastScan?: number;
  neverScanned: boolean;
  scanOverdue: boolean;
  healthStatus: string;
  healthStatusLabel: string;
  openFindings: number;
  highAndAboveOpenFindings: number;
  oldestOpenFindingAgeDays: number;
  newOpenFindingsInLastScan: number;
  riskScore: number;
  severityCounts: SeverityCounts;
};

type ScanHealthResponse = {
  summary: {
    totalSystems: number;
    neverScannedSystems: number;
    overdueSystems: number;
    dueSoonSystems: number;
    recentFailedSystems: number;
    runningSystems: number;
    systemsWithOpenFindings: number;
    systemsWithHighOpenFindings: number;
    highAndAboveOpenFindings: number;
    openFindings: number;
  };
  page: {
    page: number;
    size: number;
    total: number;
    totalPages: number;
  };
  items: ScanHealthItem[];
};

type HealthFilters = {
  keyword: string;
  owner: string;
  healthStatus?: string;
  onlyOpenFindings?: boolean;
  onlyHighRisk?: boolean;
  onlyRecentFailed?: boolean;
  onlyNeverScanned?: boolean;
  minDaysSinceLastScan?: number;
  scanCycleDays: number;
  sort: string;
};

const defaultFilters: HealthFilters = {
  keyword: '',
  owner: '',
  scanCycleDays: 30,
  sort: 'risk_desc',
};

const healthTagColor: Record<string, string> = {
  normal: 'success',
  due_soon: 'warning',
  overdue: 'error',
  never_scanned: 'default',
  recent_failed: 'error',
  running: 'processing',
};

const riskStroke = (score: number) => {
  if (score >= 60) return '#cf1322';
  if (score >= 30) return '#fa8c16';
  return '#389e0d';
};

const formatDays = (days?: number) => {
  if (days == null) return '-';
  if (days <= 0) return '今天';
  return `${days} 天`;
};

const SystemScanHealth: React.FC = () => {
  const navigate = useNavigate();
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const [filters, setFilters] = useState<HealthFilters>(defaultFilters);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [data, setData] = useState<ScanHealthResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const queryString = useMemo(() => {
    const query = new URLSearchParams();
    query.set('page', String(page));
    query.set('size', String(size));
    query.set('scanCycleDays', String(filters.scanCycleDays));
    query.set('sort', filters.sort);
    if (filters.keyword.trim()) query.set('keyword', filters.keyword.trim());
    if (filters.owner.trim()) query.set('owner', filters.owner.trim());
    if (filters.healthStatus) query.set('healthStatus', filters.healthStatus);
    if (filters.onlyOpenFindings) query.set('onlyOpenFindings', 'true');
    if (filters.onlyHighRisk) query.set('onlyHighRisk', 'true');
    if (filters.onlyRecentFailed) query.set('onlyRecentFailed', 'true');
    if (filters.onlyNeverScanned) query.set('onlyNeverScanned', 'true');
    if (filters.minDaysSinceLastScan) {
      query.set('minDaysSinceLastScan', String(filters.minDaysSinceLastScan));
    }
    return query.toString();
  }, [filters, page, size]);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await get<ScanHealthResponse>(`/api/systems/scan-health?${queryString}`);
      setData(response);
    } catch (err) {
      const msg = err instanceof Error ? err.message : '加载扫描健康度失败';
      setError(msg);
      message.error(msg);
    } finally {
      setLoading(false);
    }
  }, [queryString]);

  useEffect(() => {
    load();
  }, [load]);

  const patchFilters = (patch: Partial<HealthFilters>) => {
    setPage(1);
    setFilters((prev) => ({ ...prev, ...patch }));
  };

  const resetQuickFilters = () => {
    patchFilters({
      healthStatus: undefined,
      onlyOpenFindings: undefined,
      onlyHighRisk: undefined,
      onlyRecentFailed: undefined,
      onlyNeverScanned: undefined,
      minDaysSinceLastScan: undefined,
    });
  };

  const openFindings = (record: ScanHealthItem) => {
    if (record.latestProjectId) {
      // 入口同名同落点（v2 设计速赢 2）：有漏洞审计权限去工作队列；
      // 没有权限的人保留行列表入口，不因跳转改道而失去入口
      if (hasMenu('defect_audit')) {
        navigate(`/defect-audit?projectId=${record.latestProjectId}&tab=queue`);
        return;
      }
      navigate(`/projects/${record.latestProjectId}/vulnerabilities`);
      return;
    }
    navigate(`/system/${record.systemId}/projects`);
  };

  const metricCards = [
    {
      key: 'total',
      title: '系统总数',
      value: data?.summary.totalSystems ?? 0,
      icon: <EyeOutlined />,
      color: tokens.color.primary,
    },
    {
      key: 'overdue',
      title: '超期未扫描',
      value: data?.summary.overdueSystems ?? 0,
      icon: <ClockCircleOutlined />,
      color: tokens.color.status.warning,
    },
    {
      key: 'never',
      title: '从未扫描',
      value: data?.summary.neverScannedSystems ?? 0,
      icon: <WarningOutlined />,
      color: tokens.color.text.tertiary,
    },
    {
      key: 'open',
      title: '存在未修复漏洞',
      value: data?.summary.systemsWithOpenFindings ?? 0,
      icon: <AlertOutlined />,
      color: tokens.color.status.error,
    },
    {
      key: 'high',
      title: '高危及以上漏洞',
      value: data?.summary.highAndAboveOpenFindings ?? 0,
      icon: <ExclamationCircleOutlined />,
      color: tokens.color.risk.high.fg,
    },
    {
      key: 'failed',
      title: '最近扫描异常',
      value: data?.summary.recentFailedSystems ?? 0,
      icon: <HistoryOutlined />,
      color: tokens.color.secondary,
    },
  ];

  const columns: ColumnsType<ScanHealthItem> = [
    {
      title: '系统',
      dataIndex: 'systemName',
      key: 'systemName',
      width: 260,
      fixed: 'left',
      render: (_, record) => (
        <Space direction="vertical" size={2}>
          <Button type="link" style={{ padding: 0, height: 'auto', fontWeight: 600 }} onClick={() => navigate(`/system/${record.systemId}`)}>
            {record.systemName}
          </Button>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {record.businessLine || '-'} / {record.systemOwner || '-'}
          </Text>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {record.projectCount} 个版本{record.latestProjectVersion ? `，最新 ${record.latestProjectVersion}` : ''}
          </Text>
        </Space>
      ),
    },
    {
      title: '扫描健康',
      dataIndex: 'healthStatus',
      key: 'healthStatus',
      width: 140,
      render: (_, record) => (
        <Space direction="vertical" size={4}>
          <Tag color={healthTagColor[record.healthStatus] || 'default'} style={{ margin: 0 }}>
            {record.healthStatusLabel}
          </Tag>
          {record.lastScanError ? (
            <Tooltip title={record.lastScanError}>
              <Text type="danger" style={{ fontSize: 12 }}>查看失败原因</Text>
            </Tooltip>
          ) : null}
        </Space>
      ),
    },
    {
      title: '最近成功扫描',
      dataIndex: 'lastSuccessfulScanAt',
      key: 'lastSuccessfulScanAt',
      width: 180,
      render: (_, record) => (
        <Space direction="vertical" size={2}>
          <Text>{record.lastSuccessfulScanAt || '-'}</Text>
          <Text type={record.scanOverdue ? 'danger' : 'secondary'} style={{ fontSize: 12 }}>
            未扫描 {formatDays(record.daysSinceLastScan)}
          </Text>
        </Space>
      ),
    },
    {
      title: '最近任务',
      dataIndex: 'lastScanResult',
      key: 'lastScanResult',
      width: 150,
      render: (_, record) => (
        <Space direction="vertical" size={2}>
          <Text>{record.lastScanResult || '-'}</Text>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {record.lastScanAt || '-'}
          </Text>
        </Space>
      ),
    },
    {
      title: '未修复漏洞',
      dataIndex: 'openFindings',
      key: 'openFindings',
      width: 220,
      render: (_, record) => (
        <Space direction="vertical" size={6}>
          <Space size={6} wrap>
            <Button type="link" style={{ padding: 0, height: 'auto' }} onClick={() => openFindings(record)}>
              共 {record.openFindings}
            </Button>
            <Tag color="error" style={{ margin: 0 }}>严重 {record.severityCounts.critical}</Tag>
            <Tag color="warning" style={{ margin: 0 }}>高危 {record.severityCounts.high}</Tag>
            <Tag color="processing" style={{ margin: 0 }}>中危 {record.severityCounts.medium}</Tag>
            <Tag style={{ margin: 0 }}>低危 {record.severityCounts.low}</Tag>
          </Space>
          <Text type="secondary" style={{ fontSize: 12 }}>
            最老 {record.oldestOpenFindingAgeDays || 0} 天，新发现 {record.newOpenFindingsInLastScan}
          </Text>
        </Space>
      ),
    },
    {
      title: '风险优先级',
      dataIndex: 'riskScore',
      key: 'riskScore',
      width: 160,
      render: (score: number) => (
        <Space direction="vertical" size={2} style={{ width: '100%' }}>
          <Progress
            percent={Math.min(score, 100)}
            size="small"
            strokeColor={riskStroke(score)}
            showInfo={false}
          />
          <Text type="secondary" style={{ fontSize: 12 }}>评分 {score}</Text>
        </Space>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 180,
      fixed: 'right',
      render: (_, record) => (
        <Space size={6}>
          <Tooltip title="系统概览">
            <Button size="small" icon={<EyeOutlined />} onClick={() => navigate(`/system/${record.systemId}`)} />
          </Tooltip>
          <Tooltip title="项目版本">
            <Button size="small" icon={<CheckCircleOutlined />} onClick={() => navigate(`/system/${record.systemId}/projects`)} />
          </Tooltip>
          {/* 入口名称与项目列表的「查看扫描结果」同名（v2 设计速赢 2）；落点见 openFindings */}
          <Tooltip title="查看扫描结果">
            <Button size="small" icon={<AlertOutlined />} onClick={() => openFindings(record)} />
          </Tooltip>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: 24, maxWidth: '100%', minHeight: '100vh', background: tokens.color.bg.page }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, alignItems: 'flex-start', marginBottom: 20 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={ps.pageHeaderIcon}>
            <SecurityIcon color={tokens.color.primary} />
          </div>
          <div>
            <Title level={4} style={{ margin: 0, fontSize: 18, color: tokens.color.text.primary }}>
              扫描健康度
            </Title>
            <Text type="secondary" style={{ fontSize: 12 }}>
              按系统聚合扫描时效、失败状态和未修复漏洞
            </Text>
          </div>
        </div>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={load} loading={loading}>
            刷新
          </Button>
          <Button onClick={() => navigate('/system-management')}>
            系统列表
          </Button>
        </Space>
      </div>

      {error ? (
        <Alert type="error" showIcon closable message={error} onClose={() => setError(null)} style={{ marginBottom: 16 }} />
      ) : null}

      <div style={{
        display: 'grid',
        gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
        gap: 12,
        marginBottom: 16,
      }}>
        {metricCards.map((metric) => (
          <Card key={metric.key} size="small" style={ps.card} bodyStyle={{ padding: 14 }}>
            <Space direction="vertical" size={4} style={{ width: '100%' }}>
              <Space style={{ justifyContent: 'space-between', width: '100%' }}>
                <Text type="secondary" style={{ fontSize: 12 }}>{metric.title}</Text>
                <span style={{ color: metric.color }}>{metric.icon}</span>
              </Space>
              <Text style={{ fontSize: 26, fontWeight: 700, color: tokens.color.text.primary }}>
                {metric.value}
              </Text>
            </Space>
          </Card>
        ))}
      </div>

      <div
        style={{
          display: 'flex',
          gap: 10,
          alignItems: 'center',
          flexWrap: 'wrap',
          marginBottom: 16,
          padding: 12,
          background: tokens.color.bg.surface,
          border: `1px solid ${tokens.color.border.subtle}`,
          borderRadius: tokens.radius.md,
        }}
      >
        <Input
          allowClear
          prefix={<SearchOutlined />}
          placeholder="搜索系统、负责人、业务线、仓库"
          value={filters.keyword}
          onChange={(event) => patchFilters({ keyword: event.target.value })}
          style={{ width: 260 }}
        />
        <Input
          allowClear
          placeholder="负责人"
          value={filters.owner}
          onChange={(event) => patchFilters({ owner: event.target.value })}
          style={{ width: 140 }}
        />
        <Select
          value={filters.sort}
          onChange={(value) => patchFilters({ sort: value })}
          style={{ width: 170 }}
          options={[
            { label: '风险优先', value: 'risk_desc' },
            { label: '未扫描天数', value: 'days_desc' },
            { label: '最近扫描最早', value: 'last_scan_asc' },
            { label: '未修复最多', value: 'open_desc' },
            { label: '高危最多', value: 'high_desc' },
            { label: '系统名称', value: 'system_name_asc' },
          ]}
        />
        <Space size={6}>
          <Text type="secondary" style={{ fontSize: 12 }}>周期</Text>
          <InputNumber
            min={1}
            max={365}
            value={filters.scanCycleDays}
            onChange={(value) => patchFilters({ scanCycleDays: Number(value || 30) })}
            style={{ width: 92 }}
            addonAfter="天"
          />
        </Space>
        <Space size={6} wrap>
          <Button size="small" type={filters.onlyNeverScanned ? 'primary' : 'default'} onClick={() => patchFilters({ onlyNeverScanned: !filters.onlyNeverScanned })}>
            从未扫描
          </Button>
          <Button size="small" type={filters.healthStatus === 'overdue' ? 'primary' : 'default'} onClick={() => patchFilters({ healthStatus: filters.healthStatus === 'overdue' ? undefined : 'overdue' })}>
            已超期
          </Button>
          <Button size="small" type={filters.onlyHighRisk ? 'primary' : 'default'} onClick={() => patchFilters({ onlyHighRisk: !filters.onlyHighRisk })}>
            高危未修复
          </Button>
          <Button size="small" type={filters.onlyRecentFailed ? 'primary' : 'default'} onClick={() => patchFilters({ onlyRecentFailed: !filters.onlyRecentFailed })}>
            最近失败
          </Button>
          <Button size="small" onClick={resetQuickFilters}>
            清除快捷筛选
          </Button>
        </Space>
      </div>

      <Table
        rowKey="systemId"
        loading={loading}
        columns={columns}
        dataSource={data?.items || []}
        scroll={{ x: 1290 }}
        pagination={{
          current: data?.page.page || page,
          pageSize: data?.page.size || size,
          total: data?.page.total || 0,
          showSizeChanger: true,
          showTotal: (total) => `共 ${total} 个系统`,
          onChange: (nextPage, nextSize) => {
            setPage(nextPage);
            setSize(nextSize);
          },
        }}
      />
    </div>
  );
};

const SecurityIcon: React.FC<{ color: string }> = ({ color }) => (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
    <path d="M12 3L20 6V11C20 15.8 16.7 20.1 12 21C7.3 20.1 4 15.8 4 11V6L12 3Z" fill={color} opacity="0.18" />
    <path d="M12 5.2L18 7.45V11.2C18 15 15.55 18.25 12 19.05C8.45 18.25 6 15 6 11.2V7.45L12 5.2Z" stroke={color} strokeWidth="1.8" />
    <path d="M9 12L11.1 14.1L15.3 9.8" stroke={color} strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export default SystemScanHealth;
