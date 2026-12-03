import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  Button,
  Card,
  Col,
  Descriptions,
  Empty,
  Row,
  Select,
  Space,
  Spin,
  Table,
  Tabs,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  ArrowLeftOutlined,
  BugOutlined,
  CheckCircleOutlined,
  ExclamationCircleOutlined,
  FolderOpenOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  ScanOutlined,
} from '@ant-design/icons';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { usePageStyles } from '../hooks/usePageStyles';
import { severityLabel } from '../utils/severityDisplay';

const { Title, Text, Link } = Typography;

interface CountItem {
  name: string;
  key: string;
  value: number;
}

interface SystemOverviewData {
  system: {
    id: number;
    systemName: string;
    systemShortName: string;
    businessLine?: string;
    systemOwner?: string;
    repositoryUrl?: string;
    internetFacing?: boolean;
    createTime?: string;
    updateTime?: string;
  };
  selectedYear: number;
  kpi: {
    openCount: number;
    confirmedCount: number;
    highAndAboveCount: number;
    fixedCount: number;
    totalFindings: number;
    projectCount: number;
    lastScanAt?: string;
  };
  ai: {
    auditedCount: number;
    pendingCount: number;
    totalEligible: number;
  };
  findingsByStatus: CountItem[];
  findingsBySeverity: CountItem[];
  findingsByKind: CountItem[];
  monthlyTrend: Array<{
    month: string;
    monthIndex: number;
    newFindings: number;
    confirmed: number;
    fixed: number;
  }>;
  recentFindings: Array<{
    id: number;
    projectId?: number;
    projectName?: string;
    projectVersion?: string;
    kind?: string;
    status?: string;
    severity?: string;
    title?: string;
    vulnNo?: string;
    firstSeenAt?: string;
    aiAudited?: boolean;
  }>;
  projects: Array<{
    projectId: number;
    name: string;
    version?: string;
    language?: string;
    status?: string;
    configCompleted: boolean;
    auditCompleted: boolean;
    totalFindings: number;
    openCount: number;
    confirmedCount: number;
    highAndAboveCount: number;
    lastScanAt?: string;
    lastTaskId?: number;
  }>;
  recentScans: Array<{
    taskId: number;
    projectId?: number;
    projectName?: string;
    projectVersion?: string;
    taskName?: string;
    status?: string;
    scanType?: string;
    engine?: string;
    revision?: string;
    startTime?: string;
    endTime?: string;
    progressPercent?: number;
  }>;
}

const STATUS_COLORS: Record<string, string> = {
  open: '#fa8c16',
  confirmed: '#ff4d4f',
  // 疑似已修复（等待复核）此前缺色，图表会回退成主题蓝
  fixed_candidate: '#faad14',
  fixed: '#52c41a',
  false_positive: '#8c8c8c',
  risk_accepted: '#722ed1',
  ignored: '#bfbfbf',
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#cf1322',
  high: '#fa541c',
  medium: '#faad14',
  low: '#52c41a',
  info: '#8c8c8c',
  严重: '#cf1322',
  高危: '#fa541c',
  中危: '#faad14',
  低危: '#52c41a',
  提示: '#8c8c8c',
};

const STATUS_LABEL: Record<string, string> = {
  open: '待处理',
  confirmed: '已确认',
  // 疑似已修复（等待复核）此前缺这一档，行上会显示英文原值
  fixed_candidate: '疑似已修复',
  fixed: '已修复',
  false_positive: '误报',
  risk_accepted: '风险接受',
  ignored: '已忽略',
};

const SCAN_STATUS_COLOR: Record<string, string> = {
  success: 'success',
  failed: 'error',
  running: 'processing',
  pending: 'default',
  cancelled: 'default',
};

const KpiCard: React.FC<{
  label: string;
  value: React.ReactNode;
  color?: string;
  icon?: React.ReactNode;
}> = ({ label, value, color, icon }) => {
  const tokens = useThemeTokens();
  return (
    <Card
      size="small"
      style={{
        borderRadius: tokens.radius.md,
        border: `1px solid ${tokens.color.border.subtle}`,
        height: '100%',
      }}
      styles={{ body: { padding: '14px 16px' } }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <Text type="secondary" style={{ fontSize: 12 }}>
          {label}
        </Text>
        {icon}
      </div>
      <div
        style={{
          marginTop: 8,
          fontSize: 28,
          fontWeight: 700,
          lineHeight: 1.1,
          color: color || tokens.color.text.primary,
        }}
      >
        {value}
      </div>
    </Card>
  );
};

const SystemOverview: React.FC = () => {
  const { systemId } = useParams<{ systemId: string }>();
  const navigate = useNavigate();
  const tokens = useThemeTokens();
  const ps = usePageStyles();
  const [loading, setLoading] = useState(true);
  const [overview, setOverview] = useState<SystemOverviewData | null>(null);
  const [selectedYear, setSelectedYear] = useState(new Date().getFullYear());
  const [activeTab, setActiveTab] = useState('security');

  const yearOptions = useMemo(() => {
    const current = new Date().getFullYear();
    return [current, current - 1, current - 2].map((y) => ({ label: `${y}年`, value: y }));
  }, []);

  const loadOverview = useCallback(
    async (year?: number) => {
      if (!systemId) return;
      setLoading(true);
      try {
        const y = year ?? selectedYear;
        const data = await get<SystemOverviewData>(`/api/systems/${systemId}/overview?year=${y}`);
        setOverview(data);
        if (data?.selectedYear) {
          setSelectedYear(data.selectedYear);
        }
      } catch (err) {
        message.error(err instanceof Error ? err.message : '加载系统概览失败');
        setOverview(null);
      } finally {
        setLoading(false);
      }
    },
    [systemId, selectedYear]
  );

  useEffect(() => {
    void loadOverview(selectedYear);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [systemId]);

  const system = overview?.system;
  const kpi = overview?.kpi;

  const statusChartData = useMemo(
    () =>
      (overview?.findingsByStatus || []).map((item) => ({
        ...item,
        fill: STATUS_COLORS[item.key] || tokens.color.primary,
      })),
    [overview?.findingsByStatus, tokens.color.primary]
  );

  const severityChartData = useMemo(
    () =>
      (overview?.findingsBySeverity || []).map((item) => ({
        ...item,
        fill: SEVERITY_COLORS[item.key] || SEVERITY_COLORS[item.name] || tokens.color.primary,
      })),
    [overview?.findingsBySeverity, tokens.color.primary]
  );

  const kindChartData = useMemo(() => overview?.findingsByKind || [], [overview?.findingsByKind]);

  const chartCardStyle: React.CSSProperties = {
    borderRadius: tokens.radius.md,
    border: `1px solid ${tokens.color.border.subtle}`,
    height: '100%',
  };

  return (
    <div style={{ padding: '0 4px 24px' }}>
      <Button
        type="link"
        icon={<ArrowLeftOutlined />}
        onClick={() => navigate('/system-management')}
        style={{ paddingLeft: 0, marginBottom: 8 }}
      >
        返回列表
      </Button>

      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'flex-start',
          gap: 16,
          flexWrap: 'wrap',
          marginBottom: 16,
        }}
      >
        <div>
          <Title level={4} style={{ ...ps.pageTitle, marginBottom: 6, fontSize: 22 }}>
            {system ? `${system.systemName}（${system.systemShortName}）` : '系统概览'}
          </Title>
          {system && (
            <Space size="large" wrap>
              <Text type="secondary">负责人：{system.systemOwner || '-'}</Text>
              <Text type="secondary">业务线名称：{system.businessLine || '-'}</Text>
              <Text type="secondary">
                源码仓库：
                {system.repositoryUrl ? (
                  <Link href={system.repositoryUrl} target="_blank" rel="noreferrer">
                    {system.repositoryUrl}
                  </Link>
                ) : (
                  '-'
                )}
              </Text>
              <Text type="secondary">
                面向互联网：
                {system.internetFacing ? <Tag color="orange">是</Tag> : <Tag>否</Tag>}
              </Text>
            </Space>
          )}
        </div>
        <Space wrap>
          <Select
            value={selectedYear}
            options={yearOptions}
            style={{ width: 110 }}
            onChange={(year) => {
              setSelectedYear(year);
              void loadOverview(year);
            }}
          />
          <Button
            icon={<FolderOpenOutlined />}
            onClick={() => systemId && navigate(`/system/${systemId}/projects`)}
          >
            进入项目
          </Button>
          <Button icon={<ReloadOutlined />} loading={loading} onClick={() => loadOverview(selectedYear)}>
            刷新
          </Button>
        </Space>
      </div>

      <Spin spinning={loading}>
        {!overview && !loading ? (
          <Empty description="暂无系统概览数据" />
        ) : (
          <>
            <Row gutter={[12, 12]} style={{ marginBottom: 16 }}>
              <Col xs={12} sm={8} md={4}>
                <KpiCard
                  label="待处理台账"
                  value={kpi?.openCount ?? '-'}
                  color={tokens.color.status.warning}
                  icon={<ExclamationCircleOutlined style={{ color: tokens.color.status.warning }} />}
                />
              </Col>
              <Col xs={12} sm={8} md={4}>
                <KpiCard
                  label="已确认漏洞"
                  value={kpi?.confirmedCount ?? '-'}
                  color={tokens.color.status.error}
                  icon={<BugOutlined style={{ color: tokens.color.status.error }} />}
                />
              </Col>
              <Col xs={12} sm={8} md={4}>
                <KpiCard
                  label="高危及以上"
                  value={kpi?.highAndAboveCount ?? '-'}
                  color="#cf1322"
                  icon={<SafetyCertificateOutlined style={{ color: '#cf1322' }} />}
                />
              </Col>
              <Col xs={12} sm={8} md={4}>
                <KpiCard
                  label="已修复"
                  value={kpi?.fixedCount ?? '-'}
                  color={tokens.color.status.success}
                  icon={<CheckCircleOutlined style={{ color: tokens.color.status.success }} />}
                />
              </Col>
              <Col xs={12} sm={8} md={4}>
                <KpiCard
                  label="项目版本"
                  value={kpi?.projectCount ?? '-'}
                  icon={<FolderOpenOutlined style={{ color: tokens.color.primary }} />}
                />
              </Col>
              <Col xs={12} sm={8} md={4}>
                <KpiCard
                  label="最近扫描"
                  value={
                    <span style={{ fontSize: kpi?.lastScanAt ? 14 : 28, fontWeight: 600 }}>
                      {kpi?.lastScanAt || '-'}
                    </span>
                  }
                  icon={<ScanOutlined style={{ color: tokens.color.primary }} />}
                />
              </Col>
            </Row>

            <Card
              style={{
                borderRadius: tokens.radius.md,
                border: `1px solid ${tokens.color.border.subtle}`,
              }}
              styles={{ body: { paddingTop: 8 } }}
            >
              <Tabs
                activeKey={activeTab}
                onChange={setActiveTab}
                items={[
                  {
                    key: 'security',
                    label: '安全态势',
                    children: (
                      <div>
                        <Row gutter={[12, 12]} style={{ marginBottom: 12 }}>
                          <Col xs={24} lg={8}>
                            <Card title="台账状态分布" size="small" style={chartCardStyle}>
                              {statusChartData.length === 0 ? (
                                <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无台账" />
                              ) : (
                                <ResponsiveContainer width="100%" height={240}>
                                  <PieChart>
                                    <Pie
                                      data={statusChartData}
                                      dataKey="value"
                                      nameKey="name"
                                      cx="50%"
                                      cy="50%"
                                      outerRadius={80}
                                      label={({ name, value }) => `${name}: ${value}`}
                                    >
                                      {statusChartData.map((entry) => (
                                        <Cell key={entry.key} fill={entry.fill} />
                                      ))}
                                    </Pie>
                                    <RechartsTooltip />
                                  </PieChart>
                                </ResponsiveContainer>
                              )}
                            </Card>
                          </Col>
                          <Col xs={24} lg={8}>
                            <Card title="活跃漏洞（按严重程度）" size="small" style={chartCardStyle}>
                              <ResponsiveContainer width="100%" height={240}>
                                <BarChart data={severityChartData}>
                                  <CartesianGrid strokeDasharray="3 3" stroke={tokens.color.border.subtle} />
                                  <XAxis dataKey="name" tick={{ fontSize: 12 }} />
                                  <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                                  <RechartsTooltip />
                                  <Bar dataKey="value" name="数量" radius={[4, 4, 0, 0]}>
                                    {severityChartData.map((entry) => (
                                      <Cell key={entry.key} fill={entry.fill} />
                                    ))}
                                  </Bar>
                                </BarChart>
                              </ResponsiveContainer>
                            </Card>
                          </Col>
                          <Col xs={24} lg={8}>
                            <Card title="AI 审计与类型" size="small" style={chartCardStyle}>
                              <Descriptions column={1} size="small" style={{ marginBottom: 12 }}>
                                <Descriptions.Item label="活跃台账 AI 已审">
                                  {overview?.ai?.auditedCount ?? 0}
                                </Descriptions.Item>
                                <Descriptions.Item label="活跃台账待 AI 审">
                                  {overview?.ai?.pendingCount ?? 0}
                                </Descriptions.Item>
                                <Descriptions.Item label="台账总数">
                                  {overview?.kpi?.totalFindings ?? 0}
                                </Descriptions.Item>
                              </Descriptions>
                              <ResponsiveContainer width="100%" height={140}>
                                <BarChart data={kindChartData} layout="vertical" margin={{ left: 8 }}>
                                  <CartesianGrid strokeDasharray="3 3" stroke={tokens.color.border.subtle} />
                                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12 }} />
                                  <YAxis type="category" dataKey="name" width={48} tick={{ fontSize: 12 }} />
                                  <RechartsTooltip />
                                  <Bar dataKey="value" name="数量" fill={tokens.color.primary} radius={[0, 4, 4, 0]} />
                                </BarChart>
                              </ResponsiveContainer>
                            </Card>
                          </Col>
                        </Row>

                        <Card
                          title={`月度台账趋势（${selectedYear}）`}
                          size="small"
                          style={{ ...chartCardStyle, marginBottom: 12 }}
                        >
                          <ResponsiveContainer width="100%" height={280}>
                            <LineChart data={overview?.monthlyTrend || []}>
                              <CartesianGrid strokeDasharray="3 3" stroke={tokens.color.border.subtle} />
                              <XAxis dataKey="month" tick={{ fontSize: 12 }} />
                              <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                              <RechartsTooltip />
                              <Legend />
                              <Line
                                type="monotone"
                                dataKey="newFindings"
                                name="新增检出"
                                stroke={tokens.color.primary}
                                strokeWidth={2}
                                dot={false}
                              />
                              <Line
                                type="monotone"
                                dataKey="confirmed"
                                name="已确认"
                                stroke="#ff4d4f"
                                strokeWidth={2}
                                dot={false}
                              />
                              <Line
                                type="monotone"
                                dataKey="fixed"
                                name="已修复"
                                stroke="#52c41a"
                                strokeWidth={2}
                                dot={false}
                              />
                            </LineChart>
                          </ResponsiveContainer>
                        </Card>

                        <Card title="近期台账" size="small" style={chartCardStyle}>
                          <Table
                            size="small"
                            rowKey="id"
                            pagination={{ pageSize: 8, hideOnSinglePage: true }}
                            dataSource={overview?.recentFindings || []}
                            columns={[
                              {
                                title: '标题',
                                dataIndex: 'title',
                                ellipsis: true,
                                render: (v: string, row) => (
                                  <Button
                                    type="link"
                                    style={{ padding: 0, height: 'auto' }}
                                    onClick={() =>
                                      row.projectId &&
                                      navigate(`/defect-audit?projectId=${row.projectId}`)
                                    }
                                  >
                                    {v || '-'}
                                  </Button>
                                ),
                              },
                              {
                                title: '编号',
                                dataIndex: 'vulnNo',
                                width: 150,
                                render: (v: string) => (
                                  <Text
                                    copyable={v ? { text: v } : undefined}
                                    style={{ fontFamily: 'monospace', fontSize: 11 }}
                                  >
                                    {v || '-'}
                                  </Text>
                                ),
                              },
                              {
                                title: '版本',
                                dataIndex: 'projectVersion',
                                width: 100,
                                render: (v: string) => v || '-',
                              },
                              {
                                title: '类型',
                                dataIndex: 'kind',
                                width: 72,
                                render: (v: string) => (v ? v.toUpperCase() : '-'),
                              },
                              {
                                title: '处理状态',
                                dataIndex: 'status',
                                width: 90,
                                render: (v: string) => STATUS_LABEL[v] || v || '-',
                              },
                              {
                                // 严重程度走统一词表（严重/高危/中危/低危），大小写归一后再取色
                                title: '严重程度',
                                dataIndex: 'severity',
                                width: 90,
                                render: (v: string) => (
                                  <Tag color={SEVERITY_COLORS[(v || '').toLowerCase()] || SEVERITY_COLORS[v] || 'default'}>
                                    {v ? severityLabel(v) : '-'}
                                  </Tag>
                                ),
                              },
                              {
                                title: 'AI',
                                dataIndex: 'aiAudited',
                                width: 70,
                                render: (v: boolean) =>
                                  v ? <Tag color="blue">已审计</Tag> : <Tag>未审计</Tag>,
                              },
                              {
                                title: '首次出现',
                                dataIndex: 'firstSeenAt',
                                width: 140,
                                render: (v: string) => v || '-',
                              },
                            ]}
                          />
                        </Card>
                      </div>
                    ),
                  },
                  {
                    key: 'projects',
                    label: `项目版本（${overview?.projects?.length ?? 0}）`,
                    children: (
                      <Table
                        size="small"
                        rowKey="projectId"
                        dataSource={overview?.projects || []}
                        pagination={false}
                        columns={[
                          {
                            title: '项目名称',
                            dataIndex: 'name',
                            render: (v: string, row) => (
                              <Button
                                type="link"
                                style={{ padding: 0 }}
                                onClick={() => navigate(`/defect-audit?projectId=${row.projectId}`)}
                              >
                                {v}
                              </Button>
                            ),
                          },
                          { title: '版本', dataIndex: 'version', width: 120 },
                          { title: '语言', dataIndex: 'language', width: 90 },
                          {
                            title: '配置',
                            dataIndex: 'configCompleted',
                            width: 90,
                            render: (v: boolean) =>
                              v ? <Tag color="success">已完成</Tag> : <Tag>未完成</Tag>,
                          },
                          {
                            title: '台账',
                            dataIndex: 'totalFindings',
                            width: 70,
                          },
                          {
                            title: '待处理',
                            dataIndex: 'openCount',
                            width: 80,
                          },
                          {
                            title: '已确认',
                            dataIndex: 'confirmedCount',
                            width: 80,
                          },
                          {
                            title: '高危+',
                            dataIndex: 'highAndAboveCount',
                            width: 70,
                          },
                          {
                            title: '最近扫描',
                            dataIndex: 'lastScanAt',
                            width: 150,
                            render: (v: string) => v || '-',
                          },
                          {
                            title: '操作',
                            width: 160,
                            render: (_, row) => (
                              <Space>
                                <Button
                                  size="small"
                                  onClick={() =>
                                    navigate(`/system/${systemId}/projects/${row.projectId}/config`)
                                  }
                                >
                                  配置
                                </Button>
                                <Button
                                  size="small"
                                  type="primary"
                                  onClick={() => navigate(`/defect-audit?projectId=${row.projectId}`)}
                                >
                                  审计
                                </Button>
                              </Space>
                            ),
                          },
                        ]}
                      />
                    ),
                  },
                  {
                    key: 'scans',
                    label: `扫描记录（${overview?.recentScans?.length ?? 0}）`,
                    children: (
                      <Table
                        size="small"
                        rowKey="taskId"
                        dataSource={overview?.recentScans || []}
                        pagination={{ pageSize: 10, hideOnSinglePage: true }}
                        columns={[
                          { title: '任务', dataIndex: 'taskName', ellipsis: true },
                          {
                            title: '项目/版本',
                            width: 160,
                            render: (_, row) =>
                              `${row.projectName || '-'} / ${row.projectVersion || '-'}`,
                          },
                          {
                            title: '状态',
                            dataIndex: 'status',
                            width: 100,
                            render: (v: string) => (
                              <Tag color={SCAN_STATUS_COLOR[v] || 'default'}>{v || '-'}</Tag>
                            ),
                          },
                          { title: '类型', dataIndex: 'scanType', width: 100 },
                          { title: '引擎', dataIndex: 'engine', width: 100 },
                          {
                            title: '进度',
                            dataIndex: 'progressPercent',
                            width: 80,
                            render: (v?: number) => (v == null ? '-' : `${v}%`),
                          },
                          { title: '开始', dataIndex: 'startTime', width: 150, render: (v) => v || '-' },
                          { title: '结束', dataIndex: 'endTime', width: 150, render: (v) => v || '-' },
                        ]}
                      />
                    ),
                  },
                  {
                    key: 'basic',
                    label: '基础信息',
                    children: (
                      <Descriptions
                        bordered
                        size="small"
                        column={{ xs: 1, sm: 2 }}
                        labelStyle={{ width: 140 }}
                      >
                        <Descriptions.Item label="系统名称">{system?.systemName || '-'}</Descriptions.Item>
                        <Descriptions.Item label="子系统名称">
                          {system?.systemShortName || '-'}
                        </Descriptions.Item>
                        <Descriptions.Item label="业务线名称">{system?.businessLine || '-'}</Descriptions.Item>
                        <Descriptions.Item label="系统负责人">{system?.systemOwner || '-'}</Descriptions.Item>
                        <Descriptions.Item label="源码仓库地址" span={2}>
                          {system?.repositoryUrl ? (
                            <Link href={system.repositoryUrl} target="_blank" rel="noreferrer">
                              {system.repositoryUrl}
                            </Link>
                          ) : (
                            '-'
                          )}
                        </Descriptions.Item>
                        <Descriptions.Item label="是否面向互联网">
                          {system?.internetFacing ? '是' : '否'}
                        </Descriptions.Item>
                        <Descriptions.Item label="项目版本数">
                          {overview?.kpi?.projectCount ?? 0}
                        </Descriptions.Item>
                        <Descriptions.Item label="创建时间">{system?.createTime || '-'}</Descriptions.Item>
                        <Descriptions.Item label="更新时间">{system?.updateTime || '-'}</Descriptions.Item>
                      </Descriptions>
                    ),
                  },
                ]}
              />
            </Card>
          </>
        )}
      </Spin>
    </div>
  );
};

export default SystemOverview;
