// @ts-nocheck
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  Badge, Button, Card, Col, Descriptions, Row, Select, Space, Spin, Table, Tabs, Tag, Typography, message,
} from 'antd';
import {
  ArrowLeftOutlined, BugOutlined, CheckCircleOutlined, DownloadOutlined, FileTextOutlined,
  ExclamationCircleOutlined, InfoCircleOutlined, LineChartOutlined, ReloadOutlined,
  SafetyCertificateOutlined, WarningOutlined,
} from '@ant-design/icons';
import {
  Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart,
  ResponsiveContainer, Tooltip as RechartsTooltip, XAxis, YAxis,
} from 'recharts';
import dayjs from 'dayjs';
import { systemApi } from '../services/api';
import PeriodStatisticsPanel from './common/PeriodStatisticsPanel';
import type { PeriodRequirementItem, PeriodVulnerabilityItem } from './common/PeriodStatisticsPanel';
import { getSystemTrendCount } from '../utils/systemTrend';
import { formatVulnerabilityType } from '../utils/vulnerabilityTypeDisplay';

const { Title, Text } = Typography;

const BL = '业务线';

const STATUS_COLORS = ['#ff4d4f', '#fa8c16', '#1890ff', '#52c41a', '#8c8c8c'];
const SEVERITY_COLORS: Record<string, string> = {
  '严重': '#cf1322',
  '高危': '#fa541c',
  '中危': '#faad14',
  '低危': '#52c41a',
};

const REQ_STATUS: Record<string, { label: string; status: 'default' | 'processing' | 'success' | 'error' | 'warning' }> = {
  pending: { label: '待评审', status: 'warning' },
  approved: { label: '已通过', status: 'success' },
  rejected: { label: '已拒绝', status: 'error' },
  in_progress: { label: '进行中', status: 'processing' },
  completed: { label: '已完成', status: 'success' },
};

const formatDateTime = (value?: string) => {
  if (!value) return '-';
  const d = dayjs(value);
  return d.isValid() ? d.format('YYYY-MM-DD HH:mm') : value;
};

const SystemOverview: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [overview, setOverview] = useState<any>(null);
  const [selectedYear, setSelectedYear] = useState<number>(new Date().getFullYear());
  const [activeTab, setActiveTab] = useState('security');

  const loadOverview = useCallback(async (year?: number) => {
    if (!id) return;
    setLoading(true);
    try {
      const data = await systemApi.getSystemOverview(Number(id), year);
      setOverview(data);
      if (data?.selectedYear) {
        setSelectedYear(data.selectedYear);
      }
    } catch (err: any) {
      message.error(err?.message || '加载系统总览失败');
      setOverview(null);
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadOverview(selectedYear);
  }, [id]);

  const handleYearChange = (year: number) => {
    setSelectedYear(year);
    loadOverview(year);
  };

  const handleExport = async () => {
    if (!id) return;
    setExporting(true);
    try {
      const response = await systemApi.exportSystemOverview(Number(id), selectedYear);
      const contentDisposition = response.headers.get('content-disposition');
      let filename = `${system?.systemName || '系统'}安全态势总览.xlsx`;
      if (contentDisposition) {
        const match = contentDisposition.match(/filename\*=UTF-8''([^;]+)/);
        if (match?.[1]) {
          filename = decodeURIComponent(match[1]);
        }
      }
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.URL.revokeObjectURL(url);
      message.success('导出成功');
    } catch (err: any) {
      message.error(err?.message || '导出失败');
    } finally {
      setExporting(false);
    }
  };

  const system = overview?.system;
  const kpi = overview?.kpi;
  const compliance = overview?.compliance;

  const trendData = useMemo(() => {
    if (!overview?.monthlyTrend || !system?.systemName) return [];
    return overview.monthlyTrend.map((item: any) => ({
      month: item.month,
      count: getSystemTrendCount(item, system.systemName),
    }));
  }, [overview, system]);

  const yearOptions = useMemo(() => {
    const current = new Date().getFullYear();
    return Array.from({ length: 6 }, (_, i) => current - i);
  }, []);

  const vulnFilter = useCallback(
    (item: PeriodVulnerabilityItem | PeriodRequirementItem) =>
      (item as PeriodVulnerabilityItem).systemName === system?.systemName,
    [system?.systemName],
  );

  const reqFilter = useCallback(
    (item: PeriodVulnerabilityItem | PeriodRequirementItem) =>
      (item as PeriodRequirementItem).systemName === system?.systemName,
    [system?.systemName],
  );

  const recentColumns = [
    {
      title: '漏洞名称',
      dataIndex: 'name',
      key: 'name',
      ellipsis: true,
      render: (name: string, record: any) => (
        <Button type="link" style={{ padding: 0 }} onClick={() => navigate(`/vulnerabilities/${record.id}`)}>
          {name}
        </Button>
      ),
    },
    {
      title: '等级', dataIndex: 'severity', key: 'severity', width: 80,
      render: (s: string) => <Tag color={SEVERITY_COLORS[s] || 'default'}>{s || '-'}</Tag>,
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 120,
      ellipsis: true,
      render: (type: string) => formatVulnerabilityType(type, { includeCategory: true }),
    },
    { title: '发现日期', dataIndex: 'discoveryDate', key: 'discoveryDate', width: 110 },
    { title: '发现方式', dataIndex: 'discoveryType', key: 'discoveryType', width: 100, ellipsis: true },
  ];

  const requirementColumns = [
    { title: '需求名称', dataIndex: 'name', key: 'name', ellipsis: true },
    {
      title: '状态', dataIndex: 'status', key: 'status', width: 100,
      render: (status: string) => {
        const cfg = REQ_STATUS[status] || { label: status || '-', status: 'default' as const };
        return <Badge status={cfg.status} text={cfg.label} />;
      },
    },
    { title: '评审结果', dataIndex: 'result', key: 'result', width: 140, ellipsis: true, render: (t: string) => t || '-' },
    { title: '评审人', dataIndex: 'reviewerName', key: 'reviewerName', width: 100, render: (t: string) => t || '-' },
    { title: '创建时间', dataIndex: 'createdAt', key: 'createdAt', width: 155, render: formatDateTime },
    {
      title: '操作', key: 'action', width: 100,
      render: (_: unknown, record: any) => (
        record.status === 'in_progress' ? (
          <Button type="link" size="small" onClick={() => navigate(`/start-review/${record.id}`)}>继续评审</Button>
        ) : null
      ),
    },
  ];

  const versionColumns = [
    { title: '版本', dataIndex: 'version', key: 'version', ellipsis: true },
    { title: '漏洞总数', dataIndex: 'totalVulnerabilities', key: 'totalVulnerabilities', width: 90 },
    {
      title: '未修复', dataIndex: 'unfixedVulnerabilities', key: 'unfixedVulnerabilities', width: 80,
      render: (n: number) => <Tag color={n > 0 ? 'red' : 'green'}>{n}</Tag>,
    },
    {
      title: '审计类型', dataIndex: 'lastDiscoveryType', key: 'lastDiscoveryType', width: 100,
      render: (t: string) => t || '-',
    },
    { title: '最近审计', dataIndex: 'lastDiscoveryDate', key: 'lastDiscoveryDate', width: 110, render: (t: string) => t || '-' },
    {
      title: '无漏洞记录', dataIndex: 'noVulnerabilityRecord', key: 'noVulnerabilityRecord', width: 100,
      render: (v: boolean) => v ? <Tag color="green">是</Tag> : <Tag>否</Tag>,
    },
    {
      title: '操作', key: 'action', width: 100,
      render: (_: unknown, record: any) => (
        <Button
          type="link"
          size="small"
          icon={<FileTextOutlined />}
          onClick={() => navigate(
            `/reports/create?systemName=${encodeURIComponent(system.systemName)}&systemVersion=${encodeURIComponent(record.version)}`,
          )}
        >
          报告
        </Button>
      ),
    },
  ];

  if (loading && !overview) {
    return (
      <div style={{ padding: 48, textAlign: 'center' }}>
        <Spin size="large" />
      </div>
    );
  }

  if (!overview || !system) {
    return (
      <div style={{ padding: 24 }}>
        <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/systems')}>返回列表</Button>
        <div style={{ marginTop: 24, textAlign: 'center', color: '#999' }}>系统不存在或无权访问</div>
      </div>
    );
  }

  const kpiCards = (
    <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
      <Col xs={12} sm={8} md={4}>
        <Card size="small" hoverable>
          <div style={{ color: '#8c8c8c', fontSize: 12 }}>活跃漏洞</div>
          <div style={{ fontSize: 24, fontWeight: 700, color: kpi?.activeVulnerabilities > 0 ? '#cf1322' : '#52c41a' }}>
            {kpi?.activeVulnerabilities ?? 0}
          </div>
        </Card>
      </Col>
      <Col xs={12} sm={8} md={4}>
        <Card size="small" hoverable>
          <div style={{ color: '#8c8c8c', fontSize: 12 }}>逾期漏洞</div>
          <div style={{ fontSize: 24, fontWeight: 700, color: kpi?.overdueVulnerabilities > 0 ? '#fa541c' : '#52c41a' }}>
            {kpi?.overdueVulnerabilities ?? 0}
          </div>
        </Card>
      </Col>
      <Col xs={12} sm={8} md={4}>
        <Card size="small" hoverable>
          <div style={{ color: '#8c8c8c', fontSize: 12 }}>SLA 合规率</div>
          <div style={{ fontSize: 24, fontWeight: 700, color: '#2563eb' }}>
            {(kpi?.slaComplianceRate ?? 0).toFixed(1)}%
          </div>
        </Card>
      </Col>
      <Col xs={12} sm={8} md={4}>
        <Card size="small" hoverable>
          <div style={{ color: '#8c8c8c', fontSize: 12 }}>待评审需求</div>
          <div style={{ fontSize: 24, fontWeight: 700 }}>{kpi?.pendingRequirements ?? 0}</div>
        </Card>
      </Col>
      <Col xs={12} sm={8} md={4}>
        <Card size="small" hoverable>
          <div style={{ color: '#8c8c8c', fontSize: 12 }}>系统版本</div>
          <div style={{ fontSize: 24, fontWeight: 700 }}>{kpi?.versionCount ?? 0}</div>
        </Card>
      </Col>
      <Col xs={12} sm={8} md={4}>
        <Card size="small" hoverable>
          <div style={{ color: '#8c8c8c', fontSize: 12 }}>最近审计</div>
          <div style={{ fontSize: 14, fontWeight: 600, marginTop: 4 }}>{kpi?.lastAuditDate || '-'}</div>
        </Card>
      </Col>
    </Row>
  );

  const securityTab = (
    <>
      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} md={8}>
          <Card title={<><BugOutlined /> 漏洞状态分布</>} size="small">
            <ResponsiveContainer width="100%" height={240}>
              <PieChart>
                <Pie
                  data={overview.vulnerabilityByStatus || []}
                  dataKey="count"
                  nameKey="label"
                  cx="50%"
                  cy="50%"
                  outerRadius={80}
                  label={({ label, count }) => `${label}: ${count}`}
                >
                  {(overview.vulnerabilityByStatus || []).map((_: any, index: number) => (
                    <Cell key={index} fill={STATUS_COLORS[index % STATUS_COLORS.length]} />
                  ))}
                </Pie>
                <RechartsTooltip />
              </PieChart>
            </ResponsiveContainer>
          </Card>
        </Col>
        <Col xs={24} md={8}>
          <Card title={<><WarningOutlined /> 活跃漏洞等级</>} size="small">
            <ResponsiveContainer width="100%" height={240}>
              <BarChart data={overview.vulnerabilityBySeverity || []}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis dataKey="label" tick={{ fontSize: 12 }} />
                <YAxis allowDecimals={false} />
                <RechartsTooltip />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {(overview.vulnerabilityBySeverity || []).map((entry: any, index: number) => (
                    <Cell key={index} fill={SEVERITY_COLORS[entry.label] || '#2563eb'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </Card>
        </Col>
        <Col xs={24} md={8}>
          <Card title={<><CheckCircleOutlined /> SLA 合规</>} size="small">
            <Descriptions column={1} size="small">
              <Descriptions.Item label="已关闭">{compliance?.totalClosed ?? 0}</Descriptions.Item>
              <Descriptions.Item label="合规关闭">{compliance?.slaCompliant ?? 0}</Descriptions.Item>
              <Descriptions.Item label="违规关闭">{compliance?.slaViolated ?? 0}</Descriptions.Item>
              <Descriptions.Item label="平均修复天数">{(compliance?.avgMttrDays ?? 0).toFixed(1)} 天</Descriptions.Item>
              <Descriptions.Item label="活跃逾期">{compliance?.activeOverdue ?? 0}</Descriptions.Item>
            </Descriptions>
          </Card>
        </Col>
      </Row>

      <Card title={<><LineChartOutlined /> 月度漏洞趋势 ({selectedYear})</>} size="small" style={{ marginBottom: 16 }}>
        <ResponsiveContainer width="100%" height={300}>
          <LineChart data={trendData}>
            <CartesianGrid strokeDasharray="3 3" />
            <XAxis dataKey="month" />
            <YAxis allowDecimals={false} />
            <RechartsTooltip formatter={(value) => [`${value} 个`, '漏洞数']} />
            <Legend />
            <Line type="monotone" dataKey="count" name="漏洞数" stroke="#722ed1" strokeWidth={2} dot={{ r: 4 }} />
          </LineChart>
        </ResponsiveContainer>
      </Card>

      <Card
        title={<><ExclamationCircleOutlined /> 近期活跃漏洞</>}
        size="small"
        style={{ marginBottom: 16 }}
        extra={
          <Button type="link" onClick={() => navigate(`/vulnerabilities?search=${encodeURIComponent(system.systemName)}`)}>
            查看全部
          </Button>
        }
      >
        <Table
          rowKey="id"
          size="small"
          columns={recentColumns}
          dataSource={overview.recentVulnerabilities || []}
          pagination={false}
          locale={{ emptyText: '暂无活跃漏洞' }}
        />
      </Card>

      <PeriodStatisticsPanel mode="vulnerabilities" filterItem={vulnFilter} refreshKey={system.systemName} />
    </>
  );

  const requirementsTab = (
    <>
      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} md={12}>
          <Card title="评审状态分布" size="small">
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={overview.requirementByStatus || []} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" />
                <XAxis type="number" allowDecimals={false} />
                <YAxis type="category" dataKey="label" width={80} tick={{ fontSize: 12 }} />
                <RechartsTooltip />
                <Bar dataKey="count" fill="#2563eb" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </Card>
        </Col>
        <Col xs={24} md={12}>
          <Card
            title="快捷操作"
            size="small"
            extra={
              <Button type="primary" size="small" onClick={() => navigate('/requirements')}>
                需求评审管理
              </Button>
            }
          >
            <Descriptions column={1} size="small">
              <Descriptions.Item label="需求总数">{(overview.requirements || []).length}</Descriptions.Item>
              <Descriptions.Item label="待评审">{kpi?.pendingRequirements ?? 0}</Descriptions.Item>
              <Descriptions.Item label="关联项目">
                {overview.projectId ? (
                  <Button type="link" size="small" style={{ padding: 0 }} onClick={() => navigate('/projects')}>
                    查看项目
                  </Button>
                ) : '未关联'}
              </Descriptions.Item>
            </Descriptions>
          </Card>
        </Col>
      </Row>

      <Card title="需求评审列表" size="small" style={{ marginBottom: 16 }}>
        <Table
          rowKey="id"
          size="small"
          columns={requirementColumns}
          dataSource={overview.requirements || []}
          pagination={{ pageSize: 10, size: 'small' }}
          locale={{ emptyText: '暂无需求评审记录' }}
        />
      </Card>

      <PeriodStatisticsPanel mode="requirements" filterItem={reqFilter} refreshKey={system.systemName} />
    </>
  );

  const versionsTab = (
    <Card
      title="版本审计记录"
      size="small"
      extra={
        overview.projectId ? (
          <Button type="link" onClick={() => navigate('/projects')}>在项目管理中查看</Button>
        ) : null
      }
    >
      <Table
        rowKey="version"
        size="small"
        columns={versionColumns}
        dataSource={overview.versions || []}
        pagination={{ pageSize: 10, size: 'small' }}
        locale={{ emptyText: '暂无版本审计记录' }}
      />
    </Card>
  );

  const basicTab = (
    <Card title={<><InfoCircleOutlined /> 基础信息</>} size="small">
      <Descriptions bordered column={{ xs: 1, sm: 2 }} size="small">
        <Descriptions.Item label="系统名称">{system.systemName}</Descriptions.Item>
        <Descriptions.Item label="子系统名称">{system.systemAbbreviation}</Descriptions.Item>
        <Descriptions.Item label="系统负责人">{system.systemOwner}</Descriptions.Item>
        <Descriptions.Item label={`${BL}名称`}>{system.businessLine}</Descriptions.Item>
        <Descriptions.Item label="源码仓库地址" span={2}>
          {system.repositoryUrl ? (
            <a href={system.repositoryUrl} target="_blank" rel="noopener noreferrer">{system.repositoryUrl}</a>
          ) : '-'}
        </Descriptions.Item>
        <Descriptions.Item label="测试信息" span={2}>{system.testInfo || '-'}</Descriptions.Item>
        <Descriptions.Item label="是否面向互联网">
          {system.internetFacing ? '是' : '否'}
        </Descriptions.Item>
        <Descriptions.Item label="创建时间">{formatDateTime(system.createdAt)}</Descriptions.Item>
        <Descriptions.Item label="更新时间">{formatDateTime(system.updatedAt)}</Descriptions.Item>
        <Descriptions.Item label="关联项目">
          {overview.projectId ? `项目 ID: ${overview.projectId}` : '未找到同名项目'}
        </Descriptions.Item>
      </Descriptions>
    </Card>
  );

  const tabItems = [
    { key: 'security', label: <><SafetyCertificateOutlined /> 安全态势</>, children: securityTab },
    { key: 'requirements', label: <>需求评审 ({(overview.requirements || []).length})</>, children: requirementsTab },
    { key: 'versions', label: <>版本审计 ({(overview.versions || []).length})</>, children: versionsTab },
    { key: 'basic', label: <>基础信息</>, children: basicTab },
  ];

  return (
    <div style={{ padding: 24, background: '#f5f7fb', minHeight: '100%' }}>
      <div style={{ marginBottom: 16, display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12 }}>
        <Space direction="vertical" size={4}>
          <Space>
            <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/systems')}>返回列表</Button>
          </Space>
          <Title level={3} style={{ margin: 0 }}>
            {system.systemName}
            {system.systemAbbreviation && (
              <Text type="secondary" style={{ fontSize: 16, marginLeft: 8 }}>({system.systemAbbreviation})</Text>
            )}
          </Title>
          <Space split={<Text type="secondary">|</Text>} wrap>
            <Text>负责人：{system.systemOwner}</Text>
            <Text>{BL}：{system.businessLine}</Text>
            {system.repositoryUrl && (
              <a href={system.repositoryUrl} target="_blank" rel="noopener noreferrer">源码仓库</a>
            )}
          </Space>
        </Space>
        <Space>
          {activeTab === 'security' && (
            <Select
              value={selectedYear}
              onChange={handleYearChange}
              style={{ width: 100 }}
              options={yearOptions.map((y) => ({ label: `${y}年`, value: y }))}
            />
          )}
          <Button icon={<DownloadOutlined />} loading={exporting} onClick={handleExport}>导出报告</Button>
          <Button icon={<ReloadOutlined />} onClick={() => loadOverview(selectedYear)}>刷新</Button>
        </Space>
      </div>

      {kpiCards}

      <Card size="small" style={{ borderRadius: 12 }}>
        <Tabs activeKey={activeTab} onChange={setActiveTab} items={tabItems} />
      </Card>
    </div>
  );
};

export default SystemOverview;
