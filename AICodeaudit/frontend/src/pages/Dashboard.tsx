import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Row,
  Col,
  Card,
  Typography,
  Tooltip as AntTooltip,
  Progress,
  Button,
  Space,
  Alert,
  Spin,
} from 'antd';
import {
  ProjectOutlined,
  SecurityScanOutlined,
  SearchOutlined,
  WarningOutlined,
  ReloadOutlined,
  RightOutlined,
} from '@ant-design/icons';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip as ReTooltip,
  ResponsiveContainer,
  CartesianGrid,
  Cell,
} from 'recharts';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import GovernancePanel from '../components/dashboard/GovernancePanel';

const { Text } = Typography;

interface DashboardStats {
  totalProjects: number;
  activeProjects: number;
  totalAuditTasks: number;
  completedTasks: number;
  totalVulnerabilities: number;
  criticalSeverityVulnerabilities?: number;
  highSeverityVulnerabilities: number;
  mediumSeverityVulnerabilities: number;
  lowSeverityVulnerabilities: number;
}

const MONO = 'var(--font-mono)';

const Dashboard: React.FC = () => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const navigate = useNavigate();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadStats = async () => {
    setLoading(true);
    setError('');
    try {
      const token = localStorage.getItem('token');
      const res = await fetch('/api/dashboard/stats', {
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      setStats((await res.json()) as DashboardStats);
    } catch {
      setError('统计数据加载失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStats();
  }, []);

  const unclassified = stats
    ? Math.max(
        0,
        stats.totalVulnerabilities -
          (stats.criticalSeverityVulnerabilities ?? 0) -
          stats.highSeverityVulnerabilities -
          stats.mediumSeverityVulnerabilities -
          stats.lowSeverityVulnerabilities
      )
    : 0;

  const severityData = stats
    ? [
        { name: '严重', value: stats.criticalSeverityVulnerabilities ?? 0, color: tokens.color.risk.critical.fg },
        { name: '高危', value: stats.highSeverityVulnerabilities, color: tokens.color.risk.high.fg },
        { name: '中危', value: stats.mediumSeverityVulnerabilities, color: tokens.color.risk.medium.fg },
        { name: '低危', value: stats.lowSeverityVulnerabilities, color: tokens.color.risk.low.fg },
        { name: '未定级', value: unclassified, color: tokens.color.text.tertiary },
      ]
    : [];

  const completion = stats && stats.totalAuditTasks > 0
    ? Math.round((stats.completedTasks / stats.totalAuditTasks) * 100)
    : 0;

  const statCards = stats
    ? [
        {
          key: 'projects',
          label: '项目总数',
          value: stats.totalProjects,
          sub: `启用中 ${stats.activeProjects}`,
          icon: <ProjectOutlined />,
          danger: false,
        },
        {
          key: 'tasks',
          label: '审计任务',
          value: stats.totalAuditTasks,
          sub: `已完成 ${stats.completedTasks}`,
          icon: <SearchOutlined />,
          danger: false,
        },
        {
          key: 'vulns',
          label: '累计命中行',
          value: stats.totalVulnerabilities,
          sub: '历史累计，含已关闭与误报',
          icon: <SecurityScanOutlined />,
          danger: false,
          onClick: () => navigate('/vulnerabilities'),
        },
        {
          key: 'critical',
          label: '累计·严重',
          value: stats.criticalSeverityVulnerabilities ?? 0,
          sub: '点击筛选严重',
          icon: <WarningOutlined />,
          danger: true,
          onClick: () => navigate('/vulnerabilities?severity=critical'),
        },
        {
          key: 'high',
          label: '累计·高危',
          value: stats.highSeverityVulnerabilities,
          sub: '点击筛选高危',
          icon: <WarningOutlined />,
          danger: true,
          onClick: () => navigate('/vulnerabilities?severity=high'),
        },
      ]
    : [];

  const chartTooltipStyle = {
    background: tokens.color.bg.elevated,
    border: `1px solid ${tokens.color.border.default}`,
    borderRadius: 6,
    fontSize: 12,
    color: tokens.color.text.primary,
    fontFamily: MONO,
  };

  return (
    <div className="workbench-page dashboard-workbench">
      <WorkbenchPageHeader
        eyebrow="SECURITY OVERVIEW"
        title="安全审计总览"
        description="高危未关闭、超期与扫描完整性看治理视角；下方为平台历史累计，不等于在册漏洞。"
        actions={<Space size="small">
          <Button icon={<ReloadOutlined />} onClick={loadStats} loading={loading}>
            刷新
          </Button>
          <Button type="primary" icon={<WarningOutlined />} onClick={() => navigate('/vulnerabilities?severity=high')}>
            查看高危漏洞
          </Button>
        </Space>}
      />

      {error && (
        <Alert
          type="error"
          showIcon
          closable
          message={error}
          action={<Button size="small" onClick={loadStats}>重试</Button>}
          style={{ marginBottom: 16 }}
        />
      )}

      {/* 治理视角：台账口径，回答"高危未关闭 N、超期 M、集中在哪些系统" */}
      <GovernancePanel />

      {/* 平台历史累计：按检测命中行统计（含已关闭、误报与组件镜像行），只作规模参考 */}
      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        {loading && !stats
          ? [0, 1, 2, 3, 4].map((i) => (
              <Col xs={24} sm={12} md={8} lg={6} key={i}>
                <Card style={ps.card} styles={{ body: { padding: 20 } }}>
                  <Spin />
                </Card>
              </Col>
            ))
          : statCards.map((item) => (
              <Col xs={24} sm={12} md={8} lg={6} key={item.key}>
                <Card
                  style={{ ...ps.statCard('primary'), cursor: item.onClick ? 'pointer' : 'default' }}
                  styles={{ body: { padding: '16px 20px' } }}
                  onClick={item.onClick}
                  hoverable={Boolean(item.onClick)}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
                    <span
                      style={{
                        color: item.danger ? tokens.color.risk.high.fg : tokens.color.text.tertiary,
                        fontSize: 15,
                      }}
                    >
                      {item.icon}
                    </span>
                    <Text style={{ fontSize: 13, color: tokens.color.text.secondary }}>{item.label}</Text>
                  </div>
                  <div
                    className="data-mono"
                    style={{
                      ...ps.statValue,
                      fontSize: 28,
                      color: item.danger ? tokens.color.risk.high.fg : tokens.color.text.primary,
                    }}
                  >
                    {item.value.toLocaleString()}
                  </div>
                  <Text style={{ fontSize: 12, color: tokens.color.text.tertiary }}>{item.sub}</Text>
                </Card>
              </Col>
            ))}
      </Row>

      <Row gutter={[16, 16]}>
        <Col xs={24} md={15}>
          <Card
            style={ps.card}
            styles={{ body: { padding: 20 } }}
            title={
              <span style={{ fontSize: 14, fontWeight: 600 }}>历史累计严重程度分布（命中行）</span>
            }
            extra={
              <AntTooltip title="按检测严重程度统计全部历史命中行，含已关闭与误报；在册漏洞看上方治理视角">
                <Text style={{ fontSize: 12, color: tokens.color.text.tertiary }}>实时统计</Text>
              </AntTooltip>
            }
          >
            <div style={{ width: '100%', height: 260 }}>
              {loading && !stats ? (
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100%' }}>
                  <Spin />
                </div>
              ) : stats.totalVulnerabilities === 0 ? (
                <div
                  className="scope-grid"
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    alignItems: 'center',
                    justifyContent: 'center',
                    height: '100%',
                    gap: 8,
                  }}
                >
                  <SecurityScanOutlined style={{ fontSize: 28, color: tokens.color.text.tertiary }} />
                  <Text style={{ color: tokens.color.text.secondary, fontSize: 13 }}>暂无漏洞数据</Text>
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={severityData} layout="vertical" margin={{ top: 4, right: 40, left: 8, bottom: 4 }} barSize={18}>
                    <CartesianGrid
                      stroke={tokens.graph.gridColor}
                      horizontal={false}
                      strokeDasharray="3 3"
                    />
                    <XAxis
                      type="number"
                      tick={{ fontSize: 11, fill: tokens.color.text.tertiary, fontFamily: MONO }}
                      stroke={tokens.color.border.default}
                      tickLine={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={56}
                      tick={{ fontSize: 12, fill: tokens.color.text.secondary }}
                      stroke={tokens.color.border.default}
                      tickLine={false}
                    />
                    <ReTooltip contentStyle={chartTooltipStyle} cursor={{ fill: tokens.color.interactive.hoverBg }} />
                    <Bar dataKey="value" name="漏洞数" radius={[0, 3, 3, 0]}>
                      {severityData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              )}
            </div>
          </Card>
        </Col>

        <Col xs={24} md={9}>
          <Card
            style={ps.card}
            styles={{ body: { padding: 20 } }}
            title={<span style={{ fontSize: 14, fontWeight: 600 }}>扫描任务完成度</span>}
          >
            {loading && !stats ? (
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: 260 }}>
                <Spin />
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 16, padding: '20px 0' }}>
                <Progress
                  type="dashboard"
                  percent={completion}
                  size={168}
                  strokeColor={tokens.color.primary}
                  trailColor={tokens.color.bg.muted}
                  format={() => (
                    <span className="data-mono" style={{ fontSize: 26, fontWeight: 700, color: tokens.color.text.primary }}>
                      {completion}%
                    </span>
                  )}
                />
                <div style={{ textAlign: 'center' }}>
                  <div className="data-mono" style={{ fontSize: 13, color: tokens.color.text.secondary }}>
                    {stats.completedTasks.toLocaleString()} / {stats.totalAuditTasks.toLocaleString()} 任务完成
                  </div>
                  <Button
                    type="link"
                    size="small"
                    style={{ fontSize: 12, padding: 0, height: 'auto', marginTop: 4 }}
                    onClick={() => navigate('/system-monitor')}
                  >
                    前往任务监控 <RightOutlined style={{ fontSize: 10 }} />
                  </Button>
                </div>
              </div>
            )}
          </Card>
        </Col>
      </Row>
    </div>
  );
};

export default Dashboard;
