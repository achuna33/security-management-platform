import React from 'react';
import {
  Row,
  Col,
  Card,
  Typography,
  Space,
} from 'antd';
import {
  ProjectOutlined,
  SearchOutlined,
  SecurityScanOutlined,
  CodeOutlined,
} from '@ant-design/icons';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Title, Text } = Typography;

const statItems = [
  { key: 'primary' as const, label: '总项目数', value: '24', icon: ProjectOutlined, trend: '+12% 本月', trendType: 'success' as const },
  { key: 'secondary' as const, label: '审计任务', value: '58', icon: SearchOutlined, trend: '+8% 本月', trendType: 'success' as const },
  { key: 'error' as const, label: '漏洞总数', value: '126', icon: SecurityScanOutlined, trend: '+3% 本月', trendType: 'danger' as const },
  { key: 'success' as const, label: '代码覆盖率', value: '87%', icon: CodeOutlined, trend: '+5% 本月', trendType: 'success' as const },
];

const iconColors = {
  primary: (t: ReturnType<typeof useThemeTokens>) => t.color.primary,
  secondary: (t: ReturnType<typeof useThemeTokens>) => t.color.secondary,
  error: (t: ReturnType<typeof useThemeTokens>) => t.color.status.error,
  success: (t: ReturnType<typeof useThemeTokens>) => t.color.status.success,
};

const Dashboard: React.FC = () => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();

  return (
    <div style={{ padding: 20 }}>
      <Title level={2} style={ps.pageTitle}>
        仪表盘
      </Title>

      <Row gutter={[16, 16]} style={{ marginBottom: 24 }}>
        {statItems.map((item) => {
          const Icon = item.icon;
          return (
            <Col xs={24} sm={12} md={8} lg={6} key={item.label}>
              <Card hoverable style={ps.statCard(item.key)}>
                <Text type="secondary" style={{ fontSize: 14, display: 'block', marginBottom: 16 }}>
                  {item.label}
                </Text>
                <Space size="large" style={{ width: '100%', justifyContent: 'space-between', alignItems: 'center' }}>
                  <Text style={ps.statValue}>{item.value}</Text>
                  <Icon style={{ fontSize: 48, color: iconColors[item.key](tokens) }} />
                </Space>
                <Text type={item.trendType} style={{ fontSize: 14, display: 'block', marginTop: 16 }}>
                  {item.trend}
                </Text>
              </Card>
            </Col>
          );
        })}
      </Row>

      <Row gutter={[16, 16]}>
        <Col xs={24} md={16}>
          <Card hoverable style={ps.card}>
            <Title level={4} style={{ marginBottom: 24, color: tokens.color.text.primary }}>
              审计趋势
            </Title>
            <div style={ps.chartPlaceholder}>
              <Text type="secondary">图表占位区域</Text>
            </div>
          </Card>
        </Col>
        <Col xs={24} md={8}>
          <Card hoverable style={ps.card}>
            <Title level={4} style={{ marginBottom: 24, color: tokens.color.text.primary }}>
              漏洞分布
            </Title>
            <div style={ps.chartPlaceholder}>
              <Text type="secondary">漏洞分布图表</Text>
            </div>
          </Card>
        </Col>
      </Row>
    </div>
  );
};

export default Dashboard;
