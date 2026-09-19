// @ts-nocheck
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Button, Card, Col, Row, Select, Space, Spin, Table, Typography, message,
} from 'antd';
import { ArrowLeftOutlined, LineChartOutlined, ReloadOutlined } from '@ant-design/icons';
import {
  Bar, BarChart, CartesianGrid, Legend, Line, LineChart,
  ResponsiveContainer, Tooltip as RechartsTooltip, XAxis, YAxis,
} from 'recharts';
import { systemApi } from '../services/api';
import { flattenSystemTrendRow } from '../utils/systemTrend';

const { Title, Text } = Typography;

const LINE_COLORS = ['#2563eb', '#52c41a', '#fa541c', '#722ed1', '#13c2c2', '#eb2f96', '#faad14', '#2f54eb'];

const SystemCompare: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<any>(null);
  const [selectedYear, setSelectedYear] = useState(new Date().getFullYear());

  const ids = useMemo(() => {
    const raw = searchParams.get('ids');
    if (!raw) return [];
    return raw.split(',').map((s) => Number(s.trim())).filter((n) => !Number.isNaN(n));
  }, [searchParams]);

  const loadCompare = useCallback(async (year?: number) => {
    if (ids.length < 2) {
      setData(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const result = await systemApi.compareSystems(ids, year);
      setData(result);
      if (result?.selectedYear) setSelectedYear(result.selectedYear);
    } catch (err: any) {
      message.error(err?.message || '加载对比数据失败');
      setData(null);
    } finally {
      setLoading(false);
    }
  }, [ids]);

  useEffect(() => {
    loadCompare(selectedYear);
  }, [ids.join(',')]);

  const yearOptions = useMemo(() => {
    const current = new Date().getFullYear();
    return Array.from({ length: 6 }, (_, i) => current - i);
  }, []);

  const systemNames = useMemo(
    () => (data?.systems || []).map((s: any) => s.systemName),
    [data],
  );

  const trendChartData = useMemo(() => {
    if (!data?.monthlyTrend) return [];
    return data.monthlyTrend.map((item: any) => flattenSystemTrendRow(item, systemNames));
  }, [data, systemNames]);

  const barChartData = useMemo(
    () => (data?.systems || []).map((s: any) => ({
      name: s.systemAbbreviation || s.systemName,
      fullName: s.systemName,
      active: s.activeVulnerabilities,
      overdue: s.overdueVulnerabilities,
    })),
    [data],
  );

  const columns = [
    {
      title: '系统', dataIndex: 'systemName', key: 'systemName', ellipsis: true,
      render: (name: string, record: any) => (
        <Button type="link" style={{ padding: 0 }} onClick={() => navigate(`/systems/${record.id}`)}>
          {name}
        </Button>
      ),
    },
    { title: '业务线', dataIndex: 'businessLine', key: 'businessLine', width: 120, ellipsis: true },
    { title: '活跃漏洞', dataIndex: 'activeVulnerabilities', key: 'activeVulnerabilities', width: 90 },
    { title: '逾期', dataIndex: 'overdueVulnerabilities', key: 'overdueVulnerabilities', width: 70 },
    {
      title: 'SLA合规率', dataIndex: 'slaComplianceRate', key: 'slaComplianceRate', width: 100,
      render: (v: number) => `${(v ?? 0).toFixed(1)}%`,
    },
    { title: '待评审', dataIndex: 'pendingRequirements', key: 'pendingRequirements', width: 80 },
  ];

  if (ids.length < 2) {
    return (
      <div style={{ padding: 24 }}>
        <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/systems')}>返回列表</Button>
        <div style={{ marginTop: 24, textAlign: 'center', color: '#999' }}>
          请先在业务系统列表中选择 2-8 个系统进行对比
        </div>
      </div>
    );
  }

  return (
    <div style={{ padding: 24, background: '#f5f7fb', minHeight: '100%' }}>
      <div style={{ marginBottom: 16, display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
        <Space direction="vertical" size={4}>
          <Button icon={<ArrowLeftOutlined />} onClick={() => navigate('/systems')}>返回列表</Button>
          <Title level={3} style={{ margin: 0 }}>系统安全对比</Title>
          <Text type="secondary">已选 {ids.length} 个系统</Text>
        </Space>
        <Space>
          <Select
            value={selectedYear}
            onChange={(y) => { setSelectedYear(y); loadCompare(y); }}
            style={{ width: 100 }}
            options={yearOptions.map((y) => ({ label: `${y}年`, value: y }))}
          />
          <Button icon={<ReloadOutlined />} onClick={() => loadCompare(selectedYear)}>刷新</Button>
        </Space>
      </div>

      <Spin spinning={loading}>
        {data && (
          <>
            <Card size="small" style={{ marginBottom: 16 }}>
              <Table
                rowKey="id"
                size="small"
                columns={columns}
                dataSource={data.systems || []}
                pagination={false}
                scroll={{ x: 900 }}
              />
            </Card>

            <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
              <Col xs={24}>
                <Card title="活跃 / 逾期漏洞对比" size="small">
                  <ResponsiveContainer width="100%" height={280}>
                    <BarChart data={barChartData}>
                      <CartesianGrid strokeDasharray="3 3" />
                      <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                      <YAxis allowDecimals={false} />
                      <RechartsTooltip />
                      <Legend />
                      <Bar dataKey="active" name="活跃漏洞" fill="#ff4d4f" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="overdue" name="逾期漏洞" fill="#fa8c16" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </Card>
              </Col>
            </Row>

            <Card title={<><LineChartOutlined /> 月度漏洞趋势对比 ({selectedYear})</>} size="small">
              <ResponsiveContainer width="100%" height={360}>
                <LineChart data={trendChartData}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="month" />
                  <YAxis allowDecimals={false} />
                  <RechartsTooltip />
                  <Legend />
                  {systemNames.map((name: string, index: number) => (
                    <Line
                      key={name}
                      type="monotone"
                      dataKey={name}
                      stroke={LINE_COLORS[index % LINE_COLORS.length]}
                      strokeWidth={2}
                      dot={{ r: 3 }}
                    />
                  ))}
                </LineChart>
              </ResponsiveContainer>
            </Card>
          </>
        )}
      </Spin>
    </div>
  );
};

export default SystemCompare;
