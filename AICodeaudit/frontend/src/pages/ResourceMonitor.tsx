import React, { useEffect, useState } from 'react';
import { Alert, Card, Col, Row, Spin, Statistic, Typography } from 'antd';
import { get } from '../utils/api';

interface MetricsResponse {
  pendingCount?: number;
  runningCount?: number;
  failedCount?: number;
  timeoutCount?: number;
  successCount?: number;
  totalCount?: number;
  runtime?: {
    queueDepth?: number;
    activeExecutions?: number;
    dynamicConcurrency?: number;
    avgQueueWaitMs?: number;
  };
}

const ResourceMonitor: React.FC = () => {
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string>('');

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      try {
        setError('');
        const data = await get<MetricsResponse>('/api/audit-tasks/metrics');
        if (mounted) {
          setMetrics(data);
        }
      } catch (e) {
        if (mounted) {
          setError(e instanceof Error ? e.message : '加载系统资源监控失败');
        }
      } finally {
        if (mounted) {
          setLoading(false);
        }
      }
    };

    load();
    const timer = window.setInterval(load, 5000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, []);

  const { Title } = Typography;

  return (
    <div style={{ padding: 20 }}>
      <Title level={3}>系统资源监控</Title>
      {error && (
        <Alert
          type="warning"
          showIcon
          message="监控数据加载异常"
          description={error}
          style={{ marginBottom: 16 }}
        />
      )}
      {loading ? (
        <div style={{ minHeight: 160, display: 'flex', justifyContent: 'center', alignItems: 'center' }}>
          <Spin size="large" />
        </div>
      ) : (
        <Row gutter={16}>
          <Col span={6}><Card><Statistic title="总任务数" value={metrics?.totalCount ?? 0} /></Card></Col>
          <Col span={6}><Card><Statistic title="活跃执行数" value={metrics?.runtime?.activeExecutions ?? 0} /></Card></Col>
          <Col span={6}><Card><Statistic title="动态并发上限" value={metrics?.runtime?.dynamicConcurrency ?? 0} /></Card></Col>
          <Col span={6}><Card><Statistic title="当前队列深度" value={metrics?.runtime?.queueDepth ?? 0} /></Card></Col>
          <Col span={6} style={{ marginTop: 16 }}><Card><Statistic title="平均排队时长(ms)" value={metrics?.runtime?.avgQueueWaitMs ?? 0} /></Card></Col>
          <Col span={6} style={{ marginTop: 16 }}><Card><Statistic title="执行中任务" value={metrics?.runningCount ?? 0} /></Card></Col>
          <Col span={6} style={{ marginTop: 16 }}><Card><Statistic title="排队中任务" value={metrics?.pendingCount ?? 0} /></Card></Col>
          <Col span={6} style={{ marginTop: 16 }}><Card><Statistic title="失败/超时任务" value={(metrics?.failedCount ?? 0) + (metrics?.timeoutCount ?? 0)} /></Card></Col>
        </Row>
      )}
    </div>
  );
};

export default ResourceMonitor;
