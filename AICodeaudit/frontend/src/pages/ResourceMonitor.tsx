import React, { useEffect, useMemo, useState } from 'react';
import { Alert, Card, Col, Row, Spin, Statistic, Table, Tag, Typography } from 'antd';
import { get } from '../utils/api';

interface MetricsResponse {
  pendingCount?: number;
  runningCount?: number;
  failedCount?: number;
  timeoutCount?: number;
  successCount?: number;
  totalCount?: number;
  runtime?: {
    submittedTotal?: number;
    succeededTotal?: number;
    failedTotal?: number;
    rejectedTotal?: number;
    retriedTotal?: number;
    timeoutTotal?: number;
    queueDepth?: number;
    activeExecutions?: number;
    dynamicConcurrency?: number;
    avgQueueWaitMs?: number;
    fastLaneQueue?: number;
    normalLaneQueue?: number;
    cpuScanQueue?: number;
    ioScanQueue?: number;
    stageExecutors?: Record<string, number | boolean | undefined>;
  };
}

interface QueueRow {
  key: string;
  name: string;
  queueDepth: number;
}

interface StageExecutorRow {
  key: string;
  name: string;
  poolSize: number;
  activeCount: number;
  queueSize: number;
}

interface BatchScanJob {
  jobId: number;
  status: 'pending' | 'running' | 'success' | 'partial_success' | 'failed';
  total: number;
  queued: number;
  replayed: number;
  skipped: number;
  failed: number;
  currentMessage?: string;
  errorMessage?: string;
  createdAt?: string;
  updatedAt?: string;
}

const batchStatusText: Record<BatchScanJob['status'], string> = {
  pending: '等待中',
  running: '执行中',
  success: '已完成',
  partial_success: '部分完成',
  failed: '失败',
};

const batchStatusColor: Record<BatchScanJob['status'], string> = {
  pending: 'default',
  running: 'processing',
  success: 'success',
  partial_success: 'warning',
  failed: 'error',
};

const formatTime = (value?: string) => {
  if (!value) return '-';
  return value.replace('T', ' ').slice(0, 19);
};

const ResourceMonitor: React.FC = () => {
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [batchJobs, setBatchJobs] = useState<BatchScanJob[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string>('');

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      try {
        setError('');
        const [data, jobs] = await Promise.all([
          get<MetricsResponse>('/api/audit-tasks/metrics'),
          get<BatchScanJob[]>('/api/systems/batch-scan').catch(() => []),
        ]);
        if (mounted) {
          setMetrics(data);
          setBatchJobs(jobs || []);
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

  const queueRows = useMemo<QueueRow[]>(() => {
    const runtime = metrics?.runtime || {};
    return [
      { key: 'total', name: '扫描任务总队列', queueDepth: runtime.queueDepth ?? 0 },
      { key: 'fast', name: '快速通道', queueDepth: runtime.fastLaneQueue ?? 0 },
      { key: 'normal', name: '普通通道', queueDepth: runtime.normalLaneQueue ?? 0 },
      { key: 'cpu', name: 'CPU 扫描执行队列', queueDepth: runtime.cpuScanQueue ?? 0 },
      { key: 'io', name: 'IO 扫描执行队列', queueDepth: runtime.ioScanQueue ?? 0 },
    ];
  }, [metrics]);

  const stageRows = useMemo<StageExecutorRow[]>(() => {
    const stageExecutors = metrics?.runtime?.stageExecutors || {};
    const stageNames = [
      { key: 'call_graph', name: '调用图阶段' },
      { key: 'sast_rule', name: 'SAST 规则阶段' },
      { key: 'artifact_detector', name: '附加检测阶段' },
      { key: 'component', name: '组件扫描阶段' },
      { key: 'artifact_coordinator', name: '制品协调阶段' },
    ];
    return stageNames.map((stage) => ({
      key: stage.key,
      name: stage.name,
      poolSize: Number(stageExecutors[`${stage.key}PoolSize`] || 0),
      activeCount: Number(stageExecutors[`${stage.key}ActiveCount`] || 0),
      queueSize: Number(stageExecutors[`${stage.key}QueueSize`] || 0),
    }));
  }, [metrics]);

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
        <>
          <Row gutter={[16, 16]}>
            <Col xs={24} sm={12} lg={6}><Card><Statistic title="总任务数" value={metrics?.totalCount ?? 0} /></Card></Col>
            <Col xs={24} sm={12} lg={6}><Card><Statistic title="活跃执行数" value={metrics?.runtime?.activeExecutions ?? 0} /></Card></Col>
            <Col xs={24} sm={12} lg={6}><Card><Statistic title="动态并发上限" value={metrics?.runtime?.dynamicConcurrency ?? 0} /></Card></Col>
            <Col xs={24} sm={12} lg={6}><Card><Statistic title="当前队列深度" value={metrics?.runtime?.queueDepth ?? 0} /></Card></Col>
            <Col xs={24} sm={12} lg={6}><Card><Statistic title="平均排队时长(ms)" value={metrics?.runtime?.avgQueueWaitMs ?? 0} /></Card></Col>
            <Col xs={24} sm={12} lg={6}><Card><Statistic title="执行中任务" value={metrics?.runningCount ?? 0} /></Card></Col>
            <Col xs={24} sm={12} lg={6}><Card><Statistic title="排队中任务" value={metrics?.pendingCount ?? 0} /></Card></Col>
            <Col xs={24} sm={12} lg={6}><Card><Statistic title="失败/超时任务" value={(metrics?.failedCount ?? 0) + (metrics?.timeoutCount ?? 0)} /></Card></Col>
          </Row>

          <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
            <Col xs={24} lg={10}>
              <Card title="扫描队列详情">
                <Table<QueueRow>
                  rowKey="key"
                  size="small"
                  pagination={false}
                  dataSource={queueRows}
                  columns={[
                    { title: '队列', dataIndex: 'name', key: 'name' },
                    { title: '深度', dataIndex: 'queueDepth', key: 'queueDepth', width: 100 },
                  ]}
                />
              </Card>
            </Col>
            <Col xs={24} lg={14}>
              <Card title="阶段线程池">
                <Table<StageExecutorRow>
                  rowKey="key"
                  size="small"
                  pagination={false}
                  dataSource={stageRows}
                  columns={[
                    { title: '阶段', dataIndex: 'name', key: 'name' },
                    { title: '线程数', dataIndex: 'poolSize', key: 'poolSize', width: 90 },
                    { title: '活跃', dataIndex: 'activeCount', key: 'activeCount', width: 90 },
                    { title: '队列', dataIndex: 'queueSize', key: 'queueSize', width: 90 },
                  ]}
                />
              </Card>
            </Col>
          </Row>

          <Card title="最近批量扫描作业" style={{ marginTop: 16 }}>
            <Table<BatchScanJob>
              rowKey="jobId"
              size="small"
              pagination={{ pageSize: 6 }}
              dataSource={batchJobs}
              locale={{ emptyText: '暂无批量扫描作业' }}
              columns={[
                { title: '作业 ID', dataIndex: 'jobId', key: 'jobId', width: 90 },
                {
                  title: '状态',
                  dataIndex: 'status',
                  key: 'status',
                  width: 110,
                  render: (status: BatchScanJob['status']) => (
                    <Tag color={batchStatusColor[status] || 'default'}>
                      {batchStatusText[status] || status}
                    </Tag>
                  ),
                },
                { title: '总数', dataIndex: 'total', key: 'total', width: 80 },
                { title: '入队', dataIndex: 'queued', key: 'queued', width: 80 },
                { title: '复用', dataIndex: 'replayed', key: 'replayed', width: 80 },
                { title: '跳过', dataIndex: 'skipped', key: 'skipped', width: 80 },
                { title: '失败', dataIndex: 'failed', key: 'failed', width: 80 },
                {
                  title: '当前信息',
                  key: 'message',
                  ellipsis: true,
                  render: (_: unknown, row) => row.currentMessage || row.errorMessage || '-',
                },
                {
                  title: '更新时间',
                  dataIndex: 'updatedAt',
                  key: 'updatedAt',
                  width: 170,
                  render: formatTime,
                },
              ]}
            />
          </Card>
        </>
      )}
    </div>
  );
};

export default ResourceMonitor;
