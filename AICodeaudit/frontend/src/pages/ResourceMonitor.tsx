import React, { useEffect, useMemo, useState } from 'react';
import { Spin, Table, Tag, Typography } from 'antd';
import OpsRefreshStamp from '../components/OpsRefreshStamp';
import { localClockTime } from '../utils/localClock';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import HoverExpandAlert from '../components/HoverExpandAlert';

interface MetricsResponse {
  pendingCount?: number;
  runningCount?: number;
  failedCount?: number;
  timeoutCount?: number;
  successCount?: number;
  totalCount?: number;
  heapUsedBytes?: number;
  heapMaxBytes?: number;
  heapUsedRatio?: number;
  resultSummaryChars?: number;
  resultSummaryMaxChars?: number;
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
  aiAuditConcurrency?: {
    adaptiveEnabled?: boolean;
    currentConcurrency?: number;
    minConcurrency?: number;
    maxConcurrency?: number;
    initialConcurrency?: number;
    activeBatchCount?: number;
    pendingRateLimitSignals?: number;
    availablePermits?: number;
    lastAdjustReason?: string;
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
  if (!value) return '—';
  return value.replace('T', ' ').slice(0, 19);
};

const formatBytes = (bytes?: number) => {
  if (bytes == null || !Number.isFinite(bytes)) return '—';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 10 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
};

const formatPercent = (ratio?: number) => {
  if (ratio == null || !Number.isFinite(ratio)) return '—';
  return `${Math.round(ratio * 100)}%`;
};

type Props = { embedded?: boolean };

const ResourceMonitor: React.FC<Props> = ({ embedded = false }) => {
  const tokens = useThemeTokens();
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [updatedAt, setUpdatedAt] = useState('');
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
          setUpdatedAt(localClockTime());
        }
      } catch (e) {
        if (mounted) {
          setError(e instanceof Error ? e.message : '加载服务资源数据失败');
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
      { key: 'call_graph', name: '调用图' },
      { key: 'sast_rule', name: 'SAST 规则' },
      { key: 'artifact_detector', name: '附加检测' },
      { key: 'component', name: '组件扫描' },
      { key: 'artifact_coordinator', name: '制品协调' },
    ];
    return stageNames.map((stage) => ({
      key: stage.key,
      name: stage.name,
      poolSize: Number(stageExecutors[`${stage.key}PoolSize`] || 0),
      activeCount: Number(stageExecutors[`${stage.key}ActiveCount`] || 0),
      queueSize: Number(stageExecutors[`${stage.key}QueueSize`] || 0),
    }));
  }, [metrics]);

  const kpis = [
    { key: 'active', label: '活跃执行', value: metrics?.runtime?.activeExecutions ?? 0 },
    { key: 'concurrency', label: '并发上限', value: metrics?.runtime?.dynamicConcurrency ?? 0 },
    {
      key: 'ai-concurrency',
      label: 'AI 审计并发',
      value: (() => {
        const c = metrics?.aiAuditConcurrency;
        if (!c || !c.adaptiveEnabled) return '静态';
        if ((c.activeBatchCount ?? 0) > 0) {
          return `${c.currentConcurrency ?? 0} / ${c.minConcurrency ?? 0}-${c.maxConcurrency ?? 0}`;
        }
        return `${c.minConcurrency ?? 0}-${c.maxConcurrency ?? 0} 待批`;
      })(),
    },
    { key: 'queue', label: '队列深度', value: metrics?.runtime?.queueDepth ?? 0 },
    {
      key: 'wait',
      label: '均排队 (ms)',
      value: metrics?.runtime?.avgQueueWaitMs ?? 0,
    },
    { key: 'running', label: '执行中', value: metrics?.runningCount ?? 0 },
    {
      key: 'bad',
      label: '失败 / 超时',
      value: (metrics?.failedCount ?? 0) + (metrics?.timeoutCount ?? 0),
      danger: true,
    },
    {
      key: 'heap',
      label: '堆使用',
      value: `${formatBytes(metrics?.heapUsedBytes)} / ${formatPercent(metrics?.heapUsedRatio)}`,
      danger: (metrics?.heapUsedRatio ?? 0) >= 0.85,
    },
    {
      key: 'summary',
      label: '摘要列最大',
      value: formatBytes(metrics?.resultSummaryMaxChars),
      danger: (metrics?.resultSummaryMaxChars ?? 0) > 256 * 1024,
    },
  ];

  const { Title } = Typography;

  return (
    <div>
      <div style={{ textAlign: 'right', marginBottom: 4 }}>
        <OpsRefreshStamp at={updatedAt} intervalMs={5000} />
      </div>
      {!embedded && <Title level={3}>服务资源</Title>}

      {error && (
        <HoverExpandAlert
          type="warning"
          message="监控数据加载异常"
          description={error}
          style={{ marginBottom: 14 }}
        />
      )}

      {loading ? (
        <div style={{ minHeight: 160, display: 'flex', justifyContent: 'center', alignItems: 'center' }}>
          <Spin size="large" />
        </div>
      ) : (
        <>
          <div className="ops-kpi-strip" style={{ marginBottom: 16 }}>
            {kpis.map((kpi) => (
              <div key={kpi.key} className="ops-kpi">
                <div className="ops-kpi__label">{kpi.label}</div>
                <div
                  className="ops-kpi__value data-mono"
                  style={{
                    color: kpi.danger ? tokens.color.status.error : tokens.color.text.primary,
                  }}
                >
                  {kpi.value}
                </div>
              </div>
            ))}
          </div>

          <div className="ops-split">
            <section className="ops-section">
              <h3 className="ops-section__title">扫描队列</h3>
              <Table<QueueRow>
                rowKey="key"
                size="small"
                pagination={false}
                dataSource={queueRows}
                columns={[
                  { title: '队列', dataIndex: 'name', key: 'name' },
                  {
                    title: '深度',
                    dataIndex: 'queueDepth',
                    key: 'queueDepth',
                    width: 88,
                    render: (v: number) => <span className="data-mono">{v}</span>,
                  },
                ]}
              />
            </section>
            <section className="ops-section">
              <h3 className="ops-section__title">阶段线程池</h3>
              <Table<StageExecutorRow>
                rowKey="key"
                size="small"
                pagination={false}
                dataSource={stageRows}
                columns={[
                  { title: '阶段', dataIndex: 'name', key: 'name' },
                  {
                    title: '线程',
                    dataIndex: 'poolSize',
                    key: 'poolSize',
                    width: 72,
                    render: (v: number) => <span className="data-mono">{v}</span>,
                  },
                  {
                    title: '活跃',
                    dataIndex: 'activeCount',
                    key: 'activeCount',
                    width: 72,
                    render: (v: number) => <span className="data-mono">{v}</span>,
                  },
                  {
                    title: '队列',
                    dataIndex: 'queueSize',
                    key: 'queueSize',
                    width: 72,
                    render: (v: number) => <span className="data-mono">{v}</span>,
                  },
                ]}
              />
            </section>
          </div>

          <section className="ops-section" style={{ marginTop: 16 }}>
            <h3 className="ops-section__title">最近批量扫描</h3>
            <Table<BatchScanJob>
              rowKey="jobId"
              size="small"
              pagination={{ pageSize: 6, showSizeChanger: false }}
              dataSource={batchJobs}
              locale={{ emptyText: '暂无批量扫描作业' }}
              columns={[
                {
                  title: 'ID',
                  dataIndex: 'jobId',
                  key: 'jobId',
                  width: 72,
                  render: (v: number) => <span className="data-mono">{v}</span>,
                },
                {
                  title: '状态',
                  dataIndex: 'status',
                  key: 'status',
                  width: 100,
                  render: (status: BatchScanJob['status']) => (
                    <Tag color={batchStatusColor[status] || 'default'}>
                      {batchStatusText[status] || status}
                    </Tag>
                  ),
                },
                {
                  title: '总数',
                  dataIndex: 'total',
                  key: 'total',
                  width: 64,
                  render: (v: number) => <span className="data-mono">{v}</span>,
                },
                {
                  title: '入队',
                  dataIndex: 'queued',
                  key: 'queued',
                  width: 64,
                  render: (v: number) => <span className="data-mono">{v}</span>,
                },
                {
                  title: '失败',
                  dataIndex: 'failed',
                  key: 'failed',
                  width: 64,
                  render: (v: number) => <span className="data-mono">{v}</span>,
                },
                {
                  title: '信息',
                  key: 'message',
                  ellipsis: true,
                  render: (_: unknown, row) => row.currentMessage || row.errorMessage || '—',
                },
                {
                  title: '更新',
                  dataIndex: 'updatedAt',
                  key: 'updatedAt',
                  width: 158,
                  render: (v?: string) => (
                    <span className="data-mono" style={{ fontSize: 12 }}>{formatTime(v)}</span>
                  ),
                },
              ]}
            />
          </section>
        </>
      )}
    </div>
  );
};

export default ResourceMonitor;
