import { summarizeChainDispositions, type ChainDispositionView } from '../utils/chainDispositions';
import ExecutionBlackboard from '../components/ExecutionBlackboard';
import { buildPipeline, normalizeScanStage, type ExecutionStep } from '../utils/executionSteps';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Button,
  Progress,
  Select,
  Space,
  Spin,
  Table,
  Typography,
  Tag,
} from 'antd';
import { ReloadOutlined, FileTextOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import WorkerLogDrawer from '../components/WorkerLogDrawer';
import HoverExpandAlert from '../components/HoverExpandAlert';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { formatStageForTaskList } from '../utils/scanTaskProgress';

interface TaskItem {
  id: number;
  projectName?: string;
  name: string;
  status: string;
  progressPercent?: number;
  progressStage?: string;
  engine?: string;
  retryCount?: number;
  errorMessage?: string;
  planMandatoryMissing?: number;
  startTime?: string | null;
  endTime?: string | null;
}

interface TaskMetrics {
  pendingCount?: number;
  runningCount?: number;
  failedCount?: number;
  timeoutCount?: number;
  totalCount?: number;
  runtime?: {
    queueDepth?: number;
  };
}

/** 巡检/深审轨道活性（全局口径）：扫描任务之外平台可能在跑的 LLM 工作。 */
interface PatrolMetrics {
  pendingCount?: number;
  runningCount?: number;
  deepAuditActiveProjects?: number;
}

const statusOptions = [
  { label: '全部状态', value: 'all' },
  { label: '排队中', value: 'pending' },
  { label: '执行中', value: 'running' },
  { label: '成功', value: 'success' },
  { label: '失败', value: 'failed' },
  { label: '已取消', value: 'cancelled' },
  { label: '超时', value: 'timeout' },
];

const statusLabelMap: Record<string, string> = {
  pending: '排队中',
  running: '执行中',
  success: '成功',
  completed: '成功',
  failed: '失败',
  cancelled: '已取消',
  timeout: '超时',
};

const toDisplayStatus = (status: string) => {
  if (!status) return '未知';
  return statusLabelMap[status] || status;
};

const normalizeStatus = (status: string) => {
  if (status === 'completed') return 'success';
  return status;
};

type Props = { embedded?: boolean };

const TaskMonitor: React.FC<Props> = ({ embedded = false }) => {
  const tokens = useThemeTokens();
  const [tasks, setTasks] = useState<TaskItem[]>([]);
  // Should-1：展开行的链契约计数（拉取 /defects/{id}/chains 的 summary）
  const [chainSummary, setChainSummary] = useState<Record<number, string> | null>(null);
  const [metrics, setMetrics] = useState<TaskMetrics | null>(null);
  const [patrolMetrics, setPatrolMetrics] = useState<PatrolMetrics | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [loading, setLoading] = useState<boolean>(true);
  const [errorText, setErrorText] = useState<string>('');
  const [workerLogTaskId, setWorkerLogTaskId] = useState<number | null>(null);

  const loadData = useCallback(async (showLoading: boolean = false) => {
    try {
      if (showLoading) {
        setLoading(true);
      }
      setErrorText('');
      const [taskList, metricsResp, patrolResp] = await Promise.all([
        get<TaskItem[]>('/api/audit-tasks'),
        get<TaskMetrics>('/api/audit-tasks/metrics').catch(() => null),
        get<PatrolMetrics>('/api/ai-audit/entry-patrol/queue-metrics').catch(() => null),
      ]);
      // 最新任务优先展示（运行中任务通常 id 最新，避免被分页挤到末页不可见）
      setTasks([...(taskList || [])].sort((a, b) => b.id - a.id));
      setMetrics(metricsResp);
      setPatrolMetrics(patrolResp);
    } catch (error) {
      setErrorText(error instanceof Error ? error.message : '加载任务监控数据失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData(true);
    const timer = window.setInterval(() => {
      loadData(false);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [loadData]);

  const filteredTasks = useMemo(() => {
    if (statusFilter === 'all') {
      return tasks;
    }
    return tasks.filter((task) => normalizeStatus(task.status) === statusFilter);
  }, [tasks, statusFilter]);

  const fallbackRunning = tasks.filter((task) => normalizeStatus(task.status) === 'running').length;
  const fallbackPending = tasks.filter((task) => normalizeStatus(task.status) === 'pending').length;
  const fallbackFailed = tasks.filter((task) => normalizeStatus(task.status) === 'failed').length;
  const fallbackTimeout = tasks.filter((task) => normalizeStatus(task.status) === 'timeout').length;

  const patrolRunning = patrolMetrics?.runningCount ?? 0;
  const patrolPending = patrolMetrics?.pendingCount ?? 0;
  const patrolDeep = patrolMetrics?.deepAuditActiveProjects ?? 0;
  const patrolActive = patrolRunning + patrolPending + patrolDeep;

  const kpis = [
    {
      key: 'running',
      label: '执行中',
      value: metrics?.runningCount ?? fallbackRunning,
      color: tokens.color.primary,
    },
    {
      key: 'pending',
      label: '排队中',
      value: metrics?.pendingCount ?? fallbackPending,
      color: tokens.color.text.primary,
    },
    {
      key: 'failed',
      label: '失败 / 超时',
      value: (metrics?.failedCount ?? fallbackFailed) + (metrics?.timeoutCount ?? fallbackTimeout),
      color: tokens.color.status.error,
    },
    {
      key: 'queue',
      label: '队列深度',
      value: metrics?.runtime?.queueDepth ?? 0,
      color: tokens.color.text.primary,
    },
    {
      // 巡检/深审轨道活性（2026-11-16 监控盲区整改）：扫描任务之外平台可能在跑的 LLM 工作
      key: 'patrol',
      label: '巡检 / 深审',
      value: `${patrolRunning}/${patrolPending}${patrolDeep > 0 ? ` · 深${patrolDeep}` : ''}`,
      color: patrolRunning + patrolDeep > 0
        ? tokens.color.primary
        : patrolPending > 0
          ? tokens.color.status.warning
          : tokens.color.text.tertiary,
      title: '巡检执行中/排队中批次 · 深审进行中项目数（扫描任务之外的 LLM 工作负载）',
    },
  ];

  const { Title, Text } = Typography;

  const statusPill = (status: string) => {
    const normalized = normalizeStatus(status);
    const tone =
      normalized === 'running'
        ? tokens.color.status.info
        : normalized === 'failed' || normalized === 'timeout'
          ? tokens.color.status.error
          : normalized === 'success'
            ? tokens.color.status.success
            : normalized === 'cancelled'
              ? tokens.color.status.warning
              : tokens.color.text.tertiary;
    return (
      <span className="risk-pill" style={{ borderColor: `${tone}55`, color: tone }}>
        <span className="risk-pill__dot" style={{ background: tone }} />
        {toDisplayStatus(status)}
      </span>
    );
  };

  return (
    <div style={{ padding: embedded ? 0 : 0 }}>
      {!embedded && (
        <Space style={{ width: '100%', justifyContent: 'space-between', marginBottom: 16 }}>
          <Title level={3} style={{ margin: 0 }}>任务监控</Title>
        </Space>
      )}

      <div className="ops-toolbar">
        <div className="ops-kpi-strip">
          {kpis.map((kpi) => (
            <div key={kpi.key} className="ops-kpi" title={kpi.title}>
              <div className="ops-kpi__label">{kpi.label}</div>
              <div className="ops-kpi__value data-mono" style={{ color: kpi.color }}>
                {kpi.value}
              </div>
            </div>
          ))}
        </div>
        <Space size={8}>
          <Select
            value={statusFilter}
            onChange={setStatusFilter}
            style={{ width: 148 }}
            options={statusOptions}
          />
          <Button icon={<ReloadOutlined />} onClick={() => loadData(true)}>
            刷新
          </Button>
        </Space>
      </div>

      {errorText && (
        <HoverExpandAlert
          type="warning"
          message="部分监控数据加载失败"
          description={errorText}
          style={{ marginBottom: 14 }}
        />
      )}

      {loading ? (
        <div style={{ minHeight: 180, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <Spin size="large" />
        </div>
      ) : (
        <Table<TaskItem>
          rowKey="id"
          size="middle"
          dataSource={filteredTasks}
          pagination={{ pageSize: 10, showSizeChanger: false }}
          locale={{ emptyText: '暂无任务。发起扫描后会显示在这里。' }}
          expandable={{
            expandedRowRender: (record: TaskItem) => {
              const summary = chainSummary?.[record.id];
              return (
                <div style={{ padding: '8px 16px', background: '#fafafa', borderRadius: 6 }}>
                  <ExecutionBlackboard
                    steps={buildPipeline(normalizeScanStage(record.progressStage))}
                    horizontal
                    stats={{
                      durationMs:
                        record.startTime && record.endTime
                          ? new Date(record.endTime).getTime() - new Date(record.startTime).getTime()
                          : undefined,
                    }}
                  />
                  {summary && (
                    <div style={{ marginTop: 6, fontSize: 12, color: '#8c8c8c' }}>
                      🔗 链级处置：{summary}
                    </div>
                  )}
                </div>
              );
            },
            onExpand: (expanded: boolean, record: TaskItem) => {
              if (expanded && record.id) {
                get<{ chains?: ChainDispositionView[] }>(`/api/ai-audit/defects/${record.id}/chains`)
                  .then((data) => {
                    if (data?.chains?.length) {
                      const s = summarizeChainDispositions(data.chains);
                      setChainSummary((prev) => ({
                        ...(prev ?? {}),
                        [record.id]: `✅${s.CONFIRMED} 否决${s.REFUTED} 存疑${s.INCONCLUSIVE}${s.undisposed > 0 ? ` 未处置${s.undisposed}` : ''}`,
                      }));
                    }
                  })
                  .catch(() => {});
              }
            },
            rowExpandable: (record: TaskItem) => record.status === 'running' || record.status === 'completed',
          }}
          columns={[
            {
              title: '任务',
              dataIndex: 'name',
              key: 'name',
              render: (value: string, record) => (
                <div>
                  <div style={{ fontWeight: 600, color: tokens.color.text.primary }}>{value}</div>
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    {record.projectName || '未关联项目'}
                  </Text>
                </div>
              ),
            },
            {
              title: '状态',
              dataIndex: 'status',
              key: 'status',
              width: 118,
              render: (status: string) => statusPill(status),
            },
            {
              title: '进度',
              key: 'progress',
              width: 160,
              render: (_, record) => {
                const progress = record.progressPercent || 0;
                return (
                  <Progress
                    percent={progress}
                    size="small"
                    status={normalizeStatus(record.status) === 'failed' ? 'exception' : undefined}
                  />
                );
              },
            },
            {
              title: '阶段',
              dataIndex: 'progressStage',
              key: 'progressStage',
              width: 130,
              render: (stage?: string, record?: TaskItem) => (
                <span className="data-mono" style={{ fontSize: 12 }}>
                  {formatStageForTaskList(stage, record?.engine) || '—'}
                </span>
              ),
            },
            {
              title: '重试',
              dataIndex: 'retryCount',
              key: 'retryCount',
              width: 64,
              render: (retryCount?: number) => (
                <span className="data-mono">{retryCount || 0}</span>
              ),
            },
            {
              title: 'INV-1',
              key: 'planGate',
              width: 80,
              render: (_: unknown, record: TaskItem) => {
                const missing = record.planMandatoryMissing;
                if (missing != null && missing > 0) {
                  return (
                    <Tag color="red" style={{ margin: 0 }}>
                      {'\u7F3A'.replace('\\u', '\\u') || ''}
                      {missing}
                    </Tag>
                  );
                }
                return <Tag color="green" style={{ margin: 0 }}>OK</Tag>;
              },
            },
            {
              title: '开始',
              dataIndex: 'startTime',
              key: 'startTime',
              width: 158,
              render: (value?: string | null) => (
                <span className="data-mono" style={{ fontSize: 12 }}>
                  {value ? new Date(value).toLocaleString() : '—'}
                </span>
              ),
            },
            {
              title: '错误',
              dataIndex: 'errorMessage',
              key: 'errorMessage',
              ellipsis: true,
              render: (errorMessage?: string) => (
                <Text type={errorMessage ? 'danger' : undefined} style={{ fontSize: 12 }}>
                  {errorMessage || '—'}
                </Text>
              ),
            },
            {
              title: '日志',
              key: 'workerLogs',
              width: 72,
              render: (_, record) => (
                <Button
                  type="text"
                  size="small"
                  icon={<FileTextOutlined />}
                  onClick={() => setWorkerLogTaskId(record.id)}
                />
              ),
            },
          ]}
        />
      )}
      <WorkerLogDrawer
        taskId={workerLogTaskId}
        open={workerLogTaskId != null}
        onClose={() => setWorkerLogTaskId(null)}
      />
    </div>
  );
};

export default TaskMonitor;
