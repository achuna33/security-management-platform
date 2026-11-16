import { summarizeChainDispositions, type ChainDispositionView } from '../utils/chainDispositions';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Button,
  message,
  Modal,
  Progress,
  Select,
  Space,
  Spin,
  Table,
  Timeline,
  Tooltip,
  Typography,
  Tag,
} from 'antd';
import { ReloadOutlined, FileTextOutlined, DeleteOutlined } from '@ant-design/icons';
import { get, post } from '../utils/api';
import { canClearSystemData } from '../utils/authz';
import WorkerLogDrawer from '../components/WorkerLogDrawer';
import HoverExpandAlert from '../components/HoverExpandAlert';
import { useThemeTokens } from '../hooks/useThemeTokens';
import {
  formatStageEventDuration,
  formatStageForTaskList,
  type StageEvent,
  type TaskProgressWithEvents,
} from '../utils/scanTaskProgress';

/** 服务端分页响应（/api/audit-tasks?page=N）：与 CodeRepositoryController 分页壳同构。 */
interface PagedTasks {
  items: TaskItem[];
  total: number;
  page: number;
  size: number;
  totalPages: number;
}

interface TaskItem {
  id: number;
  projectName?: string;
  name: string;
  status: string;
  progressPercent?: number;
  progressStage?: string;
  progressDetail?: string | null;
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
  // 服务端分页（避免全量清单 5s 轮询对后端的线性压力）：当前页 + 总数
  const [page, setPage] = useState<number>(1);
  const [total, setTotal] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorText, setErrorText] = useState<string>('');
  const [workerLogTaskId, setWorkerLogTaskId] = useState<number | null>(null);
  // 展开行真实阶段时间线（/progress 的 stageEvents）+ 已展开行集合（随 5s 轮询联动刷新）
  const [progressByTask, setProgressByTask] = useState<Record<number, TaskProgressWithEvents | null>>({});
  const [expandedKeys, setExpandedKeys] = useState<number[]>([]);
  const expandedKeysRef = useRef<Set<number>>(new Set());

  const setRowExpanded = useCallback((taskId: number, expanded: boolean) => {
    if (expanded) {
      expandedKeysRef.current.add(taskId);
    } else {
      expandedKeysRef.current.delete(taskId);
    }
    setExpandedKeys([...expandedKeysRef.current]);
  }, []);

  const fetchProgress = useCallback(async (taskId: number) => {
    try {
      const progress = await get<TaskProgressWithEvents>(`/api/audit-tasks/${taskId}/progress`);
      setProgressByTask((prev) => ({ ...prev, [taskId]: progress }));
    } catch {
      setProgressByTask((prev) => ({ ...prev, [taskId]: prev[taskId] ?? null }));
    }
  }, []);

  const loadData = useCallback(async (showLoading: boolean = false) => {
    try {
      if (showLoading) {
        setLoading(true);
      }
      setErrorText('');
      // 服务端分页：只拉当前页（page 从 0 起），状态过滤下推到 SQL；最新在前由后端 order by 保证
      const query = `/api/audit-tasks?page=${page - 1}&size=10`
        + (statusFilter !== 'all' ? `&status=${encodeURIComponent(statusFilter)}` : '');
      const [pagedResp, metricsResp, patrolResp] = await Promise.all([
        get<PagedTasks>(query),
        get<TaskMetrics>('/api/audit-tasks/metrics').catch(() => null),
        get<PatrolMetrics>('/api/ai-audit/entry-patrol/queue-metrics').catch(() => null),
      ]);
      setTasks(pagedResp?.items || []);
      setTotal(pagedResp?.total || 0);
      setMetrics(metricsResp);
      setPatrolMetrics(patrolResp);
      // 已展开行：随轮询联动刷新真实阶段时间线（运行中阶段耗时/明细持续推进）
      expandedKeysRef.current.forEach((id) => fetchProgress(id));
    } catch (error) {
      setErrorText(error instanceof Error ? error.message : '加载任务监控数据失败');
    } finally {
      setLoading(false);
    }
  }, [fetchProgress, page, statusFilter]);

  /** 清空任务数据（复用 /api/clear/audit-tasks，与设置页危险区同一后端通道）：
   *  二次确认 + 成功后重置分页/展开态并强制刷新。 */
  const confirmClearData = useCallback(() => {
    Modal.confirm({
      title: '清空任务数据',
      content: '将删除全部扫描任务、阶段事件与关联漏洞数据，操作不可恢复。确定继续吗？',
      okText: '清空',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: async () => {
        try {
          await post<void>('/api/clear/audit-tasks', undefined);
          message.success('任务数据已清空');
          expandedKeysRef.current.clear();
          setExpandedKeys([]);
          setChainSummary(null);
          setProgressByTask({});
          setPage(1);
          await loadData(true);
        } catch (error) {
          message.error(error instanceof Error ? error.message : '清空失败，请稍后重试');
          throw error;
        }
      },
    });
  }, [loadData]);

  useEffect(() => {
    loadData(true);
    const timer = window.setInterval(() => {
      loadData(false);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [loadData]);

  // 服务端分页后状态过滤已下推 SQL，列表即当前筛选页；KPI 计数只信 metrics 端点
  //（页内数据计数无全局意义）
  const patrolRunning = patrolMetrics?.runningCount ?? 0;
  const patrolPending = patrolMetrics?.pendingCount ?? 0;
  const patrolDeep = patrolMetrics?.deepAuditActiveProjects ?? 0;
  const patrolActive = patrolRunning + patrolPending + patrolDeep;

  const kpis = [
    {
      key: 'running',
      label: '执行中',
      value: metrics?.runningCount ?? 0,
      color: tokens.color.primary,
    },
    {
      key: 'pending',
      label: '排队中',
      value: metrics?.pendingCount ?? 0,
      color: tokens.color.text.primary,
    },
    {
      key: 'failed',
      label: '失败 / 超时',
      value: (metrics?.failedCount ?? 0) + (metrics?.timeoutCount ?? 0),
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
            onChange={(next) => {
              // 状态筛选下推服务端：切筛选回第一页
              setStatusFilter(next);
              setPage(1);
            }}
            style={{ width: 148 }}
            options={statusOptions}
          />
          <Button icon={<ReloadOutlined />} onClick={() => loadData(true)}>
            刷新
          </Button>
          {canClearSystemData() && (
            <Button danger icon={<DeleteOutlined />} onClick={confirmClearData}>
              清空数据
            </Button>
          )}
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
          dataSource={tasks}
          pagination={{
            pageSize: 10,
            current: page,
            total,
            showSizeChanger: false,
            onChange: (nextPage) => setPage(nextPage),
          }}
          locale={{ emptyText: '暂无任务。发起扫描后会显示在这里。' }}
          expandable={{
            expandedRowKeys: expandedKeys,
            expandedRowRender: (record: TaskItem) => {
              const summary = chainSummary?.[record.id];
              const stageEvents: StageEvent[] = progressByTask[record.id]?.stageEvents ?? [];
              const nowMs = Date.now();
              return (
                <div style={{ padding: '8px 16px', background: '#fafafa', borderRadius: 6 }}>
                  {stageEvents.length === 0 ? (
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      暂无阶段事件（任务尚未开始或为旧数据）
                    </Text>
                  ) : (
                    <Timeline
                      items={stageEvents.map((event) => {
                        const running =
                          !event.terminal && !!event.startedAt && !event.endedAt;
                        return {
                          color: event.terminal
                            ? event.stage === 'COMPLETED' ? 'green' : 'red'
                            : running ? 'blue' : 'gray',
                          children: (
                            <div>
                              <Text strong style={{ fontSize: 13 }}>
                                {formatStageForTaskList(event.stage) || event.stage}
                              </Text>
                              {event.percent != null && (
                                <Tag style={{ marginLeft: 8 }}>{event.percent}%</Tag>
                              )}
                              <div>
                                <Text type="secondary" style={{ fontSize: 12 }}>
                                  {event.startedAt ? new Date(event.startedAt).toLocaleString() : ''}
                                  {running
                                    ? ` · 进行中 已 ${formatStageEventDuration(event, nowMs)}`
                                    : formatStageEventDuration(event)
                                      ? ` · 耗时 ${formatStageEventDuration(event)}`
                                      : ''}
                                </Text>
                              </div>
                              {event.detail && (
                                <Text type="secondary" style={{ fontSize: 12 }}>
                                  {event.detail}
                                </Text>
                              )}
                            </div>
                          ),
                        };
                      })}
                    />
                  )}
                  {summary && (
                    <div style={{ marginTop: 6, fontSize: 12, color: '#8c8c8c' }}>
                      🔗 链级处置：{summary}
                    </div>
                  )}
                </div>
              );
            },
            onExpand: (expanded: boolean, record: TaskItem) => {
              if (!record.id) return;
              setRowExpanded(record.id, expanded);
              if (expanded) {
                fetchProgress(record.id);
              }
              if (expanded && (record.status === 'running' || record.status === 'completed')) {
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
            rowExpandable: () => true,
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
              width: 180,
              render: (_, record) => {
                const progress = record.progressPercent || 0;
                const isRunning = normalizeStatus(record.status) === 'running';
                const detail = record.progressDetail;
                return (
                  <div>
                    <Progress
                      percent={progress}
                      size="small"
                      status={normalizeStatus(record.status) === 'failed' ? 'exception' : undefined}
                    />
                    {isRunning && detail && (
                      <Tooltip title={detail}>
                        <div
                          style={{
                            fontSize: 12,
                            color: tokens.color.text.secondary,
                            whiteSpace: 'nowrap',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                        >
                          {detail}
                        </div>
                      </Tooltip>
                    )}
                  </div>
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
