import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Progress,
  Row,
  Select,
  Space,
  Spin,
  Statistic,
  Table,
  Tag,
  Typography,
} from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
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

const statusColorMap: Record<string, string> = {
  pending: 'default',
  running: 'processing',
  success: 'success',
  completed: 'success',
  failed: 'error',
  cancelled: 'warning',
  timeout: 'volcano',
};

const toDisplayStatus = (status: string) => {
  if (!status) return '未知';
  return statusLabelMap[status] || status;
};

const normalizeStatus = (status: string) => {
  if (status === 'completed') return 'success';
  return status;
};

const TaskMonitor: React.FC = () => {
  const tokens = useThemeTokens();
  const [tasks, setTasks] = useState<TaskItem[]>([]);
  const [metrics, setMetrics] = useState<TaskMetrics | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [loading, setLoading] = useState<boolean>(true);
  const [errorText, setErrorText] = useState<string>('');

  const loadData = useCallback(async (showLoading: boolean = false) => {
    try {
      if (showLoading) {
        setLoading(true);
      }
      setErrorText('');
      const [taskList, metricsResp] = await Promise.all([
        get<TaskItem[]>('/api/audit-tasks'),
        get<TaskMetrics>('/api/audit-tasks/metrics').catch(() => null),
      ]);
      setTasks(taskList || []);
      setMetrics(metricsResp);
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

  const { Title, Text } = Typography;

  return (
    <div style={{ padding: 20 }}>
      <Space style={{ width: '100%', justifyContent: 'space-between', marginBottom: 16 }}>
        <Title level={3} style={{ margin: 0 }}>任务监控</Title>
        <Space>
          <Select
            value={statusFilter}
            onChange={setStatusFilter}
            style={{ width: 180 }}
            options={statusOptions}
          />
          <Button icon={<ReloadOutlined />} onClick={() => loadData(true)}>
            刷新
          </Button>
        </Space>
      </Space>

      {errorText && (
        <Alert
          type="warning"
          showIcon
          message="部分监控数据加载失败"
          description={errorText}
          style={{ marginBottom: 16 }}
        />
      )}

      <Row gutter={16} style={{ marginBottom: 16 }}>
        <Col span={6}>
          <Card>
            <Statistic title="执行中任务" value={metrics?.runningCount ?? fallbackRunning} valueStyle={{ color: tokens.color.primary }} />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic title="排队中任务" value={metrics?.pendingCount ?? fallbackPending} />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic title="失败/超时任务" value={(metrics?.failedCount ?? fallbackFailed) + (metrics?.timeoutCount ?? fallbackTimeout)} valueStyle={{ color: tokens.color.status.error }} />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic title="当前队列深度" value={metrics?.runtime?.queueDepth ?? 0} />
          </Card>
        </Col>
      </Row>

      <Card>
        {loading ? (
          <div style={{ minHeight: 180, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Spin size="large" />
          </div>
        ) : (
          <Table<TaskItem>
            rowKey="id"
            dataSource={filteredTasks}
            pagination={{ pageSize: 10 }}
            locale={{ emptyText: '暂无任务数据' }}
            columns={[
              {
                title: '任务名称',
                dataIndex: 'name',
                key: 'name',
                render: (value: string, record) => (
                  <Space direction="vertical" size={0}>
                    <Text strong>{value}</Text>
                    <Text type="secondary">项目：{record.projectName || '-'}</Text>
                  </Space>
                ),
              },
              {
                title: '状态',
                dataIndex: 'status',
                key: 'status',
                width: 120,
                render: (status: string) => (
                  <Tag color={statusColorMap[status] || 'default'}>
                    {toDisplayStatus(status)}
                  </Tag>
                ),
              },
              {
                title: '进度',
                key: 'progress',
                width: 180,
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
                width: 140,
                render: (stage?: string, record?: TaskItem) => formatStageForTaskList(stage, record?.engine) || '-',
              },
              {
                title: '重试',
                dataIndex: 'retryCount',
                key: 'retryCount',
                width: 80,
                render: (retryCount?: number) => retryCount || 0,
              },
              {
                title: '开始时间',
                dataIndex: 'startTime',
                key: 'startTime',
                width: 170,
                render: (value?: string | null) => (value ? new Date(value).toLocaleString() : '-'),
              },
              {
                title: '结束时间',
                dataIndex: 'endTime',
                key: 'endTime',
                width: 170,
                render: (value?: string | null) => (value ? new Date(value).toLocaleString() : '-'),
              },
              {
                title: '错误信息',
                dataIndex: 'errorMessage',
                key: 'errorMessage',
                ellipsis: true,
                render: (errorMessage?: string) => (
                  <Text type={errorMessage ? 'danger' : undefined}>{errorMessage || '-'}</Text>
                ),
              },
            ]}
          />
        )}
      </Card>
    </div>
  );
};

export default TaskMonitor;
