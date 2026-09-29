import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Badge, Button, Empty, Spin, Table, Typography } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import HoverExpandAlert from '../components/HoverExpandAlert';

type EngineStatus = 'ONLINE' | 'OFFLINE';
type OfflineReason = 'HEARTBEAT_TIMEOUT' | 'GRACEFUL_SHUTDOWN' | string | null;

interface EngineInstanceView {
  instanceKey?: string;
  bootId?: string;
  hostname?: string;
  sourceIp?: string;
  advertisedUrl?: string;
  status?: EngineStatus;
  offlineReason?: OfflineReason;
  engineVersion?: string;
  contractVersion?: string;
  maxConcurrency?: number;
  activeRuns?: number;
  queueDepth?: number;
  lastHeartbeatAt?: string;
  heartbeatAgeSeconds?: number;
  startedAt?: string;
  firstSeenAt?: string;
}

interface EngineGroup {
  engineCode?: string;
  engineName?: string;
  instances?: EngineInstanceView[];
}

interface EngineMonitorResponse {
  summary?: { total?: number; online?: number; offline?: number };
  groups?: EngineGroup[];
}

type Props = { embedded?: boolean };

function relativeAge(seconds?: number): string {
  if (seconds == null || Number.isNaN(seconds)) return '—';
  if (seconds < 60) return `${seconds} 秒前`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} 分钟前`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} 小时前`;
  return `${Math.floor(seconds / 86400)} 天前`;
}

function statusBadge(instance: EngineInstanceView) {
  if (instance.status === 'ONLINE') {
    return <Badge color="green" text="ONLINE" />;
  }
  if (instance.offlineReason === 'GRACEFUL_SHUTDOWN') {
    return <Badge color="default" text="GRACEFUL_SHUTDOWN" />;
  }
  return <Badge color="red" text="OFFLINE" />;
}

const EngineStatusMonitor: React.FC<Props> = ({ embedded = false }) => {
  const tokens = useThemeTokens();
  const [data, setData] = useState<EngineMonitorResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorText, setErrorText] = useState('');

  const loadData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    else setRefreshing(true);
    try {
      const response = await get<EngineMonitorResponse>('/api/system-monitor/engines');
      setData(response);
      setErrorText('');
    } catch (error) {
      setErrorText(error instanceof Error ? error.message : '加载扫描引擎状态失败');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadData(false);
    const timer = window.setInterval(() => loadData(true), 10000);
    return () => window.clearInterval(timer);
  }, [loadData]);

  const { Title, Text } = Typography;
  const summary = data?.summary || { total: 0, online: 0, offline: 0 };
  const groups = data?.groups || [];
  const total = summary.total || 0;
  const online = summary.online || 0;
  const offline = summary.offline || 0;
  const allOffline = total > 0 && online === 0;

  return (
    <div>
      <div className="ops-toolbar" style={{ marginBottom: 14 }}>
        <div>
          {!embedded && <Title level={3} style={{ margin: 0 }}>扫描引擎</Title>}
          {embedded && (
            <div className="ops-kpi-strip ops-kpi-strip--compact">
              <div className="ops-kpi">
                <div className="ops-kpi__label">总实例</div>
                <div className="ops-kpi__value data-mono">{total}</div>
              </div>
              <div className="ops-kpi">
                <div className="ops-kpi__label">在线</div>
                <div className="ops-kpi__value data-mono" style={{ color: tokens.color.status.success }}>
                  {online}
                </div>
              </div>
              <div className="ops-kpi">
                <div className="ops-kpi__label">离线</div>
                <div
                  className="ops-kpi__value data-mono"
                  style={{ color: offline > 0 ? tokens.color.status.error : tokens.color.text.primary }}
                >
                  {offline}
                </div>
              </div>
            </div>
          )}
        </div>
        <Button icon={<ReloadOutlined />} loading={refreshing} onClick={() => loadData(true)}>
          立即刷新
        </Button>
      </div>

      {errorText && (
        <HoverExpandAlert type="warning" style={{ marginBottom: 14 }} message="扫描引擎状态获取异常" description={errorText} />
      )}

      {allOffline && !errorText && (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 14 }}
          message="全部引擎离线"
          description="检查 worker 进程与 ENGINE_HEARTBEAT_SERVER_URL / ENGINE_HEARTBEAT_TOKEN。"
        />
      )}

      {loading ? (
        <div style={{ minHeight: 180, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <Spin size="large" />
        </div>
      ) : groups.length === 0 ? (
        <Empty description="暂无扫描引擎实例。启动 worker 并配置心跳后将出现在此。" />
      ) : (
        groups.map((group) => (
          <div key={group.engineCode} style={{ marginBottom: 20 }}>
            <Text strong>
              {group.engineName || group.engineCode}{' '}
              <Text type="secondary">({group.engineCode})</Text>
            </Text>
            <Table
              size="small"
              pagination={false}
              rowKey={(row) => row.instanceKey || row.bootId || Math.random().toString()}
              style={{ marginTop: 8 }}
              dataSource={group.instances || []}
              columns={[
                { title: '实例', dataIndex: 'instanceKey', ellipsis: true },
                { title: '来源 IP', dataIndex: 'sourceIp', width: 130 },
                {
                  title: '状态',
                  width: 180,
                  render: (_: unknown, row: EngineInstanceView) => statusBadge(row),
                },
                { title: '版本', dataIndex: 'engineVersion', width: 140, ellipsis: true },
                {
                  title: '负载',
                  width: 120,
                  render: (_: unknown, row: EngineInstanceView) =>
                    `${row.activeRuns ?? 0}/${row.maxConcurrency ?? 0} q${row.queueDepth ?? 0}`,
                },
                {
                  title: '最近心跳',
                  width: 120,
                  render: (_: unknown, row: EngineInstanceView) => relativeAge(row.heartbeatAgeSeconds),
                },
                {
                  title: '启动时间',
                  dataIndex: 'startedAt',
                  width: 180,
                  render: (value: string) => (value ? new Date(value).toLocaleString() : '—'),
                },
                {
                  title: '离线原因',
                  dataIndex: 'offlineReason',
                  width: 160,
                  render: (value: string | null) => value || '—',
                },
              ]}
            />
          </div>
        ))
      )}
    </div>
  );
};

export default EngineStatusMonitor;
