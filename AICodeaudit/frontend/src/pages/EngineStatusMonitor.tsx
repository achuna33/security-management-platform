import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Badge, Button, Checkbox, Empty, InputNumber, Modal, Select, Space, Spin, Table, Typography, message } from 'antd';
import { ClearOutlined, PlusCircleOutlined, ReloadOutlined } from '@ant-design/icons';
import OpsRefreshStamp from '../components/OpsRefreshStamp';
import { localClockTime } from '../utils/localClock';
import { useEngineCapabilities } from '../hooks/useEngineCapabilities';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import HoverExpandAlert from '../components/HoverExpandAlert';
import EngineInstallCommandModal from '../components/EngineInstallCommandModal';
import EngineInstallRecordsTable from '../components/EngineInstallRecordsTable';
import {
  cleanupInstances,
  fetchInstallCommands,
  previewInstanceCleanup,
} from '../services/engineMonitor';
import type { InstanceCleanupResult, InstallCommandView } from '../services/engineMonitor';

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
  provenance?: string;
  artifactAccessible?: boolean | null;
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

interface OfflineBreakdown {
  totalOffline: number;
  keptGraceful: number;
  tooRecent: number;
}

/**
 * 与后端 cleanupOfflineInstances 同口径的本地拆解：解释「为什么没匹配到」。
 * 心跳年龄为空按后端语义视为可匹配（后端对 lastHeartbeatAt=null 不做天数过滤）。
 */
function analyzeOffline(
  groups: EngineGroup[],
  engineCode: string | undefined,
  days: number,
  keepGraceful: boolean,
): OfflineBreakdown {
  let totalOffline = 0;
  let keptGraceful = 0;
  let tooRecent = 0;
  for (const group of groups) {
    if (engineCode && (group.engineCode || '') !== engineCode) continue;
    for (const instance of group.instances || []) {
      if (instance.status === 'ONLINE') continue;
      totalOffline += 1;
      if (keepGraceful && instance.offlineReason === 'GRACEFUL_SHUTDOWN') {
        keptGraceful += 1;
        continue;
      }
      if (days > 0 && instance.heartbeatAgeSeconds != null && instance.heartbeatAgeSeconds < days * 86400) {
        tooRecent += 1;
      }
    }
  }
  return { totalOffline, keptGraceful, tooRecent };
}

const EngineStatusMonitor: React.FC<Props> = ({ embedded = false }) => {
  const tokens = useThemeTokens();
  const [data, setData] = useState<EngineMonitorResponse | null>(null);
  const [updatedAt, setUpdatedAt] = useState('');
  // TODO-241（运维验收 OPS-07a）：此前「已注册但全部离线」「从未注册」的引擎在监控页没有任何提示，
  // 存活状态只能翻实例列表才知道。按引擎能力接口的判定结果给出巡检提示（派发是否受影响见下方说明）。
  const { capabilities } = useEngineCapabilities();
  const unavailableEngines = (capabilities?.engines ?? []).filter(
    (engine) => engine.state === 'OFFLINE' || engine.state === 'UNREGISTERED',
  );
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorText, setErrorText] = useState('');

  const [installRecords, setInstallRecords] = useState<InstallCommandView[]>([]);
  const [installModalOpen, setInstallModalOpen] = useState(false);

  const [cleanupOpen, setCleanupOpen] = useState(false);
  const [cleanupEngine, setCleanupEngine] = useState<string | undefined>(undefined);
  // 默认对齐页面 KPI 所见：0 天 + 不保留优雅停机，打开即覆盖全部离线记录；
  // 安全性由预览计数 + 危险操作二次确认兜底（容器重建堆积多为 GRACEFUL_SHUTDOWN，
  // 旧默认「7 天 + 保留」会把全部离线挡在外面，弹窗永远匹配 0 条）。
  const [cleanupDays, setCleanupDays] = useState<number>(0);
  const [cleanupKeepGraceful, setCleanupKeepGraceful] = useState(false);
  const [cleanupPreview, setCleanupPreview] = useState<InstanceCleanupResult | null>(null);
  const [cleanupRunning, setCleanupRunning] = useState(false);

  const loadData = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    else setRefreshing(true);
    try {
      const response = await get<EngineMonitorResponse>('/api/system-monitor/engines');
      setData(response);
      setErrorText('');
      setUpdatedAt(localClockTime());
    } catch (error) {
      setErrorText(error instanceof Error ? error.message : '加载扫描引擎状态失败');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  const loadInstallRecords = useCallback(async () => {
    try {
      setInstallRecords(await fetchInstallCommands());
    } catch {
      // 安装记录加载失败不打断主表格；下一轮询再试
    }
  }, []);

  useEffect(() => {
    loadData(false);
    loadInstallRecords();
    const timer = window.setInterval(() => {
      loadData(true);
      loadInstallRecords();
    }, 10000);
    return () => window.clearInterval(timer);
  }, [loadData, loadInstallRecords]);

  const refreshCleanupPreview = useCallback(async () => {
    try {
      setCleanupPreview(await previewInstanceCleanup({
        engineCode: cleanupEngine,
        offlineBeforeDays: cleanupDays,
        keepGraceful: cleanupKeepGraceful,
      }));
    } catch {
      setCleanupPreview(null);
    }
  }, [cleanupEngine, cleanupDays, cleanupKeepGraceful]);

  useEffect(() => {
    if (cleanupOpen) refreshCleanupPreview();
  }, [cleanupOpen, refreshCleanupPreview]);

  const handleCleanup = async () => {
    setCleanupRunning(true);
    try {
      const result = await cleanupInstances({
        engineCode: cleanupEngine,
        offlineBeforeDays: cleanupDays,
        keepGraceful: cleanupKeepGraceful,
      });
      message.success(`已清理 ${result.deleted} 条离线实例记录${result.deleted > 0 ? '（连同其事件）' : ''}`);
      setCleanupOpen(false);
      loadData(true);
    } catch (error) {
      message.error(error instanceof Error ? error.message : '清理失败');
    } finally {
      setCleanupRunning(false);
    }
  };

  const { Title, Text } = Typography;
  const summary = data?.summary || { total: 0, online: 0, offline: 0 };
  const groups = data?.groups || [];
  const cleanupBreakdown = analyzeOffline(groups, cleanupEngine, cleanupDays, cleanupKeepGraceful);
  const total = summary.total || 0;
  const online = summary.online || 0;
  const offline = summary.offline || 0;
  const allOffline = total > 0 && online === 0;

  return (
    <div>
      <div style={{ textAlign: 'right', marginBottom: 4 }}>
        <OpsRefreshStamp at={updatedAt} intervalMs={10000} note="在线 = 最近 45 秒内有心跳；超过即标记离线" />
      </div>
      {unavailableEngines.length > 0 && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          title={`${unavailableEngines.length} 个引擎当前没有在线实例`}
          // 部署复测时核对派发代码（RegistryWorkerEndpointResolver）：注册表里没有可路由的在线实例时，
          // 派发回落到静态配置的 worker 地址，并不会因为心跳缺失而失败——提示只陈述能确认的事实。
          description={`平台无法通过心跳确认这些引擎的 worker 是否存活：${unavailableEngines
            .map((engine) => `${engine.engineCode}（${engine.state === 'OFFLINE' ? '在册实例全部离线' : '注册表里没有实例'}）`)
            .join('、')}。扫描仍会派发到为这些引擎配置的 worker 地址；未配置地址或 worker 不可达时才会失败或降级。请确认对应的 worker 已启动、且能访问后端心跳地址；不再使用的实例可在本页「清理离线记录」。`}
        />
      )}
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
        <Space>
          <Button icon={<PlusCircleOutlined />} onClick={() => setInstallModalOpen(true)}>
            生成安装命令
          </Button>
          <Button icon={<ClearOutlined />} disabled={offline === 0} onClick={() => setCleanupOpen(true)}>
            清理离线记录
          </Button>
          <Button icon={<ReloadOutlined />} loading={refreshing} onClick={() => { loadData(true); loadInstallRecords(); }}>
            立即刷新
          </Button>
        </Space>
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
          description="检查 worker 进程与 ENGINE_HEARTBEAT_SERVER_URL / ENGINE_HEARTBEAT_TOKEN，或使用「生成安装命令」接入新节点。"
        />
      )}

      {loading ? (
        <div style={{ minHeight: 180, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <Spin size="large" />
        </div>
      ) : groups.length === 0 ? (
        <Empty description="暂无扫描引擎实例。可点击「生成安装命令」在容器内一键接入，或手动配置 worker 心跳。" />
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
                {
                  title: '注册来源',
                  width: 120,
                  render: (_: unknown, row: EngineInstanceView) =>
                    row.provenance === 'INSTALL_COMMAND' ? (
                      <Badge status="processing" text="安装命令" />
                    ) : (
                      <Text type="secondary">静态注册</Text>
                    ),
                },
                { title: '版本', dataIndex: 'engineVersion', width: 140, ellipsis: true },
                {
                  title: '负载',
                  width: 110,
                  render: (_: unknown, row: EngineInstanceView) =>
                    `${row.activeRuns ?? 0}/${row.maxConcurrency ?? 0} q${row.queueDepth ?? 0}`,
                },
                {
                  title: '最近心跳',
                  width: 110,
                  render: (_: unknown, row: EngineInstanceView) => relativeAge(row.heartbeatAgeSeconds),
                },
                {
                  title: '启动时间',
                  dataIndex: 'startedAt',
                  width: 170,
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

      <div style={{ marginTop: 26 }}>
        <div style={{ marginBottom: 8, display: 'flex', alignItems: 'center', gap: 8 }}>
          <Text strong>安装记录</Text>
          <Text type="secondary" style={{ fontSize: 12 }}>
            每条安装命令一条记录：命令 ID、执行节点、安装结果自动回传在案
          </Text>
        </div>
        <EngineInstallRecordsTable
          records={installRecords}
          loading={loading}
          onChanged={loadInstallRecords}
        />
      </div>

      <EngineInstallCommandModal
        open={installModalOpen}
        onClose={() => setInstallModalOpen(false)}
        onCreated={loadInstallRecords}
      />

      <Modal
        title="清理离线实例记录"
        open={cleanupOpen}
        onCancel={() => setCleanupOpen(false)}
        onOk={handleCleanup}
        okButtonProps={{ danger: true, loading: cleanupRunning, disabled: !cleanupPreview || cleanupPreview.matched === 0 }}
        okText={`删除 ${cleanupPreview?.matched ?? 0} 条`}
        cancelText="取消"
      >
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <Alert
            type="warning"
            showIcon
            message="仅删除 OFFLINE 实例记录（连同其事件）；ONLINE 实例不受影响。容器重建堆积的记录多为 GRACEFUL_SHUTDOWN：勾选下方保留项会跳过它们，需清理堆积请取消勾选，或配置 ENGINE_REGISTRY_INSTANCE_RETENTION_DAYS 自动清理。"
          />
          <Space size={16} wrap>
            <div>
              <Text strong>引擎范围</Text>
              <div style={{ marginTop: 4 }}>
                <Select
                  style={{ width: 220 }}
                  allowClear
                  placeholder="全部引擎"
                  value={cleanupEngine}
                  onChange={setCleanupEngine}
                  options={groups.map((group) => ({
                    value: group.engineCode || '',
                    label: `${group.engineName} (${group.engineCode})`,
                  }))}
                />
              </div>
            </div>
            <div>
              <Text strong>离线超过（天）</Text>
              <div style={{ marginTop: 4 }}>
                <InputNumber min={0} value={cleanupDays} onChange={(value) => setCleanupDays(Number(value ?? 0))} />
              </div>
            </div>
          </Space>
          <Checkbox
            checked={cleanupKeepGraceful}
            onChange={(event) => setCleanupKeepGraceful(event.target.checked)}
          >
            保留 GRACEFUL_SHUTDOWN 记录（正常停机的实例）
          </Checkbox>
          {cleanupPreview && cleanupPreview.matched > 0 && (
            <Text type="secondary">
              预览：将匹配 {cleanupPreview.matched} 条
              {Object.keys(cleanupPreview.byEngine || {}).length > 0 &&
                `（${Object.entries(cleanupPreview.byEngine).map(([code, count]) => `${code}×${count}`).join('、')}）`}
              {cleanupKeepGraceful && cleanupBreakdown.keptGraceful > 0 &&
                `；另有 ${cleanupBreakdown.keptGraceful} 条 GRACEFUL_SHUTDOWN 记录被保留`}
            </Text>
          )}
          {cleanupPreview && cleanupPreview.matched === 0 && (
            <Text type="secondary">
              {cleanupBreakdown.totalOffline === 0
                ? '当前范围内无离线记录。'
                : `当前条件无匹配记录：离线 ${cleanupBreakdown.totalOffline} 条中` +
                  (cleanupBreakdown.keptGraceful > 0
                    ? `，${cleanupBreakdown.keptGraceful} 条为 GRACEFUL_SHUTDOWN（勾选了保留）`
                    : '') +
                  (cleanupBreakdown.tooRecent > 0
                    ? `${cleanupBreakdown.keptGraceful > 0 ? '、' : '，'}${cleanupBreakdown.tooRecent} 条离线不足 ${cleanupDays} 天`
                    : '') +
                  '。' +
                  (cleanupBreakdown.keptGraceful > 0
                    ? '取消勾选「保留 GRACEFUL_SHUTDOWN 记录」可将其纳入清理。'
                    : '')}
            </Text>
          )}
        </Space>
      </Modal>
    </div>
  );
};

export default EngineStatusMonitor;
