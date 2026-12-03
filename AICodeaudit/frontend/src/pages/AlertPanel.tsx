import React, { useCallback, useEffect, useState } from 'react';
import { Button, Segmented, Space, Table, Tag, Typography } from 'antd';
import { useSearchParams } from 'react-router-dom';
import dayjs from 'dayjs';
import { get } from '../utils/api';

interface AlertRow {
  id: number;
  ruleKey: string;
  severity: string;
  status: string;
  dimension?: {
    engineCode?: string;
    instanceKey?: string;
    projectId?: number | string;
    fileUuid?: string;
    blobBackend?: string;
    errorMessage?: string;
    defectId?: number | string;
    requested?: string;
  };
  metricName?: string;
  metricValue?: number;
  thresholdValue?: number;
  windowSummary?: Record<string, unknown>;
  firstTriggeredAt?: string;
  lastNotifiedAt?: string;
  resolvedAt?: string;
  lastedMinutes?: number;
}

interface AlertsResponse {
  summary?: {
    firingCount?: number;
    criticalFiringCount?: number;
    resolvedCount?: number;
    returnedCount?: number;
    serverTime?: string;
  };
  alerts?: AlertRow[];
}

type AlertView = 'firing' | 'resolved' | 'all';

/** 规则的中文名。后端每新增一类规则都要在这里补一条，否则面板会直接显示英文键。 */
const ruleText: Record<string, string> = {
  fallback_rate: '引擎降级率超标',
  engine_queue_depth: '引擎队列积压',
  engine_offline: '引擎实例离线',
  codestore_import_failed: '补码内容库导入失败',
  supply_gap_file_present: '补码对账缺口',
};

const metricText: Record<string, { label: string; unit: string }> = {
  engineStatus: { label: '引擎状态', unit: '' },
  fallbackRatePercent: { label: '降级率', unit: '%' },
  queueDepth: { label: '队列深度', unit: '' },
  entryCount: { label: '条目数', unit: '' },
  gapCount: { label: '缺口数', unit: '' },
};

// 级别/状态均大小写归一后匹配（后端实际返回 status 为大写 "FIRING"——
// 历史 BUG：严格相等比较致触发中告警全部显示为绿色"已恢复"）
const normKey = (raw?: string | null): string => (raw ?? '').trim().toLowerCase();

const severityColor: Record<string, string> = {
  critical: 'error',
  warning: 'warning',
  info: 'default',
};

const severityText: Record<string, string> = {
  critical: '严重',
  warning: '警告',
  info: '提示',
};

const POLL_MS = 10000;
const PAGE_SIZE = 8;

/** 接口返回带时区的 ISO 时间（UTC）；统一按浏览器本地时间展示，列头注明。 */
const formatTime = (value?: string) => {
  if (!value) return '—';
  const parsed = dayjs(value);
  return parsed.isValid() ? parsed.format('YYYY-MM-DD HH:mm:ss') : value.replace('T', ' ').slice(0, 19);
};

const formatDimension = (dimension?: AlertRow['dimension']) => {
  if (!dimension) return '—';
  if (dimension.engineCode) {
    return dimension.instanceKey ? `${dimension.engineCode} / ${dimension.instanceKey}` : dimension.engineCode;
  }
  if (dimension.projectId != null) return `项目 #${dimension.projectId}`;
  return '—';
};

const formatMetric = (row: AlertRow) => {
  const meta = row.metricName ? metricText[row.metricName] : undefined;
  const label = meta?.label ?? row.metricName ?? '—';
  if (row.metricValue == null) return label;
  const unit = meta?.unit ?? '';
  const value = row.metricName === 'engineStatus' ? (row.metricValue === 0 ? '离线' : '在线') : `${row.metricValue}${unit}`;
  return `${label}：${value}${row.thresholdValue != null ? `（阈值 ${row.thresholdValue}${unit}）` : ''}`;
};

const formatDuration = (minutes?: number) => {
  if (minutes == null) return '—';
  if (minutes < 60) return `${minutes} 分钟`;
  const hours = Math.floor(minutes / 60);
  return hours < 48 ? `${hours} 小时 ${minutes % 60} 分` : `${Math.floor(hours / 24)} 天 ${hours % 24} 小时`;
};

/**
 * 运维告警面板（P2 告警接线）：横幅状态 + 告警表。
 * 数据源 /api/system-monitor/alerts，10s 轮询。
 * TODO-241（运维验收 OPS-03 / OPS-14）：默认只看「触发中」、触发中的置顶；时间按本地时区展示；
 * 维度可点击跳到引擎页签；规则与指标都有中文名；标注数据更新时间。
 */
const AlertPanel: React.FC = () => {
  const [, setSearchParams] = useSearchParams();
  const [view, setView] = useState<AlertView>('firing');
  const [data, setData] = useState<AlertsResponse | null>(null);
  const [error, setError] = useState<string>('');
  const [updatedAt, setUpdatedAt] = useState<string>('');

  const load = useCallback(async () => {
    try {
      const response = await get<AlertsResponse>(`/api/system-monitor/alerts?status=${view}&limit=50`);
      setData(response);
      setError('');
      setUpdatedAt(dayjs().format('HH:mm:ss'));
    } catch (e) {
      setError(e instanceof Error ? e.message : '加载告警数据失败');
    }
  }, [view]);

  useEffect(() => {
    let mounted = true;
    const tick = async () => {
      if (!mounted) return;
      await load();
    };
    void tick();
    const timer = window.setInterval(() => void tick(), POLL_MS);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, [load]);

  const firingCount = data?.summary?.firingCount ?? 0;
  const criticalCount = data?.summary?.criticalFiringCount ?? 0;
  const resolvedCount = data?.summary?.resolvedCount;
  const rows = data?.alerts || [];
  const resolvedShown = rows.filter((row) => normKey(row.status) !== 'firing').length;
  const goEngines = () => setSearchParams({ tab: 'engines' });

  const banner =
    error && !data
      ? { text: '告警数据加载异常', color: '#8c8c8c' }
      : criticalCount > 0
        ? { text: `${criticalCount} 条严重告警触发中${firingCount > criticalCount ? `，共 ${firingCount} 条` : ''}`, color: '#cf1322' }
        : firingCount > 0
          ? { text: `${firingCount} 条告警触发中`, color: '#d46b08' }
          : { text: '无触发中的告警', color: '#389e0d' };

  return (
    <section className="ops-section" style={{ marginBottom: 16 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 10 }}>
        <h3 className="ops-section__title" style={{ margin: 0 }}>运维告警</h3>
        <Space wrap size={8}>
          <Segmented<AlertView>
            size="small"
            value={view}
            onChange={setView}
            options={[
              { value: 'firing', label: `触发中${data ? ` ${firingCount}` : ''}` },
              { value: 'resolved', label: '已恢复' },
              { value: 'all', label: '全部' },
            ]}
          />
          <Button size="small" onClick={() => void load()}>刷新</Button>
        </Space>
      </div>
      <div
        className="ops-kpi-strip"
        style={{
          padding: '8px 14px',
          marginBottom: 10,
          borderRadius: 6,
          background: 'rgba(128,128,128,0.08)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 8,
        }}
      >
        <span className="data-mono" style={{ color: banner.color, fontWeight: 600 }}>
          ● {banner.text}
        </span>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {error ? `刷新失败：${error}` : updatedAt ? `更新于 ${updatedAt}（本地时间），每 ${POLL_MS / 1000} 秒自动刷新` : '加载中…'}
        </Typography.Text>
      </div>
      <Table<AlertRow>
        rowKey="id"
        size="small"
        pagination={{ pageSize: PAGE_SIZE, showSizeChanger: false, showTotal: (total) => `共 ${total} 条` }}
        dataSource={rows}
        locale={{ emptyText: view === 'firing' ? '当前没有触发中的告警' : '暂无告警记录' }}
        columns={[
          {
            title: '级别',
            dataIndex: 'severity',
            key: 'severity',
            width: 64,
            render: (severity: string) => {
              const key = normKey(severity);
              return <Tag color={severityColor[key] || 'default'}>{severityText[key] || severity}</Tag>;
            },
          },
          {
            title: '规则',
            dataIndex: 'ruleKey',
            key: 'ruleKey',
            width: 148,
            render: (ruleKey: string) => ruleText[ruleKey] || ruleKey,
          },
          {
            title: '对象',
            key: 'dimension',
            width: 260,
            ellipsis: true,
            render: (_: unknown, row) =>
              row.dimension?.engineCode ? (
                <Button type="link" size="small" style={{ padding: 0, height: 'auto' }} onClick={goEngines}
                  title="查看引擎实例状态">
                  <span className="data-mono" style={{ fontSize: 12 }}>{formatDimension(row.dimension)}</span>
                </Button>
              ) : (
                <span className="data-mono" style={{ fontSize: 12 }}>{formatDimension(row.dimension)}</span>
              ),
          },
          {
            title: '指标',
            key: 'metric',
            width: 220,
            ellipsis: true,
            render: (_: unknown, row) => (
              <span className="data-mono" style={{ fontSize: 12 }} title={row.dimension?.errorMessage || formatMetric(row)}>
                {formatMetric(row)}
              </span>
            ),
          },
          {
            title: '状态',
            dataIndex: 'status',
            key: 'status',
            width: 80,
            render: (status: string) => {
              const firing = normKey(status) === 'firing';
              return <Tag color={firing ? 'error' : 'success'}>{firing ? '触发中' : '已恢复'}</Tag>;
            },
          },
          {
            title: '持续 / 恢复',
            key: 'duration',
            width: 176,
            render: (_: unknown, row) =>
              normKey(row.status) === 'firing' ? (
                <span className="data-mono" style={{ fontSize: 12 }}>已持续 {formatDuration(row.lastedMinutes)}</span>
              ) : (
                <span className="data-mono" style={{ fontSize: 12 }}>
                  持续 {formatDuration(row.lastedMinutes)}，{row.resolvedAt ? `于 ${formatTime(row.resolvedAt).slice(5, 16)} 恢复` : '已恢复'}
                </span>
              ),
          },
          {
            title: '首次触发（本地时间）',
            dataIndex: 'firstTriggeredAt',
            key: 'firstTriggeredAt',
            width: 176,
            render: (v?: string) => <span className="data-mono" style={{ fontSize: 12 }}>{formatTime(v)}</span>,
          },
        ]}
      />
      {view !== 'firing' && resolvedCount != null && resolvedCount > resolvedShown && (
        <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 4 }}>
          已恢复的告警共 {resolvedCount} 条，这里只显示最近的 {resolvedShown} 条。
        </Typography.Text>
      )}
    </section>
  );
};

export default AlertPanel;
