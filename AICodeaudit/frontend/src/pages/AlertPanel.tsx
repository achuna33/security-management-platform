import React, { useEffect, useState } from 'react';
import { Table, Tag } from 'antd';
import { get } from '../utils/api';

interface AlertRow {
  id: number;
  ruleKey: string;
  severity: string;
  status: string;
  dimension?: { engineCode?: string; instanceKey?: string };
  metricName?: string;
  metricValue?: number;
  thresholdValue?: number;
  windowSummary?: Record<string, unknown>;
  firstTriggeredAt?: string;
  resolvedAt?: string;
  lastedMinutes?: number;
}

interface AlertsResponse {
  summary?: { firingCount?: number; criticalFiringCount?: number };
  alerts?: AlertRow[];
}

const ruleText: Record<string, string> = {
  fallback_rate: 'fallback 率超标',
  engine_queue_depth: '引擎队列积压',
  engine_offline: '引擎离线',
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

const formatTime = (value?: string) => {
  if (!value) return '—';
  return value.replace('T', ' ').slice(0, 19);
};

const formatDimension = (dimension?: AlertRow['dimension']) => {
  if (!dimension) return '—';
  if (dimension.instanceKey) return `${dimension.engineCode || '—'} / ${dimension.instanceKey}`;
  return dimension.engineCode || '—';
};

const formatMetric = (row: AlertRow) => {
  if (row.metricValue == null) return '—';
  const unit = row.metricName === 'fallbackRatePercent' ? '%' : '';
  if (row.thresholdValue != null) {
    return `${row.metricValue}${unit} / 阈值 ${row.thresholdValue}${unit}`;
  }
  return `${row.metricValue}${unit}`;
};

/**
 * 运维告警面板（P2 告警接线）：横幅状态 + 当前/历史告警表。
 * 数据源 /api/system-monitor/alerts，10s 轮询。
 */
const AlertPanel: React.FC = () => {
  const [data, setData] = useState<AlertsResponse | null>(null);
  const [error, setError] = useState<string>('');

  useEffect(() => {
    let mounted = true;
    const load = async () => {
      try {
        const response = await get<AlertsResponse>('/api/system-monitor/alerts?status=all&limit=50');
        if (mounted) {
          setData(response);
          setError('');
        }
      } catch (e) {
        if (mounted) setError(e instanceof Error ? e.message : '加载告警数据失败');
      }
    };
    load();
    const timer = window.setInterval(load, 10000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, []);

  const firingCount = data?.summary?.firingCount ?? 0;
  const criticalCount = data?.summary?.criticalFiringCount ?? 0;
  const rows = data?.alerts || [];

  const banner =
    criticalCount > 0
      ? { text: `${criticalCount} 条严重告警触发中`, color: '#cf1322' }
      : firingCount > 0
        ? { text: `${firingCount} 条告警触发中`, color: '#d46b08' }
        : error
          ? { text: '告警数据加载异常', color: '#8c8c8c' }
          : { text: '无活跃告警', color: '#389e0d' };

  return (
    <section className="ops-section" style={{ marginBottom: 16 }}>
      <h3 className="ops-section__title">运维告警</h3>
      <div
        className="ops-kpi-strip"
        style={{
          padding: '8px 14px',
          marginBottom: 10,
          borderRadius: 6,
          background: 'rgba(128,128,128,0.08)',
        }}
      >
        <span className="data-mono" style={{ color: banner.color, fontWeight: 600 }}>
          ● {banner.text}
        </span>
      </div>
      <Table<AlertRow>
        rowKey="id"
        size="small"
        pagination={{ pageSize: 6, showSizeChanger: false }}
        dataSource={rows}
        locale={{ emptyText: '暂无告警' }}
        columns={[
          {
            title: '级别',
            dataIndex: 'severity',
            key: 'severity',
            width: 72,
            render: (severity: string) => {
              const key = normKey(severity);
              return (
                <Tag color={severityColor[key] || 'default'}>
                  {severityText[key] || severity}
                </Tag>
              );
            },
          },
          {
            title: '规则',
            dataIndex: 'ruleKey',
            key: 'ruleKey',
            width: 132,
            render: (ruleKey: string) => ruleText[ruleKey] || ruleKey,
          },
          {
            title: '维度',
            key: 'dimension',
            width: 190,
            ellipsis: true,
            render: (_: unknown, row) => <span className="data-mono" style={{ fontSize: 12 }}>{formatDimension(row.dimension)}</span>,
          },
          {
            title: '指标',
            key: 'metric',
            width: 170,
            render: (_: unknown, row) => <span className="data-mono" style={{ fontSize: 12 }}>{formatMetric(row)}</span>,
          },
          {
            title: '状态',
            dataIndex: 'status',
            key: 'status',
            width: 88,
            render: (status: string) => {
              const firing = normKey(status) === 'firing';
              return (
                <Tag color={firing ? 'error' : 'success'}>
                  {firing ? '触发中' : '已恢复'}
                </Tag>
              );
            },
          },
          {
            title: '持续',
            dataIndex: 'lastedMinutes',
            key: 'lastedMinutes',
            width: 80,
            render: (v?: number) => (v == null ? '—' : <span className="data-mono">{v >= 60 ? `${Math.floor(v / 60)}h${v % 60}m` : `${v}m`}</span>),
          },
          {
            title: '首次触发',
            dataIndex: 'firstTriggeredAt',
            key: 'firstTriggeredAt',
            width: 158,
            render: (v?: string) => <span className="data-mono" style={{ fontSize: 12 }}>{formatTime(v)}</span>,
          },
        ]}
      />
    </section>
  );
};

export default AlertPanel;
