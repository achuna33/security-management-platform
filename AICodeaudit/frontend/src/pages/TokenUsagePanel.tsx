import React, { useEffect, useState } from 'react';
import { ReloadOutlined } from '@ant-design/icons';
import { Button, Segmented, Table, Tag, Tooltip } from 'antd';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';
import OpsRefreshStamp from '../components/OpsRefreshStamp';
import { localClockTime } from '../utils/localClock';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';

interface TokenUsageSummary {
  llmCalls?: number;
  promptTokens?: number;
  completionTokens?: number;
  totalTokens?: number;
  durationMs?: number;
  models?: number;
  projects?: number;
}

interface TokenUsageSceneRow {
  scene: string;
  sceneLabel?: string;
  llmCalls: number;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
}

interface TokenUsageDailyRow {
  date: string;
  llmCalls: number;
  promptTokens: number;
  completionTokens: number;
}

interface TokenUsageModelRow {
  model: string;
  llmCalls: number;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  durationMs: number;
}

interface TokenUsageProjectRow {
  projectId: number | null;
  projectName: string;
  llmCalls: number;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
}

interface TokenUsageResponse {
  days?: number;
  from?: string;
  to?: string;
  summary?: TokenUsageSummary;
  byScene?: TokenUsageSceneRow[];
  daily?: TokenUsageDailyRow[];
  byModel?: TokenUsageModelRow[];
  byProject?: TokenUsageProjectRow[];
}

const compactFormatter = new Intl.NumberFormat('zh-CN', {
  notation: 'compact',
  maximumFractionDigits: 1,
});

const formatTokens = (value?: number) =>
  value == null ? '—' : compactFormatter.format(value);

const formatFull = (value?: number) =>
  value == null ? '—' : new Intl.NumberFormat('zh-CN').format(value);

const formatDuration = (value?: number) => {
  if (value == null) return '—';
  const seconds = Math.round(value / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m${String(seconds % 60).padStart(2, '0')}s`;
  return `${Math.floor(minutes / 60)}h${minutes % 60}m`;
};

/**
 * Token 消耗使用统计面板（TODO-124）：OpsMonitor「Token 用量」通道。
 * 数据源 /api/system-monitor/token-usage（agent_conversation_log 全场景 LLM 调用聚合），60s 轮询。
 */
const TokenUsagePanel: React.FC<{ embedded?: boolean }> = () => {
  const tokens = useThemeTokens();
  const [days, setDays] = useState<number>(30);
  const [data, setData] = useState<TokenUsageResponse | null>(null);
  const [updatedAt, setUpdatedAt] = useState('');
  const [error, setError] = useState<string>('');
  const [refreshKey, setRefreshKey] = useState<number>(0);

  useEffect(() => {
    let mounted = true;
    const run = async () => {
      try {
        const response = await get<TokenUsageResponse>(
          `/api/system-monitor/token-usage?days=${days}`
        );
        if (mounted) {
          setData(response);
          setError('');
          setUpdatedAt(localClockTime());
        }
      } catch (e) {
        if (mounted) {
          setError(e instanceof Error ? e.message : '加载 Token 用量数据失败');
        }
      }
    };
    run();
    const timer = window.setInterval(() => {
      run();
    }, 60000);
    return () => {
      mounted = false;
      window.clearInterval(timer);
    };
  }, [days, refreshKey]);

  const summary = data?.summary;
  const daily = data?.daily || [];
  const byModel = data?.byModel || [];
  const byProject = (data?.byProject || []).slice(0, 10);
  const byScene = data?.byScene || [];

  const kpis: { key: string; label: string; value: string; meta?: string }[] = [
    {
      key: 'total',
      label: '总 Token',
      value: formatTokens(summary?.totalTokens),
      meta: summary?.totalTokens ? formatFull(summary.totalTokens) : undefined,
    },
    {
      key: 'prompt',
      label: '输入 Token',
      value: formatTokens(summary?.promptTokens),
      meta: summary?.promptTokens ? formatFull(summary.promptTokens) : undefined,
    },
    {
      key: 'completion',
      label: '输出 Token',
      value: formatTokens(summary?.completionTokens),
      meta: summary?.completionTokens ? formatFull(summary.completionTokens) : undefined,
    },
    { key: 'calls', label: 'LLM 调用', value: formatFull(summary?.llmCalls ?? 0) },
    { key: 'models', label: '模型数', value: String(summary?.models ?? 0) },
    { key: 'projects', label: '项目数', value: String(summary?.projects ?? 0) },
    { key: 'duration', label: '累计时延', value: formatDuration(summary?.durationMs) },
  ];

  const rangeLabel = data?.from ? `${data.from} ~ ${data.to ?? ''}` : '';

  return (
    <section className="ops-section">
      <div style={{ textAlign: 'right', marginBottom: 4 }}>
        <OpsRefreshStamp at={updatedAt} intervalMs={60000} note="按自然日（服务器本地日期）统计" />
      </div>
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 12,
          flexWrap: 'wrap',
          marginBottom: 12,
        }}
      >
        <div>
          <h3 className="ops-section__title" style={{ marginBottom: 2 }}>
            Token 用量
          </h3>
          <span className="data-mono" style={{ fontSize: 12, color: tokens.color.text.tertiary }}>
            {rangeLabel ? `统计区间 ${rangeLabel}` : '加载中…'}
          </span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Segmented
            size="small"
            value={days}
            options={[
              { label: '7 天', value: 7 },
              { label: '30 天', value: 30 },
              { label: '90 天', value: 90 },
            ]}
            onChange={(value) => setDays(value as number)}
          />
          <Button
            size="small"
            icon={<ReloadOutlined />}
            onClick={() => setRefreshKey((key) => key + 1)}
          >
            刷新
          </Button>
        </div>
      </div>

      {error ? (
        <div style={{ color: tokens.color.status.error, marginBottom: 10 }}>{error}</div>
      ) : null}

      <div className="ops-kpi-strip" style={{ marginBottom: 16 }}>
        {kpis.map((kpi) => (
          <div key={kpi.key} className="ops-kpi" title={kpi.meta}>
            <div className="ops-kpi__label">{kpi.label}</div>
            <div className="ops-kpi__value data-mono">{kpi.value}</div>
          </div>
        ))}
      </div>

      {byScene.length > 0 ? (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 16 }}>
          {byScene.map((scene) => (
            <Tag key={scene.scene} color={scene.scene === 'audit' ? 'processing' : 'default'}>
              {scene.sceneLabel || scene.scene}：{formatTokens(scene.totalTokens)}（
              {formatFull(scene.llmCalls)} 次）
            </Tag>
          ))}
        </div>
      ) : null}

      <div style={{ marginBottom: 16 }}>
        <ResponsiveContainer width="100%" height={240}>
          <BarChart data={daily} margin={{ top: 4, right: 8, left: 8, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke={tokens.color.border.subtle} />
            <XAxis
              dataKey="date"
              tick={{ fontSize: 11 }}
              minTickGap={28}
              tickFormatter={(value: string) => value.slice(5)}
            />
            <YAxis tick={{ fontSize: 11 }} tickFormatter={(value: number) => compactFormatter.format(value)} width={52} />
            <RechartsTooltip
              formatter={(value: number | string, name: string) => [
                formatFull(typeof value === 'number' ? value : Number(value)),
                name,
              ]}
              labelFormatter={(label: string) => `日期 ${label}`}
            />
            <Legend />
            <Bar
              dataKey="promptTokens"
              name="输入"
              stackId="tokens"
              fill={tokens.color.primary}
            />
            <Bar
              dataKey="completionTokens"
              name="输出"
              stackId="tokens"
              fill={tokens.color.status.warning}
              radius={[3, 3, 0, 0]}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(420px, 1fr))', gap: 16 }}>
        <div>
          <h4 style={{ marginBottom: 8, color: tokens.color.text.secondary }}>按模型</h4>
          <Table<TokenUsageModelRow>
            rowKey="model"
            size="small"
            dataSource={byModel}
            locale={{ emptyText: '暂无调用' }}
            pagination={false}
            columns={[
              {
                title: '模型',
                dataIndex: 'model',
                key: 'model',
                ellipsis: true,
                render: (model: string) => (
                  <span className="data-mono" style={{ fontSize: 12 }}>{model}</span>
                ),
              },
              { title: '调用', dataIndex: 'llmCalls', key: 'llmCalls', width: 76, align: 'right' },
              {
                title: '输入',
                dataIndex: 'promptTokens',
                key: 'promptTokens',
                width: 90,
                align: 'right',
                render: (v: number) => (
                  <Tooltip title={formatFull(v)}>
                    <span className="data-mono">{formatTokens(v)}</span>
                  </Tooltip>
                ),
              },
              {
                title: '输出',
                dataIndex: 'completionTokens',
                key: 'completionTokens',
                width: 90,
                align: 'right',
                render: (v: number) => (
                  <Tooltip title={formatFull(v)}>
                    <span className="data-mono">{formatTokens(v)}</span>
                  </Tooltip>
                ),
              },
              {
                title: '合计',
                dataIndex: 'totalTokens',
                key: 'totalTokens',
                width: 96,
                align: 'right',
                render: (v: number) => (
                  <Tooltip title={formatFull(v)}>
                    <span className="data-mono" style={{ fontWeight: 600 }}>{formatTokens(v)}</span>
                  </Tooltip>
                ),
              },
              {
                title: '时延',
                dataIndex: 'durationMs',
                key: 'durationMs',
                width: 90,
                align: 'right',
                render: (v: number) => <span className="data-mono">{formatDuration(v)}</span>,
              },
            ]}
          />
        </div>

        <div>
          <h4 style={{ marginBottom: 8, color: tokens.color.text.secondary }}>按项目（Top 10）</h4>
          <Table<TokenUsageProjectRow>
            rowKey={(row) => String(row.projectId ?? 'none')}
            size="small"
            dataSource={byProject}
            locale={{ emptyText: '暂无调用' }}
            pagination={false}
            columns={[
              {
                title: '项目',
                dataIndex: 'projectName',
                key: 'projectName',
                ellipsis: true,
              },
              { title: '调用', dataIndex: 'llmCalls', key: 'llmCalls', width: 76, align: 'right' },
              {
                title: '输入',
                dataIndex: 'promptTokens',
                key: 'promptTokens',
                width: 90,
                align: 'right',
                render: (v: number) => (
                  <Tooltip title={formatFull(v)}>
                    <span className="data-mono">{formatTokens(v)}</span>
                  </Tooltip>
                ),
              },
              {
                title: '输出',
                dataIndex: 'completionTokens',
                key: 'completionTokens',
                width: 90,
                align: 'right',
                render: (v: number) => (
                  <Tooltip title={formatFull(v)}>
                    <span className="data-mono">{formatTokens(v)}</span>
                  </Tooltip>
                ),
              },
              {
                title: '合计',
                dataIndex: 'totalTokens',
                key: 'totalTokens',
                width: 96,
                align: 'right',
                render: (v: number) => (
                  <Tooltip title={formatFull(v)}>
                    <span className="data-mono" style={{ fontWeight: 600 }}>{formatTokens(v)}</span>
                  </Tooltip>
                ),
              },
            ]}
          />
        </div>
      </div>
    </section>
  );
};

export default TokenUsagePanel;
