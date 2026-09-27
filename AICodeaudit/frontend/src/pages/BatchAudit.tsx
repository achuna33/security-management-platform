/**
 * 全量审计工作台（TODO-083）——区别于单条审计（缺陷行「审计」抽屉）：
 * 以"批次"为一等公民：选定项目 → 预检概览 → 发起全量判定 → 断线可恢复的
 * job 进度 → 批次历史（AiAuditBatchJob 持久化表）直达批次报告。
 * 后端：POST /hit-defects/jobs（job 化）+ GET jobs/{id} 轮询 + cancel；
 * 历史 GET /projects/{id}/batch-jobs。复用 ai_audit 菜单权限。
 */
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert, Button, Card, Descriptions, InputNumber, Progress, Segmented, Select,
  Space, Spin, Table, Tabs, Tag, Typography, message,
} from 'antd';
import { PlayCircleOutlined, StopOutlined, ReloadOutlined, ThunderboltOutlined } from '@ant-design/icons';
import { get, post } from '../utils/api';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import BatchReportModal from '../components/BatchReportModal';

const { Text } = Typography;

interface SystemOption { id: number; systemName?: string }
interface ProjectOption { id: number; name?: string; systemId?: number }
interface DefectsOverviewResponse {
  defects?: Array<{
    severity?: string | null;
    aiAuditConclusion?: string | null;
  }>;
}
interface ProjectConfigLite {
  aiAuditEnabled?: boolean;
  engine?: string;
}
interface BatchJobRow {
  jobId: number;
  status?: string | null;
  progressPercent?: number;
  totalCount?: number;
  processedCount?: number;
  skippedCount?: number;
  failedCount?: number;
  chainNodesProcessed?: number;
  cancelRequested?: boolean;
  errorMessage?: string | null;
  resultSummary?: Record<string, unknown> | null;
  createdAt?: string | null;
  updatedAt?: string | null;
}
interface JobStatus extends BatchJobRow {
  projectId?: number;
}

const JOB_STATUS_META: Record<string, { color: string; label: string }> = {
  pending: { color: 'default', label: '排队中' },
  running: { color: 'processing', label: '执行中' },
  success: { color: 'success', label: '已完成' },
  failed: { color: 'error', label: '失败' },
  cancelled: { color: 'warning', label: '已取消' },
};

const isTerminalJobStatus = (s?: string | null) =>
  s === 'success' || s === 'failed' || s === 'cancelled';

const BatchAudit: React.FC = () => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const [tab, setTab] = useState('launch');

  const [systems, setSystems] = useState<SystemOption[]>([]);
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  const [systemId, setSystemId] = useState<number | null>(null);
  const [projectId, setProjectId] = useState<number | null>(null);

  const [overview, setOverview] = useState<{ total: number; audited: number; pending: number; high: number; medium: number; low: number } | null>(null);
  const [configLite, setConfigLite] = useState<ProjectConfigLite | null>(null);
  const [auditMode, setAuditMode] = useState<'increment' | 'retro'>('increment');
  const [concurrency, setConcurrency] = useState<number>(2);

  const [jobId, setJobId] = useState<number | null>(null);
  const [jobStatus, setJobStatus] = useState<JobStatus | null>(null);
  const [launching, setLaunching] = useState(false);
  const pollRef = useRef<number | null>(null);

  const [batches, setBatches] = useState<BatchJobRow[]>([]);
  const [batchesLoading, setBatchesLoading] = useState(false);
  const [reportProjectId, setReportProjectId] = useState<string | null>(null);

  // 系统/项目选择器数据
  useEffect(() => {
    get<SystemOption[]>('/api/systems').then((data) => setSystems(Array.isArray(data) ? data : [])).catch(() => {});
  }, []);
  useEffect(() => {
    if (systemId == null) { setProjects([]); setProjectId(null); return; }
    get<ProjectOption[]>(`/api/projects/system/${systemId}`)
      .then((data) => setProjects(Array.isArray(data) ? data : []))
      .catch(() => setProjects([]));
  }, [systemId]);

  // 预检概览：漏洞总数/已审/严重度分布 + AI 审计开关状态
  const loadOverview = useCallback(() => {
    if (projectId == null) { setOverview(null); setConfigLite(null); return; }
    get<DefectsOverviewResponse>(`/api/defects?projectId=${projectId}`)
      .then((data) => {
        const defects = data?.defects ?? [];
        let audited = 0, high = 0, medium = 0, low = 0;
        for (const d of defects) {
          if (d.aiAuditConclusion) audited += 1;
          const sev = String(d.severity || '').toUpperCase();
          if (sev.includes('CRITICAL') || sev.includes('HIGH') || sev.includes('高')) high += 1;
          else if (sev.includes('MEDIUM') || sev.includes('中')) medium += 1;
          else low += 1;
        }
        setOverview({ total: defects.length, audited, pending: defects.length - audited, high, medium, low });
      })
      .catch(() => setOverview(null));
    get<ProjectConfigLite>(`/api/project-configs/project/${projectId}`)
      .then((cfg) => setConfigLite(cfg ?? null))
      .catch(() => setConfigLite(null));
  }, [projectId]);
  useEffect(() => { loadOverview(); }, [loadOverview]);

  const loadBatches = useCallback(() => {
    if (projectId == null) { setBatches([]); return; }
    setBatchesLoading(true);
    get<{ batches?: BatchJobRow[] }>(`/api/ai-audit/projects/${projectId}/batch-jobs?limit=10`)
      .then((data) => setBatches(data?.batches ?? []))
      .catch(() => setBatches([]))
      .finally(() => setBatchesLoading(false));
  }, [projectId]);

  // job 轮询（断线可恢复：jobId 持久化在后端表）
  const stopPolling = useCallback(() => {
    if (pollRef.current != null) {
      window.clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);
  const pollJob = useCallback((id: number) => {
    stopPolling();
    pollRef.current = window.setInterval(() => {
      get<JobStatus>(`/api/ai-audit/hit-defects/jobs/${id}`)
        .then((st) => {
          setJobStatus(st);
          if (isTerminalJobStatus(st?.status)) {
            stopPolling();
            loadBatches();
            if (st?.status === 'success') message.success('全量审计批次完成');
          }
        })
        .catch(() => { /* 单次轮询失败忽略，下一轮重试 */ });
    }, 2000);
  }, [stopPolling, loadBatches]);
  useEffect(() => stopPolling, [stopPolling]);

  useEffect(() => { loadBatches(); }, [loadBatches]);

  // 进入页面时若有该项目最近一个未终结 job，自动接续轮询（刷新不丢进度）
  useEffect(() => {
    if (projectId == null || jobId != null) return;
    const latest = batches[0];
    if (latest && !isTerminalJobStatus(latest.status)) {
      setJobId(latest.jobId);
      setJobStatus(latest as JobStatus);
      pollJob(latest.jobId);
    }
  }, [batches, projectId, jobId, pollJob]);

  const handleLaunch = async () => {
    if (projectId == null) return;
    setLaunching(true);
    try {
      const modeQuery = auditMode === 'retro'
        ? 'force=true'
        : 'skipAudited=true';
      const res = await post<{ jobId?: number }>(
        `/api/ai-audit/hit-defects/jobs?projectId=${projectId}&${modeQuery}&concurrency=${concurrency}`,
        {}
      );
      if (res?.jobId) {
        setJobId(res.jobId);
        setJobStatus({ jobId: res.jobId, status: 'running' });
        pollJob(res.jobId);
        message.success('全量审计已发起（任务已持久化，关闭页面不中断）');
      }
    } catch (e) {
      message.error('发起失败：' + (e instanceof Error ? e.message : String(e)));
    } finally {
      setLaunching(false);
    }
  };

  const handleCancel = async () => {
    if (jobId == null) return;
    try {
      await post(`/api/ai-audit/hit-defects/jobs/${jobId}/cancel`, {});
      message.info('已请求取消，当前缺陷判定完成后停止');
    } catch {
      message.error('取消请求失败');
    }
  };

  const aiAuditDisabled = configLite != null && configLite.aiAuditEnabled === false;
  const expectedCount = overview ? (auditMode === 'increment' ? overview.pending : overview.total) : 0;
  const running = jobStatus != null && !isTerminalJobStatus(jobStatus.status);

  const batchColumns = [
    {
      title: '批次', dataIndex: 'jobId', width: 90,
      render: (v: number) => <Text code>#{v}</Text>,
    },
    {
      title: '状态', dataIndex: 'status', width: 110,
      render: (v?: string | null) => {
        const meta = JOB_STATUS_META[v ?? ''] ?? { color: 'default', label: v ?? '—' };
        return <Tag color={meta.color} style={{ margin: 0 }}>{meta.label}</Tag>;
      },
    },
    {
      title: '进度', dataIndex: 'progressPercent', width: 100,
      render: (v?: number, row?: BatchJobRow) => (
        <Text style={{ fontSize: 12 }}>
          {v ?? 0}% · {row?.processedCount ?? 0}/{row?.totalCount ?? 0}
        </Text>
      ),
    },
    {
      title: '完成/跳过/失败', width: 140,
      render: (_: unknown, row: BatchJobRow) => (
        <Text style={{ fontSize: 12 }}>
          {row.processedCount ?? 0} / {row.skippedCount ?? 0} / {row.failedCount ?? 0}
        </Text>
      ),
    },
    {
      title: '链节点', dataIndex: 'chainNodesProcessed', width: 90,
      render: (v?: number) => v ?? 0,
    },
    {
      title: '开始时间', dataIndex: 'createdAt', width: 160,
      render: (v?: string | null) => v ? String(v).replace('T', ' ').slice(0, 19) : '—',
    },
    {
      title: '操作', key: 'action', width: 130,
      render: (_: unknown, row: BatchJobRow) => (
        <Space size={4}>
          {row.status === 'success' && (
            <Button
              size="small"
              type="link"
              onClick={() => setReportProjectId(String(projectId ?? ''))}
            >
              批次报告
            </Button>
          )}
          {!isTerminalJobStatus(row.status) && (
            <Button size="small" type="link" onClick={() => { setJobId(row.jobId); pollJob(row.jobId); setTab('launch'); }}>
              接续查看
            </Button>
          )}
        </Space>
      ),
    },
  ];

  const sectionCard: React.CSSProperties = {
    padding: 20,
    borderRadius: tokens.radius.md,
    border: `1px solid ${tokens.color.border.subtle}`,
    background: tokens.color.bg.surface,
    marginBottom: 16,
  };

  return (
    <div className="workbench-page">
      <WorkbenchPageHeader
        eyebrow="BATCH AUDIT"
        title="全量审计"
        description="对项目全部符合准入的漏洞批量执行 LLM 判定——与单条审计（缺陷行「审计」抽屉）互补，结果沉淀为批次报告。"
        actions={<Button icon={<ReloadOutlined />} onClick={() => { loadOverview(); loadBatches(); }}>刷新</Button>}
      />

      <Card style={{ ...ps.card, maxWidth: 1100, padding: 0 }} styles={{ body: { padding: 20 } }}>
        <Tabs
          activeKey={tab}
          onChange={setTab}
          items={[
            {
              key: 'launch',
              label: '发起审计',
              children: (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                  <div style={sectionCard}>
                    <Text strong style={{ display: 'block', marginBottom: 12 }}>范围</Text>
                    <Space size={12} wrap>
                      <Select
                        style={{ width: 220 }}
                        placeholder="选择系统"
                        value={systemId ?? undefined}
                        onChange={(v) => { setSystemId(v); setProjectId(null); }}
                        options={systems.map((s) => ({ value: s.id, label: s.systemName || `系统 ${s.id}` }))}
                        showSearch
                        optionFilterProp="label"
                      />
                      <Select
                        style={{ width: 260 }}
                        placeholder="选择项目"
                        value={projectId ?? undefined}
                        onChange={setProjectId}
                        disabled={systemId == null}
                        options={projects.map((p) => ({ value: p.id, label: p.name || `项目 ${p.id}` }))}
                        showSearch
                        optionFilterProp="label"
                      />
                      {configLite?.engine && (
                        <Tag color="blue" style={{ margin: 0 }}>引擎随语言自动匹配</Tag>
                      )}
                    </Space>
                  </div>

                  {aiAuditDisabled && (
                    <Alert
                      type="warning"
                      showIcon
                      title="项目已关闭 AI 审计"
                      description="SAST 扫描结论直接进入台账，不调用 LLM 判定；请在项目配置中开启 AI 审计后再发起全量审计。"
                    />
                  )}

                  {overview && (
                    <div style={sectionCard}>
                      <Text strong style={{ display: 'block', marginBottom: 12 }}>待审计概览</Text>
                      <Descriptions size="small" column={4}>
                        <Descriptions.Item label="总漏洞">{overview.total}</Descriptions.Item>
                        <Descriptions.Item label="已审计">{overview.audited}</Descriptions.Item>
                        <Descriptions.Item label="待审计">{overview.pending}</Descriptions.Item>
                        <Descriptions.Item label="本次将判定">{expectedCount}</Descriptions.Item>
                        <Descriptions.Item label="高危">{overview.high}</Descriptions.Item>
                        <Descriptions.Item label="中危">{overview.medium}</Descriptions.Item>
                        <Descriptions.Item label="低危">{overview.low}</Descriptions.Item>
                        <Descriptions.Item label="入场券">引擎内置策略（可信度 ≥ 0.5）</Descriptions.Item>
                      </Descriptions>
                    </div>
                  )}

                  <div style={sectionCard}>
                    <Text strong style={{ display: 'block', marginBottom: 12 }}>执行选项</Text>
                    <Space size={24} wrap>
                      <Segmented
                        value={auditMode}
                        onChange={(v) => setAuditMode(v as 'increment' | 'retro')}
                        options={[
                          { label: '增量（跳过已审计）', value: 'increment' },
                          { label: '全量重审（忽略已审状态）', value: 'retro' },
                        ]}
                      />
                      <Space size={8}>
                        <Text type="secondary">并发</Text>
                        <InputNumber min={1} max={8} value={concurrency} onChange={(v) => setConcurrency(v ?? 2)} />
                      </Space>
                    </Space>
                    <div style={{ marginTop: 16 }}>
                      <Button
                        type="primary"
                        icon={<PlayCircleOutlined />}
                        size="large"
                        loading={launching}
                        disabled={projectId == null || aiAuditDisabled || expectedCount === 0 || running}
                        onClick={handleLaunch}
                      >
                        {running ? '批次执行中…' : `发起全量审计${expectedCount ? `（预计 ${expectedCount} 次判定）` : ''}`}
                      </Button>
                      {running && (
                        <Button icon={<StopOutlined />} danger style={{ marginLeft: 12 }} onClick={handleCancel}>
                          取消批次
                        </Button>
                      )}
                    </div>
                  </div>

                  {jobStatus && (
                    <div style={sectionCard}>
                      <Space style={{ marginBottom: 12 }}>
                        <ThunderboltOutlined style={{ color: tokens.color.primary }} />
                        <Text strong>批次 #{jobStatus.jobId} 执行进度</Text>
                        <Tag color={JOB_STATUS_META[jobStatus.status ?? '']?.color ?? 'default'} style={{ margin: 0 }}>
                          {JOB_STATUS_META[jobStatus.status ?? '']?.label ?? jobStatus.status}
                        </Tag>
                        <Text type="secondary" style={{ fontSize: 12 }}>
                          任务已持久化，关闭页面不中断；重新进入本页自动接续
                        </Text>
                      </Space>
                      <Progress
                        percent={jobStatus.progressPercent ?? 0}
                        status={jobStatus.status === 'failed' ? 'exception' : running ? 'active' : 'success'}
                      />
                      <Descriptions size="small" column={4} style={{ marginTop: 8 }}>
                        <Descriptions.Item label="完成">{jobStatus.processedCount ?? 0}</Descriptions.Item>
                        <Descriptions.Item label="总数">{jobStatus.totalCount ?? '—'}</Descriptions.Item>
                        <Descriptions.Item label="跳过">{jobStatus.skippedCount ?? 0}</Descriptions.Item>
                        <Descriptions.Item label="失败">{jobStatus.failedCount ?? 0}</Descriptions.Item>
                      </Descriptions>
                      {jobStatus.errorMessage && (
                        <Alert type="error" showIcon title={jobStatus.errorMessage} style={{ marginTop: 8 }} />
                      )}
                      {isTerminalJobStatus(jobStatus.status) && jobStatus.status === 'success' && (
                        <Space style={{ marginTop: 8 }}>
                          <BatchReportModal projectId={String(projectId ?? '')} />
                          <Button icon={<ReloadOutlined />} onClick={loadOverview}>刷新概览</Button>
                        </Space>
                      )}
                    </div>
                  )}
                </div>
              ),
            },
            {
              key: 'history',
              label: '审计批次',
              children: (
                <div>
                  {projectId == null ? (
                    <Alert type="info" showIcon title="先在「发起审计」页签选择项目" style={{ marginBottom: 12 }} />
                  ) : (
                    <>
                      <Text type="secondary" style={{ display: 'block', marginBottom: 8, fontSize: 12 }}>
                        最近 10 个批次（含单条/批量全部入口）；任务持久化在 ai_audit_batch_jobs 表。
                      </Text>
                      <Table
                        size="small"
                        rowKey="jobId"
                        columns={batchColumns}
                        dataSource={batches}
                        loading={batchesLoading}
                        pagination={false}
                      />
                    </>
                  )}
                </div>
              ),
            },
          ]}
        />
      </Card>

      {/* 批次报告弹窗（批次历史行触发，受控打开含复盘缓存） */}
      <BatchReportModal
        projectId={reportProjectId}
        hideTrigger
        open={reportProjectId != null}
        onClose={() => setReportProjectId(null)}
      />
    </div>
  );
};

export default BatchAudit;
