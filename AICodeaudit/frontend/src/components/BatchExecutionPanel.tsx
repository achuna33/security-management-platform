/**
 * 全量审计执行视图（TODO-083 第三轮·方案 B）——AIAudit 页内主视图切换的执行主体。
 * 与对话视图互补：发起（job 化持久化，刷新/切页不中断）→ 实时逐条明细（SSE 订阅
 * jobId，断线由 2s 轮询兜底）→ 完成态批次报告。
 * 数据链：POST /hit-defects/jobs 发起；GET /hit-defects?jobId=X 订阅实时事件；
 * GET /hit-defects/jobs/{id} 轮询兜底；GET /projects/{id}/batch-jobs 断线恢复。
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert, Button, Descriptions, InputNumber, Progress, Segmented, Space,
  Spin, Tag, Typography, message,
} from 'antd';
import { ArrowLeftOutlined, PlayCircleOutlined, StopOutlined, ThunderboltOutlined } from '@ant-design/icons';
import { createAuthEventSource, get, post } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import BatchReportModal from './BatchReportModal';
import BlackboardModal from './BlackboardModal';

const { Text } = Typography;

interface JobStatusInfo {
  jobId?: number;
  status?: string | null;
  progressPercent?: number;
  totalCount?: number;
  processedCount?: number;
  skippedCount?: number;
  failedCount?: number;
  cancelRequested?: boolean;
  errorMessage?: string | null;
  resultSummary?: string | Record<string, unknown> | null;
}

type ItemStatus = 'auditing' | 'saved' | 'failed' | 'skipped';

interface DetailItem {
  defectId?: number;
  title: string;
  meta?: string;
  status: ItemStatus;
  conclusion?: string | null;
}

const JOB_STATUS_META: Record<string, { color: string; label: string }> = {
  pending: { color: 'default', label: '排队中' },
  running: { color: 'processing', label: '执行中' },
  success: { color: 'success', label: '已完成' },
  failed: { color: 'error', label: '失败' },
  cancelled: { color: 'warning', label: '已取消' },
};

const isTerminal = (s?: string | null) => s === 'success' || s === 'failed' || s === 'cancelled';

const ITEM_STATUS_META: Record<ItemStatus, { color: string; icon: string }> = {
  auditing: { color: 'processing', icon: '⏳' },
  saved: { color: 'success', icon: '✓' },
  failed: { color: 'error', icon: '✗' },
  skipped: { color: 'default', icon: '⏭' },
};

const conclusionText = (raw?: string | null): string | null => {
  if (raw == null) return null;
  const v = String(raw);
  if (v === 'true' || v.includes('存在漏洞')) return '存在漏洞';
  if (v === 'false' || v.includes('不是漏洞') || v.includes('误报')) return '误报/无风险';
  if (v.includes('复核')) return '需人工复核';
  return v.length > 30 ? v.slice(0, 30) + '…' : v;
};

export interface BatchExecutionPanelProps {
  projectId: number | null;
  projectName?: string;
  onBack: () => void;
}

const BatchExecutionPanel: React.FC<BatchExecutionPanelProps> = ({ projectId, projectName, onBack }) => {
  const tokens = useThemeTokens();
  const [auditMode, setAuditMode] = useState<'increment' | 'retro'>('increment');
  const [concurrency, setConcurrency] = useState<number>(2);
  const [launching, setLaunching] = useState(false);

  const [jobId, setJobId] = useState<number | null>(null);
  const [jobStatus, setJobStatus] = useState<JobStatusInfo | null>(null);
  const [items, setItems] = useState<DetailItem[]>([]);
  const [restoring, setRestoring] = useState(projectId != null);

  const pollRef = useRef<number | null>(null);
  const esRef = useRef<EventSource | null>(null);

  const running = jobStatus != null && !isTerminal(jobStatus.status);

  const stopPolling = useCallback(() => {
    if (pollRef.current != null) {
      window.clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);
  const closeSse = useCallback(() => {
    esRef.current?.close();
    esRef.current = null;
  }, []);
  useEffect(() => () => { stopPolling(); closeSse(); }, [stopPolling, closeSse]);

  const upsertItem = useCallback((item: DetailItem, replaceAuditing = true) => {
    setItems((prev) => {
      const idx = item.defectId != null
        ? prev.findIndex((x) => x.defectId === item.defectId)
        : -1;
      if (idx >= 0) {
        const next = [...prev];
        // 同缺陷多条路径：saved 覆盖 auditing；auditing 不覆盖终态
        if (replaceAuditing || next[idx].status === 'auditing') {
          next[idx] = item;
        }
        return next;
      }
      return [item, ...prev];
    });
  }, []);

  // job 轮询（进度兜底 + 终态收口；终态用 resultSummary.defects 回填明细——接续订阅会错过早期事件）
  const pollJob = useCallback((id: number) => {
    stopPolling();
    pollRef.current = window.setInterval(() => {
      get<JobStatusInfo>(`/api/ai-audit/hit-defects/jobs/${id}`)
        .then((st) => {
          if (st == null) return;
          setJobStatus({ ...st, jobId: id });
          if (isTerminal(st.status)) {
            stopPolling();
            let summary: Record<string, unknown> | null = null;
            if (typeof st.resultSummary === 'string') {
              try { summary = JSON.parse(st.resultSummary); } catch { summary = null; }
            } else if (st.resultSummary && typeof st.resultSummary === 'object') {
              summary = st.resultSummary;
            }
            const defects = Array.isArray(summary?.defects) ? summary.defects as Array<Record<string, unknown>> : [];
            if (defects.length > 0) {
              setItems(defects.map((d) => ({
                defectId: typeof d.id === 'number' ? d.id : undefined,
                title: String(d.name || d.ruleName || d.methodName || `缺陷 ${d.id ?? ''}`),
                meta: [d.className, d.severity].filter(Boolean).map(String).join(' · '),
                status: 'saved' as ItemStatus,
                conclusion: conclusionText(String(d.aiAuditConclusion ?? '')),
              })));
            }
            if (st.status === 'success') message.success('全量审计批次完成');
          }
        })
        .catch(() => { /* 单次失败忽略 */ });
    }, 2000);
  }, [stopPolling]);

  // SSE 实时逐条明细（jobId 订阅模式；断线只丢实时性，job 由轮询兜底）
  const subscribeJob = useCallback((id: number) => {
    closeSse();
    const es = createAuthEventSource(`/api/ai-audit/hit-defects?jobId=${id}`);
    esRef.current = es;
    const parse = (e: MessageEvent): Record<string, unknown> | null => {
      try { return JSON.parse(e.data); } catch { return null; }
    };
    es.addEventListener('processing', (e) => {
      const d = parse(e as unknown as MessageEvent);
      if (!d) return;
      const defectId = typeof d.defectId === 'number' ? d.defectId : undefined;
      if (defectId == null) return;
      const defect = (d.defect && typeof d.defect === 'object')
        ? d.defect as Record<string, unknown> : undefined;
      upsertItem({
        defectId,
        title: String(defect?.name || defect?.ruleName || `缺陷 #${defectId}`),
        meta: [defect?.file, defect?.severity].filter(Boolean).map(String).join(' · '),
        status: 'auditing',
      }, false);
    });
    const onSettled = (status: ItemStatus) => (e: Event) => {
      const d = parse(e as unknown as MessageEvent);
      if (!d) return;
      const defectId = typeof d.defectId === 'number' ? d.defectId : Number(d.defectId);
      if (!Number.isFinite(defectId)) return;
      const defect = (d.defect && typeof d.defect === 'object')
        ? d.defect as Record<string, unknown> : undefined;
      upsertItem({
        defectId,
        title: String(defect?.name || defect?.ruleName || `缺陷 #${defectId}`),
        meta: [defect?.file, defect?.severity].filter(Boolean).map(String).join(' · '),
        status,
        conclusion: conclusionText(d.aiAuditConclusion as string | undefined
          ?? (d.isVulnerable != null ? String(d.isVulnerable) : undefined)
          ?? (d.errorMessage != null ? String(d.errorMessage) : undefined)),
      });
    };
    es.addEventListener('ai_audit_saved', onSettled('saved'));
    es.addEventListener('failed', onSettled('failed'));
    es.addEventListener('skipped', onSettled('skipped'));
    es.addEventListener('audit_done', () => { closeSse(); });
    es.addEventListener('complete', () => { closeSse(); });
    es.addEventListener('error', () => { /* SSE 断开：轮询兜底，任务不受影响 */ });
  }, [closeSse, upsertItem]);

  const attachJob = useCallback((id: number) => {
    setJobId(id);
    setJobStatus({ jobId: id, status: 'running' });
    pollJob(id);
    subscribeJob(id);
  }, [pollJob, subscribeJob]);

  // 断线恢复：进入视图时找回该项目进行中的批次（刷新/切页不中断的关键）
  useEffect(() => {
    if (projectId == null) { setRestoring(false); return; }
    let active = true;
    setRestoring(true);
    get<{ batches?: Array<JobStatusInfo & { jobId: number }> }>(`/api/ai-audit/projects/${projectId}/batch-jobs?limit=5`)
      .then((data) => {
        if (!active) return;
        const latest = (data?.batches ?? [])[0];
        if (latest && !isTerminal(latest.status)) {
          attachJob(latest.jobId);
        }
      })
      .catch(() => {})
      .finally(() => { if (active) setRestoring(false); });
    return () => { active = false; };
  }, [projectId, attachJob]);

  const handleLaunch = async () => {
    if (projectId == null) return;
    setLaunching(true);
    try {
      const modeQuery = auditMode === 'retro' ? 'force=true' : 'skipAudited=true';
      const res = await post<{ jobId?: number }>(
        `/api/ai-audit/hit-defects/jobs?projectId=${projectId}&${modeQuery}&concurrency=${concurrency}`,
        {}
      );
      if (res?.jobId) {
        setItems([]);
        attachJob(res.jobId);
        message.success('全量审计已发起（任务已持久化，切换视图或刷新均不中断）');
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
      message.info('已请求取消，当前判定完成后停止');
    } catch {
      message.error('取消请求失败');
    }
  };

  const sectionCard: React.CSSProperties = {
    padding: 20,
    borderRadius: tokens.radius.md,
    border: `1px solid ${tokens.color.border.subtle}`,
    background: tokens.color.bg.surface,
    marginBottom: 16,
  };
  const statusMeta = JOB_STATUS_META[jobStatus?.status ?? ''] ?? { color: 'default', label: jobStatus?.status ?? '—' };

  return (
    <div>
      {/* 顶栏：返回对话 + 标题 + 执行黑板入口 */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16, flexWrap: 'wrap', gap: 12 }}>
        <Space size={12}>
          <Button icon={<ArrowLeftOutlined />} onClick={onBack}>返回对话</Button>
          <ThunderboltOutlined style={{ color: tokens.color.primary, fontSize: 18 }} />
          <Text strong style={{ fontSize: 15 }}>
            全量审计{projectName ? ` · ${projectName}` : ''}
          </Text>
          <Text type="secondary" style={{ fontSize: 12 }}>
            任务已持久化：切换视图 / 刷新页面均不中断，重新进入自动接续
          </Text>
        </Space>
        {projectId != null && <BlackboardModal projectId={String(projectId)} buttonText="执行黑板" />}
      </div>

      {restoring && (
        <div style={{ textAlign: 'center', padding: '24px 0' }}>
          <Spin /><Text type="secondary" style={{ marginLeft: 10, fontSize: 12 }}>正在检查进行中的批次…</Text>
        </div>
      )}

      {!restoring && jobStatus == null && (
        /* 发起表单 */
        <div style={sectionCard}>
          <Text strong style={{ display: 'block', marginBottom: 12 }}>发起全量审计</Text>
          <Space size={20} wrap style={{ marginBottom: 16 }}>
            <Space size={8}>
              <Text type="secondary">模式</Text>
              <Segmented
                value={auditMode}
                onChange={(v) => setAuditMode(v as 'increment' | 'retro')}
                options={[
                  { label: '增量（跳过已审计）', value: 'increment' },
                  { label: '全量重审（忽略已审状态）', value: 'retro' },
                ]}
              />
            </Space>
            <Space size={8}>
              <Text type="secondary">并发</Text>
              <InputNumber min={1} max={8} value={concurrency} onChange={(v) => setConcurrency(v ?? 2)} />
            </Space>
          </Space>
          <Button
            type="primary"
            icon={<PlayCircleOutlined />}
            size="large"
            loading={launching}
            disabled={projectId == null}
            onClick={handleLaunch}
          >
            发起全量审计
          </Button>
        </div>
      )}

      {!restoring && jobStatus != null && (
        <>
          {/* 批次状态卡 */}
          <div style={sectionCard}>
            <Space style={{ marginBottom: 10 }} size={12} wrap>
              <Text strong>批次 #{jobId}</Text>
              <Tag color={statusMeta.color} style={{ margin: 0 }}>{statusMeta.label}</Tag>
              {jobStatus.cancelRequested && <Tag color="warning" style={{ margin: 0 }}>取消请求中</Tag>}
              {running && (
                <Button size="small" icon={<StopOutlined />} danger onClick={handleCancel}>取消批次</Button>
              )}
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
            {!running && (
              <Space style={{ marginTop: 12 }}>
                <BatchReportModal projectId={String(projectId ?? '')} size="middle" />
                <Button onClick={() => { setJobStatus(null); setJobId(null); setItems([]); }}>
                  再次发起
                </Button>
                <Button onClick={onBack}>返回对话</Button>
              </Space>
            )}
          </div>

          {/* 逐条明细（最新在上，实时追加） */}
          <div style={sectionCard}>
            <Text strong style={{ display: 'block', marginBottom: 10 }}>
              判定明细（{items.length}）
              <Text type="secondary" style={{ fontWeight: 400, marginLeft: 8, fontSize: 12 }}>
                实时推送；断线由轮询兜底，明细历史可在 Agent 记录页回溯
              </Text>
            </Text>
            {items.length === 0 ? (
              <Text type="secondary" style={{ fontSize: 12 }}>
                {running ? '等待第一条判定事件…' : '本批次无明细事件'}
              </Text>
            ) : (
              <div style={{ maxHeight: 360, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 }}>
                {items.map((item, i) => {
                  const meta = ITEM_STATUS_META[item.status];
                  return (
                    <div
                      key={`${item.defectId ?? 'x'}-${i}`}
                      style={{
                        display: 'flex', alignItems: 'center', gap: 10,
                        padding: '8px 12px', borderRadius: 8,
                        background: tokens.color.bg.muted,
                      }}
                    >
                      <span style={{ fontSize: 14 }}>{meta.icon}</span>
                      <Text code style={{ fontSize: 11 }}>
                        {item.defectId != null ? `#${item.defectId}` : '—'}
                      </Text>
                      <Text style={{ fontSize: 12, flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {item.title}
                      </Text>
                      {item.meta && (
                        <Text type="secondary" style={{ fontSize: 11, maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                          {item.meta}
                        </Text>
                      )}
                      <Tag color={meta.color} style={{ margin: 0 }}>
                        {item.status === 'auditing' ? '审计中' : item.conclusion ?? item.status}
                      </Tag>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};

export default BatchExecutionPanel;
