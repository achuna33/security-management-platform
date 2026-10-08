/**
 * 批量审计弹窗（TODO-083 第三轮·方案 B，弹窗化 + 极简化）——由 AIAudit 页以 Modal 覆盖层承载，
 * 点击「批量审计」不切换页面，对话 DOM 全程保留。
 * 发起前是标准确认弹窗（一句文案 + footer 取消/开始审计）；发起后变为进度 + 逐条明细。
 * job 化持久化：关闭弹窗即后台运行，重新打开经 batch-jobs 自动接续。
 * 数据链：POST /hit-defects/jobs 发起；GET /hit-defects?jobId=X 订阅实时事件；
 * GET /hit-defects/jobs/{id} 轮询兜底；GET /projects/{id}/batch-jobs 断线恢复。
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert, Button, Descriptions, Modal, Progress, Space,
  Spin, Tag, Typography, message,
} from 'antd';
import { PlayCircleOutlined, StopOutlined, FileSearchOutlined } from '@ant-design/icons';
import HoverExpandAlert from './HoverExpandAlert';
import { createAuthEventSource, get, post } from '../utils/api';
import {
  createScanTask,
  fetchScanTaskDefaults,
  formatScanStatusLabel,
  pollScanTaskUntilDone,
} from '../utils/scanTaskProgress';
import { useThemeTokens } from '../hooks/useThemeTokens';
import BatchReportModal from './BatchReportModal';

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

/** 前置 SAST 扫描状态（入口保底：未扫描项目先自动补扫，再进入审计批次） */
interface PreScanState {
  taskId?: number;
  label?: string;
  error?: string | null;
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
  open: boolean;
  projectId: number | null;
  projectName?: string;
  onClose: () => void;
  /** 终态「在漏洞审计页查看结果」入口：AI 结论已回写漏洞台账，由宿主页面构建跳转（含权限判断） */
  onViewAuditResult?: () => void;
}

const BatchExecutionPanel: React.FC<BatchExecutionPanelProps> = ({ open, projectId, projectName, onClose, onViewAuditResult }) => {
  const tokens = useThemeTokens();
  // 执行模式不由用户选择：跟随项目配置「默认扫描模式」；并发由后端按系统配置自动分配
  const [configMode, setConfigMode] = useState<'full' | 'incremental' | null>(null);
  const [launching, setLaunching] = useState(false);
  const [preScan, setPreScan] = useState<PreScanState | null>(null);

  const [jobId, setJobId] = useState<number | null>(null);
  const [jobStatus, setJobStatus] = useState<JobStatusInfo | null>(null);
  const [items, setItems] = useState<DetailItem[]>([]);
  const [restoring, setRestoring] = useState(false);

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

  // 弹窗关闭即停本地轮询/SSE（job 在后端继续跑，重开时由恢复逻辑接续）
  useEffect(() => {
    if (!open) { stopPolling(); closeSse(); }
  }, [open, stopPolling, closeSse]);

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
            if (st.status === 'success') {
              // total=0 的"成功"批次对用户是反直觉的，必须明说原因，不能只弹"完成"
              if ((st.totalCount ?? 0) === 0) {
                message.info('本批次没有待审计的缺陷（无 SAST 命中缺陷，或当前模式下没有新内容）');
              } else {
                message.success('批量审计已完成，结论已回写漏洞台账');
              }
            }
          }
        })
        .catch(() => { /* 单次失败忽略 */ });
    }, 2000);
  }, [stopPolling]);

  // SSE 实时逐条明细（jobId 订阅模式；断线只丢实时性，job 由轮询兜底）
  const subscribeJob = useCallback((id: number) => {
    closeSse();
    // 后端 /hit-defects 的 projectId 为必填参数，仅带 jobId 会 400（实时明细静默失效）
    const es = createAuthEventSource(`/api/ai-audit/hit-defects?jobId=${id}&projectId=${projectId ?? ''}`);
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
  }, [closeSse, upsertItem, projectId]);

  const attachJob = useCallback((id: number) => {
    setJobId(id);
    setJobStatus({ jobId: id, status: 'running' });
    pollJob(id);
    subscribeJob(id);
  }, [pollJob, subscribeJob]);

  // 断线恢复：弹窗打开时找回该项目进行中的批次（关闭再开 / 刷新页面均自动接续）
  useEffect(() => {
    if (!open || projectId == null) { setRestoring(false); return; }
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
  }, [open, projectId, attachJob]);

  // 只读展示项目配置的默认扫描模式（发起时后端按同一配置解析，此处仅提示）
  useEffect(() => {
    if (projectId == null) { setConfigMode(null); return; }
    let active = true;
    fetchScanTaskDefaults(projectId)
      .then((d) => { if (active) setConfigMode(d.defaultScanMode === 'full' ? 'full' : 'incremental'); })
      .catch(() => {});
    return () => { active = false; };
  }, [projectId]);

  // 切换项目不残留上一个项目的批次视图（组件常驻，弹窗开合不卸载）
  useEffect(() => {
    setJobId(null);
    setJobStatus(null);
    setItems([]);
    setPreScan(null);
  }, [projectId]);

  // 创建审计批次（job 化）：发起后弹窗可关闭，任务后台持久化
  const startBatchJob = async () => {
    if (projectId == null) return;
    // 不传模式与并发：模式由后端按项目配置「默认扫描模式」解析，并发取系统配置（默认 4）
    const res = await post<{ jobId?: number; mode?: string }>(
      `/api/ai-audit/hit-defects/jobs?projectId=${projectId}`,
      {}
    );
    if (res?.jobId) {
      setItems([]);
      attachJob(res.jobId);
      message.success('批量审计已开始，弹窗可随时关闭，任务后台继续');
    }
  };

  const handleLaunch = async () => {
    if (projectId == null) return;
    setLaunching(true);
    try {
      // 入口保底：从未扫描的项目没有 SAST 命中缺陷，AI 审计会得到 0 条候选的空批次；
      // 先自动发起全量 SAST 扫描并等待完成，再进入审计批次（SAST 底座语义）
      let firstScan = false;
      try {
        const defaults = await fetchScanTaskDefaults(projectId);
        firstScan = defaults?.firstScan === true;
      } catch { /* 检查失败不阻断：按现状直接发起，空批次提示兜底 */ }
      if (firstScan) {
        const task = await createScanTask({
          projectId,
          revision: 'latest',
          force: true,
          triggerSource: 'ai-audit-prescan',
          scanMode: 'full',
        });
        setPreScan({ taskId: task.id });
        const final = await pollScanTaskUntilDone(
          task.id,
          (p) => setPreScan((prev) => (prev
            ? { ...prev, label: formatScanStatusLabel(p.stage, 'sast', p.progressPercent, p.message) }
            : prev)),
          { maxWaitMs: 30 * 60 * 1000 }
        );
        if (String(final.status || '').toLowerCase() !== 'success') {
          setPreScan({ taskId: task.id, error: final.errorMessage || `扫描未成功结束（${final.status}）` });
          setLaunching(false);
          return;
        }
        setPreScan({ taskId: task.id, label: 'SAST 扫描完成，正在发起审计批次…' });
      }
      await startBatchJob();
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
    padding: 16,
    borderRadius: tokens.radius.md,
    border: `1px solid ${tokens.color.border.subtle}`,
    background: tokens.color.bg.surface,
    marginBottom: 12,
  };
  const statusMeta = JOB_STATUS_META[jobStatus?.status ?? ''] ?? { color: 'default', label: jobStatus?.status ?? '—' };
  const titleSuffix = projectName ? ` · ${projectName}` : '';

  // footer 随阶段变化：确认（取消/开始审计）→ 执行中（后台运行）→ 终态（查看结果/关闭）
  // 终态主 CTA 指向漏洞审计页：AI 结论在那里逐条呈现；无结论产出（全跳过/失败/0 条）时不提供跳转
  const hasAuditedResults = (jobStatus?.processedCount ?? 0) > 0;
  const canViewAuditResult = onViewAuditResult != null && hasAuditedResults;
  let footer: React.ReactNode = null;
  if (!restoring && jobStatus == null) {
    footer = [
      <Button key="cancel" onClick={onClose}>取消</Button>,
      <Button
        key="launch"
        type="primary"
        icon={<PlayCircleOutlined />}
        loading={launching}
        disabled={projectId == null}
        onClick={handleLaunch}
      >
        开始审计
      </Button>,
    ];
  } else if (running) {
    footer = <Button key="background" onClick={onClose}>后台运行</Button>;
  } else if (jobStatus != null) {
    footer = [
      <Button key="close" onClick={onClose} type={canViewAuditResult ? 'default' : 'primary'}>
        关闭
      </Button>,
      ...(canViewAuditResult ? [
        <Button
          key="view-audit"
          type="primary"
          icon={<FileSearchOutlined />}
          onClick={() => { onClose(); onViewAuditResult(); }}
        >
          在漏洞审计页查看结果
        </Button>,
      ] : []),
    ];
  }

  return (
    <Modal
      open={open}
      onCancel={onClose}
      footer={footer}
      width={jobStatus == null ? 520 : 880}
      title={`${jobStatus == null ? '发起批量审计' : '批量审计'}${titleSuffix}`}
      styles={{ body: { paddingTop: 16 } }}
    >
      {restoring && (
        <div style={{ textAlign: 'center', padding: '24px 0' }}>
          <Spin /><Text type="secondary" style={{ marginLeft: 10, fontSize: 12 }}>正在检查进行中的批次…</Text>
        </div>
      )}

      {/* 发起前：极简确认 */}
      {!restoring && jobStatus == null && (
        <div>
          <Text style={{ fontSize: 14, display: 'block' }}>
            将对该项目的全部 SAST 命中缺陷执行 AI 批量审计。
          </Text>
          <Space size={8} wrap style={{ marginTop: 12 }}>
            <Tag style={{ margin: 0 }}>
              {configMode === 'full' ? '全量重审' : '增量（跳过已审计）'}
            </Tag>
            <Text type="secondary" style={{ fontSize: 12 }}>
              模式跟随项目配置 · 并发由系统自动分配 · 任务后台持久化，可随时关闭弹窗
            </Text>
          </Space>
          {preScan?.error ? (
            <Alert
              type="warning"
              showIcon
              style={{ marginTop: 12 }}
              message="前置 SAST 扫描未完成，审计批次未发起"
              description={preScan.error}
              action={(
                <Space direction="vertical" size={4}>
                  <Button size="small" type="primary" onClick={() => { setPreScan(null); handleLaunch(); }}>
                    重试扫描
                  </Button>
                  <Button
                    size="small"
                    onClick={() => {
                      setPreScan(null);
                      startBatchJob().catch((err) => message.error(
                        '发起失败：' + (err instanceof Error ? err.message : String(err))
                      ));
                    }}
                  >
                    跳过扫描直接审计
                  </Button>
                </Space>
              )}
            />
          ) : preScan ? (
            <Alert
              type="info"
              showIcon
              style={{ marginTop: 12 }}
              message="项目尚未执行 SAST 扫描，正在自动补扫（AI 审计以 SAST 命中缺陷为输入）"
              description={preScan.label || '正在创建扫描任务…'}
            />
          ) : null}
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
            {running && (
              <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 8 }}>
                任务已持久化：关闭弹窗后台继续，重新打开自动接续
              </Text>
            )}
            {jobStatus.errorMessage && (
              <Alert type="error" showIcon message="批次执行失败" description={jobStatus.errorMessage} style={{ marginTop: 8 }} />
            )}
            {!running && jobStatus.status === 'success' && (jobStatus.totalCount ?? 0) === 0 && (
              <HoverExpandAlert
                type="info"
                style={{ marginTop: 8 }}
                message="本批次没有待审计的缺陷"
                description="该批次未纳入任何缺陷候选：项目可能尚无 SAST 命中缺陷（AI 审计只处理「命中且含调用链」的缺陷），或增量模式下均已有审计结论。若项目从未扫描，点「再次发起」会自动先执行全量 SAST 扫描；或在项目配置中将「默认扫描模式」改为全量扫描后重新发起。"
              />
            )}
            {!running && (
              <Space style={{ marginTop: 12 }}>
                <BatchReportModal projectId={String(projectId ?? '')} size="middle" />
                <Button onClick={() => { setJobStatus(null); setJobId(null); setItems([]); }}>
                  再次发起
                </Button>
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
              <div style={{ maxHeight: 300, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 }}>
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
    </Modal>
  );
};

export default BatchExecutionPanel;
