/**
 * 批量审计动态会话视图——批次 job 的实时过程面板，嵌在 AI 审计工作台消息区（scene=batch_audit:{jobId}）。
 * 实时链：GET /hit-defects/jobs/{id} 轮询兜底（进度百分比/终态收口）；
 *        GET /hit-defects?jobId=&projectId= SSE（processing/message 思考流/tool 工具帧/终态事件）。
 * 回放链：终态冷进入（刷新/切回历史会话）经 /chat/history?sessionId= 读取
 *        BatchAuditSessionRecorder 落库的消息（batch_event / batch_defect + thinking + toolTrace）。
 * 视觉语言沿用工作台：thinking 折叠 + 打字光标语义、工具卡片（running→done/error）、antd Progress。
 */
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert, Button, Descriptions, Progress, Space, Spin, Tag, Typography, message as antdMessage,
} from 'antd';
import { StopOutlined, ThunderboltOutlined } from '@ant-design/icons';
import { createAuthEventSource, get, post } from '../utils/api';
import { buildAiAuditTokens } from '../themes/aiAuditStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { formatMs, toolIcon, toolLabel } from '../utils/toolTimeline';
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
}

type ToolTraceEntry = {
  seq: number;
  turn?: number;
  tool: string;
  status: 'running' | 'done' | 'error';
  durationMs?: number;
  error?: string;
};

type DefectStatus = 'auditing' | 'saved' | 'failed' | 'skipped';

/** 实时缺陷块（按 defectId 分组 upsert；并发缺陷交错按 activeDefectId 天然消解） */
interface DefectBlock {
  kind: 'defect';
  key: string;
  defectId?: number;
  title: string;
  meta?: string;
  status: DefectStatus;
  conclusion?: string | null;
  thinking: string;
  thinkingLive: boolean;
  answer: string;
  toolTrace: ToolTraceEntry[];
  seqBase: number;
}

interface EventRow {
  kind: 'event';
  key: string;
  text: string;
  tone: 'info' | 'success' | 'error' | 'muted';
  ts: string;
}

/** 回放消息行（终态冷进入，来自 ai_chat_messages） */
interface ReplayRow {
  kind: 'replay';
  key: string;
  text: string;
  thinking?: string;
  toolTrace: ToolTraceEntry[];
}

type FeedItem = DefectBlock | EventRow | ReplayRow;

const JOB_STATUS_META: Record<string, { color: string; label: string }> = {
  pending: { color: 'default', label: '排队中' },
  running: { color: 'processing', label: '执行中' },
  success: { color: 'success', label: '已完成' },
  failed: { color: 'error', label: '失败' },
  cancelled: { color: 'warning', label: '已取消' },
};

const DEFECT_STATUS_META: Record<DefectStatus, { icon: string; label: string; tone: 'accent' | 'green' | 'red' | 'muted' }> = {
  auditing: { icon: '⏳', label: '审计中', tone: 'accent' },
  saved: { icon: '✓', label: '已回写', tone: 'green' },
  failed: { icon: '✗', label: '失败', tone: 'red' },
  skipped: { icon: '⏭', label: '跳过', tone: 'muted' },
};

const isTerminal = (s?: string | null) => s === 'success' || s === 'failed' || s === 'cancelled';

const conclusionText = (raw?: string | null): string | null => {
  if (raw == null) return null;
  const v = String(raw);
  if (v === 'true' || v.includes('存在漏洞')) return '存在漏洞';
  if (v === 'false' || v.includes('不是漏洞') || v.includes('误报')) return '误报/无风险';
  if (v.includes('复核')) return '需人工复核';
  return v.length > 30 ? v.slice(0, 30) + '…' : v;
};

const nowHHMMSS = () => {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
};

export interface BatchAuditSessionViewProps {
  sessionId: number;
  jobId: number;
  projectId: number;
  /** 终态「在漏洞审计页查看结果」入口（由宿主页面构建，含权限判断） */
  onViewAuditResult?: () => void;
}

const BatchAuditSessionView: React.FC<BatchAuditSessionViewProps> = ({
  sessionId, jobId, projectId, onViewAuditResult,
}) => {
  const themeTokens = useThemeTokens();
  const T = useMemo(() => buildAiAuditTokens(themeTokens), [themeTokens]);

  const [jobStatus, setJobStatus] = useState<JobStatusInfo | null>({ jobId, status: 'running' });
  const [items, setItems] = useState<FeedItem[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);

  const pollRef = useRef<number | null>(null);
  const esRef = useRef<EventSource | null>(null);
  const feedRef = useRef<HTMLDivElement | null>(null);
  const nearBottomRef = useRef(true);

  const running = jobStatus == null || !isTerminal(jobStatus.status);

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

  // 自动跟随：仅当用户本来就在底部附近才滚动（思考流高频更新不打断上翻回看）
  useEffect(() => {
    const el = feedRef.current;
    if (el && nearBottomRef.current) {
      el.scrollTop = el.scrollHeight;
    }
  }, [items]);

  const pushEvent = useCallback((text: string, tone: EventRow['tone']) => {
    setItems((prev) => [...prev, {
      kind: 'event',
      key: `ev-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      text, tone, ts: nowHHMMSS(),
    }]);
  }, []);

  const upsertDefect = useCallback((defectId: number | null, patch: (b: DefectBlock) => DefectBlock, seedTitle?: string) => {
    if (defectId == null || !Number.isFinite(defectId)) return;
    setItems((prev) => {
      const idx = prev.findIndex((x) => x.kind === 'defect' && x.defectId === defectId);
      if (idx >= 0) {
        const next = [...prev];
        next[idx] = patch(next[idx] as DefectBlock);
        return next;
      }
      const seed: DefectBlock = {
        kind: 'defect',
        key: `def-${defectId}-${Date.now()}`,
        defectId,
        title: seedTitle ?? `缺陷 #${defectId}`,
        status: 'auditing',
        thinking: '',
        thinkingLive: false,
        answer: '',
        toolTrace: [],
        seqBase: 0,
      };
      return [...prev, patch(seed)];
    });
  }, []);

  const appendToolTrace = useCallback((defectId: number | null, entry: Omit<ToolTraceEntry, 'seq'>) => {
    if (defectId == null || !Number.isFinite(defectId)) return;
    upsertDefect(defectId, (b) => ({
      ...b,
      seqBase: b.seqBase + 1,
      toolTrace: [...b.toolTrace, { ...entry, seq: b.seqBase + 1 }],
    }));
  }, [upsertDefect]);

  // 终态冷进入：拉会话历史回放（BatchAuditSessionRecorder 落库的 batch_event / batch_defect 消息）
  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const data = await get<{ messages?: Array<Record<string, unknown>> }>(
        `/api/ai-audit/chat/history?projectId=${projectId}&sessionId=${sessionId}`
      );
      const rows: FeedItem[] = (data?.messages ?? [])
        .filter((m) => typeof m.content === 'string' && String(m.content).trim().length > 0)
        .map((m, i) => ({
          kind: 'replay' as const,
          key: `rp-${i}`,
          text: String(m.content),
          thinking: typeof m.thinking === 'string' && m.thinking.trim() ? m.thinking : undefined,
          toolTrace: Array.isArray(m.toolTrace)
            ? (m.toolTrace as ToolTraceEntry[]).map((t, j) => ({ ...t, seq: t.seq ?? j + 1 }))
            : [],
        }));
      setItems(rows);
    } catch {
      // 回放失败不阻断：job 状态与统计仍可从轮询接口看到
    } finally {
      setLoadingHistory(false);
    }
  }, [projectId, sessionId]);

  // SSE 实时事件 → 过程流
  const subscribeJob = useCallback(() => {
    closeSse();
    const es = createAuthEventSource(`/api/ai-audit/hit-defects?jobId=${jobId}&projectId=${projectId}`);
    esRef.current = es;
    const parse = (e: Event): Record<string, unknown> | null => {
      try { return JSON.parse((e as MessageEvent).data); } catch { return null; }
    };
    const num = (v: unknown): number | null => {
      const n = typeof v === 'number' ? v : Number(v);
      return Number.isFinite(n) ? n : null;
    };
    const defectTitle = (d: Record<string, unknown>, fallbackId: number): string => {
      const defect = d.defect && typeof d.defect === 'object' ? d.defect as Record<string, unknown> : undefined;
      return String(defect?.name || defect?.type || `缺陷 #${fallbackId}`);
    };

    es.addEventListener('start', () => pushEvent('开始获取漏洞数据…', 'info'));
    es.addEventListener('stats', (e) => {
      const d = parse(e);
      if (!d) return;
      const total = num(d.pathTotal) ?? num(d.total);
      pushEvent(total != null ? `共 ${total} 条待审计` : '统计已更新', 'info');
    });
    es.addEventListener('processing', (e) => {
      const d = parse(e);
      if (!d) return;
      const defectId = num(d.defectId);
      if (defectId == null) return;
      const defect = d.defect && typeof d.defect === 'object' ? d.defect as Record<string, unknown> : undefined;
      upsertDefect(defectId, (b) => ({
        ...b,
        title: b.title.startsWith('缺陷 #') ? defectTitle(d, defectId) : b.title,
        meta: [defect?.file, defect?.severity].filter(Boolean).map(String).join(' · ') || b.meta,
        status: b.status === 'auditing' ? 'auditing' : b.status,
      }), defectTitle(d, defectId));
    });
    es.addEventListener('message', (e) => {
      const d = parse(e);
      if (!d) return;
      const defectId = num(d.activeDefectId);
      if (defectId == null) return;
      const ev = String(d.event ?? 'message');
      const thinking = typeof d.thinking === 'string' ? d.thinking : '';
      const answer = typeof d.answer === 'string' ? d.answer : '';
      if (ev === 'thinking_start') {
        upsertDefect(defectId, (b) => ({ ...b, thinkingLive: true }));
        return;
      }
      if (ev === 'message_complete') {
        upsertDefect(defectId, (b) => ({ ...b, thinkingLive: false }));
        return;
      }
      upsertDefect(defectId, (b) => ({
        ...b,
        thinking: thinking ? b.thinking + thinking : b.thinking,
        answer: answer ? b.answer + answer : b.answer,
      }));
    });
    es.addEventListener('tool', (e) => {
      const d = parse(e);
      if (!d) return;
      const defectId = num(d.defectId) ?? num(d.activeDefectId);
      const tool = String(d.toolName ?? d.tool ?? '').trim();
      if (!tool) return;
      appendToolTrace(defectId, {
        turn: num(d.turn) ?? undefined,
        tool,
        status: d.success === false ? 'error' : 'done',
        durationMs: num(d.durationMs) ?? undefined,
      });
    });
    const onSettled = (status: DefectStatus) => (e: Event) => {
      const d = parse(e);
      if (!d) return;
      const defectId = num(d.defectId);
      if (defectId == null) return;
      const conclusion = d.aiAuditConclusion != null
        ? conclusionText(String(d.aiAuditConclusion))
        : d.isVulnerable != null ? conclusionText(String(d.isVulnerable))
        : d.reason != null ? conclusionText(String(d.reason))
        : d.error != null ? conclusionText(String(d.error)) : null;
      upsertDefect(defectId, (b) => ({
        ...b,
        title: b.title.startsWith('缺陷 #') ? defectTitle(d, defectId) : b.title,
        status,
        conclusion: conclusion ?? b.conclusion,
        thinkingLive: false,
      }), defectTitle(d, defectId));
    };
    es.addEventListener('ai_audit_saved', onSettled('saved'));
    es.addEventListener('ai_audit_path_saved', onSettled('saved'));
    es.addEventListener('skipped', onSettled('skipped'));
    es.addEventListener('failed', onSettled('failed'));
    es.addEventListener('audit_done', (e) => {
      const d = parse(e);
      const parts = d != null
        ? [`完成 ${num(d.processed) ?? 0}`, `跳过 ${num(d.skippedCount) ?? 0}`, `失败 ${num(d.failedCount) ?? 0}`, `总数 ${num(d.total) ?? 0}`]
        : [];
      pushEvent(`批次结束：${parts.join(' / ')}`, String(d?.status) === 'cancelled' ? 'muted' : 'success');
      closeSse();
    });
    es.addEventListener('job_snapshot', (e) => {
      const d = parse(e);
      if (d?.status != null) setJobStatus({ ...(d as unknown as JobStatusInfo), jobId });
    });
    es.addEventListener('error', () => { /* SSE 断开：轮询兜底 */ });
  }, [appendToolTrace, closeSse, jobId, projectId, pushEvent, upsertDefect]);

  // 轮询兜底：进度百分比 + 终态收口
  const pollJob = useCallback(() => {
    stopPolling();
    pollRef.current = window.setInterval(() => {
      get<JobStatusInfo>(`/api/ai-audit/hit-defects/jobs/${jobId}`)
        .then((st) => {
          if (st == null) return;
          setJobStatus({ ...st, jobId });
          if (isTerminal(st.status)) {
            stopPolling();
            closeSse();
          }
        })
        .catch(() => { /* 单次失败忽略 */ });
    }, 2000);
  }, [closeSse, jobId, stopPolling]);

  // 挂载：查 job 状态分流——运行中订阅+轮询；终态回放历史
  useEffect(() => {
    let active = true;
    get<JobStatusInfo>(`/api/ai-audit/hit-defects/jobs/${jobId}`)
      .then((st) => {
        if (!active) return;
        if (st != null) setJobStatus({ ...st, jobId });
        if (st == null || isTerminal(st?.status)) {
          void loadHistory();
        } else {
          subscribeJob();
          pollJob();
        }
      })
      .catch(() => { if (active) void loadHistory(); });
    return () => {
      active = false;
      stopPolling();
      closeSse();
    };
  }, [jobId, loadHistory, pollJob, subscribeJob, closeSse, stopPolling]);

  const handleCancel = async () => {
    try {
      await post(`/api/ai-audit/hit-defects/jobs/${jobId}/cancel`, {});
      antdMessage.info('已请求取消，当前判定完成后停止');
    } catch {
      antdMessage.error('取消请求失败');
    }
  };

  // ── 渲染 ─────────────────────────────────────────────────────────────────
  const renderToolTrace = (entries: ToolTraceEntry[]) => (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginBottom: 6 }}>
      {entries.map((entry) => {
        const isDone = entry.status === 'done';
        const tone = isDone ? T.green : T.red;
        return (
          <details
            key={entry.seq}
            style={{
              border: `1px solid ${T.borderSub}`,
              borderLeft: `2px solid ${tone}`,
              borderRadius: T.radius,
              background: T.bgSurface,
              padding: '4px 10px',
              fontSize: 11,
              fontFamily: T.fontMono,
            }}
          >
            <summary style={{ cursor: 'pointer', listStyle: 'none', userSelect: 'none', display: 'flex', alignItems: 'center', gap: 8 }}>
              <span style={{ fontSize: 12 }}>{toolIcon(entry.tool)}</span>
              <span style={{ color: T.text, fontWeight: 600 }}>{toolLabel(entry.tool)}</span>
              {entry.turn != null && (
                <span style={{ color: T.textMuted, opacity: 0.7 }}>第 {entry.turn} 轮</span>
              )}
              <span style={{ marginLeft: 'auto', color: tone }}>
                {isDone ? `✓ ${formatMs(entry.durationMs)}` : '✗ 失败'}
              </span>
            </summary>
          </details>
        );
      })}
    </div>
  );

  const renderDefectBlock = (b: DefectBlock) => {
    const meta = DEFECT_STATUS_META[b.status];
    const tone = meta.tone === 'accent' ? T.accent : meta.tone === 'green' ? T.green : meta.tone === 'red' ? T.red : T.textMuted;
    const borderTone = meta.tone === 'accent' ? T.accent : meta.tone === 'green' ? T.green : meta.tone === 'red' ? T.red : T.borderSub;
    return (
      <div
        key={b.key}
        style={{
          border: `1px solid ${T.borderSub}`,
          borderLeft: `3px solid ${borderTone}`,
          borderRadius: T.radiusMd,
          background: T.bgSurface,
          padding: '10px 14px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
          <span style={{ fontSize: 13 }}>
            {b.status === 'auditing' ? <Spin size="small" /> : meta.icon}
          </span>
          {b.defectId != null && <Text code style={{ fontSize: 11, color: T.textSub }}>#{b.defectId}</Text>}
          <Text strong style={{ fontSize: 13, color: T.text, flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {b.title}
          </Text>
          {b.meta && (
            <Text type="secondary" style={{ fontSize: 11, maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {b.meta}
            </Text>
          )}
          <Tag
            color={meta.tone === 'accent' ? 'processing' : meta.tone === 'green' ? 'success' : meta.tone === 'red' ? 'error' : 'default'}
            style={{ margin: 0 }}
          >
            {b.status === 'auditing' ? '审计中' : b.conclusion ?? meta.label}
          </Tag>
        </div>
        {b.toolTrace.length > 0 && renderToolTrace(b.toolTrace)}
        {b.thinking && (
          <details open={b.thinkingLive} style={{ marginBottom: b.answer ? 6 : 0 }}>
            <summary style={{ fontSize: 10, color: T.textMuted, cursor: 'pointer', userSelect: 'none', listStyle: 'none', fontFamily: T.fontMono, letterSpacing: '0.05em' }}>
              {b.thinkingLive ? '▾ thinking…' : '▸ show thinking'}
            </summary>
            <div
              style={{
                marginTop: 6, maxHeight: 220, overflowY: 'auto',
                whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                fontSize: 11, lineHeight: 1.7, color: T.textSub,
                fontFamily: T.fontMono, background: T.bgPanel, borderRadius: T.radius, padding: '8px 10px',
              }}
            >
              {b.thinking}
              {b.thinkingLive && <span style={{ display: 'inline-block', width: 6, height: 12, background: T.accent, marginLeft: 2, animation: 'audit-cursor-blink 1s steps(1) infinite', verticalAlign: 'middle' }} />}
            </div>
          </details>
        )}
        {b.answer && !b.thinking && (
          <Text type="secondary" style={{ fontSize: 11, whiteSpace: 'pre-wrap', display: 'block' }}>
            {b.answer.slice(-600)}
          </Text>
        )}
      </div>
    );
  };

  const renderEventRow = (r: EventRow) => {
    const color = r.tone === 'success' ? T.green : r.tone === 'error' ? T.red : r.tone === 'info' ? T.accent : T.textMuted;
    return (
      <div key={r.key} style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '2px 4px', fontSize: 11, fontFamily: T.fontMono, color: T.textSub }}>
        <span style={{ width: 6, height: 6, borderRadius: '50%', background: color, flexShrink: 0 }} />
        <span>{r.text}</span>
        <span style={{ color: T.textMuted, opacity: 0.55 }}>{r.ts}</span>
      </div>
    );
  };

  const renderReplayRow = (r: ReplayRow) => (
    <div
      key={r.key}
      style={{
        border: `1px solid ${T.borderSub}`,
        borderRadius: T.radiusMd,
        background: T.bgSurface,
        padding: '8px 14px',
        fontSize: 12,
        color: T.text,
        lineHeight: 1.7,
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-word',
      }}
    >
      {r.toolTrace.length > 0 && renderToolTrace(r.toolTrace)}
      {r.thinking && (
        <details style={{ marginBottom: 6 }}>
          <summary style={{ fontSize: 10, color: T.textMuted, cursor: 'pointer', userSelect: 'none', listStyle: 'none', fontFamily: T.fontMono }}>
            ▸ show thinking
          </summary>
          <div style={{ marginTop: 6, maxHeight: 220, overflowY: 'auto', whiteSpace: 'pre-wrap', fontSize: 11, lineHeight: 1.7, color: T.textSub, fontFamily: T.fontMono, background: T.bgPanel, borderRadius: T.radius, padding: '8px 10px' }}>
            {r.thinking}
          </div>
        </details>
      )}
      {r.text}
    </div>
  );

  const statusMeta = JOB_STATUS_META[jobStatus?.status ?? ''] ?? { color: 'default', label: jobStatus?.status ?? '—' };
  const hasAuditedResults = (jobStatus?.processedCount ?? 0) > 0;
  const auditingCount = items.filter((x) => x.kind === 'defect' && x.status === 'auditing').length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}>
      <style>{`@keyframes audit-cursor-blink { 50% { opacity: 0; } }`}</style>

      {/* 进度卡（置顶） */}
      <div
        style={{
          border: `1px solid ${T.borderSub}`,
          borderRadius: T.radiusMd,
          background: T.bgSurface,
          padding: '12px 16px',
          marginBottom: 10,
          flexShrink: 0,
        }}
      >
        <Space style={{ marginBottom: 8 }} size={12} wrap>
          <ThunderboltOutlined style={{ color: T.accent }} />
          <Text strong style={{ color: T.text }}>批量审计会话</Text>
          <Text code style={{ fontSize: 11, color: T.textSub }}>批次 #{jobId}</Text>
          <Tag color={statusMeta.color} style={{ margin: 0 }}>{statusMeta.label}</Tag>
          {jobStatus?.cancelRequested && <Tag color="warning" style={{ margin: 0 }}>取消请求中</Tag>}
          {running && (
            <Button size="small" icon={<StopOutlined />} danger onClick={handleCancel}>取消批次</Button>
          )}
        </Space>
        <Progress
          percent={jobStatus?.progressPercent ?? 0}
          status={jobStatus?.status === 'failed' ? 'exception' : running ? 'active' : 'success'}
        />
        <Descriptions size="small" column={4} style={{ marginTop: 6 }}>
          <Descriptions.Item label="完成">{jobStatus?.processedCount ?? 0}</Descriptions.Item>
          <Descriptions.Item label="总数">{jobStatus?.totalCount ?? '—'}</Descriptions.Item>
          <Descriptions.Item label="跳过">{jobStatus?.skippedCount ?? 0}</Descriptions.Item>
          <Descriptions.Item label="失败">{jobStatus?.failedCount ?? 0}</Descriptions.Item>
        </Descriptions>
        {running && auditingCount > 0 && (
          <Text type="secondary" style={{ fontSize: 12 }}>
            正在审计 {auditingCount} 条缺陷 · 任务后台持久化，可切换会话或离开页面
          </Text>
        )}
        {jobStatus?.errorMessage && (
          <Alert type="error" showIcon message="批次执行失败" description={jobStatus.errorMessage} style={{ marginTop: 8 }} />
        )}
        {!running && (
          <Space style={{ marginTop: 10 }}>
            <BatchReportModal projectId={String(projectId)} size="middle" />
            {onViewAuditResult != null && hasAuditedResults && (
              <Button type="primary" size="middle" onClick={onViewAuditResult}>在漏洞审计页查看结果</Button>
            )}
          </Space>
        )}
      </div>

      {/* 过程流（时间序，最新在下，自动跟随） */}
      <div
        ref={feedRef}
        onScroll={() => {
          const el = feedRef.current;
          if (el) nearBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 120;
        }}
        style={{
          flex: 1, minHeight: 0, overflowY: 'auto',
          display: 'flex', flexDirection: 'column', gap: 8,
          paddingRight: 4,
        }}
      >
        {loadingHistory && (
          <div style={{ textAlign: 'center', padding: '24px 0' }}>
            <Spin /><Text type="secondary" style={{ marginLeft: 10, fontSize: 12 }}>正在载入会话记录…</Text>
          </div>
        )}
        {!loadingHistory && items.length === 0 && (
          <Text type="secondary" style={{ fontSize: 12, padding: '8px 4px' }}>
            {running ? '等待第一批审计事件…' : '本会话无过程记录（历史批次或过程留痕未开启）'}
          </Text>
        )}
        {items.map((item) => {
          if (item.kind === 'defect') return renderDefectBlock(item);
          if (item.kind === 'event') return renderEventRow(item);
          return renderReplayRow(item);
        })}
      </div>
    </div>
  );
};

export default BatchAuditSessionView;
