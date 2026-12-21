/**
 * 批量审计动态会话视图——批次 job 的实时过程面板，嵌在 AI 审计工作台消息区（scene=batch_audit:{jobId}）。
 * 实时链：GET /hit-defects/jobs/{id} 轮询兜底（进度百分比/终态收口）；
 *        GET /hit-defects?jobId=&projectId= SSE（processing/message 思考流/tool 工具帧/终态事件）。
 * 回放链：终态冷进入（刷新/切回历史会话）经 /chat/history?sessionId= 读取
 *        BatchAuditSessionRecorder 落库的消息（batch_event / batch_defect + thinking + toolTrace，
 *        以及收尾总结 batch_summary → 总结卡片）。
 * 收尾：批次结束时后端把本批结论装订成一条 batch_summary 消息（不进 LLM）落库；实时路径在
 *        audit_done 后取这条消息追加到流末尾，冷回放直接按回放行渲染——两条路径同一份数据。
 * 视觉语言沿用工作台：thinking 折叠 + 打字光标语义、工具卡片（running→done/error）、antd Progress。
 *
 * 内存护栏（P0，见《开发设计方案-前端大内容内存崩溃整改.md》§3.2）：
 * - SSE 思考流 chunk 经 keyed stream buffer 合帧（~120ms 批量应用），不再每帧整数组拷贝；
 * - 缺陷终态即弃 thinking/answer 全文（完整结论在块上、完整审计结果在漏洞台账），思考过程按需拉取；
 * - 活跃块实时视图 128KB 尾部护栏（服务端落库本身 20KB 上限，此护栏仅防单条病态长流）；
 * - 事件行超上限折叠最旧为计数行。
 */
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert, Button, Descriptions, Modal, Progress, Space, Spin, Tag, Typography, message as antdMessage,
} from 'antd';
import { CaretRightOutlined, StopOutlined, ThunderboltOutlined } from '@ant-design/icons';
import { createAuthEventSource, get, post } from '../utils/api';
import { buildAiAuditTokens } from '../themes/aiAuditStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { createKeyedStreamBuffer } from '../hooks/useStreamFlush';
import { formatMs, toolIcon, toolLabel } from '../utils/toolTimeline';
import BatchReportModal from './BatchReportModal';
import BlackboardModal from './BlackboardModal';
import BatchSummaryCard from './BatchSummaryCard';
import LazyDetails from './LazyDetails';
import { pickBatchSummary, readBatchSummary, type BatchSummary } from './batchAudit/batchSummary';
import { batchDefectCount, collapseSkippedRows, isSkippedReplayText, type SkippedGroupRow } from './batchAudit/batchReplay';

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
  /** 2026-12 暂停续跑：paused 批次的挂起明细与续跑去向 */
  pausedCount?: number | null;
  budgetMaxTokens?: number | null;
  budgetUsedTokens?: number | null;
  resumedToJobId?: number | null;
  resumedFromJobId?: number | null;
  /** 批次收尾摘要（JSON 字符串，终态才有）：defects 条数 = 本批涉及的漏洞数 */
  resultSummary?: string | null;
}

type ToolTraceEntry = {
  seq: number;
  turn?: number;
  tool: string;
  status: 'running' | 'done' | 'error';
  durationMs?: number;
  error?: string;
};

type DefectStatus = 'auditing' | 'saved' | 'failed' | 'skipped' | 'paused';

/** 实时缺陷块（按 defectId 分组 upsert；并发缺陷交错按 activeDefectId 天然消解） */
interface DefectBlock {
  kind: 'defect';
  key: string;
  defectId?: number;
  title: string;
  meta?: string;
  status: DefectStatus;
  conclusion?: string | null;
  /** 仅 auditing 期间驻留；终态即弃（完整过程服务端留痕，按需拉取） */
  thinking: string;
  thinkingLive: boolean;
  answer: string;
  /** 实时护栏触发过折叠（128KB 尾部保留） */
  thinkingTruncated?: boolean;
  /** 本缺陷出现过流式过程（终态后展示「查看思考过程」入口的条件） */
  streamed?: boolean;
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

/** 事件护栏计数行：超 MAX_EVENT_ROWS 后最旧 event 行折叠进此行（纯 state，无副作用） */
interface CollapsedRow {
  kind: 'collapsed';
  key: string;
  count: number;
}

/** 回放消息行（终态冷进入，来自 ai_chat_messages；summary 视图 thinking 为空、带 defectId 供按需拉取） */
interface ReplayRow {
  kind: 'replay';
  key: string;
  text: string;
  thinking?: string;
  toolTrace: ToolTraceEntry[];
  /** summary 回放行携带（后端 contextMetadataJson.defectId）：按需拉思考过程的定位键 */
  defectId?: number;
}

/** 收尾总结卡片：会话最后一条消息（category=batch_summary）；实时收尾与冷回放同一条数据 */
interface SummaryItem {
  kind: 'summary';
  key: string;
  summary: BatchSummary;
}

type FeedItem = DefectBlock | EventRow | ReplayRow | CollapsedRow | SummaryItem;

const JOB_STATUS_META: Record<string, { color: string; label: string }> = {
  pending: { color: 'default', label: '排队中' },
  running: { color: 'processing', label: '执行中' },
  success: { color: 'success', label: '已完成' },
  failed: { color: 'error', label: '失败' },
  cancelled: { color: 'warning', label: '已取消' },
  // 2026-12 暂停续跑：token 预算熔断挂起（可续跑，未审目标不进人工复核台账）
  paused: { color: 'orange', label: '已暂停·预算熔断' },
};

const DEFECT_STATUS_META: Record<DefectStatus, { icon: string; label: string; tone: 'accent' | 'green' | 'red' | 'muted' }> = {
  auditing: { icon: '⏳', label: '审计中', tone: 'accent' },
  saved: { icon: '✓', label: '已回写', tone: 'green' },
  failed: { icon: '✗', label: '失败', tone: 'red' },
  skipped: { icon: '⏭', label: '跳过', tone: 'muted' },
  // 2026-12 暂停续跑：预算熔断挂起（未审计，待续跑重派）
  paused: { icon: '⏸', label: '预算挂起', tone: 'muted' },
};

const isTerminal = (s?: string | null) =>
  s === 'success' || s === 'failed' || s === 'cancelled' || s === 'paused';

/** 事件行上限：超出折叠最旧为计数行（event 行小，纯极端护栏） */
const MAX_EVENT_ROWS = 2000;
/** 活跃块实时视图护栏：thinking/answer 各自保留尾部上限（服务端落库 20KB/条，此值已超回放保真度） */
const LIVE_GUARD_CHARS = 128 * 1024;
const LIVE_GUARD_MARKER = '…（实时视图超长已折叠，完整过程以服务端留痕为准）\n';

/** 追加并施加实时护栏：超限保留尾部 + 截断标记 */
const appendGuarded = (current: string, delta: string): { text: string; truncated: boolean } => {
  let text = current + delta;
  let truncated = false;
  if (text.length > LIVE_GUARD_CHARS) {
    text = LIVE_GUARD_MARKER + text.slice(-LIVE_GUARD_CHARS);
    truncated = true;
  }
  return { text, truncated };
};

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
  /** 实时路径首次观察到批次终态时触发一次（宿主据此刷新会话列表：转圈/百分比/消息数）；冷进入不触发 */
  onTerminal?: () => void;
  /** 2026-12 暂停续跑：暂停批次续跑成功后触发（宿主切换到新批次会话） */
  onResumed?: (newJobId: number, chatSessionId: number | null) => void;
}

const BatchAuditSessionView: React.FC<BatchAuditSessionViewProps> = ({
  sessionId, jobId, projectId, onViewAuditResult, onTerminal, onResumed,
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
  /** 收尾总结已入流（实时路径只追加一次）与取总结在途标记；重试定时器卸载时清掉 */
  const summaryLoadedRef = useRef(false);
  const summaryLoadingRef = useRef(false);
  const summaryRetryTimerRef = useRef<number | null>(null);
  /** 终态回调只触发一次；回调经 ref 转发——宿主传内联函数不会引起 SSE 重订阅 */
  const terminalFiredRef = useRef(false);
  const onTerminalRef = useRef(onTerminal);
  useEffect(() => { onTerminalRef.current = onTerminal; }, [onTerminal]);
  /** SSE 思考流合帧缓冲（惰性初始化：flush 回调引用 upsertDefect，定义见下） */
  const streamBufRef = useRef<ReturnType<typeof createKeyedStreamBuffer<number, { thinking: string; answer: string }>> | null>(null);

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
  useEffect(() => () => {
    stopPolling();
    closeSse();
    if (summaryRetryTimerRef.current != null) window.clearTimeout(summaryRetryTimerRef.current);
    streamBufRef.current?.dispose();
  }, [stopPolling, closeSse]);

  // 自动跟随：仅当用户本来就在底部附近才滚动（思考流高频更新不打断上翻回看）
  useEffect(() => {
    const el = feedRef.current;
    if (el && nearBottomRef.current) {
      el.scrollTop = el.scrollHeight;
    }
  }, [items]);

  const pushEvent = useCallback((text: string, tone: EventRow['tone']) => {
    setItems((prev) => {
      const next = [...prev, {
        kind: 'event' as const,
        key: `ev-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        text, tone, ts: nowHHMMSS(),
      }];
      // 护栏（纯函数）：event 行超上限时丢弃最旧一行，计数落到置顶 collapsed 行
      let events = 0;
      let collapsedIdx = -1;
      let collapsedCount = 0;
      for (let i = 0; i < next.length; i += 1) {
        const it = next[i];
        if (it.kind === 'event') events += 1;
        else if (it.kind === 'collapsed') {
          collapsedIdx = i;
          collapsedCount = it.count;
        }
      }
      if (events <= MAX_EVENT_ROWS) return next;
      let droppedOldest = false;
      const capped = next.filter((it) => {
        if (!droppedOldest && it.kind === 'event') {
          droppedOldest = true;
          return false;
        }
        return true;
      });
      if (collapsedIdx >= 0) {
        capped[collapsedIdx] = { kind: 'collapsed', key: 'collapsed-events', count: collapsedCount + 1 };
      } else {
        capped.unshift({ kind: 'collapsed', key: 'collapsed-events', count: 1 });
      }
      return capped;
    });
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
        title: seedTitle ?? `漏洞 #${defectId}`,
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

  // SSE 思考流合帧缓冲：thinking/answer chunk 按 defectId 聚合批量应用（upsertDefect 引用稳定，惰性建一次）
  if (streamBufRef.current == null) {
    streamBufRef.current = createKeyedStreamBuffer<number, { thinking: string; answer: string }>((grouped) => {
      grouped.forEach((chunks, defectId) => {
        const thinking = chunks.map((c) => c.thinking).join('');
        const answer = chunks.map((c) => c.answer).join('');
        upsertDefect(defectId, (b) => {
          const t = thinking ? appendGuarded(b.thinking, thinking) : null;
          const a = answer ? appendGuarded(b.answer, answer) : null;
          return {
            ...b,
            streamed: true,
            thinking: t ? t.text : b.thinking,
            thinkingTruncated: t?.truncated || b.thinkingTruncated,
            answer: a ? a.text : b.answer,
          };
        });
      });
    });
  }
  const streamBuf = streamBufRef.current;

  // 终态冷进入：拉会话历史回放（BatchAuditSessionRecorder 落库的 batch_event / batch_defect 消息）。
  // P1：view=summary 只取最近 100 条轻量摘要（thinking/toolTrace 不进 state），
  // 单缺陷思考过程由「查看思考过程」按 defectId&view=full 按需拉取
  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    // 回放前清掉实时合帧缓冲的残帧（KeyedStreamBuffer 的清空入口是 dispose：停表并丢弃全部缓冲）
    streamBufRef.current?.dispose();
    try {
      const data = await get<{ messages?: Array<Record<string, unknown>> }>(
        `/api/ai-audit/chat/history?projectId=${projectId}&sessionId=${sessionId}&page=0&size=100&view=summary`
      );
      const rows: FeedItem[] = (data?.messages ?? [])
        .filter((m) => typeof m.content === 'string' && String(m.content).trim().length > 0)
        .map((m, i) => {
          // 收尾总结行 → 总结卡片；summary 不可用（旧消息 / 元数据损坏）时退回普通文本行
          const summary = readBatchSummary(m);
          if (summary != null) {
            return { kind: 'summary' as const, key: `sum-${typeof m.id === 'number' ? m.id : i}`, summary };
          }
          return {
            kind: 'replay' as const,
            key: `rp-${i}`,
            text: String(m.content),
            thinking: typeof m.thinking === 'string' && m.thinking.trim() ? m.thinking : undefined,
            toolTrace: Array.isArray(m.toolTrace)
              ? (m.toolTrace as ToolTraceEntry[]).map((t, j) => ({ ...t, seq: t.seq ?? j + 1 }))
              : [],
            defectId: typeof m.defectId === 'number' ? m.defectId : undefined,
          };
        });
      setItems(rows);
    } catch {
      // 回放失败不阻断：job 状态与统计仍可从轮询接口看到
    } finally {
      setLoadingHistory(false);
    }
  }, [projectId, sessionId]);

  const fetchSummary = useCallback(async (): Promise<BatchSummary | null> => {
    try {
      const data = await get<{ messages?: Array<Record<string, unknown>> }>(
        `/api/ai-audit/chat/history?projectId=${projectId}&sessionId=${sessionId}&page=0&size=5&view=summary`
      );
      return pickBatchSummary(data?.messages ?? []);
    } catch {
      return null;
    }
  }, [projectId, sessionId]);

  // 实时收尾：取落库的收尾总结（category=batch_summary，会话最后一条消息）追加到流末尾。
  // 总结消息与 SSE audit_done 几乎同时落库，首次取不到时稍后重试一次；再取不到保持静默——
  // SSE 的「批次结束」计数行仍在，批次失败（没有 onDone）本来就没有总结
  const loadSummary = useCallback(async () => {
    // SSE audit_done 与轮询终态可能前后脚都触发：在途去重，成功后再由 summaryLoadedRef 挡住
    if (summaryLoadedRef.current || summaryLoadingRef.current) return;
    summaryLoadingRef.current = true;
    try {
      const apply = (summary: BatchSummary) => {
        summaryLoadedRef.current = true;
        setItems((prev) => (prev.some((x) => x.kind === 'summary')
          ? prev
          : [...prev, { kind: 'summary' as const, key: `sum-${Date.now()}`, summary }]));
      };
      const first = await fetchSummary();
      if (first != null) {
        apply(first);
        return;
      }
      await new Promise<void>((resolve) => {
        summaryRetryTimerRef.current = window.setTimeout(resolve, 1200);
      });
      const second = await fetchSummary();
      if (second != null) apply(second);
    } finally {
      summaryLoadingRef.current = false;
    }
  }, [fetchSummary]);

  const fireTerminal = useCallback(() => {
    if (terminalFiredRef.current) return;
    terminalFiredRef.current = true;
    onTerminalRef.current?.();
  }, []);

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
    // 占位标题：新会话写「漏洞 #id」；历史会话与后端会话记录器写的仍是「缺陷 #id」，两种都要认
    const PLACEHOLDER_TITLE = /^(漏洞|缺陷) #/;
    const defectTitle = (d: Record<string, unknown>, fallbackId: number): string => {
      const defect = d.defect && typeof d.defect === 'object' ? d.defect as Record<string, unknown> : undefined;
      return String(defect?.name || defect?.type || `漏洞 #${fallbackId}`);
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
        title: PLACEHOLDER_TITLE.test(b.title) ? defectTitle(d, defectId) : b.title,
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
      // 流式增量走合帧缓冲：~120ms 按 defectId 聚合批量应用，不再每帧整数组拷贝
      if (thinking || answer) {
        streamBuf.push(defectId, { thinking, answer });
      }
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
      // 终态即弃全文：thinking/answer 清空（缓冲中的残帧一并丢弃），完整过程服务端留痕；
      // streamed 标记保留，供「查看思考过程」入口（按需拉取）
      streamBuf.drop(defectId);
      upsertDefect(defectId, (b) => ({
        ...b,
        title: PLACEHOLDER_TITLE.test(b.title) ? defectTitle(d, defectId) : b.title,
        status,
        conclusion: conclusion ?? b.conclusion,
        thinkingLive: false,
        thinking: '',
        thinkingTruncated: false,
        answer: '',
      }), defectTitle(d, defectId));
    };
    es.addEventListener('ai_audit_saved', onSettled('saved'));
    es.addEventListener('ai_audit_path_saved', onSettled('saved'));
    // 2026-12 暂停续跑：熔断挂起行经 skipped 事件透传（payload.status=paused），落 paused 态
    es.addEventListener('skipped', (e: Event) => {
      const d = parse(e);
      onSettled(String(d?.status) === 'paused' ? 'paused' : 'skipped')(e);
    });
    es.addEventListener('failed', onSettled('failed'));
    es.addEventListener('audit_done', (e) => {
      const d = parse(e);
      const pausedDone = String(d?.status) === 'paused';
      // 批次以 failed 收尾（如门禁未过）：目标可能全部审成功，这一行不能还是绿色的「批次结束」
      const failedDone = String(d?.status) === 'failed';
      const parts = d != null
        ? [`完成 ${num(d.processed) ?? 0}`, `跳过 ${num(d.skippedCount) ?? 0}`, `失败 ${num(d.failedCount) ?? 0}`,
            pausedDone ? `挂起 ${num(d.pausedCount) ?? 0}` : '', `总数 ${num(d.total) ?? 0}`].filter(Boolean)
        : [];
      const reason = typeof d?.reason === 'string' ? d.reason.trim() : '';
      if (failedDone) {
        pushEvent(`批次未完成：${parts.join(' / ')}${reason ? `——${reason}` : ''}`, 'error');
      } else {
        pushEvent(
          pausedDone ? `批次暂停（预算熔断）：${parts.join(' / ')}` : `批次结束：${parts.join(' / ')}`,
          String(d?.status) === 'cancelled' ? 'muted' : pausedDone ? 'info' : 'success',
        );
      }
      streamBuf.flush();
      closeSse();
      fireTerminal();
      void loadSummary();
    });
    es.addEventListener('job_snapshot', (e) => {
      const d = parse(e);
      if (d?.status == null) return;
      setJobStatus({ ...(d as unknown as JobStatusInfo), jobId });
      // 订阅时批次已终态（挂载查询与订阅之间跑完）：SSE 不会再有过程帧，直接切冷回放。
      // 这等价于冷进入：不算「刚跑完」，随后的 audit_done 不再触发终态回调
      if (isTerminal(String(d.status))) {
        terminalFiredRef.current = true;
        closeSse();
        stopPolling();
        void loadHistory();
      }
    });
    es.addEventListener('error', () => { /* SSE 断开：轮询兜底 */ });
  }, [appendToolTrace, closeSse, fireTerminal, jobId, loadHistory, loadSummary, projectId, pushEvent,
    stopPolling, streamBuf, upsertDefect]);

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
            fireTerminal();
            void loadSummary();
          }
        })
        .catch(() => { /* 单次失败忽略 */ });
    }, 2000);
  }, [closeSse, fireTerminal, jobId, loadSummary, stopPolling]);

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
      antdMessage.info(jobStatus?.status === 'paused'
        ? '已放弃续跑：挂起目标已转人工复核（预算熔断分桶）'
        : '已请求取消，当前判定完成后停止');
      // 2026-12 暂停续跑：暂停批次的取消（放弃续跑转人工）是同步完成的——本地刷新状态，
      // 否则暂停态已停轮询，进度卡会一直停留在「已暂停」直到手动刷新
      try {
        const st = await get<JobStatusInfo>(`/api/ai-audit/hit-defects/jobs/${jobId}`);
        if (st != null) setJobStatus({ ...st, jobId });
      } catch { /* 刷新失败不影响取消结果 */
      }
    } catch {
      antdMessage.error('取消请求失败');
    }
  };

  /** 2026-12 暂停续跑：续跑挂起批次——派生新批次只重派挂起路径，预算窗口重新起算 */
  const handleResume = async () => {
    try {
      const res = await post<{ jobId?: number; chatSessionId?: number | null }>(
        `/api/ai-audit/hit-defects/jobs/${jobId}/resume`, {});
      if (res?.jobId) {
        antdMessage.success(`已续跑为新批次 #${res.jobId}（仅重派挂起项，预算重新计）`);
        onResumed?.(res.jobId, res.chatSessionId ?? null);
      }
    } catch {
      antdMessage.error('续跑失败（批次可能已被续跑或取消）');
    }
  };

  /** 终态缺陷块「查看思考过程」：按需从会话留痕拉取（服务端 thinking ≤20KB/条，view=full 只回该缺陷） */
  const [thinkingDetail, setThinkingDetail] = useState<Record<number, { loading: boolean; thinking?: string; toolTrace?: ToolTraceEntry[]; error?: boolean }>>({});
  const handleLoadThinking = useCallback(async (defectId: number) => {
    if (thinkingDetail[defectId]?.loading) return;
    setThinkingDetail((prev) => ({ ...prev, [defectId]: { loading: true } }));
    try {
      const data = await get<{ messages?: Array<Record<string, unknown>> }>(
        `/api/ai-audit/chat/history?projectId=${projectId}&sessionId=${sessionId}&defectId=${defectId}&view=full`,
      );
      const rows = data?.messages ?? [];
      const target = rows.find((m) => typeof m.thinking === 'string' && String(m.thinking).trim().length > 0)
        ?? rows.find((m) => Array.isArray(m.toolTrace) && (m.toolTrace as unknown[]).length > 0);
      setThinkingDetail((prev) => ({
        ...prev,
        [defectId]: {
          loading: false,
          thinking: typeof target?.thinking === 'string' ? target.thinking : undefined,
          toolTrace: Array.isArray(target?.toolTrace) ? target.toolTrace as ToolTraceEntry[] : undefined,
        },
      }));
    } catch {
      setThinkingDetail((prev) => ({ ...prev, [defectId]: { loading: false, error: true } }));
    }
  }, [projectId, sessionId, thinkingDetail]);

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
        {b.thinkingTruncated && b.thinking && (
          <Text type="secondary" style={{ fontSize: 10, display: 'block', marginBottom: 2 }}>
            实时视图超长已折叠（保留尾部），完整过程以服务端留痕为准
          </Text>
        )}
        {b.thinking && (
          <LazyDetails
            open={b.thinkingLive}
            style={{ marginBottom: b.answer ? 6 : 0 }}
            summary={b.thinkingLive ? '▾ thinking…' : '▸ show thinking'}
            summaryStyle={{ fontSize: 10, color: T.textMuted, fontFamily: T.fontMono, letterSpacing: '0.05em' }}
          >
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
          </LazyDetails>
        )}
        {/* 终态块：思考过程不驻留，按需拉取（服务端留痕 ≤20KB/条） */}
        {b.status !== 'auditing' && b.streamed && b.defectId != null && (() => {
          const detail = thinkingDetail[b.defectId];
          if (detail?.thinking || detail?.toolTrace?.length) {
            return (
              <LazyDetails
                style={{ marginBottom: 6 }}
                summary="▸ show thinking（已加载）"
                summaryStyle={{ fontSize: 10, color: T.textMuted, fontFamily: T.fontMono }}
              >
                {detail.toolTrace && detail.toolTrace.length > 0 && renderToolTrace(detail.toolTrace)}
                {detail.thinking && (
                  <div style={{ marginTop: 6, maxHeight: 220, overflowY: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-word', fontSize: 11, lineHeight: 1.7, color: T.textSub, fontFamily: T.fontMono, background: T.bgPanel, borderRadius: T.radius, padding: '8px 10px' }}>
                    {detail.thinking}
                  </div>
                )}
              </LazyDetails>
            );
          }
          if (detail?.loading) {
            return <Text type="secondary" style={{ fontSize: 10, display: 'block', padding: '2px 0' }}>正在加载思考过程…</Text>;
          }
          if (detail?.error) {
            return <Text type="secondary" style={{ fontSize: 10, display: 'block', padding: '2px 0' }}>思考过程加载失败</Text>;
          }
          return (
            <Button
              type="link"
              size="small"
              style={{ fontSize: 10, height: 'auto', padding: 0 }}
              onClick={() => { void handleLoadThinking(b.defectId as number); }}
            >
              查看思考过程
            </Button>
          );
        })()}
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
        <LazyDetails
          style={{ marginBottom: 6 }}
          summary="▸ show thinking"
          summaryStyle={{ fontSize: 10, color: T.textMuted, fontFamily: T.fontMono }}
        >
          <div style={{ marginTop: 6, maxHeight: 220, overflowY: 'auto', whiteSpace: 'pre-wrap', fontSize: 11, lineHeight: 1.7, color: T.textSub, fontFamily: T.fontMono, background: T.bgPanel, borderRadius: T.radius, padding: '8px 10px' }}>
            {r.thinking}
          </div>
        </LazyDetails>
      )}
      {/* summary 回放行：无 thinking 数据但有 defectId → 按需拉取入口（同终态缺陷块）；
          跳过的缺陷没有审计过，不存在思考过程，不给这个入口 */}
      {!r.thinking && r.toolTrace.length === 0 && r.defectId != null && !isSkippedReplayText(r.text) && (() => {
        const detail = thinkingDetail[r.defectId];
        if (detail?.thinking || detail?.toolTrace?.length) {
          return (
            <LazyDetails
              style={{ marginBottom: 6 }}
              summary="▸ show thinking（已加载）"
              summaryStyle={{ fontSize: 10, color: T.textMuted, fontFamily: T.fontMono }}
            >
              {detail.toolTrace && detail.toolTrace.length > 0 && renderToolTrace(detail.toolTrace)}
              {detail.thinking && (
                <div style={{ marginTop: 6, maxHeight: 220, overflowY: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-word', fontSize: 11, lineHeight: 1.7, color: T.textSub, fontFamily: T.fontMono, background: T.bgPanel, borderRadius: T.radius, padding: '8px 10px' }}>
                  {detail.thinking}
                </div>
              )}
            </LazyDetails>
          );
        }
        if (detail?.loading) {
          return <Text type="secondary" style={{ fontSize: 10, display: 'block', marginBottom: 4 }}>正在加载思考过程…</Text>;
        }
        if (detail?.error) {
          return <Text type="secondary" style={{ fontSize: 10, display: 'block', marginBottom: 4 }}>思考过程加载失败</Text>;
        }
        return (
          <Button
            type="link"
            size="small"
            style={{ fontSize: 10, height: 'auto', padding: 0, marginBottom: 4 }}
            onClick={() => { void handleLoadThinking(r.defectId as number); }}
          >
            查看思考过程
          </Button>
        );
      })()}
      {r.text}
    </div>
  );

  const statusMeta = JOB_STATUS_META[jobStatus?.status ?? ''] ?? { color: 'default', label: jobStatus?.status ?? '—' };
  const hasAuditedResults = (jobStatus?.processedCount ?? 0) > 0;
  const auditingCount = items.filter((x) => x.kind === 'defect' && x.status === 'auditing').length;
  // E2：完成/总数按「路径」计，与按「漏洞」计的结论数不同口径；涉及的漏洞数取自收尾摘要
  const defectCount = batchDefectCount(jobStatus?.resultSummary);
  // E5：token 用量只在有数据时显示（没配预算的批次两个字段都是 0，显示 0 / 0 没有意义）
  const tokensUsed = jobStatus?.budgetUsedTokens ?? 0;
  const tokensMax = jobStatus?.budgetMaxTokens ?? 0;
  const showTokens = tokensUsed > 0 || tokensMax > 0;
  // E3：回放里成串的跳过行折成一组，点开才展开
  const displayItems = useMemo(() => collapseSkippedRows(items), [items]);
  const [expandedSkipGroups, setExpandedSkipGroups] = useState<Set<string>>(() => new Set());
  const toggleSkipGroup = (key: string) => setExpandedSkipGroups((prev) => {
    const next = new Set(prev);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });
  // 分组行只在渲染时派生（不进 state）；组内成员由折叠函数按 kind=replay 筛出，这里再收窄一次供渲染
  const renderSkipGroup = (g: SkippedGroupRow<FeedItem>) => {
    const expanded = expandedSkipGroups.has(g.key);
    return (
      <div key={g.key} data-testid="batch-skip-group">
        <Button
          type="link"
          size="small"
          style={{ fontSize: 11, height: 'auto', padding: '2px 4px', color: T.textSub }}
          onClick={() => toggleSkipGroup(g.key)}
          aria-expanded={expanded}
        >
          {expanded ? '▾' : '▸'} ⏭️ 跳过 {g.rows.length} 条缺陷：{g.reason}
        </Button>
        {expanded && g.rows.map((r) => (r.kind === 'replay' ? renderReplayRow(r) : null))}
      </div>
    );
  };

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
          {/* E1：批次已结束还挂着「取消请求中」会让人以为没取消成功——只在还在跑时显示 */}
          {jobStatus?.cancelRequested && running && <Tag color="warning" style={{ margin: 0 }}>取消请求中</Tag>}
          {running && (
            <Button size="small" icon={<StopOutlined />} danger onClick={handleCancel}>取消批次</Button>
          )}
          {/* 2026-12 暂停续跑：预算熔断挂起——续跑（仅重派挂起项）/ 放弃（挂起行转人工复核） */}
          {!running && jobStatus?.status === 'paused' && (
            jobStatus.resumedToJobId != null
              ? <Tag color="processing" style={{ margin: 0 }}>已续跑 → 批次 #{jobStatus.resumedToJobId}</Tag>
              : (
                <>
                  <Button size="small" type="primary" icon={<CaretRightOutlined />} onClick={handleResume}>
                    续跑批次
                  </Button>
                  <Button
                    size="small"
                    danger
                    onClick={() => Modal.confirm({
                      title: '放弃续跑并转人工复核？',
                      content: `挂起的 ${jobStatus.pausedCount ?? 0} 个未审目标将进入「需要人工复核」台账（预算熔断分桶，可定向重审），此操作不可撤销。`,
                      okText: '放弃续跑',
                      okButtonProps: { danger: true },
                      cancelText: '再想想',
                      onOk: handleCancel,
                    })}
                  >
                    放弃·转人工
                  </Button>
                </>
              )
          )}
        </Space>
        <Progress
          percent={jobStatus?.progressPercent ?? 0}
          status={jobStatus?.status === 'failed'
            ? 'exception'
            : jobStatus?.status === 'paused' ? 'normal' : running ? 'active' : 'success'}
        />
        {/* 上下排布：四等分后每格仅约 150px，横向排布时「路径（完成/总数）」会把数值挤成两行；
            标签不换行——实测 118px 放得下 131px 的格宽，却会被折成「…/总」+「数）」 */}
        <Descriptions size="small" layout="vertical" column={4} style={{ marginTop: 6 }} data-testid="batch-progress-counters">
          <Descriptions.Item label="路径（完成/总数）" labelStyle={{ whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
            <Text style={{ whiteSpace: 'nowrap' }}>{jobStatus?.processedCount ?? 0} / {jobStatus?.totalCount ?? '—'}</Text>
          </Descriptions.Item>
          {defectCount != null && <Descriptions.Item label="涉及漏洞">{defectCount}</Descriptions.Item>}
          <Descriptions.Item label="跳过">{jobStatus?.skippedCount ?? 0}</Descriptions.Item>
          <Descriptions.Item label="失败">{jobStatus?.failedCount ?? 0}</Descriptions.Item>
          {jobStatus?.status === 'paused' && (
            <Descriptions.Item label="挂起待续跑">{jobStatus.pausedCount ?? '—'}</Descriptions.Item>
          )}
          {showTokens && (
            <Descriptions.Item label="token 用量">
              {tokensUsed.toLocaleString()}{tokensMax > 0 ? ` / 上限 ${tokensMax.toLocaleString()}` : ''}
            </Descriptions.Item>
          )}
        </Descriptions>
        {!running && jobStatus?.status === 'paused' && jobStatus.resumedToJobId == null && (
          <Alert
            type="warning"
            showIcon
            style={{ marginTop: 8 }}
            message="批次因 token 预算熔断暂停"
            description={`未审计的 ${jobStatus.pausedCount ?? 0} 个目标已挂起（不占用人工复核台账）；点击「续跑批次」只重派挂起项，预算窗口重新起算${jobStatus.budgetMaxTokens ? `（上轮预算 ${jobStatus.budgetUsedTokens ?? 0} / ${jobStatus.budgetMaxTokens} token）` : ''}。`}
          />
        )}
        {running && auditingCount > 0 && (
          <Text type="secondary" style={{ fontSize: 12 }}>
            正在审计 {auditingCount} 条漏洞 · 任务后台持久化，可切换会话或离开页面
          </Text>
        )}
        {jobStatus?.errorMessage && (
          <Alert type="error" showIcon message="批次执行失败" description={jobStatus.errorMessage} style={{ marginTop: 8 }} />
        )}
        {!running && (
          <Space style={{ marginTop: 10 }}>
            <BatchReportModal projectId={String(projectId)} size="middle" />
            {/* 评审 P1-4b：执行过程入口随结果出现（Composer 原入口暂保留） */}
            <BlackboardModal projectId={String(projectId)} size="middle" />
            {onViewAuditResult != null && hasAuditedResults && (
              <Button type="primary" size="middle" onClick={onViewAuditResult} title="到漏洞审计页逐条查看本批结论">查看结果</Button>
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
        {displayItems.map((item) => {
          if (item.kind === 'defect') return renderDefectBlock(item);
          if (item.kind === 'event') return renderEventRow(item);
          if (item.kind === 'skipped-group') return renderSkipGroup(item);
          if (item.kind === 'collapsed') {
            return (
              <Text key={item.key} type="secondary" style={{ fontSize: 11, padding: '2px 4px', fontFamily: T.fontMono }}>
                …前 {item.count} 条事件已折叠（护栏上限 {MAX_EVENT_ROWS}）
              </Text>
            );
          }
          if (item.kind === 'summary') {
            return <BatchSummaryCard key={item.key} summary={item.summary} />;
          }
          return renderReplayRow(item);
        })}
      </div>
    </div>
  );
};

export default BatchAuditSessionView;
