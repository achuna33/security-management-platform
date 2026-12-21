import { useCallback, useRef, useState } from 'react';
import { createAuthEventSource, post } from '../utils/api';
import { extractAiAuditConclusion } from '../utils/aiAuditContent';
import { createHitDefectsProgressTracker, type HitDefectsProgressTracker } from '../utils/hitDefectsProgress';
import { useAiPanel } from '../contexts/AiPanelContext';

export type HitDefectsInlineStreamHandlers = {
  onThinkingStart?: () => void;
  onThinking?: (chunk: string) => void;
  onAnswer?: (chunk: string) => void;
  /** 每轮实际发送给模型的原始 prompt（包括按需补码轮次）。 */
  onPrompt?: (prompt: string) => void;
  onMessageComplete?: () => void;
};

export type HitDefectsStartParams = {
  projectId: string;
  /** 批量审计场景，默认 defect_audit（与主聊天隔离） */
  scene?: string;
  systemId?: string | number | null;
  userId?: string;
  skipAudited?: boolean;
  force?: boolean;
  concurrency?: number;
  /** 指定漏洞 ID：单条或子集审计 */
  defectIds?: Array<number | string>;
  /** 路径级审计：仅审计 defectIds 内漏洞的该调用链路径（pathId 优先，pathKeyHash 兜底） */
  pathId?: number;
  pathKeyHash?: string;
  /** 后台任务模式：先 POST jobs 再 SSE 订阅 */
  useBackgroundJob?: boolean;
  jobId?: number | string;
  /** G9（2026-11-04）：按复核分桶码定向重审（如 PATH_AUDIT_FAILED,SUPPLEMENT_UNRESOLVED），仅后台任务模式生效 */
  reviewReasonCodes?: string[];
  llmModelAudit?: string;
  llmModelAuditProvider?: string;
  llmModelRag?: string;
  llmModelRagProvider?: string;
  /** 单漏洞审计时写入面板的用户提问（一问一答） */
  userQuestion?: string;
  /** 覆盖 hook 级 useLayoutPanel：批量静默审计时传 false，避免打开侧边栏 */
  useLayoutPanel?: boolean;
};

export type HitDefectsDonePayload = {
  total?: number;
  processed?: number;
  skippedCount?: number;
  failedCount?: number;
  chainNodesProcessed?: number;
  sessionId?: string;
  status?: string;
  /** 批次以 failed 收尾的原因（如门禁未过）；其它终态没有这个字段。 */
  reason?: string;
};

export type HitDefectsProgressInfo = {
  /** 进度口径：已完成目标数（旧后端无 completed 事件时为派发序号的历史最大值），只增不减。 */
  defectCurrent: number;
  defectTotal: number;
  defectId?: number;
  pathId?: number;
  pathIndex?: number;
  pathCount?: number;
  pathKeyHash?: string;
  phase?: string;
  chainCurrent?: number;
  chainTotal?: number;
};

export type HitDefectsModelSnapshot = {
  llmModelAudit?: string | null;
  llmModelAuditProvider?: string | null;
  llmModelRag?: string | null;
  llmModelRagProvider?: string | null;
};

export type HitDefectsSavedPayload<TDefect = Record<string, unknown>> = {
  defectId: number;
  pathId?: number;
  pathIndex?: number;
  pathCount?: number;
  pathKeyHash?: string;
  status?: string;
  aiAuditConclusion?: string | null;
  aiAuditResult?: string | null;
  defect?: TDefect;
  modelSnapshot?: HitDefectsModelSnapshot;
};

export type HitDefectsIssuePayload = {
  defectId?: number;
  pathId?: number;
  pathIndex?: number;
  pathCount?: number;
  pathKeyHash?: string;
  status?: string;
  code?: string;
  message: string;
  modelSnapshot?: HitDefectsModelSnapshot;
};

type HitDefectsCallbacks = {
  onProgress?: (progress: HitDefectsProgressInfo) => void;
  onStats?: (total: number) => void;
  onSaved?: (payload: HitDefectsSavedPayload) => void;
  onPathSaved?: (payload: HitDefectsSavedPayload) => void;
  onFailedEvent?: (payload: HitDefectsIssuePayload) => void;
  onSkippedEvent?: (payload: HitDefectsIssuePayload) => void;
  onComplete?: (payload?: HitDefectsDonePayload) => void;
  onError?: (message: string) => void;
  inlineStream?: HitDefectsInlineStreamHandlers;
  useLayoutPanel?: boolean;
  /** 为 true 时才将 message 流写入 inlineStream（混合 UI） */
  shouldAcceptStream?: () => boolean;
  onActiveDefectChange?: (defectId: number | undefined) => void;
};

const parseEventData = (e: Event): Record<string, unknown> | null => {
  try {
    const raw = JSON.parse((e as MessageEvent).data) as Record<string, unknown>;
    return raw;
  } catch {
    return null;
  }
};

type AiPanelApi = ReturnType<typeof useAiPanel>;

function attachHitDefectsListeners(
  es: EventSource,
  runId: number,
  runIdRef: React.MutableRefObject<number>,
  callbacksRef: React.MutableRefObject<HitDefectsCallbacks>,
  aiPanel: AiPanelApi,
  gotStartRef: { current: boolean },
  finishJob: (payload?: HitDefectsDonePayload) => void,
  failJob: (msg: string) => void,
  setProgress: React.Dispatch<React.SetStateAction<{ current: number; total: number }>>,
  progressTracker: HitDefectsProgressTracker
) {
  es.addEventListener('start', () => {
    if (runId !== runIdRef.current) return;
    gotStartRef.current = true;
  });

  es.addEventListener('stats', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    if (!d) return;
    const total = typeof d.total === 'number' ? d.total : 0;
    setProgress(progressTracker.setTotal(total));
    callbacksRef.current.onStats?.(total);
  });

  // 结算进度（完成数口径）：进度条以此为准。不触发 onProgress——事件不带 defectId，
  // 沿用旧对象重发会把刚结算的目标重新标成「审计中」
  es.addEventListener('completed', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    if (!d) return;
    const completed = typeof d.completed === 'number' ? d.completed : 0;
    const total = typeof d.total === 'number' ? d.total : 0;
    setProgress(progressTracker.onCompleted(completed, total));
  });

  es.addEventListener('processing', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    if (!d) return;
    const defectCurrent = typeof d.current === 'number' ? d.current : 0;
    const defectTotal = typeof d.total === 'number' ? d.total : 0;
    const defectId = typeof d.defectId === 'number' ? d.defectId : undefined;
    const pathId = typeof d.pathId === 'number' ? d.pathId : undefined;
    const pathIndex = typeof d.pathIndex === 'number' ? d.pathIndex : undefined;
    const pathCount = typeof d.pathCount === 'number' ? d.pathCount : undefined;
    const pathKeyHash = typeof d.pathKeyHash === 'string' ? d.pathKeyHash : undefined;
    const phase = typeof d.phase === 'string' ? d.phase : undefined;
    const safeCurrent = defectTotal > 0 ? Math.min(defectCurrent, defectTotal) : defectCurrent;
    // current 是派发序号而非完成数（并发交错、补审轮沿用原序号）：经归并器换算成进度
    setProgress(progressTracker.onProcessing(safeCurrent, defectTotal));
    if (defectId != null) {
      callbacksRef.current.onActiveDefectChange?.(defectId);
    }
    const progress = progressTracker.current();
    callbacksRef.current.onProgress?.({
      defectCurrent: progress.current,
      defectTotal: progress.total,
      defectId,
      pathId,
      pathIndex,
      pathCount,
      pathKeyHash,
      phase,
    });
  });

  es.addEventListener('message', (e) => {
    if (runId !== runIdRef.current) return;
    // 后端 hit-defects 协议无独立 start 事件（遗留监听名，后端从未发送）——
    // 首个 message 即证明流已建立，放行 complete/audit_done 门控，否则 onComplete
    // 永不触发、单漏洞审计抽屉永久卡在「正在 AI 审计…100%」
    gotStartRef.current = true;
    const d = parseEventData(e);
    if (!d) return;
    const acceptStream = callbacksRef.current.shouldAcceptStream?.() ?? true;
    if (!acceptStream) return;

    const activeDefectId = typeof d.activeDefectId === 'number' ? d.activeDefectId : undefined;
    if (activeDefectId != null) {
      callbacksRef.current.onActiveDefectChange?.(activeDefectId);
    }

    const eventType = typeof d.event === 'string' ? d.event : '';
    const inline = callbacksRef.current.inlineStream;
    if (eventType === 'thinking_start') {
      if (inline?.onThinkingStart) inline.onThinkingStart();
      else aiPanel.startNewMessage();
      return;
    }
    if (eventType === 'message_complete') {
      if (inline?.onMessageComplete) inline.onMessageComplete();
      else aiPanel.completeStreamMessage();
      return;
    }
    const thinking = typeof d.thinking === 'string' ? d.thinking : '';
    const answer =
      typeof d.answer === 'string'
        ? d.answer
        : typeof d.fullAnswer === 'string'
          ? d.fullAnswer
          : typeof d.message === 'string'
            ? d.message
            : '';
    if (inline) {
      if (thinking) inline.onThinking?.(thinking);
      if (answer) inline.onAnswer?.(answer);
    } else {
      if (thinking) aiPanel.appendStreamThinking(thinking);
      if (answer) aiPanel.appendStreamAnswer(answer);
    }
  });

  // 实际发给模型的原始 prompt → 挂到对话区「提问」气泡，悬停可查看
  es.addEventListener('prompt', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    if (!d) return;
    const promptText = typeof d.prompt === 'string' ? d.prompt.trim() : '';
    if (!promptText) return;
    const activeDefectId =
      typeof d.activeDefectId === 'number'
        ? d.activeDefectId
        : typeof d.defectId === 'number'
          ? d.defectId
          : undefined;
    if (activeDefectId != null) {
      callbacksRef.current.onActiveDefectChange?.(activeDefectId);
    }
    const acceptStream = callbacksRef.current.shouldAcceptStream?.() ?? true;
    if (!acceptStream) return;
    const inline = callbacksRef.current.inlineStream;
    if (inline?.onPrompt) {
      inline.onPrompt(promptText);
    } else {
      aiPanel.attachUserRawQuestion(promptText);
    }
  });

  es.addEventListener('ai_audit_saved', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    if (!d) return;
    const defectId = typeof d.defectId === 'number' ? d.defectId : Number(d.defectId);
    const isVulnerable =
      d.isVulnerable != null
        ? String(d.isVulnerable)
        : d.aiAuditConclusion != null
          ? String(d.aiAuditConclusion)
          : d.is_vulnerable != null
            ? String(d.is_vulnerable)
            : null;
    const aiAuditResult =
      typeof d.aiAuditResult === 'string'
        ? d.aiAuditResult
        : typeof d.ai_audit_result === 'string'
          ? d.ai_audit_result
          : null;
    const defect =
      d.defect && typeof d.defect === 'object'
        ? (d.defect as Record<string, unknown>)
        : undefined;
    const modelSnapshot =
      d.modelSnapshot && typeof d.modelSnapshot === 'object'
        ? (d.modelSnapshot as HitDefectsModelSnapshot)
        : undefined;
    if (!Number.isNaN(defectId)) {
      callbacksRef.current.onSaved?.({
        defectId,
        pathId: typeof d.pathId === 'number' ? d.pathId : undefined,
        pathIndex: typeof d.pathIndex === 'number' ? d.pathIndex : undefined,
        pathCount: typeof d.pathCount === 'number' ? d.pathCount : undefined,
        pathKeyHash: typeof d.pathKeyHash === 'string' ? d.pathKeyHash : undefined,
        status: typeof d.status === 'string' ? d.status : undefined,
        aiAuditConclusion: isVulnerable,
        aiAuditResult,
        defect,
        modelSnapshot,
      });
    }
  });

  es.addEventListener('ai_audit_path_saved', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    if (!d) return;
    const defectId = typeof d.defectId === 'number' ? d.defectId : Number(d.defectId);
    if (Number.isNaN(defectId)) return;
    callbacksRef.current.onPathSaved?.({
      defectId,
      pathId: typeof d.pathId === 'number' ? d.pathId : undefined,
      pathIndex: typeof d.pathIndex === 'number' ? d.pathIndex : undefined,
      pathCount: typeof d.pathCount === 'number' ? d.pathCount : undefined,
      pathKeyHash: typeof d.pathKeyHash === 'string' ? d.pathKeyHash : undefined,
      status: typeof d.status === 'string' ? d.status : undefined,
      aiAuditConclusion:
        d.aiAuditConclusion != null ? String(d.aiAuditConclusion) : null,
      aiAuditResult: typeof d.aiAuditResult === 'string' ? d.aiAuditResult : null,
      modelSnapshot:
        d.modelSnapshot && typeof d.modelSnapshot === 'object'
          ? (d.modelSnapshot as HitDefectsModelSnapshot)
          : undefined,
    });
  });

  es.addEventListener('failed', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    if (!d) return;
    const defectId = typeof d.defectId === 'number' ? d.defectId : Number(d.defectId);
    const msg =
      (typeof d.error === 'string' && d.error) ||
      (typeof d.message === 'string' && d.message) ||
      'AI 审计失败';
    callbacksRef.current.onFailedEvent?.({
      defectId: Number.isNaN(defectId) ? undefined : defectId,
      pathId: typeof d.pathId === 'number' ? d.pathId : undefined,
      pathIndex: typeof d.pathIndex === 'number' ? d.pathIndex : undefined,
      pathCount: typeof d.pathCount === 'number' ? d.pathCount : undefined,
      pathKeyHash: typeof d.pathKeyHash === 'string' ? d.pathKeyHash : undefined,
      status: typeof d.status === 'string' ? d.status : undefined,
      code: typeof d.code === 'string' ? d.code : typeof d.reasonCode === 'string' ? d.reasonCode : undefined,
      message: msg,
      modelSnapshot:
        d.modelSnapshot && typeof d.modelSnapshot === 'object'
          ? (d.modelSnapshot as HitDefectsModelSnapshot)
          : undefined,
    });
  });

  es.addEventListener('skipped', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    if (!d) return;
    const defectId = typeof d.defectId === 'number' ? d.defectId : Number(d.defectId);
    const reason =
      (typeof d.reason === 'string' && d.reason) ||
      (typeof d.message === 'string' && d.message) ||
      'AI 审计被跳过';
    callbacksRef.current.onSkippedEvent?.({
      defectId: Number.isNaN(defectId) ? undefined : defectId,
      pathId: typeof d.pathId === 'number' ? d.pathId : undefined,
      pathIndex: typeof d.pathIndex === 'number' ? d.pathIndex : undefined,
      pathCount: typeof d.pathCount === 'number' ? d.pathCount : undefined,
      pathKeyHash: typeof d.pathKeyHash === 'string' ? d.pathKeyHash : undefined,
      status: typeof d.status === 'string' ? d.status : undefined,
      code: typeof d.code === 'string' ? d.code : typeof d.reasonCode === 'string' ? d.reasonCode : undefined,
      message: reason,
      modelSnapshot:
        d.modelSnapshot && typeof d.modelSnapshot === 'object'
          ? (d.modelSnapshot as HitDefectsModelSnapshot)
          : undefined,
    });
  });

  const parseDonePayload = (ev: Event): HitDefectsDonePayload | undefined => {
    const d = parseEventData(ev);
    if (!d) return undefined;
    return {
      total: typeof d.total === 'number' ? d.total : undefined,
      processed: typeof d.processed === 'number' ? d.processed : undefined,
      skippedCount: typeof d.skippedCount === 'number' ? d.skippedCount : undefined,
      failedCount: typeof d.failedCount === 'number' ? d.failedCount : undefined,
      chainNodesProcessed: typeof d.chainNodesProcessed === 'number' ? d.chainNodesProcessed : undefined,
      sessionId: typeof d.sessionId === 'string' ? d.sessionId : undefined,
      status: typeof d.status === 'string' ? d.status : undefined,
      reason: typeof d.reason === 'string' ? d.reason : undefined,
    };
  };

  es.addEventListener('audit_done', (e) => {
    if (runId !== runIdRef.current) return;
    if (!gotStartRef.current) return;
    finishJob(parseDonePayload(e));
  });
  es.addEventListener('complete', (e) => {
    if (runId !== runIdRef.current) return;
    if (!gotStartRef.current) return;
    finishJob(parseDonePayload(e));
  });

  es.addEventListener('error', (e) => {
    if (runId !== runIdRef.current) return;
    const d = parseEventData(e);
    const msg =
      (d && typeof d.error === 'string' && d.error) ||
      (d && typeof d.message === 'string' && d.message) ||
      '批量 AI 审计失败';
    failJob(msg);
  });
}

/**
 * 批量调用链 AI 审计（SSE: GET /api/ai-audit/hit-defects）
 */
export function useHitDefectsAudit(callbacks: HitDefectsCallbacks = {}) {
  const aiPanel = useAiPanel();
  const esRef = useRef<EventSource | null>(null);
  const runIdRef = useRef(0);
  const callbacksRef = useRef(callbacks);
  callbacksRef.current = callbacks;
  const runningRef = useRef(false);
  /** 本轮启动时间戳：SSE 收尾路径全部失效时（断连卡死兜底），超过 stale 阈值放行新请求。 */
  const runningSinceRef = useRef(0);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState({ current: 0, total: 0 });
  const [activeDefectId, setActiveDefectId] = useState<number | undefined>();

  const stop = useCallback(() => {
    esRef.current?.close();
    esRef.current = null;
    runningRef.current = false;
    setRunning(false);
    setActiveDefectId(undefined);
    if (callbacksRef.current.useLayoutPanel !== false) {
      aiPanel.setLoading(false);
    }
  }, [aiPanel]);

  const start = useCallback(
    async (projectIdOrParams: string | HitDefectsStartParams) => {
      const opts: HitDefectsStartParams =
        typeof projectIdOrParams === 'string'
          ? { projectId: projectIdOrParams }
          : projectIdOrParams;
      const {
        projectId,
        scene = 'defect_audit',
        systemId,
        skipAudited = true,
        force = false,
        concurrency,
        defectIds,
        pathId,
        pathKeyHash,
        useBackgroundJob = false,
        jobId: existingJobId,
        reviewReasonCodes,
        llmModelAudit,
        llmModelAuditProvider,
        llmModelRag,
        llmModelRagProvider,
        userQuestion,
        useLayoutPanel: useLayoutPanelOverride,
      } = opts;
      // 45 分钟 > 后端任务超时上限（timeoutSeconds 默认 1800s）：超时仍 running 视为断连残留，
      // 放行并清理旧连接（TODO-113 遗留②：收尾路径失效时重审点击不再被静默吞掉）
      const STALE_RUNNING_MS = 45 * 60 * 1000;
      if (!projectId) return;
      if (runningRef.current && Date.now() - runningSinceRef.current < STALE_RUNNING_MS) return;
      if (runningRef.current) {
        esRef.current?.close();
        esRef.current = null;
        runningRef.current = false;
      }

      esRef.current?.close();
      let userId = opts.userId ?? '';
      if (!userId) {
        const userRaw = localStorage.getItem('user');
        try {
          const u = userRaw ? JSON.parse(userRaw) : {};
          userId = u.userId != null ? String(u.userId) : '';
        } catch {
          userId = '';
        }
      }

      const normalizedDefectIds = (defectIds ?? [])
        .map((id) => Number(id))
        .filter((id) => Number.isFinite(id) && id > 0);
      // 指定单条/子集时默认强制重审
      const effectiveForce = force || normalizedDefectIds.length > 0;
      const effectiveSkipAudited = effectiveForce ? false : skipAudited;

      runningRef.current = true;
      runningSinceRef.current = Date.now();
      setRunning(true);
      // 每轮审计独立归并器：旧连接的迟到事件按 runId 丢弃，不会串进新一轮进度
      const progressTracker = createHitDefectsProgressTracker();
      setProgress(progressTracker.current());
      const preferPanel =
        useLayoutPanelOverride !== undefined
          ? useLayoutPanelOverride
          : callbacksRef.current.useLayoutPanel !== false;
      const usePanel = preferPanel && !callbacksRef.current.inlineStream;
      if (usePanel) {
        aiPanel.openPanel();
        aiPanel.setLoading(true);
        if (userQuestion?.trim()) {
          aiPanel.setMessages([
            {
              role: 'user',
              question: userQuestion.trim(),
            },
          ]);
        }
      }

      const runId = ++runIdRef.current;
      const gotStartRef = { current: false };
      let gotJobDone = false;

      const finishJob = (payload?: HitDefectsDonePayload) => {
        if (runId !== runIdRef.current || gotJobDone) return;
        gotJobDone = true;
        if (usePanel) {
          aiPanel.completeStreamMessage();
        }
        stop();
        callbacksRef.current.onComplete?.(payload);
      };

      const failJob = (msg: string) => {
        if (runId !== runIdRef.current || gotJobDone) return;
        gotJobDone = true;
        if (usePanel) {
          aiPanel.completeStreamMessage();
        }
        stop();
        callbacksRef.current.onError?.(msg);
      };

      let jobId = existingJobId;
      if (useBackgroundJob && !jobId) {
        try {
          const params = new URLSearchParams({
            projectId,
            skipAudited: String(effectiveSkipAudited),
            force: String(effectiveForce),
          });
          if (concurrency != null) params.set('concurrency', String(concurrency));
          // G9（2026-11-04）：复核分桶定向重审（服务端固化为重审语义）
          if (reviewReasonCodes && reviewReasonCodes.length > 0) {
            params.set('reviewReasonCodes', reviewReasonCodes.join(','));
          }
          const created = await post<{ jobId?: number }>(`/api/ai-audit/hit-defects/jobs?${params.toString()}`, {});
          jobId = created?.jobId;
        } catch (err) {
          failJob(err instanceof Error ? err.message : '创建后台任务失败');
          return;
        }
      }

      const params = new URLSearchParams({ projectId });
      if (userId) params.set('userId', userId);
      params.set('scene', scene);
      if (systemId != null && systemId !== '') params.set('systemId', String(systemId));
      params.set('skipAudited', String(effectiveSkipAudited));
      params.set('force', String(effectiveForce));
      if (concurrency != null) params.set('concurrency', String(concurrency));
      else if (normalizedDefectIds.length === 1) params.set('concurrency', '1');
      if (jobId != null) params.set('jobId', String(jobId));
      if (llmModelAudit) params.set('llmModelAudit', llmModelAudit);
      if (llmModelAuditProvider) params.set('llmModelAuditProvider', llmModelAuditProvider);
      if (llmModelRag) params.set('llmModelRag', llmModelRag);
      if (llmModelRagProvider) params.set('llmModelRagProvider', llmModelRagProvider);
      for (const id of normalizedDefectIds) {
        params.append('defectIds', String(id));
      }
      if (pathId != null && pathId > 0) params.set('pathId', String(pathId));
      if (pathKeyHash?.trim()) params.set('pathKeyHash', pathKeyHash.trim());

      let es: EventSource;
      try {
        es = createAuthEventSource(`/api/ai-audit/hit-defects?${params.toString()}`);
      } catch (err) {
        failJob(err instanceof Error ? err.message : '建立审计连接失败');
        return;
      }
      esRef.current = es;

      attachHitDefectsListeners(es, runId, runIdRef, callbacksRef, aiPanel, gotStartRef, finishJob, failJob,
        setProgress, progressTracker);

      es.onerror = () => {
        if (runId !== runIdRef.current || gotJobDone) return;
        if (es.readyState === EventSource.CLOSED) {
          // CLOSED 即终局：无论是否收到过 start 事件都收尾（TODO-113 遗留②，
          // 旧条件要求 gotStartRef 为 true，网关在 start 前断连会卡死 runningRef）
          failJob('连接已关闭，分析可能未完成');
          return;
        }
        failJob('连接中断，请稍后重试');
      };
    },
    [aiPanel, stop]
  );

  return { start, stop, running, progress, activeDefectId, setActiveDefectId };
}

export function getAiConclusionTagProps(conclusion?: string | null): {
  color: string;
  label: string;
} {
  if (!conclusion) {
    return { color: 'default', label: '未审计' };
  }
  if (conclusion.includes('不是漏洞')) {
    return { color: 'default', label: conclusion };
  }
  if (conclusion.includes('还不确定') || conclusion.includes('需要人工复核')) {
    return { color: 'orange', label: conclusion };
  }
  if (conclusion.includes('存在漏洞')) {
    return { color: 'red', label: conclusion };
  }
  // 识别不了的结论用中性色：此前兜底成绿色，等于把「没看懂」显示成「安全」
  return { color: 'default', label: conclusion };
}

export function getAiConclusionTagPropsFromRecord(
  aiAuditResult?: string | null,
  aiAuditConclusion?: string | null
): { color: string; label: string } {
  const conclusion = extractAiAuditConclusion(aiAuditResult, aiAuditConclusion);
  if (conclusion) {
    return getAiConclusionTagProps(conclusion);
  }
  // 有审计原文但结论未解析出来时，避免误显示「未审计」
  if (aiAuditResult?.trim()) {
    return { color: 'orange', label: '结论待解析' };
  }
  return { color: 'default', label: '未审计' };
}
