import BlackboardModal from '../components/BlackboardModal';
import DebriefModal from '../components/DebriefModal';
import BatchReportModal from '../components/BatchReportModal';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { Alert, Button, Checkbox, Collapse, Input, InputNumber, Modal, Progress, Radio, Select, Slider, Space, Spin, Switch, Tag, Typography, message as antdMessage } from 'antd';
import {
  AuditOutlined,
  ClearOutlined,
  ClockCircleOutlined,
  DatabaseOutlined,
  EyeOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  MessageOutlined,
  ProjectOutlined,
  RobotOutlined,
  ThunderboltOutlined,
  ArrowLeftOutlined,
} from '@ant-design/icons';
import { get, del, post, createAuthEventSource } from '../utils/api';
import { useHitDefectsAudit, type HitDefectsDonePayload } from '../hooks/useHitDefectsAudit';
import BatchExecutionPanel from '../components/BatchExecutionPanel';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { buildAiAuditGlobalCss, buildAiAuditTokens, type AiAuditTokens } from '../themes/aiAuditStyles';

/** 过滤上游流式控制事件名（历史遗留 Dify 命名，兼容旧记录） */
const WORKFLOW_NOISE_RE = /(?:workflow_started|workflow_finished|node_started|node_finished|message_end)+/gi;
function stripWorkflowNoise(text: string): string {
  const cleaned = text.replace(WORKFLOW_NOISE_RE, '');
  return cleaned.trim();
}

function isModelFailureText(text: string | null | undefined): boolean {
  if (!text) return false;
  const t = text.trim();
  if (!t) return false;
  return (
    t.includes('工作流执行失败') ||
    t.includes('没有可用的模型供应商') ||
    t.includes('模型供应商 API Key') ||
    t.includes('模型供应商额度不足') ||
    t.includes('指定的模型不存在') ||
    t.includes('模型调用触发限流') ||
    t.includes('Dify 工作流执行失败') ||
    t.includes('模型未返回有效内容') ||
    /has no provider supported/i.test(t) ||
    /PluginInvokeError/i.test(t)
  );
}

// ── 타입 ─────────────────────────────────────────────────────────────────────
type SystemOption = { id: number; systemName: string };
type ProjectOption = { id: number; name: string; version: string };
/** 外部进入本页的定位信息：路由 state（缺陷审计页跳转）或 URL 查询参数（开始审计分流） */
type AiAuditIncomingSystemInfo = {
  systemId?: string; systemName?: string; projectId?: string; projectName?: string;
  userId?: string | number; username?: string; totalDefects?: number;
  currentDefectCount?: number; selectedDefectId?: string | number;
  selectedDefectType?: string;
  sastSummary?: { total?: number; high?: number; medium?: number; low?: number };
};
type DefectsApiResponse = { total: number; defects: Array<{ severity?: string }> };
type ChatMessage = {
  id: string;
  role: 'user' | 'assistant';
  category?: 'prompt' | 'response' | 'progress' | 'system' | 'error';
  content: string;
  thinking?: string;
  timestamp: string;
  modelSnapshot?: {
    llmModelAudit?: string | null;
    llmModelAuditProvider?: string | null;
    llmModelRag?: string | null;
    llmModelRagProvider?: string | null;
  };
};

type ChatScene = 'audit_chat' | 'stream_chat' | 'defect_audit' | 'all';

type ModelConfig = {
  llmModelRag: string;
  llmModelRagProvider: string;
  llmModelAudit: string;
  llmModelAuditProvider: string;
  embeddingModel: string;
  embeddingProvider: string;
};

const EMPTY_MODEL_CONFIG: ModelConfig = {
  llmModelRag: '',
  llmModelRagProvider: '',
  llmModelAudit: '',
  llmModelAuditProvider: '',
  embeddingModel: '',
  embeddingProvider: '',
};

// ── 유틸 ─────────────────────────────────────────────────────────────────────
const normalizeSystems = (payload: unknown): SystemOption[] => {
  const list = Array.isArray(payload)
    ? payload
    : payload && typeof payload === 'object' && Array.isArray((payload as { data?: unknown[] }).data)
    ? (payload as { data: unknown[] }).data
    : [];
  return list
    .map((item) => {
      if (!item || typeof item !== 'object') return null;
      const raw = item as Record<string, unknown>;
      const id = raw.id;
      const name = raw.systemName ?? raw.system_name ?? raw.name;
      if ((typeof id !== 'number' && typeof id !== 'string') || typeof name !== 'string' || !name.trim()) return null;
      return { id: Number(id), systemName: name.trim() };
    })
    .filter((item): item is SystemOption => Boolean(item));
};

const nowHHMM = () => {
  const d = new Date();
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
};

const THINK_OPEN_TAG = '<think>';
const THINK_CLOSE_TAG = '</think>';

type ParsedThink = { content: string; thinking?: string; thinkClosed: boolean };
const parseThinkFromContent = (rawContent: string, explicitThinking?: string): ParsedThink => {
  let content = rawContent || '';
  const thinkingParts: string[] = [];
  content = content.replace(/<think>([\s\S]*?)<\/think>/g, (_, inner: string) => {
    if (inner.trim()) thinkingParts.push(inner.trim());
    return '';
  });
  let thinkClosed = true;
  const openIndex = content.lastIndexOf(THINK_OPEN_TAG);
  if (openIndex >= 0) {
    const thoughtTail = content.slice(openIndex + THINK_OPEN_TAG.length);
    if (thoughtTail.trim()) thinkingParts.push(thoughtTail.trim());
    content = content.slice(0, openIndex);
    thinkClosed = false;
  }
  if (explicitThinking?.trim()) thinkingParts.unshift(explicitThinking.trim());
  const mergedThinking = thinkingParts.join('\n').trim();
  return {
    content: content.replaceAll(THINK_OPEN_TAG, '').replaceAll(THINK_CLOSE_TAG, '').trim(),
    thinking: mergedThinking || undefined,
    thinkClosed: thinkClosed || !mergedThinking,
  };
};

const WELCOME_MSG: ChatMessage = {
  id: 'welcome',
  role: 'assistant',
  content: '准备就绪。选择审计目标后，可直接提问：\n\n→ 梳理认证与鉴权链路\n→ 分析 upload 接口的文件上传风险\n→ 总结核心模块的依赖关系',
  timestamp: nowHHMM(),
};

// ── 소형 컴포넌트 ─────────────────────────────────────────────────────────────
const Dot = ({ color }: { color: string }) => (
  <span style={{ display: 'inline-block', width: 6, height: 6, borderRadius: '50%', background: color, flexShrink: 0 }} />
);

const SectionTitle = ({ children }: { children: React.ReactNode }) => (
  <div className="sidebar-section-title">{children}</div>
);

const MetaRow = ({ t, label, value, mono }: { t: AiAuditTokens; label: string; value: React.ReactNode; mono?: boolean }) => (
  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: 8, padding: '4px 0' }}>
    <span style={{ fontSize: 11, color: t.textMuted, flexShrink: 0 }}>{label}</span>
    <span style={{ fontSize: 12, color: t.textSub, textAlign: 'right', fontFamily: mono ? t.fontMono : t.fontSans, wordBreak: 'break-all' }}>
      {value ?? '—'}
    </span>
  </div>
);

const Pill = ({
  className = '',
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) => <span className={`audit-pill ${className}`.trim()}>{children}</span>;

const SummaryTile = ({
  label,
  value,
  sub,
  toneColor,
}: {
  label: string;
  value: React.ReactNode;
  sub?: React.ReactNode;
  toneColor?: string;
}) => (
  <div className="audit-summary-card">
    <div className="audit-summary-label">{label}</div>
    <div
      className="audit-summary-value"
      style={{
        color: toneColor ?? 'inherit',
      }}
    >
      {value}
    </div>
    {sub ? <div className="audit-summary-sub">{sub}</div> : null}
  </div>
);

const { Text, Title } = Typography;

// ── 메인 컴포넌트 ─────────────────────────────────────────────────────────────
const AIAudit: React.FC = () => {
  const themeTokens = useThemeTokens();
  const T = useMemo(() => buildAiAuditTokens(themeTokens), [themeTokens]);
  const globalCss = useMemo(() => buildAiAuditGlobalCss(T), [T]);

  const location = useLocation();
  const navigate = useNavigate();
  const state = location.state as {
    from?: string;
    systemInfo?: AiAuditIncomingSystemInfo;
  } | undefined;

  const systemInfo = state?.systemInfo;
  // URL 直达定位（TODO-088）：?projectId=xx[&systemId=&systemName=&projectName=]——
  // 「开始审计」按 aiAuditEnabled 分流与缺陷审计页「全量审计」入口都以此带参进入，
  // 不再要求用户手动重选系统/版本。systemInfo（路由 state）优先，URL 兜底。
  const [searchParams] = useSearchParams();
  const urlSystemInfo: AiAuditIncomingSystemInfo | undefined = useMemo(() => {
    const projectId = searchParams.get('projectId');
    if (!projectId) return undefined;
    return {
      systemId: searchParams.get('systemId') || undefined,
      systemName: searchParams.get('systemName') || undefined,
      projectId,
      projectName: searchParams.get('projectName') || undefined,
    };
  }, [searchParams]);
  const effectiveSystemInfo = systemInfo || urlSystemInfo;
  const hasIncomingProjectId = Boolean(effectiveSystemInfo?.projectId);

  // ── 시스템 / 프로젝트 ─────────────────────────────────────────────────────
  const [systems, setSystems] = useState<SystemOption[]>([]);
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  const [selectedSystemId, setSelectedSystemId] = useState('');
  const [selectedProjectId, setSelectedProjectId] = useState('');
  const [selectorCollapsed, setSelectorCollapsed] = useState(false);
  // TODO-083 方案 B：页内主视图切换（chat ⇄ execution）——全量审计执行视图，DOM 保留不丢对话状态
  const [auditView, setAuditView] = useState<'chat' | 'execution'>('chat');
  const [selectorActionAt, setSelectorActionAt] = useState(Date.now());
  const [selectedSastSummary, setSelectedSastSummary] = useState<{ total: number; high: number; medium: number; low: number } | null>(null);
  // TODO-088 增强：当前定位项目未启用 AI 审计（LLM 增强判定）时提示并引导去配置页开启
  const [aiAuditDisabled, setAiAuditDisabled] = useState(false);
  const [sidebarActiveKeys, setSidebarActiveKeys] = useState<string[]>(['target', 'summary', 'display']);
  const modelConfigRef = useRef<ModelConfig>(EMPTY_MODEL_CONFIG);

  useEffect(() => {
    if (systemInfo) return;
    get<unknown>('/api/systems').then((d) => setSystems(normalizeSystems(d))).catch(console.error);
  }, [systemInfo]);

  useEffect(() => {
    if (!selectedSystemId) { setProjects([]); setSelectedProjectId(''); setSelectedSastSummary(null); return; }
    get<ProjectOption[]>(`/api/projects/system/${selectedSystemId}`)
      .then((d) => setProjects(Array.isArray(d) ? d : [])).catch(console.error);
  }, [selectedSystemId]);

  // URL 直达引导：反查/采用 systemId 填充侧栏选择器（路由 state 模式不需要）
  useEffect(() => {
    if (!urlSystemInfo || systemInfo || selectedProjectId) return;
    let cancelled = false;
    (async () => {
      let sysId = urlSystemInfo.systemId || '';
      if (!sysId) {
        try {
          const p = await get<{ systemId?: number | string }>(`/api/projects/${encodeURIComponent(urlSystemInfo.projectId)}`);
          sysId = p?.systemId != null ? String(p.systemId) : '';
        } catch {
          sysId = '';
        }
      }
      if (!cancelled && sysId) {
        setSelectedSystemId((prev) => (prev ? prev : sysId));
      }
    })();
    return () => { cancelled = true; };
  }, [urlSystemInfo, systemInfo, selectedProjectId]);

  // URL 定位：项目列表就绪后选中目标版本（侧栏选择器与 SAST 摘要随之就位）
  useEffect(() => {
    if (!urlSystemInfo || systemInfo || selectedProjectId) return;
    if (projects.some((p) => String(p.id) === urlSystemInfo.projectId)) {
      setSelectedProjectId(urlSystemInfo.projectId);
    }
  }, [urlSystemInfo, systemInfo, selectedProjectId, projects]);

  useEffect(() => {
    if (!selectedProjectId) { setSelectedSastSummary(null); return; }
    get<DefectsApiResponse>(`/api/defects?projectId=${encodeURIComponent(selectedProjectId)}`)
      .then((data) => {
        const defects = Array.isArray(data.defects) ? data.defects : [];
        setSelectedSastSummary(defects.reduce(
          (acc, item) => {
            const sev = String(item.severity || '').toUpperCase();
            if (sev === 'CRITICAL' || sev === 'HIGH') acc.high += 1;
            else if (sev === 'MEDIUM') acc.medium += 1;
            else acc.low += 1;
            return acc;
          },
          { total: typeof data.total === 'number' ? data.total : defects.length, high: 0, medium: 0, low: 0 }
        ));
      }).catch(() => setSelectedSastSummary(null));
  }, [selectedProjectId]);

  useEffect(() => {
    if (hasIncomingProjectId || selectorCollapsed || !selectedSystemId || !selectedProjectId) return;
    const t = window.setTimeout(() => setSelectorCollapsed(true), 4000);
    return () => window.clearTimeout(t);
  }, [hasIncomingProjectId, selectedSystemId, selectedProjectId, selectorCollapsed, selectorActionAt]);

  const selectedSystem = useMemo(() => systems.find((s) => String(s.id) === selectedSystemId), [systems, selectedSystemId]);
  const selectedProject = useMemo(() => projects.find((p) => String(p.id) === selectedProjectId), [projects, selectedProjectId]);

  const resolvedProjectId   = effectiveSystemInfo?.projectId   || selectedProjectId;
  const resolvedProjectName = effectiveSystemInfo?.projectName  || selectedProject?.name;
  const resolvedSystemName  = effectiveSystemInfo?.systemName   || selectedSystem?.systemName;
  const resolvedSystemId    = effectiveSystemInfo?.systemId     || selectedSystemId;
  const resolvedSastSummary = effectiveSystemInfo?.sastSummary  || selectedSastSummary;

  // TODO-088 增强：探测当前项目 AI 审计开关——未开启时提示并引导配置（手动进本页的反向路径）
  useEffect(() => {
    if (!resolvedProjectId) {
      setAiAuditDisabled(false);
      return;
    }
    let cancelled = false;
    get<{ aiAuditEnabled?: boolean | null }>(`/api/project-configs/project/${encodeURIComponent(resolvedProjectId)}`)
      .then((config) => {
        if (!cancelled) setAiAuditDisabled(config?.aiAuditEnabled !== true);
      })
      .catch(() => {
        if (!cancelled) setAiAuditDisabled(false);
      });
    return () => { cancelled = true; };
  }, [resolvedProjectId]);

  // ── AI 대화 ───────────────────────────────────────────────────────────────
  const [messages, setMessages] = useState<ChatMessage[]>([WELCOME_MSG]);
  const [inputValue, setInputValue] = useState('');
  const [isSending, setIsSending] = useState(false);
  /** false 时右侧 you 仍显示每轮摘要，仅折叠正文；true 显示发给模型的完整提问 */
  const [showRagPrompts, setShowRagPrompts] = useState(true);
  const [coreOnlyMode, setCoreOnlyMode] = useState(false);
  const [streamingContent, setStreamingContent] = useState<string | null>(null);
  const [streamingThinking, setStreamingThinking] = useState<string | null>(null);
  const [ragStreamingContent, setRagStreamingContent] = useState<string | null>(null);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [chatSceneView, setChatSceneView] = useState<ChatScene>('audit_chat');

  const chatEsRef = useRef<EventSource | null>(null);
  const sendingRef = useRef(false);
  const chatBusyRef = useRef({ hitDefects: false, rag: false });
  const lastAssistantFingerprintRef = useRef<string>('');
  const chatHistoryReqSeqRef = useRef(0);
  const lastLocalMessageAtRef = useRef(0);
  /** hit-defects 流式缓冲：避免 message_complete 与下一轮 thinking_start 竞态导致内容丢失 */
  const defectStreamContentRef = useRef('');
  const defectStreamThinkingRef = useRef('');
  const [streamDetailExpanded, setStreamDetailExpanded] = useState(false);
  const streamDetailExpandedRef = useRef(false);
  const chatScrollRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);
  const shouldAutoScrollRef = useRef(true);

  useEffect(() => {
    const el = chatScrollRef.current;
    if (!el) return;
    const onScroll = () => { shouldAutoScrollRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 80; };
    onScroll();
    el.addEventListener('scroll', onScroll);
    return () => el.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    const el = chatScrollRef.current;
    if (el && shouldAutoScrollRef.current) el.scrollTop = el.scrollHeight;
  }, [messages, streamingContent, streamingThinking, ragStreamingContent]);

  const userId = useMemo(() => {
    const uid = systemInfo?.userId;
    if (uid) return String(uid);
    let stored = localStorage.getItem('ai_audit_user_id');
    if (!stored) { stored = `user-${Math.random().toString(36).slice(2, 9)}`; localStorage.setItem('ai_audit_user_id', stored); }
    return stored;
  }, [systemInfo?.userId]);

  const mapHistoryToMessages = useCallback((history: Array<Record<string, unknown>>): ChatMessage[] => {
    return history.map((item, idx): ChatMessage => {
      const rawTime = item?.timestamp;
      let ts = nowHHMM();
      if (typeof rawTime === 'string' || typeof rawTime === 'number') {
        const d = new Date(rawTime);
        if (!Number.isNaN(d.getTime())) {
          ts = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
        }
      }
      const role: ChatMessage['role'] = item?.role === 'user' ? 'user' : 'assistant';
      const category = typeof item?.category === 'string' ? (item.category as ChatMessage['category']) : undefined;
      return {
        id: `h-${idx}-${String(item?.id ?? Date.now())}`,
        role,
        category,
        content: typeof item?.content === 'string' ? stripWorkflowNoise(item.content) : '',
        thinking: typeof item?.thinking === 'string' ? item.thinking : undefined,
        timestamp: ts,
        modelSnapshot:
          item?.modelSnapshot && typeof item.modelSnapshot === 'object'
            ? (item.modelSnapshot as ChatMessage['modelSnapshot'])
            : undefined,
      };
    }).filter((m) => Boolean(m.content));
  }, []);

  const fetchChatHistory = useCallback(async (opts?: { force?: boolean; scene?: ChatScene }) => {
    const force = opts?.force ?? false;
    const scene = opts?.scene ?? chatSceneView;
    const reqSeq = ++chatHistoryReqSeqRef.current;
    const requestStartedAt = Date.now();
    const isBusy = () =>
      sendingRef.current || chatBusyRef.current.hitDefects || chatBusyRef.current.rag;

    const params = new URLSearchParams({ userId });
    if (resolvedSystemId) params.append('systemId', String(resolvedSystemId));
    if (resolvedProjectId) params.append('projectId', String(resolvedProjectId));
    params.append('scene', scene);
    try {
      const data = await get<{ conversationId?: string | null; messages?: Array<Record<string, unknown>> }>(
        `/api/ai-audit/chat/history?${params.toString()}`
      );
      if (chatHistoryReqSeqRef.current !== reqSeq) return;
      const history = Array.isArray(data?.messages) ? data.messages : [];
      const mapped = history.length > 0 ? mapHistoryToMessages(history) : [];
      const localActive = lastLocalMessageAtRef.current > requestStartedAt;
      if (!force && (isBusy() || localActive)) return;
      if (mapped.length > 0) {
        setMessages(mapped);
        setConversationId(data?.conversationId ?? null);
      } else if (!force) {
        setMessages([WELCOME_MSG]);
        setConversationId(data?.conversationId ?? null);
      } else {
        setMessages([WELCOME_MSG]);
        setConversationId(data?.conversationId ?? null);
      }
      if (force) lastLocalMessageAtRef.current = 0;
    } catch {
      if (chatHistoryReqSeqRef.current !== reqSeq) return;
      if (force && !isBusy()) {
        setMessages([WELCOME_MSG]);
        setConversationId(null);
        lastLocalMessageAtRef.current = 0;
      }
    }
  }, [userId, resolvedSystemId, resolvedProjectId, chatSceneView, mapHistoryToMessages]);

  useEffect(() => {
    fetchChatHistory();
  }, [fetchChatHistory]);

  const handleSend = useCallback(() => {
    if (chatSceneView !== 'audit_chat') {
      antdMessage.info('当前为历史回看模式，请切换到“主聊天”后发送');
      return;
    }
    if (sendingRef.current || isSending || !inputValue.trim()) return;
    sendingRef.current = true;
    const text = inputValue.trim();
    lastLocalMessageAtRef.current = Date.now();
    setInputValue('');
    const userMsg: ChatMessage = { id: `u-${Date.now()}`, role: 'user', content: text, timestamp: nowHHMM() };
    setMessages((prev) => [...prev, userMsg]);
    setIsSending(true);
    setStreamingContent('');
    setStreamingThinking('');
    chatEsRef.current?.close();
    const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const params = new URLSearchParams({ message: text, userId });
    if (resolvedSystemId) params.append('systemId', String(resolvedSystemId));
    if (resolvedProjectId) params.append('projectId', String(resolvedProjectId));
    if (conversationId) params.append('conversationId', conversationId);
    params.append('requestId', requestId);
    const es = createAuthEventSource(`/api/ai-audit/chat?${params.toString()}`);
    chatEsRef.current = es;
    let finalized = false;
    const finalizeOnce = (opts?: { errorText?: string }) => {
      if (finalized) return;
      finalized = true;
      sendingRef.current = false;
      setStreamingContent((finalContent) => {
        setStreamingThinking((finalThinking) => {
          const content = finalContent ?? '';
          const errText = opts?.errorText?.trim();
          if (errText) {
            setMessages((prev) => [...prev, {
              id: `err-${Date.now()}`,
              role: 'assistant',
              category: 'error',
              content: errText,
              timestamp: nowHHMM(),
            }]);
          } else if (content || finalThinking) {
            const thinkingText = finalThinking ?? '';
            const fingerprint = `${conversationId ?? ''}::${content}::${thinkingText}`;
            const isError = isModelFailureText(content);
            const aiMsg: ChatMessage = {
              id: `a-${Date.now()}`,
              role: 'assistant',
              category: isError ? 'error' : 'response',
              content,
              thinking: thinkingText || undefined,
              timestamp: nowHHMM(),
            };
            setMessages((prev) => {
              const last = prev[prev.length - 1];
              if (last?.role === 'assistant' && (last.content ?? '') === content) return prev;
              if (lastAssistantFingerprintRef.current === fingerprint) return prev;
              lastAssistantFingerprintRef.current = fingerprint;
              return [...prev, aiMsg];
            });
          }
          return null;
        });
        return null;
      });
      setIsSending(false);
      es.close();
      if (chatEsRef.current === es) chatEsRef.current = null;
      inputRef.current?.focus();
      window.setTimeout(() => {
        fetchChatHistory({ force: true, scene: 'audit_chat' });
      }, 400);
    };
    es.addEventListener('message', (e) => {
      try {
        const d = JSON.parse((e as MessageEvent).data);
        if (d.event === 'error' || (typeof d.error === 'string' && d.error.trim())) {
          const errText = String(d.error || d.answer || d.message || '模型调用失败').trim();
          if (errText) setStreamingContent(errText);
          return;
        }
        if (d.thinking) setStreamingThinking((prev) => (prev ?? '') + d.thinking);
        const full = d.fullAnswer !== undefined && d.fullAnswer !== null ? stripWorkflowNoise(String(d.fullAnswer)) : '';
        if (full.length > 0) { setStreamingContent(full); }
        else {
          const chunk = typeof d.answer === 'string' ? d.answer : (typeof d.message === 'string' ? d.message : '');
          const cleaned = stripWorkflowNoise(chunk);
          if (cleaned.length > 0) setStreamingContent((prev) => stripWorkflowNoise((prev ?? '') + cleaned));
        }
        if (d.conversation_id) setConversationId(d.conversation_id);
      } catch {}
    });
    es.addEventListener('complete', (e) => { try { const d = JSON.parse((e as MessageEvent).data); if (d.conversation_id) setConversationId(d.conversation_id); } catch {} finalizeOnce(); });
    es.addEventListener('error', (e) => { let t: string | undefined; try { const d = JSON.parse((e as MessageEvent).data); t = d.error || d.message || '未知错误'; } catch {} finalizeOnce({ errorText: t ? `请求出错：${t}` : undefined }); });
    es.addEventListener('heartbeat', () => {});
    es.onerror = () => {
      // EventSource 在断线重连阶段也会触发 onerror，此时不应立即判定失败
      if (es.readyState === EventSource.CONNECTING) return;
      finalizeOnce({ errorText: 'SSE 连接中断，请检查网络或稍后重试' });
    };
  }, [inputValue, isSending, userId, conversationId, resolvedSystemId, resolvedProjectId, chatSceneView, fetchChatHistory]);

  const handleClear = useCallback(() => {
    Modal.confirm({
      title: '清空会话信息？',
      content: '清空后将删除当前会话历史，并在下次发送消息时创建新的 Agent 会话。',
      okText: '确认清空',
      cancelText: '取消',
      onOk: () => {
        chatEsRef.current?.close(); chatEsRef.current = null; sendingRef.current = false;
        lastAssistantFingerprintRef.current = '';
        const params = new URLSearchParams({ userId });
        if (resolvedSystemId) params.append('systemId', String(resolvedSystemId));
        if (resolvedProjectId) params.append('projectId', String(resolvedProjectId));
        params.append('scene', chatSceneView);
        del(`/api/ai-audit/chat/history?${params.toString()}`).catch(() => {});
        setMessages([WELCOME_MSG]); setStreamingContent(null); setStreamingThinking(null);
        setRagStreamingContent(null); setIsSending(false); setConversationId(null); setInputValue('');
        inputRef.current?.focus();
      },
    });
  }, [userId, resolvedSystemId, resolvedProjectId, chatSceneView]);

  const handleKeyDown = useCallback((e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleSend(); }
  }, [handleSend]);

  const flushDefectStreamToMessages = useCallback(() => {
    const content = defectStreamContentRef.current;
    const thinking = defectStreamThinkingRef.current;
    defectStreamContentRef.current = '';
    defectStreamThinkingRef.current = '';
    setStreamingContent(null);
    setStreamingThinking(null);
    if (!content.trim() && !thinking.trim()) return;
    setMessages((prev) => [
      ...prev,
      {
        id: `defect-a-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        role: 'assistant',
        category: 'response',
        content,
        thinking: thinking.trim() ? thinking : undefined,
        timestamp: nowHHMM(),
      },
    ]);
  }, []);

  /**
   * 将命中漏洞审计的每一轮真实 prompt 放进内嵌对话。
   * 首轮已有“分析漏洞”占位消息，替换它；后续补码/结构化修复轮次追加独立用户消息。
   */
  const appendDefectPrompt = useCallback((prompt: string) => {
    const text = prompt.trim();
    if (!text) return;
    lastLocalMessageAtRef.current = Date.now();
    setMessages((prev) => {
      let lastUser = -1;
      for (let i = prev.length - 1; i >= 0; i -= 1) {
        if (prev[i]?.role === 'user') {
          lastUser = i;
          break;
        }
      }
      const previousUser = lastUser >= 0 ? prev[lastUser] : undefined;
      if (previousUser?.content.trim() === text) return prev;
      if (previousUser?.content.trim() === '分析漏洞' && !previousUser.category) {
        const next = prev.slice();
        next[lastUser] = {
          ...previousUser,
          category: 'prompt' as const,
          content: text,
          timestamp: nowHHMM(),
        };
        return next;
      }
      return [...prev, {
        id: `defect-prompt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        role: 'user' as const,
        category: 'prompt' as const,
        content: text,
        timestamp: nowHHMM(),
      }];
    });
  }, []);

  useEffect(() => {
    streamDetailExpandedRef.current = streamDetailExpanded;
  }, [streamDetailExpanded]);

  const {
    start: startHitDefectsAudit,
    running: hitDefectsRunning,
    progress: hitDefectsProgress,
    activeDefectId: hitActiveDefectId,
  } = useHitDefectsAudit({
    useLayoutPanel: false,
    shouldAcceptStream: () => streamDetailExpandedRef.current,
    onActiveDefectChange: (id) => {
      if (id != null) {
        // prompt 事件可能紧随 processing 到达；同步更新 ref，避免首轮 prompt 被过滤。
        streamDetailExpandedRef.current = true;
        setStreamDetailExpanded(true);
      }
    },
    inlineStream: {
      onPrompt: appendDefectPrompt,
      onThinkingStart: () => {
        // 兜底：下一轮开始前确保上一轮已写入消息列表（防止 complete 与 start 竞态）
        flushDefectStreamToMessages();
        defectStreamContentRef.current = '';
        defectStreamThinkingRef.current = '';
        setStreamingThinking('');
        setStreamingContent('');
        setIsSending(true);
      },
      onThinking: (chunk) => {
        defectStreamThinkingRef.current += chunk;
        setStreamingThinking(defectStreamThinkingRef.current);
      },
      onAnswer: (chunk) => {
        const next = stripWorkflowNoise(defectStreamContentRef.current + chunk);
        defectStreamContentRef.current = next;
        setStreamingContent(next);
      },
      onMessageComplete: flushDefectStreamToMessages,
    },
    onStats: (total) => {
      setMessages((prev) => [
        ...prev,
        {
          id: `defect-sys-${Date.now()}`,
          role: 'assistant',
          category: 'system',
          content: total > 0
            ? `开始分析漏洞，共 ${total} 条（每漏洞 1 次模型调用，可并发）…`
            : '当前项目没有可分析的命中漏洞（需 hit=true 且含 call_graph）',
          timestamp: nowHHMM(),
        },
      ]);
    },
    onProgress: ({ defectCurrent, defectTotal, defectId, phase }) => {
      if (phase === 'workflow_sync') {
        const syncText = '正在检查 Agent 就绪（确认审计模型可解析），请稍候…';
        setMessages((prev) => {
          const last = prev[prev.length - 1];
          if (last?.category === 'progress' && last.content.startsWith('正在创建或同步')) {
            return [...prev.slice(0, -1), { ...last, content: syncText, timestamp: nowHHMM() }];
          }
          return [
            ...prev,
            {
              id: `defect-wf-sync-${Date.now()}`,
              role: 'assistant',
              category: 'progress',
              content: syncText,
              timestamp: nowHHMM(),
            },
          ];
        });
        return;
      }
      if (defectTotal <= 0) return;
      const safeCurrent = Math.min(defectCurrent, defectTotal);
      const phaseHint = phase ? ` · ${phase}` : '';
      const idHint = defectId != null ? ` #${defectId}` : '';
      const progressText = `正在分析漏洞 ${safeCurrent}/${defectTotal}${idHint}${phaseHint}…`;
      setMessages((prev) => {
        const last = prev[prev.length - 1];
        if (last?.category === 'progress' && last.content.startsWith('正在分析漏洞')) {
          return [...prev.slice(0, -1), { ...last, content: progressText, timestamp: nowHHMM() }];
        }
        return [
          ...prev,
          {
            id: `defect-progress-${Date.now()}`,
            role: 'assistant',
            category: 'progress',
            content: progressText,
            timestamp: nowHHMM(),
          },
        ];
      });
    },
    onComplete: async (payload?: HitDefectsDonePayload) => {
      flushDefectStreamToMessages();
      setIsSending(false);
      setStreamDetailExpanded(false);
      chatBusyRef.current.hitDefects = false;
      window.setTimeout(() => {
        fetchChatHistory({ force: true, scene: 'defect_audit' });
      }, 400);
      const total = payload?.total ?? hitDefectsProgress.total;
      const defectsDone = payload?.processed ?? 0;
      const skipped = payload?.skippedCount ?? 0;
      const failed = payload?.failedCount ?? 0;
      const llmCalls = payload?.chainNodesProcessed ?? 0;
      if (total > 0 && defectsDone > 0) {
        const extra = skipped + failed > 0 ? `，跳过 ${skipped}，失败 ${failed}` : '';
        antdMessage.success(`漏洞分析已完成（${defectsDone}/${total} 条${extra}，LLM 调用约 ${llmCalls} 次）`);
      } else if (total === 0) {
        antdMessage.info('当前没有可分析的命中漏洞');
      } else {
        antdMessage.warning('分析已结束，但未成功处理任何漏洞');
      }
    },
    onError: (err) => {
      flushDefectStreamToMessages();
      setIsSending(false);
      chatBusyRef.current.hitDefects = false;
      defectStreamContentRef.current = '';
      defectStreamThinkingRef.current = '';
      setStreamingContent(null);
      setStreamingThinking(null);
      antdMessage.error(err);
      window.setTimeout(() => {
        fetchChatHistory({ force: true, scene: 'defect_audit' });
      }, 400);
    },
  });

  useEffect(() => {
    chatBusyRef.current.hitDefects = hitDefectsRunning;
  }, [hitDefectsRunning]);

  const handleAnalyzeVulnerabilities = useCallback(() => {
    if (!resolvedProjectId) {
      antdMessage.warning('请先选择项目');
      return;
    }
    if (hitDefectsRunning || isSending) return;
    chatEsRef.current?.close();
    chatEsRef.current = null;
    sendingRef.current = false;
    lastLocalMessageAtRef.current = Date.now();
    chatBusyRef.current.hitDefects = true;
    setChatSceneView('defect_audit');
    setMessages((prev) => [
      ...prev,
      { id: `u-defect-${Date.now()}`, role: 'user', content: '分析漏洞', timestamp: nowHHMM() },
    ]);
    setStreamDetailExpanded(false);
    const selectedModels = modelConfigRef.current;
    startHitDefectsAudit({
      projectId: String(resolvedProjectId),
      scene: 'defect_audit',
      systemId: resolvedSystemId,
      userId,
      skipAudited: true,
      force: false,
      llmModelAudit: selectedModels.llmModelAudit.trim() || undefined,
      llmModelAuditProvider: selectedModels.llmModelAuditProvider.trim() || undefined,
      llmModelRag: selectedModels.llmModelRag.trim() || undefined,
      llmModelRagProvider: selectedModels.llmModelRagProvider.trim() || undefined,
    });
  }, [resolvedProjectId, resolvedSystemId, userId, hitDefectsRunning, isSending, startHitDefectsAudit]);

  const visibleMessages = useMemo(
    () => coreOnlyMode ? messages.filter((m) => !m.category || m.category === 'prompt' || m.category === 'response') : messages,
    [messages, coreOnlyMode]
  );

  // ── RAG ──────────────────────────────────────────────────────────────────
  const [ragStatus, setRagStatus] = useState<{
    exists: boolean; documentCount?: number; updatedAt?: string;
    sectionCoverage?: number; totalSections?: number; convergedSections?: number;
    iterationRounds?: number; mdFileExists?: boolean; mdReady?: boolean;
  } | null>(null);
  const [ragLoading, setRagLoading] = useState(false);
  const [ragBuildState, setRagBuildState] = useState<{
    stage: string; percentage: number; sectionIndex?: number; round?: number;
    message?: string; logs: string[]; running: boolean; error?: string;
    hasCheckpoint?: boolean; checkpointRound?: number; checkpointErrorCode?: string;
    waitingLlm?: boolean;
  }>({ stage: 'idle', percentage: 0, logs: [], running: false });
  useEffect(() => {
    chatBusyRef.current.rag = ragBuildState.running;
  }, [ragBuildState.running]);
  const ragEsRef = useRef<EventSource | null>(null);
  const [kbConfigModalOpen, setKbConfigModalOpen] = useState(false);
  const [kbPreviewLoading, setKbPreviewLoading] = useState(false);
  const [kbConfigSubmitting, setKbConfigSubmitting] = useState(false);
  const [kbIndexingMode, setKbIndexingMode] = useState<'high_quality' | 'economy'>('high_quality');
  const [kbChunkSeparator, setKbChunkSeparator] = useState('\\n\\n');
  const [kbChunkSize, setKbChunkSize] = useState(1024);
  const [kbChunkOverlap, setKbChunkOverlap] = useState(50);
  const [kbCleanSpaces, setKbCleanSpaces] = useState(true);
  const [kbRemoveUrls, setKbRemoveUrls] = useState(false);
  const [kbTopK, setKbTopK] = useState(3);
  const [kbScoreThreshold, setKbScoreThreshold] = useState(0.5);
  const [kbScoreThresholdEnabled, setKbScoreThresholdEnabled] = useState(false);
  const [kbSearchMethod, setKbSearchMethod] = useState<'semantic_search' | 'full_text_search' | 'hybrid_search'>('hybrid_search');
  const [kbRerankEnabled, setKbRerankEnabled] = useState(false);
  const [kbHybridRerankMode, setKbHybridRerankMode] = useState<'weighted_score' | 'reranking_model'>('weighted_score');
  const [kbSemanticWeight, setKbSemanticWeight] = useState(0.7);

  const syncKbUiFromProcessRule = useCallback((processRuleRaw: unknown) => {
    const processRule = processRuleRaw && typeof processRuleRaw === 'object' ? processRuleRaw as Record<string, unknown> : {};
    const mode = typeof processRule.mode === 'string' ? processRule.mode : 'automatic';
    if (mode === 'custom') {
      const rules = processRule.rules && typeof processRule.rules === 'object' ? processRule.rules as Record<string, unknown> : {};
      const segmentation = rules.segmentation && typeof rules.segmentation === 'object'
        ? rules.segmentation as Record<string, unknown>
        : {};
      const preRules = Array.isArray(rules.pre_processing_rules) ? rules.pre_processing_rules as Array<Record<string, unknown>> : [];
      const removeExtra = preRules.find((x) => x && x.id === 'remove_extra_spaces');
      const removeUrlEmail = preRules.find((x) => x && x.id === 'remove_urls_emails');
      setKbChunkSeparator(typeof segmentation.separator === 'string' ? segmentation.separator : '\\n\\n');
      setKbChunkSize(typeof segmentation.max_tokens === 'number' ? segmentation.max_tokens : 1024);
      setKbChunkOverlap(typeof segmentation.chunk_overlap === 'number' ? segmentation.chunk_overlap : 50);
      setKbCleanSpaces(Boolean(removeExtra?.enabled ?? true));
      setKbRemoveUrls(Boolean(removeUrlEmail?.enabled ?? false));
    } else {
      setKbChunkSeparator('\\n\\n');
      setKbChunkSize(1024);
      setKbChunkOverlap(50);
      setKbCleanSpaces(true);
      setKbRemoveUrls(false);
    }
    const retrievalRaw = processRule.retrieval_model
      ?? (processRule.rules && typeof processRule.rules === 'object'
        ? (processRule.rules as Record<string, unknown>).retrieval_model
        : undefined);
    const rm = retrievalRaw && typeof retrievalRaw === 'object' ? retrievalRaw as Record<string, unknown> : null;
    if (rm) {
      const sm = rm.search_method;
      if (sm === 'semantic_search' || sm === 'full_text_search' || sm === 'hybrid_search') {
        setKbSearchMethod(sm);
      }
      if (typeof rm.top_k === 'number') setKbTopK(rm.top_k);
      if (typeof rm.score_threshold === 'number') setKbScoreThreshold(rm.score_threshold);
      if (typeof rm.score_threshold_enabled === 'boolean') setKbScoreThresholdEnabled(rm.score_threshold_enabled);
      if (typeof rm.reranking_enable === 'boolean') setKbRerankEnabled(rm.reranking_enable);
      const rMode = rm.reranking_mode;
      if (rMode === 'weighted_score' || rMode === 'reranking_model') setKbHybridRerankMode(rMode);
      const weights = rm.weights && typeof rm.weights === 'object' ? rm.weights as Record<string, unknown> : null;
      const vectorSetting = weights?.vector_setting && typeof weights.vector_setting === 'object'
        ? weights.vector_setting as Record<string, unknown>
        : null;
      if (typeof vectorSetting?.vector_weight === 'number') setKbSemanticWeight(vectorSetting.vector_weight);
    }
  }, []);

  const buildRetrievalModelFromUi = useCallback((): Record<string, unknown> => {
    const base: Record<string, unknown> = {
      search_method: kbSearchMethod,
      top_k: kbTopK,
      score_threshold_enabled: kbScoreThresholdEnabled,
      score_threshold: kbScoreThreshold,
    };
    if (kbSearchMethod === 'hybrid_search') {
      const keywordWeight = Math.round((1 - kbSemanticWeight) * 100) / 100;
      if (kbHybridRerankMode === 'weighted_score') {
        return {
          ...base,
          reranking_enable: true,
          reranking_mode: 'weighted_score',
          weights: {
            weight_type: 'customized',
            vector_setting: { vector_weight: kbSemanticWeight },
            keyword_setting: { keyword_weight: keywordWeight },
          },
        };
      }
      return {
        ...base,
        reranking_enable: true,
        reranking_mode: 'reranking_model',
      };
    }
    if (kbSearchMethod === 'semantic_search') {
      return { ...base, reranking_enable: kbRerankEnabled };
    }
    return base;
  }, [kbHybridRerankMode, kbRerankEnabled, kbScoreThreshold, kbScoreThresholdEnabled, kbSearchMethod, kbSemanticWeight, kbTopK]);

  const buildProcessRuleFromUi = useCallback((): Record<string, unknown> => {
    return {
      mode: 'custom',
      rules: {
        segmentation: {
          separator: kbChunkSeparator,
          max_tokens: kbChunkSize,
          chunk_overlap: kbChunkOverlap,
        },
        pre_processing_rules: [
          { id: 'remove_extra_spaces', enabled: kbCleanSpaces },
          { id: 'remove_urls_emails', enabled: kbRemoveUrls },
        ],
      },
      retrieval_model: buildRetrievalModelFromUi(),
    };
  }, [buildRetrievalModelFromUi, kbChunkOverlap, kbChunkSeparator, kbChunkSize, kbCleanSpaces, kbRemoveUrls]);

  const renderRetrievalAdvanced = () => {
    const keywordWeight = Math.round((1 - kbSemanticWeight) * 100) / 100;
    return (
      <div
        role="presentation"
        onClick={(e) => e.stopPropagation()}
        onMouseDown={(e) => e.stopPropagation()}
        style={{ marginTop: 12, borderTop: `1px solid ${T.borderSub}`, paddingTop: 12 }}
      >
        {kbSearchMethod === 'hybrid_search' && (
          <>
            <div style={{ fontSize: 12, color: T.textSub, marginBottom: 8, lineHeight: 1.5 }}>
              同时执行全文检索和向量检索，并应用重排序；推荐使用权重设置。
            </div>
            <Radio.Group
              value={kbHybridRerankMode}
              onChange={(e) => setKbHybridRerankMode(e.target.value)}
              style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 12 }}
            >
              <Radio value="weighted_score">
                <span style={{ fontWeight: 600 }}>权重设置</span>
                <span style={{ marginLeft: 6, fontSize: 11, color: T.textMuted }}>语义 / 关键词加权</span>
              </Radio>
              <Radio value="reranking_model">
                <span style={{ fontWeight: 600 }}>Rerank 模型</span>
                <span style={{ marginLeft: 6, fontSize: 11, color: T.textMuted }}>需在模型供应商中配置 Rerank 模型</span>
              </Radio>
            </Radio.Group>
            {kbHybridRerankMode === 'weighted_score' && (
              <div style={{ marginBottom: 12 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: T.textMuted, marginBottom: 4 }}>
                  <span>语义 {kbSemanticWeight.toFixed(1)}</span>
                  <span>关键词 {keywordWeight.toFixed(1)}</span>
                </div>
                <Slider min={0} max={1} step={0.1} value={kbSemanticWeight} onChange={(v) => setKbSemanticWeight(Number(v))} />
              </div>
            )}
          </>
        )}
        {kbSearchMethod === 'semantic_search' && (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
            <span style={{ fontSize: 12, color: T.textSub }}>Rerank 模型</span>
            <Switch size="small" checked={kbRerankEnabled} onChange={setKbRerankEnabled} />
          </div>
        )}
        <div style={{ display: 'grid', gridTemplateColumns: '72px 1fr', gap: 8, alignItems: 'center', marginBottom: 8 }}>
          <span style={{ fontSize: 12, color: T.textSub }}>Top K</span>
          <div style={{ display: 'grid', gridTemplateColumns: '72px 1fr', gap: 8, alignItems: 'center' }}>
            <InputNumber min={1} max={20} value={kbTopK} onChange={(v) => setKbTopK(Number(v || 3))} style={{ width: '100%' }} />
            <Slider min={1} max={20} value={kbTopK} onChange={(v) => setKbTopK(Number(v))} />
          </div>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '72px 1fr', gap: 8, alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <span style={{ fontSize: 12, color: T.textSub }}>Score 阈值</span>
            <Switch size="small" checked={kbScoreThresholdEnabled} onChange={setKbScoreThresholdEnabled} />
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '72px 1fr', gap: 8, alignItems: 'center', opacity: kbScoreThresholdEnabled ? 1 : 0.45 }}>
            <InputNumber min={0} max={1} step={0.05} disabled={!kbScoreThresholdEnabled} value={kbScoreThreshold} onChange={(v) => setKbScoreThreshold(Number(v || 0.5))} style={{ width: '100%' }} />
            <Slider min={0} max={1} step={0.05} disabled={!kbScoreThresholdEnabled} value={kbScoreThreshold} onChange={(v) => setKbScoreThreshold(Number(v))} />
          </div>
        </div>
      </div>
    );
  };

  useEffect(() => { return () => { ragEsRef.current?.close(); }; }, []);

  useEffect(() => {
    if (!resolvedProjectId) { setRagStatus(null); return; }
    get<typeof ragStatus>(`/api/ai-audit/rag/status?projectId=${resolvedProjectId}`)
      .then((s) => setRagStatus(s as typeof ragStatus)).catch(() => setRagStatus(null));
  }, [resolvedProjectId]);

  const refreshRagStatus = useCallback(async () => {
    if (!resolvedProjectId) return;
    const s = await get<typeof ragStatus>(`/api/ai-audit/rag/status?projectId=${resolvedProjectId}`);
    setRagStatus(s as typeof ragStatus);
  }, [resolvedProjectId]);

  const syncRagCheckpoint = useCallback(async () => {
    if (!resolvedProjectId) {
      setRagBuildState((prev) => ({ ...prev, hasCheckpoint: false, checkpointRound: undefined, checkpointErrorCode: '' }));
      return;
    }
    try {
      const token = localStorage.getItem('token') || '';
      const r = await fetch(`/api/ai-audit/rag/checkpoint?projectId=${resolvedProjectId}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const cp = await r.json() as { exists?: boolean; failedAtRound?: number; errorCode?: string; completedRounds?: number[] };
      if (cp?.exists) {
        // 使用 completedRounds.length 计算真实续建位置，failedAtRound 可能是历史残留值
        const nextRound = Array.isArray(cp.completedRounds) && cp.completedRounds.length > 0
          ? cp.completedRounds.length + 1
          : (typeof cp.failedAtRound === 'number' && cp.failedAtRound >= 0 ? cp.failedAtRound + 1 : 1);
        setRagBuildState((prev) => ({
          ...prev,
          hasCheckpoint: true,
          checkpointRound: nextRound,
          checkpointErrorCode: cp.errorCode ?? '',
        }));
      } else {
        setRagBuildState((prev) => ({ ...prev, hasCheckpoint: false, checkpointRound: undefined, checkpointErrorCode: '' }));
      }
    } catch {
      // 保持当前状态，避免因临时网络错误误清空断点提示
    }
  }, [resolvedProjectId]);

  useEffect(() => {
    syncRagCheckpoint();
  }, [syncRagCheckpoint]);

  const startRagBuildStream = useCallback((kind: 'create' | 'rebuild' | 'resume' | 'upload') => {
    if (!resolvedProjectId) return;
    ragEsRef.current?.close();
    setRagLoading(true);
    const buildName = kind === 'create' ? '创建知识库' : kind === 'resume' ? '断点续建' : kind === 'upload' ? '上传索引' : '重建索引';
    setMessages((prev) => [...prev,
      { id: `rag-user-${Date.now()}`, role: 'user', content: `${buildName} — ${resolvedProjectName || resolvedProjectId}`, timestamp: nowHHMM() },
      { id: `rag-kickoff-${Date.now()}`, role: 'assistant', category: 'system', content: `${buildName} 已启动，正在建立连接...`, timestamp: nowHHMM() },
    ]);
    setRagStreamingContent(`[${buildName}] 连接中...\n`);
    setRagBuildState({ stage: kind, percentage: 0, logs: [`启动 ${buildName}...`], running: true });
    const params = new URLSearchParams({ projectId: String(resolvedProjectId), projectName: resolvedProjectName || '' });
    const streamPath = kind === 'resume' ? '/api/ai-audit/rag/resume-stream' : kind === 'upload' ? '/api/ai-audit/rag/upload-stream' : `/api/ai-audit/rag/${kind}-stream`;
    const es = createAuthEventSource(`${streamPath}?${params.toString()}`);
    ragEsRef.current = es;
    let streamFinalized = false;
    const parseRagPayload = (e: Event): Record<string, unknown> | null => {
      try { const raw = JSON.parse((e as MessageEvent).data) as Record<string, unknown>; return raw && typeof raw.payload === 'object' && raw.payload !== null ? (raw.payload as Record<string, unknown>) : raw; } catch { return null; }
    };
    const asString = (v: unknown, fallback = '') => (typeof v === 'string' ? v : fallback);
    const asNumber = (v: unknown, fallback = 0) => (typeof v === 'number' ? v : fallback);
    const asStringArray = (v: unknown): string[] => (Array.isArray(v) ? v.map((i) => String(i)) : []);
    es.addEventListener('status', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      const status = asString(d.status, 'status'); const message = asString(d.message, '');
      const isLlmWait = status === 'llm_wait';
      const streamLine = isLlmWait ? `[LLM等待中] ${message}` : `[${status}] ${message}`;
      setRagStreamingContent((prev) => `${prev ?? ''}${streamLine}\n`.slice(-5000));
      setRagBuildState((prev) => ({
        ...prev,
        stage: status || prev.stage,
        waitingLlm: isLlmWait,
        message: message || prev.message,
        logs: [...prev.logs.slice(-39), `${status}: ${message}`],
      }));
    });
    es.addEventListener('progress', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      const sectionIndex = typeof d.sectionIndex === 'number' ? d.sectionIndex : undefined;
      const round = typeof d.round === 'number' ? d.round : undefined;
      const message = asString(d.message, '');
      setRagBuildState((prev) => ({ ...prev, percentage: typeof d.percentage === 'number' ? d.percentage : prev.percentage, sectionIndex: sectionIndex ?? prev.sectionIndex, round: round ?? prev.round, message: message || prev.message }));
    });
    es.addEventListener('section_prompt', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      const promptText = typeof d.prompt === 'string' && d.prompt.trim() ? d.prompt.trim() : '';
      if (!promptText) return;
      const header = `[RAG] ${d.section || '-'} / 轮次 ${d.round ?? '--'}`;
      const content = showRagPrompts
        ? `${header}\n\n${promptText}`
        : `${header}\n\n（本回合已发送 ${promptText.length} 字符至模型；侧边栏开启「RAG 提问全文」可查看完整内容）`;
      setMessages((prev) => [...prev, { id: `rag-prompt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, role: 'user', category: 'prompt', content, timestamp: nowHHMM() }]);
    });
    es.addEventListener('section_token', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      const rawChunk = (typeof d.chunk === 'string' && d.chunk) || (typeof d.content === 'string' && d.content) || (typeof d.token === 'string' && d.token) || (typeof d.answer === 'string' && d.answer) || '';
      if (rawChunk) setRagStreamingContent((prev) => `${prev ?? ''}${rawChunk}`.slice(-12000));
    });
    es.addEventListener('section_done', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      const line = `✓ ${d.section || '-'}`;
      setRagStreamingContent((prev) => `${prev ?? ''}${line}\n`.slice(-8000));
      setRagBuildState((prev) => ({ ...prev, logs: [...prev.logs.slice(-39), line] }));
    });
    es.addEventListener('file_manifest', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      const summary = `[清单] 轮次 ${String(d.round ?? '--')} — ${String(d.manifestCount ?? '--')} 个候选文件`;
      setRagStreamingContent((prev) => `${prev ?? ''}${summary}\n`.slice(-9000));
      setMessages((prev) => [...prev, { id: `rag-manifest-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, role: 'assistant', category: 'system', content: summary, timestamp: nowHHMM() }]);
    });
    es.addEventListener('file_request', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      const paths = asStringArray(d.requestedPaths);
      const enoughCtx = Boolean(d.enough_context);
      const text = enoughCtx ? `[信息足够] 轮次 ${String(d.round ?? '--')} — 进入写入阶段` : `[请求文件] 轮次 ${String(d.round ?? '--')}\n${paths.join('\n')}`;
      setMessages((prev) => [...prev, { id: `rag-file-request-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, role: 'user', category: 'prompt', content: text, timestamp: nowHHMM() }]);
    });
    es.addEventListener('file_supplied', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      const paths = asStringArray(d.paths);
      const text = `[回填] 轮次 ${String(d.round ?? '--')} — ${String(d.suppliedCount ?? 0)} 个文件\n${paths.join('\n')}`;
      setMessages((prev) => [...prev, { id: `rag-file-supplied-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, role: 'assistant', category: 'response', content: text, timestamp: nowHHMM() }]);
    });
    es.addEventListener('md_generating', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      if (typeof d.progress === 'number') setRagBuildState((prev) => ({ ...prev, percentage: Math.max(prev.percentage, asNumber(d.progress, prev.percentage)) }));
      setRagStreamingContent((prev) => `${prev ?? ''}[生成MD] ${String(d.progress ?? '--')}%${d.retry ? ' 重试中' : ''}\n`.slice(-9000));
    });
    es.addEventListener('done', async (e) => {
      if (streamFinalized) return;
      streamFinalized = true;
      const d = parseRagPayload(e) ?? {};
      const qualityStatus = asString(d.qualityStatus, 'COMPLETE');
      const roundsUsed = typeof d.roundsUsed === 'number' ? d.roundsUsed : typeof d.iterationRounds === 'number' ? d.iterationRounds : '--';
      try {
        setRagStreamingContent((prev) => `${prev ?? ''}\n[完成] 轮次 ${String(roundsUsed)} — ${qualityStatus}\n`.slice(-9000));
        await refreshRagStatus();
      } finally {
        setRagStreamingContent((finalContent) => {
          if (finalContent?.trim()) setMessages((prev) => [...prev, { id: `rag-done-${Date.now()}`, role: 'assistant', category: qualityStatus === 'PARTIAL' ? 'error' : 'progress', content: finalContent.trim(), timestamp: nowHHMM() }]);
          return null;
        });
        setRagBuildState((prev) => ({ ...prev, running: false, percentage: 100, stage: 'done', waitingLlm: false, message: `完成 (${qualityStatus})`, hasCheckpoint: false, checkpointRound: undefined, checkpointErrorCode: '' }));
        setRagLoading(false); es.close();
        syncRagCheckpoint();
      }
    });
    es.addEventListener('error', (e) => {
      if (streamFinalized) return;
      streamFinalized = true;
      const d = parseRagPayload(e) ?? {};
      const errorText = asString(d.message, asString(d.error, '未知错误'));
      const errorCode = asString(d.errorCode, '');
      const checkpointRoundRaw = typeof d.checkpointRound === 'number' ? d.checkpointRound : undefined;
      const checkpointRound = checkpointRoundRaw !== undefined ? checkpointRoundRaw + 1 : undefined;
      const displayText = errorCode ? `[${errorCode}] ${errorText}` : errorText;
      setRagBuildState((prev) => ({
        ...prev,
        running: false,
        waitingLlm: false,
        error: displayText,
        hasCheckpoint: checkpointRound !== undefined ? true : prev.hasCheckpoint,
        checkpointRound: checkpointRound ?? prev.checkpointRound,
        checkpointErrorCode: errorCode || prev.checkpointErrorCode,
      }));
      setRagStreamingContent((finalContent) => {
        if (finalContent?.trim()) setMessages((prev) => [...prev, { id: `rag-error-${Date.now()}`, role: 'assistant', category: 'error', content: finalContent.trim(), timestamp: nowHHMM() }]);
        return null;
      });
      setRagLoading(false); es.close();
      syncRagCheckpoint();
    });
    es.addEventListener('heartbeat', () => {});
    es.onerror = () => {
      if (streamFinalized) return;
      if (es.readyState === EventSource.CONNECTING) return;
      streamFinalized = true;
      setRagBuildState((prev) => ({ ...prev, running: false, waitingLlm: false, error: 'SSE 连接中断' }));
      syncRagCheckpoint();
      setRagStreamingContent((finalContent) => {
        if (finalContent?.trim()) setMessages((prev) => [...prev, { id: `rag-sse-error-${Date.now()}`, role: 'assistant', category: 'error', content: finalContent.trim(), timestamp: nowHHMM() }]);
        return null;
      });
      setRagLoading(false); es.close();
      syncRagCheckpoint();
    };
    es.addEventListener('message', (e) => {
      const d = parseRagPayload(e); if (!d) return;
      setRagBuildState((prev) => ({ ...prev, logs: [...prev.logs.slice(-39), `event: ${JSON.stringify(d).slice(0, 60)}`] }));
    });
  }, [resolvedProjectId, resolvedProjectName, refreshRagStatus, showRagPrompts, syncRagCheckpoint]);

  const handleRagCreate = useCallback(async () => {
    if (!resolvedProjectId || ragLoading) return;
    setKbPreviewLoading(true);
    try {
      const preview = await get<{ text?: string; processRule?: unknown; embeddingModel?: string; embeddingProvider?: string }>(
        `/api/ai-audit/rag/create-preview?projectId=${resolvedProjectId}&projectName=${encodeURIComponent(resolvedProjectName || '')}`
      );
      const processRuleObj = preview?.processRule && typeof preview.processRule === 'object'
        ? preview.processRule
        : { mode: 'automatic' };
      setKbIndexingMode(typeof (preview as Record<string, unknown>)?.indexingTechnique === 'string' && (preview as Record<string, unknown>)?.indexingTechnique === 'economy'
        ? 'economy'
        : 'high_quality');
      syncKbUiFromProcessRule(processRuleObj);
      setModelConfig((prev) => ({
        ...prev,
        embeddingModel: typeof preview?.embeddingModel === 'string' ? preview.embeddingModel : (prev.embeddingModel || ''),
        embeddingProvider: typeof preview?.embeddingProvider === 'string' ? preview.embeddingProvider : (prev.embeddingProvider || ''),
      }));
      setKbConfigModalOpen(true);
    } catch (e) {
      console.error(e);
      antdMessage.error('获取知识库文本与清洗配置失败');
    } finally {
      setKbPreviewLoading(false);
    }
  }, [resolvedProjectId, resolvedProjectName, ragLoading, syncKbUiFromProcessRule]);

  const confirmCreateWithConfig = useCallback(async () => {
    if (!resolvedProjectId) return;
    let processRule: Record<string, unknown>;
    try {
      const generatedRule = buildProcessRuleFromUi();
      const parsed = JSON.parse(JSON.stringify(generatedRule)) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        antdMessage.warning('清洗配置必须是 JSON 对象');
        return;
      }
      processRule = parsed as Record<string, unknown>;
    } catch (e) {
      console.error(e);
      antdMessage.error('清洗配置 JSON 格式无效');
      return;
    }
    setKbConfigSubmitting(true);
    try {
      await post('/api/ai-audit/rag/create-config', {
        projectId: Number(resolvedProjectId),
        projectName: resolvedProjectName || '',
        indexingTechnique: kbIndexingMode,
        embeddingModel: modelConfigRef.current.embeddingModel || '',
        embeddingProvider: modelConfigRef.current.embeddingProvider || '',
        processRule,
      });
      setKbConfigModalOpen(false);
      startRagBuildStream('create');
    } catch (e) {
      console.error(e);
      antdMessage.error('提交创建配置失败');
    } finally {
      setKbConfigSubmitting(false);
    }
  }, [buildProcessRuleFromUi, kbIndexingMode, resolvedProjectId, resolvedProjectName, startRagBuildStream]);
  const handleRagRebuild = useCallback(() => startRagBuildStream('rebuild'), [startRagBuildStream]);
  const resumeRagBuild = useCallback(() => {
    const resumeFrom = ragBuildState.checkpointRound ?? 1;
    setRagBuildState((prev) => ({
      ...prev,
      hasCheckpoint: false,
      stage: 'resume',
      message: `从第 ${resumeFrom} 轮继续构建`,
      logs: [...prev.logs.slice(-39), `resume: 从第 ${resumeFrom} 轮继续构建`],
    }));
    setRagStreamingContent((prev) => `${prev ?? ''}[恢复创建] 从第 ${resumeFrom} 轮继续\n`.slice(-9000));
    startRagBuildStream('resume');
  }, [ragBuildState.checkpointRound, startRagBuildStream]);
  const handleRagDelete = async () => {
    if (!resolvedProjectId) return;
    setRagLoading(true);
    try { await del(`/api/ai-audit/rag/delete?projectId=${resolvedProjectId}`); setRagStatus({ exists: false }); }
    catch (e) { console.error(e); } finally { setRagLoading(false); }
  };

  // ── 모델 설정 ──────────────────────────────────────────────────────────────
  const [modelConfig, setModelConfig] = useState<ModelConfig>(EMPTY_MODEL_CONFIG);
  const [modelConfigSaving, setModelConfigSaving] = useState(false);
  type ModelOption = { value: string; label: string; provider: string };
  const [llmOptions, setLlmOptions] = useState<ModelOption[]>([]);
  const [embedOptions, setEmbedOptions] = useState<ModelOption[]>([]);
  const [modelsLoading, setModelsLoading] = useState(false);
  const [modelsFetched, setModelsFetched] = useState(false);

  useEffect(() => {
    const token = localStorage.getItem('token') || '';
    const headers = { Authorization: `Bearer ${token}` };
    const fetchOpts = async (url: string): Promise<ModelOption[]> => {
      const res = await fetch(url, { headers });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data: unknown = await res.json();
      if (!Array.isArray(data)) throw new Error('invalid');
      return data as ModelOption[];
    };
    fetch('/api/ai-audit/model-config', { headers })
      .then((r) => r.json())
      .then((data: Partial<ModelConfig>) => setModelConfig((prev) => ({
        ...prev,
        ...data,
        llmModelRagProvider: data.llmModelRagProvider ?? prev.llmModelRagProvider,
        llmModelAuditProvider: data.llmModelAuditProvider ?? prev.llmModelAuditProvider,
      })))
      .catch(() => {});
    setModelsLoading(true);
    Promise.all([fetchOpts('/api/ai-audit/model-config/models?type=llm'), fetchOpts('/api/ai-audit/model-config/models?type=embedding')])
      .then(([llm, emb]) => {
        setLlmOptions(llm ?? []); setEmbedOptions(emb ?? []);
        setModelsFetched(true);
      }).catch(() => { setLlmOptions([]); setEmbedOptions([]); setModelsFetched(true); })
      .finally(() => setModelsLoading(false));
  }, []);

  useEffect(() => {
    modelConfigRef.current = modelConfig;
  }, [modelConfig]);

  useEffect(() => {
    if (!llmOptions.length) return;
    setModelConfig((prev) => {
      const ragProvider = prev.llmModelRag
        ? (llmOptions.find((option) => option.value === prev.llmModelRag)?.provider ?? prev.llmModelRagProvider)
        : '';
      const auditProvider = prev.llmModelAudit
        ? (llmOptions.find((option) => option.value === prev.llmModelAudit)?.provider ?? prev.llmModelAuditProvider)
        : '';
      if (
        ragProvider === prev.llmModelRagProvider
        && auditProvider === prev.llmModelAuditProvider
      ) {
        return prev;
      }
      return {
        ...prev,
        llmModelRagProvider: ragProvider,
        llmModelAuditProvider: auditProvider,
      };
    });
  }, [llmOptions, modelConfig.llmModelRag, modelConfig.llmModelAudit]);

  const saveModelConfig = useCallback(async () => {
    setModelConfigSaving(true);
    try {
      const token = localStorage.getItem('token') || '';
      const res = await fetch('/api/ai-audit/model-config', { method: 'PUT', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify(modelConfig) });
      if (res.ok) antdMessage.success('已保存'); else antdMessage.error('保存失败');
    } catch { antdMessage.error('保存失败'); } finally { setModelConfigSaving(false); }
  }, [modelConfig]);


  const noModelData = modelsFetched && !modelsLoading && llmOptions.length === 0 && embedOptions.length === 0;
  const sceneLabel = useMemo(() => {
    switch (chatSceneView) {
      case 'audit_chat':
        return '主聊天';
      case 'stream_chat':
        return '流式聊天';
      case 'defect_audit':
        return '漏洞审计';
      case 'all':
      default:
        return '全部场景';
    }
  }, [chatSceneView]);
  const liveStageLabel = hitDefectsRunning
    ? '批量审计进行中'
    : isSending
      ? '主聊天进行中'
      : ragBuildState.running
        ? '知识库构建中'
        : '当前空闲';
  const liveStageTone = hitDefectsRunning
    ? 'warn'
    : isSending
      ? 'accent'
      : ragBuildState.running
        ? 'success'
        : 'default';
  const liveProgressPercent = hitDefectsRunning
    ? (hitDefectsProgress.total > 0
      ? Math.round((Math.min(hitDefectsProgress.current, hitDefectsProgress.total) / hitDefectsProgress.total) * 100)
      : 0)
    : ragBuildState.running
      ? ragBuildState.percentage
      : 0;
  const liveProgressText = hitDefectsRunning
    ? hitDefectsProgress.total > 0
      ? `${Math.min(hitDefectsProgress.current, hitDefectsProgress.total)} / ${hitDefectsProgress.total}`
      : '等待任务总量'
    : ragBuildState.running
      ? `${ragBuildState.stage}${ragBuildState.round ? ` · 轮次 ${ragBuildState.round}` : ''}`
      : '无后台任务';
  const quickPrompts = [
    '梳理认证与鉴权链路',
    '分析 upload 接口的文件上传风险',
    '总结核心模块的依赖关系',
  ];
  const showWorkspaceIntro = !hitDefectsRunning && !isSending && !ragBuildState.running && messages.length <= 1;
  const applyQuickPrompt = useCallback((prompt: string) => {
    setInputValue(prompt);
    window.requestAnimationFrame(() => inputRef.current?.focus());
  }, []);
  const toggleSidebarPanels = useCallback(() => {
    setSidebarActiveKeys((prev) => (prev.length ? [] : ['target', 'summary', 'knowledge', 'model', 'display']));
  }, []);

  // ── 메시지 렌더링 ─────────────────────────────────────────────────────────
  const renderBubble = (msg: ChatMessage, isStreaming = false) => {
    const isUser = msg.role === 'user';
    const parsed = parseThinkFromContent(msg.content, msg.thinking);
    const showThinking = Boolean(parsed.thinking);
    const thinkingOpen = isStreaming && showThinking && !parsed.thinkClosed;

    const categoryDot =
      msg.category === 'error' ? T.red :
      msg.category === 'prompt' ? T.blue :
      msg.category === 'response' ? T.green :
      msg.category === 'progress' ? T.orange :
      msg.category === 'system' ? T.textMuted : 'transparent';

    const roleLabel = isUser ? 'you' : 'audit';
    const modelMeta: string[] = [];
    const pushModelMeta = (label: string, model?: string | null, provider?: string | null) => {
      const name = model?.trim();
      if (!name) return;
      const vendor = provider?.trim();
      modelMeta.push(vendor ? `${label}: ${name} (${vendor})` : `${label}: ${name}`);
    };
    pushModelMeta('审计模型', msg.modelSnapshot?.llmModelAudit, msg.modelSnapshot?.llmModelAuditProvider);
    pushModelMeta('RAG 模型', msg.modelSnapshot?.llmModelRag, msg.modelSnapshot?.llmModelRagProvider);

    return (
      <div key={msg.id} className={`audit-message-row ${isUser ? 'is-user' : ''}`}>
        <div className="audit-message-badge">
          <div
            title={isUser ? '我们发送' : 'AI 审计回复'}
            style={{
              minWidth: 42,
              height: 22,
              padding: '0 9px',
              borderRadius: 999,
              background: isUser ? T.accentDim : T.bgSurface,
              border: `1px solid ${isUser ? T.accent : T.borderSub}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <span
              style={{
                fontSize: 9,
                fontFamily: T.fontMono,
                fontWeight: 700,
                letterSpacing: '0.06em',
                color: isUser ? T.text : T.textSub,
                textTransform: 'lowercase',
              }}
            >
              {roleLabel}
            </span>
          </div>
        </div>

        <div className={`audit-message-body ${isUser ? 'is-user' : ''}`}>
          <div className="audit-message-meta">
            {msg.category && <Dot color={categoryDot} />}
            <span
              style={{
                fontSize: 10,
                fontFamily: T.fontMono,
                fontWeight: 600,
                letterSpacing: '0.06em',
                color: isUser ? T.textSub : T.textMuted,
                textTransform: 'lowercase',
              }}
            >
              {roleLabel}
            </span>
            <span style={{ fontSize: 10, fontFamily: T.fontMono, color: T.textMuted, opacity: 0.55 }}>{msg.timestamp}</span>
          </div>

          <div className={`audit-message-card ${isUser ? 'is-user' : ''} ${msg.category ? `is-${msg.category}` : ''}`}>
            {showThinking && (
              <details open={thinkingOpen} style={{ marginBottom: 10 }}>
                <summary
                  style={{
                    fontSize: 10,
                    color: T.textMuted,
                    cursor: 'pointer',
                    userSelect: 'none',
                    listStyle: 'none',
                    fontFamily: T.fontMono,
                    letterSpacing: '0.05em',
                  }}
                >
                  {thinkingOpen ? '▾ thinking...' : '▸ show thinking'}
                </summary>
                <pre className="audit-message-thinking">
                  {parsed.thinking}
                </pre>
              </details>
            )}
            <div
              style={{
                fontSize: 13,
                lineHeight: 1.75,
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                fontFamily: T.fontSans,
                color: isUser ? T.textSub : T.text,
              }}
            >
              {modelMeta.length > 0 && (
                <div
                  style={{
                    marginBottom: 10,
                    padding: '8px 10px',
                    borderRadius: T.radius,
                    background: T.bgPanel,
                    border: `1px solid ${T.borderSub}`,
                    fontSize: 11,
                    lineHeight: 1.65,
                    color: T.textMuted,
                    fontFamily: T.fontMono,
                    whiteSpace: 'pre-wrap',
                  }}
                >
                  {modelMeta.join('\n')}
                </div>
              )}
              {parsed.content}
              {isStreaming && <span className="cursor-blink" />}
            </div>
          </div>
        </div>
      </div>
    );
  };

  // ── RAG 상태 뱃지 ──────────────────────────────────────────────────────────
  const ragStatusBadge = ragStatus?.exists
    ? <><Dot color={T.green} /><span style={{ fontSize: 11, color: T.green }}>已创建</span></>
    : ragStatus?.mdReady
    ? <><Dot color={T.orange} /><span style={{ fontSize: 11, color: T.orange }}>MD就绪 待上传</span></>
    : <><Dot color={T.textMuted} /><span style={{ fontSize: 11, color: T.textMuted }}>未创建</span></>;

  // ── JSX ──────────────────────────────────────────────────────────────────
  return (
    <div className="audit-root">
      <style>{globalCss}</style>

      <div className="audit-workbench">
        <aside className="ai-audit-workbench-sidebar">
          <div style={{ padding: '16px 14px 12px', borderBottom: `1px solid ${T.border}` }}>
            <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 10 }}>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontFamily: T.fontMono, fontSize: 10, color: T.textMuted, letterSpacing: '0.14em', textTransform: 'uppercase', marginBottom: 4 }}>
                  Code Audit
                </div>
                <div style={{ fontSize: 15, fontWeight: 700, color: T.text }}>
                  AI 审计工作台
                </div>
              </div>
              <Button
                size="small"
                icon={sidebarActiveKeys.length ? <MenuFoldOutlined /> : <MenuUnfoldOutlined />}
                onClick={toggleSidebarPanels}
                style={{ flexShrink: 0 }}
              >
                {sidebarActiveKeys.length ? '收起' : '展开'}
              </Button>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 10 }}>
              <Pill className={hitDefectsRunning ? 'audit-pill--warn' : 'audit-pill--success'}>
                {hitDefectsRunning ? '审计进行中' : ragBuildState.running ? '知识库构建中' : 'ready'}
              </Pill>
              <Pill>{sceneLabel}</Pill>
              {resolvedProjectId ? <Pill className="audit-pill--accent">proj / {resolvedProjectId}</Pill> : null}
            </div>
          </div>

          <div className="ai-audit-workbench-sidebar-inner">
            <Collapse
              activeKey={sidebarActiveKeys}
              onChange={(keys) => setSidebarActiveKeys(Array.isArray(keys) ? (keys as string[]) : [String(keys)])}
              bordered={false}
              ghost={false}
              expandIconPosition="end"
              items={[
                {
                  key: 'target',
                  label: <span className="sidebar-section-title" style={{ margin: 0, padding: 0, border: 'none' }}>审计目标</span>,
                  children: hasIncomingProjectId ? (
                    <div style={{ display: 'grid', gap: 2 }}>
                      <MetaRow t={T} label="系统" value={resolvedSystemName || systemInfo?.systemId} />
                      <MetaRow t={T} label="项目" value={resolvedProjectName || resolvedProjectId} />
                      <MetaRow t={T} label="用户" value={systemInfo?.username || systemInfo?.userId} />
                      {conversationId ? <MetaRow t={T} label="会话" value={`${conversationId.slice(0, 10)}...`} mono /> : null}
                      <MetaRow t={T} label="来源" value={state?.from === 'defect-audit' ? '漏洞审计' : '直接进入'} />
                    </div>
                  ) : selectorCollapsed ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <div style={{ fontSize: 12, color: T.textSub }}>
                        {resolvedSystemName || '—'} / {selectedProject?.version || '—'}
                      </div>
                      <button
                        onClick={() => { setSelectorCollapsed(false); setSelectorActionAt(Date.now()); }}
                        style={{
                          background: 'none',
                          border: `1px solid ${T.border}`,
                          borderRadius: T.radius,
                          padding: '4px 10px',
                          color: T.textMuted,
                          fontSize: 11,
                          fontFamily: T.fontMono,
                          cursor: 'pointer',
                          width: 'fit-content',
                        }}
                      >
                        切换项目
                      </button>
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <Select
                        placeholder="选择系统"
                        value={selectedSystemId || undefined}
                        onChange={(v) => { setSelectedSystemId(String(v)); setSelectorActionAt(Date.now()); }}
                        options={systems.map((s) => ({ label: s.systemName, value: String(s.id) }))}
                        style={{ width: '100%' }}
                        size="small"
                        allowClear
                        onClear={() => { setSelectedSystemId(''); setSelectorCollapsed(false); setSelectorActionAt(Date.now()); }}
                      />
                      <Select
                        placeholder="选择版本"
                        value={selectedProjectId || undefined}
                        onChange={(v) => { setSelectedProjectId(String(v)); setSelectorActionAt(Date.now()); }}
                        options={projects.map((p) => ({ label: `${p.version} · ${p.name}`, value: String(p.id) }))}
                        style={{ width: '100%' }}
                        size="small"
                        disabled={!selectedSystemId}
                        allowClear
                        onClear={() => { setSelectedProjectId(''); setSelectorCollapsed(false); setSelectorActionAt(Date.now()); }}
                      />
                    </div>
                  ),
                },
                {
                  key: 'summary',
                  label: <span className="sidebar-section-title" style={{ margin: 0, padding: 0, border: 'none' }}>SAST 摘要</span>,
                  children: (
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 8 }}>
                      <SummaryTile label="总计" value={resolvedSastSummary?.total ?? systemInfo?.totalDefects ?? '—'} toneColor={T.text} />
                      <SummaryTile label="当前" value={systemInfo?.currentDefectCount ?? '—'} toneColor={T.accent} />
                      <SummaryTile label="高危" value={resolvedSastSummary?.high ?? '—'} toneColor={T.red} />
                      <SummaryTile label="中危" value={resolvedSastSummary?.medium ?? '—'} toneColor={T.orange} />
                    </div>
                  ),
                },
                {
                  key: 'knowledge',
                  label: (
                    <span className="sidebar-section-title" style={{ margin: 0, padding: 0, border: 'none' }}>
                      <DatabaseOutlined style={{ marginRight: 4 }} />
                      系统知识库
                    </span>
                  ),
                  children: (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      <Alert
                        type="info"
                        showIcon
                        message="本地知识库"
                        description="从项目制品分块建立本地索引（关键词 + 同源 embedding），不上传外部知识库。创建/重建即可检索。"
                      />
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                        <div style={{ fontSize: 12, color: T.textSub, fontFamily: T.fontMono }}>RAG 状态</div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 5 }}>{ragStatusBadge}</div>
                      </div>

                      {ragStatus?.exists && (
                        <div style={{ display: 'grid', gap: 2 }}>
                          <MetaRow t={T} label="文档数" value={ragStatus.documentCount} />
                          <MetaRow t={T} label="更新" value={ragStatus.updatedAt?.slice(0, 10)} mono />
                          <MetaRow t={T} label="覆盖率" value={ragStatus.sectionCoverage !== undefined ? `${Math.round(ragStatus.sectionCoverage * 100)}%` : undefined} />
                          <MetaRow t={T} label="章节" value={ragStatus.convergedSections !== undefined ? `${ragStatus.convergedSections} / ${ragStatus.totalSections}` : undefined} />
                        </div>
                      )}

                      {ragBuildState.running && (
                        <div>
                          <Progress
                            percent={ragBuildState.percentage}
                            size="small"
                            strokeColor={T.accent}
                            trailColor={T.bgSurface}
                            showInfo={false}
                            style={{ marginBottom: 6 }}
                          />
                          <div style={{ fontSize: 10, fontFamily: T.fontMono, color: T.textMuted }}>
                            {ragBuildState.stage} · 轮次 {ragBuildState.round ?? '--'}
                          </div>
                          {ragBuildState.message && <div style={{ fontSize: 11, color: T.textSub, marginTop: 2 }}>{ragBuildState.message}</div>}
                          {ragBuildState.waitingLlm && (
                            <div style={{ marginTop: 6, display: 'flex', alignItems: 'center', gap: 6, color: T.orange }}>
                              <span style={{ width: 6, height: 6, borderRadius: '50%', background: T.orange, display: 'inline-block', flexShrink: 0 }} />
                              <span style={{ fontSize: 11, fontFamily: T.fontMono, lineHeight: '16px' }}>模型思考中，持续等待返回...</span>
                            </div>
                          )}
                        </div>
                      )}

                      {ragBuildState.error && !ragBuildState.running && (
                        <div style={{ fontSize: 11, color: T.red, background: T.redDim, border: `1px solid ${T.red}30`, borderRadius: T.radius, padding: '8px 10px', fontFamily: T.fontMono }}>
                          {ragBuildState.error}
                        </div>
                      )}

                      {ragBuildState.hasCheckpoint && !ragBuildState.running && (
                        <div style={{ background: T.orangeDim, border: `1px solid ${T.orange}30`, borderRadius: T.radius, padding: '8px 10px' }}>
                          <div style={{ fontSize: 11, color: T.orange, marginBottom: 6 }}>
                            {(ragBuildState.checkpointRound ?? 0) > 0
                              ? `中断断点：第 ${ragBuildState.checkpointRound} 轮（恢复将从该轮重试）`
                              : '步骤中断（上传或初始化失败），点击恢复继续'}
                          </div>
                          {ragBuildState.checkpointErrorCode && (
                            <div style={{ fontSize: 10, color: T.textMuted, marginBottom: 6, fontFamily: T.fontMono }}>
                              错误码：{ragBuildState.checkpointErrorCode}
                            </div>
                          )}
                          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                            <Button size="small" onClick={resumeRagBuild} loading={ragLoading} style={{ fontSize: 11, height: 24 }}>
                              恢复创建
                            </Button>
                            <Button
                              size="small"
                              onClick={() => {
                                const token = localStorage.getItem('token') || '';
                                fetch(`/api/ai-audit/rag/checkpoint?projectId=${resolvedProjectId}`, {
                                  method: 'DELETE',
                                  headers: { Authorization: `Bearer ${token}` },
                                }).then(() => setRagBuildState((prev) => ({ ...prev, hasCheckpoint: false, checkpointRound: undefined, checkpointErrorCode: '' })));
                              }}
                              style={{ fontSize: 11, height: 24 }}
                            >
                              放弃
                            </Button>
                          </div>
                        </div>
                      )}

                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                        {!ragStatus?.exists && (
                          <Button size="small" onClick={handleRagCreate} disabled={!resolvedProjectId || ragLoading || kbPreviewLoading} loading={ragLoading || kbPreviewLoading} style={{ height: 26 }}>
                            创建
                          </Button>
                        )}
                        <Button size="small" onClick={handleRagRebuild} disabled={!resolvedProjectId || !ragStatus?.exists || ragLoading} loading={ragLoading} style={{ height: 26 }}>
                          重建
                        </Button>
                        <Button size="small" danger onClick={handleRagDelete} disabled={!resolvedProjectId || !ragStatus?.exists || ragLoading} style={{ height: 26 }}>
                          删除
                        </Button>
                      </div>
                    </div>
                  ),
                },
                {
                  key: 'model',
                  label: <span className="sidebar-section-title" style={{ margin: 0, padding: 0, border: 'none' }}>模型配置</span>,
                  children: (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      {noModelData && <div style={{ fontSize: 11, color: T.textMuted, fontFamily: T.fontMono }}>未返回模型数据</div>}
                      {[
                        { label: 'RAG 生成', key: 'llmModelRag' },
                        { label: '代码审计', key: 'llmModelAudit' },
                      ].map((item) => (
                        <div key={item.key}>
                          <div style={{ fontSize: 10, fontFamily: T.fontMono, color: T.textMuted, marginBottom: 4 }}>{item.label}</div>
                          <Select
                            showSearch
                            allowClear
                            style={{ width: '100%' }}
                            size="small"
                            loading={modelsLoading}
                            placeholder="使用默认"
                            optionFilterProp="label"
                            notFoundContent={modelsLoading ? '加载中...' : '无数据'}
                            options={llmOptions}
                            value={(modelConfig as Record<string, string>)[item.key] || undefined}
                            onChange={(v) => {
                              const option = llmOptions.find((candidate) => candidate.value === v);
                              const providerKey = item.key === 'llmModelAudit'
                                ? 'llmModelAuditProvider'
                                : 'llmModelRagProvider';
                              setModelConfig((prev) => ({
                                ...prev,
                                [item.key]: v ?? '',
                                [providerKey]: v ? option?.provider ?? '' : '',
                              }));
                            }}
                          />
                        </div>
                      ))}
                      <Button size="small" loading={modelConfigSaving} onClick={saveModelConfig} style={{ alignSelf: 'flex-start', height: 24, fontSize: 11 }}>
                        保存
                      </Button>
                    </div>
                  ),
                },
                {
                  key: 'display',
                  label: (
                    <span className="sidebar-section-title" style={{ margin: 0, padding: 0, border: 'none' }}>
                      <EyeOutlined style={{ marginRight: 4 }} />
                      显示选项
                    </span>
                  ),
                  children: (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      <div>
                        <div style={{ fontSize: 10, fontFamily: T.fontMono, color: T.textMuted, marginBottom: 4 }}>会话场景</div>
                        <Select
                          size="small"
                          value={chatSceneView}
                          onChange={(v) => setChatSceneView(v as ChatScene)}
                          style={{ width: '100%' }}
                          options={[
                            { value: 'audit_chat', label: '主聊天' },
                            { value: 'stream_chat', label: '流式聊天' },
                            { value: 'defect_audit', label: '漏洞审计' },
                            { value: 'all', label: '全部场景' },
                          ]}
                        />
                      </div>
                      {[
                        { label: 'RAG 提问全文', checked: showRagPrompts, onChange: setShowRagPrompts },
                        { label: '仅看 Prompt/Response', checked: coreOnlyMode, onChange: setCoreOnlyMode },
                      ].map((item) => (
                        <div key={item.label} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                          <span style={{ fontSize: 11, color: T.textSub }}>{item.label}</span>
                          <Switch size="small" checked={item.checked} onChange={item.onChange} />
                        </div>
                      ))}
                    </div>
                  ),
                },
              ]}
            />
          </div>

          <div className="ai-audit-workbench-sidebar-footer">
            <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, alignItems: 'center' }}>
              <div style={{ fontFamily: T.fontMono, fontSize: 10, color: T.textMuted }}>
                {resolvedProjectId ? `proj/${resolvedProjectId}` : 'no project selected'}
              </div>
              <div style={{ fontFamily: T.fontMono, fontSize: 10, color: T.textMuted }}>
                {resolvedSystemId ? `sys/${resolvedSystemId}` : 'no system'}
              </div>
            </div>
          </div>
        </aside>

        <main className="audit-main">
          <header className="audit-topbar">
            <div className="audit-topbar-title">
              <div className="audit-topbar-line">
                <AuditOutlined style={{ color: T.accent }} />
                <span className="audit-topbar-title-text">AI 审计工作台</span>
                <Pill className="audit-pill--accent">
                  <ProjectOutlined style={{ marginRight: 4 }} />
                  {resolvedProjectName || selectedProjectId || '未选择项目'}
                </Pill>
                <Pill>{resolvedSystemName || selectedSystemId || '未选择系统'}</Pill>
                <Tag color={liveStageTone === 'warn' ? 'gold' : liveStageTone === 'success' ? 'green' : liveStageTone === 'accent' ? 'blue' : 'default'}>
                  <ClockCircleOutlined style={{ marginRight: 4 }} />
                  {liveStageLabel}
                </Tag>
              </div>
              <div className="audit-topbar-subtext">
                {hasIncomingProjectId
                  ? `从漏洞审计进入 · 用户 ${systemInfo?.username || systemInfo?.userId || '—'} · ${resolvedProjectId ? `项目 #${resolvedProjectId}` : '未选择项目'}`
                  : '选择项目后开始审计，或直接进入对话模式。'}
              </div>
            </div>
            <Space size={8} wrap>
              {auditView === 'chat' ? (
                <Button
                  icon={<ThunderboltOutlined />}
                  type="primary"
                  disabled={!resolvedProjectId || aiAuditDisabled}
                  onClick={() => setAuditView('execution')}
                >
                  全量审计
                </Button>
              ) : (
                <Button icon={<ArrowLeftOutlined />} onClick={() => setAuditView('chat')}>
                  返回对话
                </Button>
              )}
              <Button icon={<ClearOutlined />} onClick={handleClear} disabled={isSending || auditView === 'execution'}>
                清空
              </Button>
            </Space>
          </header>

          {/* 方案 B：execution 视图主体（job 化，任务持久化不中断） */}
          {auditView === 'execution' && (
            <div className="audit-content">
              <BatchExecutionPanel
                projectId={resolvedProjectId ? Number(resolvedProjectId) : null}
                projectName={resolvedProjectName ?? undefined}
                onBack={() => setAuditView('chat')}
              />
            </div>
          )}

          <div className="audit-content" style={{ display: auditView === 'execution' ? 'none' : undefined }}>
            {aiAuditDisabled && resolvedProjectId && (
              <Alert
                type="warning"
                showIcon
                style={{ marginBottom: 12 }}
                message={`项目 #${resolvedProjectId} 未启用 AI 审计（LLM 增强判定）`}
                description="对话问答与全量审计依赖 LLM 能力，当前不可用；开启后 SAST 候选将由 LLM 逐缺陷复核，结论回写漏洞台账。"
                action={
                  resolvedSystemId ? (
                    <Button
                      size="small"
                      type="primary"
                      onClick={() => navigate(`/system/${resolvedSystemId}/projects/${resolvedProjectId}/config`)}
                    >
                      去配置页开启
                    </Button>
                  ) : undefined
                }
              />
            )}
            <div className="audit-chat-stage">
              {showWorkspaceIntro && (
                <div className="audit-intro-panel">
                  <div className="audit-intro-head">
                    <div>
                      <div className="audit-intro-title">准备就绪</div>
                      <div className="audit-intro-subtitle">
                        {resolvedProjectId
                          ? '当前项目可直接审计：点击右上角「全量审计」进入执行视图批量研判，或先从下面的快捷问题开始。'
                          : '第一步在左侧选择项目，然后点击右上角「全量审计」进入执行视图；也可以先从快捷问题进入对话。'}
                      </div>
                    </div>
                    {ragBuildState.running && (
                      <Pill className="audit-pill--warn">知识库任务运行中</Pill>
                    )}
                  </div>
                  <div className="audit-action-row">
                    {quickPrompts.map((prompt) => (
                      <button key={prompt} type="button" className="audit-action-chip" onClick={() => applyQuickPrompt(prompt)}>
                        {prompt}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <div ref={chatScrollRef} className="audit-message-list audit-scroll">
                {visibleMessages.map((m) => renderBubble(m))}

                {(streamingContent !== null || streamingThinking !== null) && renderBubble(
                  { id: 'streaming', role: 'assistant', content: streamingContent ?? '', thinking: streamingThinking ?? undefined, timestamp: nowHHMM() },
                  true
                )}
                {!coreOnlyMode && ragStreamingContent !== null && renderBubble(
                  { id: 'rag-streaming', role: 'assistant', category: 'progress', content: ragStreamingContent, timestamp: nowHHMM() },
                  true
                )}
                {isSending && streamingContent === null && streamingThinking === null && (
                  <div className="audit-message-row">
                    <div className="audit-message-badge">
                      <div
                        title="AI 审计回复"
                        style={{
                          minWidth: 42,
                          height: 22,
                          padding: '0 9px',
                          borderRadius: 999,
                          background: T.bgSurface,
                          border: `1px solid ${T.borderSub}`,
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                        }}
                      >
                        <span style={{ fontSize: 9, fontFamily: T.fontMono, fontWeight: 700, letterSpacing: '0.06em', color: T.textSub, textTransform: 'lowercase' }}>
                          audit
                        </span>
                      </div>
                    </div>
                    <div className="audit-message-body">
                      <div className="audit-message-meta">
                        <Dot color={T.orange} />
                        <span style={{ fontSize: 10, fontFamily: T.fontMono, fontWeight: 600, letterSpacing: '0.06em', color: T.textMuted, textTransform: 'lowercase' }}>
                          audit
                        </span>
                        <span style={{ fontSize: 10, fontFamily: T.fontMono, color: T.textMuted, opacity: 0.55 }}>{nowHHMM()}</span>
                      </div>
                      <div className="audit-message-card is-system" style={{ display: 'flex', alignItems: 'center', gap: 8, color: T.textMuted }}>
                        <Spin size="small" />
                        <span>thinking...</span>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {(hitDefectsRunning || streamDetailExpanded) && (
                <div className="audit-progress-drawer">
                  <div className="audit-progress-head">
                    <div className="audit-progress-title">
                      {hitActiveDefectId != null ? `当前分析 #${hitActiveDefectId}` : '批量漏洞分析'}
                      {hitDefectsProgress.total > 0 ? ` · ${hitDefectsProgress.current}/${hitDefectsProgress.total}` : ''}
                    </div>
                    <Button
                      size="small"
                      onClick={() => setStreamDetailExpanded((v) => !v)}
                    >
                      {streamDetailExpanded ? '收起流式详情' : '展开流式详情'}
                    </Button>
                  </div>
                  {streamDetailExpanded && (streamingContent || streamingThinking) && (
                    <div className="audit-progress-body audit-scroll" style={{ maxHeight: 180, overflow: 'auto', whiteSpace: 'pre-wrap', fontSize: 12, fontFamily: T.fontMono, color: T.textSub }}>
                      {streamingThinking ? <div style={{ color: T.textMuted, marginBottom: 8 }}>{streamingThinking}</div> : null}
                      {streamingContent}
                    </div>
                  )}
                  {streamDetailExpanded && !streamingContent && !streamingThinking && hitDefectsRunning && (
                    <div style={{ fontSize: 11, color: T.textMuted, fontFamily: T.fontMono }}>等待当前漏洞的 AI 输出…</div>
                  )}
                </div>
              )}
            </div>
          </div>

          <div className="audit-input-shell" style={{ display: auditView === 'execution' ? 'none' : undefined }}>
            <div className="audit-input-panel">
              <Input.TextArea
                ref={(el) => { inputRef.current = el?.resizableTextArea?.textArea ?? null; }}
                rows={3}
                bordered={false}
                placeholder={chatSceneView === 'audit_chat'
                  ? '输入审计指令... (Enter 发送，Shift+Enter 换行)'
                  : '当前为历史回看模式，请切换到“主聊天”发送'}
                value={inputValue}
                onChange={(e) => setInputValue(e.target.value)}
                onKeyDown={handleKeyDown}
                disabled={isSending || chatSceneView !== 'audit_chat'}
                style={{
                  resize: 'none',
                  padding: '14px 16px 12px',
                  fontSize: 13,
                  fontFamily: T.fontSans,
                  background: 'transparent',
                  color: T.text,
                  border: 'none',
                  boxShadow: 'none',
                }}
              />
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, padding: '10px 12px 12px', borderTop: `1px solid ${T.border}` }}>
                <div className="audit-action-row" style={{ alignItems: 'center' }}>
                  <button
                    type="button"
                    onClick={() => setAuditView('execution')}
                    disabled={!resolvedProjectId}
                    className="audit-action-chip"
                    style={{
                      borderColor: T.border,
                      background: T.bgSurface,
                      color: T.textSub,
                    }}
                  >
                    <ThunderboltOutlined />{' '}
                    全量审计
                  </button>
                  <BlackboardModal projectId={selectedProjectId || null} />
                  <DebriefModal projectId={selectedProjectId || null} />
                  <BatchReportModal projectId={selectedProjectId || null} />
                  {quickPrompts.map((prompt) => (
                    <button
                      key={`chip-${prompt}`}
                      type="button"
                      className="audit-action-chip"
                      onClick={() => applyQuickPrompt(prompt)}
                    >
                      {prompt}
                    </button>
                  ))}
                </div>
                <Button
                  type="primary"
                  icon={<MessageOutlined />}
                  onClick={handleSend}
                  disabled={isSending || !inputValue.trim() || chatSceneView !== 'audit_chat'}
                >
                  {isSending ? '发送中' : '发送'}
                </Button>
              </div>
            </div>
          </div>
        </main>

        <Modal
          title="知识库文本与清洗配置"
          open={kbConfigModalOpen}
          onCancel={() => { if (!kbConfigSubmitting) setKbConfigModalOpen(false); }}
          onOk={confirmCreateWithConfig}
          okText="确认创建"
          cancelText="取消"
          confirmLoading={kbConfigSubmitting}
          destroyOnClose={false}
          width={860}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ fontSize: 12, color: T.textMuted }}>选择并确认知识库处理参数，随后进入内容生成与本地索引构建流程。</div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              {[
                { key: 'high_quality', title: '高质量', desc: '调用嵌入模型处理文档，实现更精准的检索和回答。' },
                { key: 'economy', title: '经济', desc: '每个数据块使用关键词检索，成本更低但准确率受限。' },
              ].map((item) => {
                const active = kbIndexingMode === item.key;
                return (
                  <button
                    key={item.key}
                    onClick={() => setKbIndexingMode(item.key as 'high_quality' | 'economy')}
                    style={{
                      textAlign: 'left',
                      border: `2px solid ${active ? T.accent : T.border}`,
                      background: active ? T.blueDim : T.bgSurface,
                      borderRadius: 10,
                      padding: '12px 14px',
                      cursor: 'pointer',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                      <span style={{ fontSize: 16 }}>{item.key === 'high_quality' ? '🟠' : '🟣'}</span>
                      <span style={{ fontSize: 16, fontWeight: 600, color: T.text }}>{item.title}</span>
                    </div>
                    <div style={{ fontSize: 12, color: T.textSub, lineHeight: 1.6 }}>{item.desc}</div>
                  </button>
                );
              })}
            </div>

            <div style={{ background: T.orangeDim, border: `1px solid ${T.orange}40`, borderRadius: 8, padding: '8px 10px', fontSize: 12, color: T.orange }}>
              使用高质量模式进行嵌入后，无法切换回经济模式。
            </div>

            <div style={{ border: `1px solid ${T.accent}`, borderRadius: 10, overflow: 'hidden', background: T.bgSurface }}>
              <div style={{ padding: '10px 12px', borderBottom: `1px solid ${T.borderSub}`, background: T.blueDim }}>
                <div style={{ fontSize: 14, fontWeight: 600, color: T.text }}>分段设置</div>
                <div style={{ fontSize: 12, color: T.textMuted, marginTop: 2 }}>通用文本分块模式，检索和召回的块是相同的</div>
              </div>
              <div style={{ padding: 12 }}>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 160px 160px', gap: 10, marginBottom: 10 }}>
                  <div>
                    <div style={{ fontSize: 11, color: T.textMuted, marginBottom: 4 }}>分段标识符</div>
                    <Input value={kbChunkSeparator} onChange={(e) => setKbChunkSeparator(e.target.value)} placeholder="\\n\\n" />
                  </div>
                  <div>
                    <div style={{ fontSize: 11, color: T.textMuted, marginBottom: 4 }}>分段最大长度</div>
                    <InputNumber min={100} max={8192} value={kbChunkSize} onChange={(v) => setKbChunkSize(Number(v || 1024))} style={{ width: '100%' }} />
                  </div>
                  <div>
                    <div style={{ fontSize: 11, color: T.textMuted, marginBottom: 4 }}>分段重叠长度</div>
                    <InputNumber min={0} max={1024} value={kbChunkOverlap} onChange={(v) => setKbChunkOverlap(Number(v || 50))} style={{ width: '100%' }} />
                  </div>
                </div>
                <div style={{ fontSize: 11, color: T.textMuted, marginBottom: 6 }}>文本预处理规则</div>
                <div style={{ display: 'flex', gap: 16 }}>
                  <Checkbox checked={kbCleanSpaces} onChange={(e) => setKbCleanSpaces(e.target.checked)}>替换掉连续空格、换行符和制表符</Checkbox>
                  <Checkbox checked={kbRemoveUrls} onChange={(e) => setKbRemoveUrls(e.target.checked)}>删除所有 URL 和电子邮件地址</Checkbox>
                </div>
              </div>
            </div>

            <div style={{ border: `1px solid ${T.border}`, borderRadius: 10, background: T.bgSurface }}>
              <div style={{ padding: '10px 12px', borderBottom: `1px solid ${T.borderSub}` }}>
                <div style={{ fontSize: 14, fontWeight: 600, color: T.text }}>Embedding 模型</div>
                <div style={{ fontSize: 12, color: T.textMuted, marginTop: 2 }}>高质量索引模式下会使用该模型。</div>
              </div>
              <div style={{ padding: 12 }}>
                <Select
                  showSearch
                  allowClear
                  style={{ width: '100%' }}
                  size="small"
                  loading={modelsLoading}
                  placeholder="选择 Embedding 模型"
                  optionFilterProp="label"
                  notFoundContent={modelsLoading ? '加载中...' : '无数据'}
                  options={embedOptions}
                  value={modelConfig.embeddingModel || undefined}
                  onChange={(v) => {
                    const opt = embedOptions.find((o) => o.value === v);
                    setModelConfig((p) => ({ ...p, embeddingModel: v ?? '', embeddingProvider: opt?.provider ?? p.embeddingProvider }));
                  }}
                />
                {modelsFetched && !modelsLoading && embedOptions.length === 0 && (
                  <div style={{ marginTop: 6, fontSize: 11, color: T.textMuted, fontFamily: T.fontMono }}>
                    未返回可用 Embedding 模型
                  </div>
                )}
              </div>
            </div>

            <div style={{ border: `1px solid ${T.border}`, borderRadius: 10, background: T.bgSurface }}>
              <div style={{ padding: '10px 12px', borderBottom: `1px solid ${T.borderSub}` }}>
                <div style={{ fontSize: 14, fontWeight: 600, color: T.text }}>检索设置</div>
                <div style={{ fontSize: 12, color: T.textMuted, marginTop: 2 }}>可在知识库设置中随时调整检索策略</div>
              </div>
              <div style={{ padding: 12, display: 'grid', gap: 10 }}>
                {[
                  { key: 'semantic_search', title: '向量检索', sub: '通过生成查询嵌入并查询与其最表示最相似的文本分段' },
                  { key: 'full_text_search', title: '全文检索', sub: '索引文档中的所有词汇，从而允许用户查询任何词汇' },
                  { key: 'hybrid_search', title: '混合检索', sub: '同时执行全文检索和向量检索，应用重排序步骤，从两类结果中选择最佳匹配（推荐）' },
                ].map((m) => {
                  const active = kbSearchMethod === m.key;
                  return (
                    <div
                      key={m.key}
                      onClick={() => setKbSearchMethod(m.key as 'semantic_search' | 'full_text_search' | 'hybrid_search')}
                      style={{
                        border: `2px solid ${active ? T.accent : T.border}`,
                        background: active ? T.blueDim : T.bgHover,
                        borderRadius: 10,
                        padding: '10px 12px',
                        cursor: 'pointer',
                      }}
                    >
                      <div style={{ fontSize: 13, fontWeight: 600, color: T.text, marginBottom: 4 }}>{m.title}</div>
                      <div style={{ fontSize: 11, color: T.textMuted, lineHeight: 1.5 }}>{m.sub}</div>
                      {active && renderRetrievalAdvanced()}
                    </div>
                  );
                })}
              </div>
            </div>

          </div>
        </Modal>

      </div>
    </div>
  );
};

export default AIAudit;
