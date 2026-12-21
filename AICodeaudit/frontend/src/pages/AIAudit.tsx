import DebriefModal from '../components/DebriefModal';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { Button, Input, Modal, Select, Space, Tag, Tooltip, Typography, message as antdMessage, notification as antdNotification } from 'antd';
import HoverExpandAlert from '../components/HoverExpandAlert';
import {
  AuditOutlined,
  ClockCircleOutlined,
  FileSearchOutlined,
  MessageOutlined,
  ProjectOutlined,
  RobotOutlined,
  ThunderboltOutlined,
  ArrowLeftOutlined,
  RadarChartOutlined,
} from '@ant-design/icons';
import { get, post, del, patch, createAuthEventSource } from '../utils/api';
import { hasMenu } from '../utils/authz';
import { useHitDefectsAudit, type HitDefectsDonePayload } from '../hooks/useHitDefectsAudit';
import ChatSessionPanel, { type ChatSessionSummary } from '../components/ChatSessionPanel';
import BatchExecutionPanel from '../components/BatchExecutionPanel';
import BatchAuditSessionView from '../components/BatchAuditSessionView';
import PatrolSessionView from '../components/entryPatrol/PatrolSessionView';
import DualTrackSummaryStrip from '../components/entryPatrol/DualTrackSummaryStrip';
import { getPatrolJobResults, getPatrolJobs } from '../components/entryPatrol/api';
import {
  buildAiAuditQuickPrompts,
  pickPatrolPromptSourceJob,
  topPatrolRiskCategory,
} from '../components/entryPatrol/patrolLiveProgress';
import {
  completionNotice,
  jobSessionState,
  newlyTerminalSessions,
  projectActivityLabel,
  sendSystemNotification,
} from '../utils/auditSessionActivity';
import { loadAiAuditLastSelection, saveAiAuditLastSelection } from '../utils/aiAuditLastSelection';
import { describeIncompleteBatch } from '../utils/aiAuditSettleNotice';
import type { VulnScriptResult } from '../components/VulnFindingsTable';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { createStreamBuffer } from '../hooks/useStreamFlush';
import ChatVirtualMessageList, { CHAT_LIST_FIRST_INDEX_BASE } from '../components/chat/ChatVirtualMessageList';
import {
  createIncrementalNoiseFilter,
  isModelFailureText,
  stripWorkflowNoise,
} from '../utils/chatMessage';
import type { ChatMessage, ToolTraceEntry } from '../types/chatMessage';
import { buildAiAuditGlobalCss, buildAiAuditTokens } from '../themes/aiAuditStyles';

// 长内容惰性渲染（LazyContent）与消息行（ChatMessageRow）已抽至 components/chat/*；
// 消息共享类型在 types/chatMessage.ts，纯函数在 utils/chatMessage.ts。
/** 历史分页页大小（P1）：首屏只拉最近一页，更早的按需 prepend */
const CHAT_HISTORY_PAGE_SIZE = 50;

// ── 类型 ─────────────────────────────────────────────────────────────────────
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

type ChatScene = 'audit_chat' | 'stream_chat' | 'defect_audit' | 'all';

// ── 工具 ─────────────────────────────────────────────────────────────────────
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

const WELCOME_MSG: ChatMessage = {
  id: 'welcome',
  role: 'assistant',
  content: '准备就绪。AI 审计两大作用：为 SAST 补充调用链上下文、以技能（SKILL）驱动代码审计。\n本页对话为发起审计与追问的交互入口，选择审计目标后可直接提问：\n\n→ 梳理认证与鉴权链路\n→ 分析文件上传等高风险入口的校验是否完整\n→ 总结核心模块的依赖关系',
  timestamp: nowHHMM(),
};

// ── 小组件 ─────────────────────────────────────────────────────────────
const Pill = ({
  className = '',
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) => <span className={`audit-pill ${className}`.trim()}>{children}</span>;

const { Text, Title } = Typography;

// ── 主组件 ─────────────────────────────────────────────────────────────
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
  // 「开始审计」按 aiAuditEnabled 分流与缺陷审计页「批量审计」入口都以此带参进入，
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
  // URL 直达时路由 state 为空、用户名缺失——兜底取当前登录用户，避免显示「用户 —」
  const currentUsername = useMemo(() => {
    try {
      const u = JSON.parse(localStorage.getItem('user') || '{}') as Record<string, unknown>;
      const name = u.username ?? u.userId;
      return name != null ? String(name) : '';
    } catch {
      return '';
    }
  }, []);
  const resolvedUsername = systemInfo?.username || systemInfo?.userId || currentUsername || '当前登录用户';

  // ── 系统 / 项目 ─────────────────────────────────────────────────────
  const [systems, setSystems] = useState<SystemOption[]>([]);
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  // B4：独立进入本页（未带项目参数）时恢复上次手动选过的系统；带参进入不读本地记录
  const restoredSelectionRef = useRef(hasIncomingProjectId ? null : loadAiAuditLastSelection());
  const [selectedSystemId, setSelectedSystemId] = useState(() => restoredSelectionRef.current?.systemId ?? '');
  const [selectedProjectId, setSelectedProjectId] = useState('');
  // TODO-083 方案 B（弹窗化改造）：批量审计不再整页切换视图，改为 Modal 覆盖层承载执行面板，
  // 对话 DOM 全程保留；批次 job 化持久化，关闭弹窗 / 刷新均由后端续跑。
  const [batchModalOpen, setBatchModalOpen] = useState(false);
  const [selectedSastSummary, setSelectedSastSummary] = useState<{ total: number; high: number; medium: number; low: number } | null>(null);
  // TODO-088 增强：当前定位项目未启用 AI 审计（LLM 增强判定）时提示并引导去配置页开启
  const [aiAuditDisabled, setAiAuditDisabled] = useState(false);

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

  // B4：恢复上次选的系统 / 项目——列表就绪且仍包含该项时选中；已不存在则回到未选择，不报错
  useEffect(() => {
    const restored = restoredSelectionRef.current;
    if (!restored) return;
    if (systems.length > 0 && !systems.some((s) => String(s.id) === restored.systemId)) {
      restoredSelectionRef.current = null;
      setSelectedSystemId('');
      return;
    }
    if (!restored.projectId || selectedProjectId) return;
    if (projects.some((p) => String(p.id) === restored.projectId)) {
      restoredSelectionRef.current = null;
      setSelectedProjectId(restored.projectId);
    }
  }, [systems, projects, selectedProjectId]);

  // 只记用户手动选的（带参直达选中的项目不写入，避免下次独立进入时落到一次性目标上）
  const selectSystemManually = (v: string) => {
    setSelectedSystemId(v || '');
    setSelectedProjectId('');
    saveAiAuditLastSelection({ systemId: v || '', projectId: '' });
  };
  const selectProjectManually = (v: string) => {
    setSelectedProjectId(v || '');
    if (v) saveAiAuditLastSelection({ systemId: selectedSystemId, projectId: v });
  };

  useEffect(() => {
    if (!selectedProjectId) { setSelectedSastSummary(null); return; }
    // 摘要只需要 severity 计数：走分页模式剔除 callGraph/pathChains 大字段
    // （全量模式单行 30KB+，大项目响应数十 MB，曾致标签页内存崩溃），并叠加
    // finding 去重让计数按漏洞编号口径（旧后端忽略该参数，天然兼容）
    get<DefectsApiResponse>(
      `/api/defects?projectId=${encodeURIComponent(selectedProjectId)}&page=0&size=2000&groupByFinding=true`)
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

  const selectedSystem = useMemo(() => systems.find((s) => String(s.id) === selectedSystemId), [systems, selectedSystemId]);
  const selectedProject = useMemo(() => projects.find((p) => String(p.id) === selectedProjectId), [projects, selectedProjectId]);
  /** 带参进入但 URL 没带项目名（或 systemId 对不上）时补查到的项目名 */
  const [lookupProjectName, setLookupProjectName] = useState('');

  const resolvedProjectId   = effectiveSystemInfo?.projectId   || selectedProjectId;
  const resolvedProjectName = effectiveSystemInfo?.projectName  || selectedProject?.name || lookupProjectName;
  const resolvedSystemName  = effectiveSystemInfo?.systemName   || selectedSystem?.systemName;
  const resolvedSystemId    = effectiveSystemInfo?.systemId     || selectedSystemId;
  const resolvedSastSummary = effectiveSystemInfo?.sastSummary  || selectedSastSummary;

  // 漏洞审计页定位：AI 审计结论回写漏洞台账后，在该页「AI 结论」列逐条呈现。
  // 顶栏入口与批量审计完成后的跳转共用此参数，返回按钮（从漏洞审计进入）亦复用。
  const defectAuditPath = useMemo(() => {
    if (!resolvedProjectId) return null;
    const params = new URLSearchParams({ projectId: String(resolvedProjectId) });
    if (resolvedSystemId) params.set('systemId', String(resolvedSystemId));
    if (resolvedSystemName) params.set('systemName', resolvedSystemName);
    if (resolvedProjectName) params.set('projectName', resolvedProjectName);
    // 结果页默认落「扫描概览」；这里要回的是漏洞审计工作台（AI 结论列在那里）
    params.set('tab', 'defect');
    return `/defect-audit?${params.toString()}`;
  }, [resolvedProjectId, resolvedSystemId, resolvedSystemName, resolvedProjectName]);
  // /defect-audit 路由受 defect_audit 菜单权限保护，无权限不渲染入口
  const canViewDefectAudit = hasMenu('defect_audit');

  // 返回上一页：「开始审计」URL 分流进入 → 回该系统版本管理页；
  // 缺陷审计页路由 state 跳入 → 回缺陷审计页；侧边栏直达无明确来路时不渲染返回按钮
  const backTo = useMemo(() => {
    if (state?.from === 'defect-audit') {
      return defectAuditPath ? { label: '返回漏洞审计', path: defectAuditPath } : null;
    }
    if (hasIncomingProjectId && resolvedSystemId) {
      return { label: '返回版本管理', path: `/system/${resolvedSystemId}/projects` };
    }
    return null;
  }, [state, defectAuditPath, hasIncomingProjectId, resolvedSystemId]);

  // 带参进入却还叫不出项目名时（URL 只带了 projectId，或 systemId 对不上）：补查一次，
  // 顶栏标签不再对一个已定位的项目显示「未选择项目」
  useEffect(() => {
    if (!hasIncomingProjectId || resolvedProjectName || !resolvedProjectId) return;
    let cancelled = false;
    get<{ name?: string }>(`/api/projects/${encodeURIComponent(resolvedProjectId)}`)
      .then((p) => { if (!cancelled && p?.name) setLookupProjectName(p.name); })
      .catch(() => { /* 查不到就保持原样 */ });
    return () => { cancelled = true; };
  }, [hasIncomingProjectId, resolvedProjectId, resolvedProjectName]);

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

  // ── AI 对话 ───────────────────────────────────────────────────────────────
  const [messages, setMessages] = useState<ChatMessage[]>([WELCOME_MSG]);
  /** 最近一次失败的用户提问：错误气泡的「重试」用它回填输入框 */
  const [lastFailedPrompt, setLastFailedPrompt] = useState<string | null>(null);
  const [inputValue, setInputValue] = useState('');
  const [isSending, setIsSending] = useState(false);
  /** false 时右侧 you 仍显示每轮摘要，仅折叠正文；true 显示发给模型的完整提问 */
  const [showRagPrompts, setShowRagPrompts] = useState(true);
  const [coreOnlyMode, setCoreOnlyMode] = useState(false);
  const [streamingContent, setStreamingContent] = useState<string | null>(null);
  const [streamingThinking, setStreamingThinking] = useState<string | null>(null);
  /** 本轮流式回复的对话技能命中（SSE skill_hit 事件；回复完成后转挂到最终消息） */
  const [streamingSkillHit, setStreamingSkillHit] = useState<ChatMessage['skillHit']>(undefined);
  /** 本轮流式回复的 Agent 工具轨迹（SSE tool 事件 upsert；回复完成后转挂到最终消息） */
  const [streamingToolTrace, setStreamingToolTrace] = useState<ToolTraceEntry[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [chatSceneView, setChatSceneView] = useState<ChatScene>('audit_chat');

  // ── 主聊天多会话：一个项目多个会话，可新建/切换/重命名/删除 ──
  /** 当前会话 id；null = 「新建会话」草稿（首条消息发出时才真正创建） */
  const [activeChatSessionId, setActiveChatSessionId] = useState<number | null>(null);
  /** fetchChatHistory 闭包读 ref，避免 activeChatSessionId 变化触发历史重拉 */
  const activeSessionIdRef = useRef<number | null>(null);
  const [chatSessions, setChatSessions] = useState<ChatSessionSummary[]>([]);
  const [sessionPanelOpen, setSessionPanelOpen] = useState(true);
  const [renameTarget, setRenameTarget] = useState<ChatSessionSummary | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [renaming, setRenaming] = useState(false);
  const sessionListReqSeqRef = useRef(0);
  /**
   * 本轮流式结束但后端尚未落库（异常收口/连接中断/后台仍在跑）时的兜底消息。
   * 历史刷新用它做合并：后端出现对应回复/错误记录前，保留本地已流出的内容，
   * 防止「看完 20 分钟流式回复，刷新后被冲得无影无踪」。
   */
  const unconfirmedTailRef = useRef<{ msg: ChatMessage; sessionId: number | null } | null>(null);

  const applyActiveSessionId = useCallback((id: number | null) => {
    // 会话真正切换时清掉未确认兜底消息：它只属于发起它的那个会话
    if (activeSessionIdRef.current !== id) unconfirmedTailRef.current = null;
    activeSessionIdRef.current = id;
    setActiveChatSessionId(id);
  }, []);

  const chatEsRef = useRef<EventSource | null>(null);
  const sendingRef = useRef(false);
  /** 历史分页游标（P1）：最近已加载页号；「加载更早消息」在此基础上 +1 */
  const historyPageRef = useRef(0);
  const [historyHasMore, setHistoryHasMore] = useState(false);
  const [loadingEarlier, setLoadingEarlier] = useState(false);
  /** 在跑对话请求的 requestId（「停止」按钮 → POST /chat/cancel 精确中断当前轮） */
  const activeChatRequestIdRef = useRef<string | null>(null);
  /** 在跑请求的本地收口函数（「停止」即恢复 UI：立即 finalize，保留已流出的部分内容） */
  const activeChatFinalizeRef = useRef<(() => void) | null>(null);
  const chatBusyRef = useRef({ hitDefects: false });
  const lastAssistantFingerprintRef = useRef<string>('');
  const chatHistoryReqSeqRef = useRef(0);
  const lastLocalMessageAtRef = useRef(0);
  /** hit-defects 流式缓冲：避免 message_complete 与下一轮 thinking_start 竞态导致内容丢失 */
  const defectStreamContentRef = useRef('');
  const defectStreamThinkingRef = useRef('');
  /** 内嵌缺陷审计的流式噪声过滤（整改 ②）：增量折叠，替代「每 chunk 对累积全文重跑全局正则」的 O(L²) */
  const defectNoiseFilterRef = useRef<ReturnType<typeof createIncrementalNoiseFilter> | null>(null);
  if (defectNoiseFilterRef.current == null) defectNoiseFilterRef.current = createIncrementalNoiseFilter();
  const [streamDetailExpanded, setStreamDetailExpanded] = useState(false);
  const streamDetailExpandedRef = useRef(false);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);
  /** 虚拟列表 prepend 锚（整改 ③）：数据首项绝对序号，「加载更早消息」时按新增条数递减（Virtuoso 要求保持正数，从大基数起步） */
  const [historyFirstIndex, setHistoryFirstIndex] = useState(CHAT_LIST_FIRST_INDEX_BASE);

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
      const content = typeof item?.content === 'string' ? stripWorkflowNoise(item.content) : '';
      // 历史里落库的模型类错误没有 category 标记，按内容识别补上，保证错误样式/指引/重试一致
      const category = typeof item?.category === 'string'
        ? (item.category as ChatMessage['category'])
        : (role === 'assistant' && isModelFailureText(content) ? 'error' : undefined);
      // id 必须跨刷新稳定（虚拟列表按 id 作 item key；Date.now() 会导致历史刷新后整表重挂载）
      const backendId = typeof item?.id === 'number' ? item.id : undefined;
      return {
        id: backendId != null ? `h-${backendId}` : `h-idx-${idx}`,
        backendId,
        role,
        category,
        content,
        thinking: typeof item?.thinking === 'string' ? item.thinking : undefined,
        timestamp: ts,
        skillHit:
          item?.skillHit && typeof item.skillHit === 'object'
            ? (item.skillHit as ChatMessage['skillHit'])
            : undefined,
        toolTrace:
          Array.isArray(item?.toolTrace) && item.toolTrace.length > 0
            ? (item.toolTrace as ToolTraceEntry[])
            : undefined,
        modelSnapshot:
          item?.modelSnapshot && typeof item.modelSnapshot === 'object'
            ? (item.modelSnapshot as ChatMessage['modelSnapshot'])
            : undefined,
      };
    }).filter((m) => Boolean(m.content));
  }, []);

  /** 拉取项目会话列表（audit_chat 场景）；返回列表供调用方决定选中项 */
  const chatSessionsRef = useRef<ChatSessionSummary[]>([]);
  /** 完成通知的「点开跳转」用到下面定义的 handleSelectSession，经 ref 取最新实现 */
  const handleSelectSessionRef = useRef<(id: number) => void>(() => {});
  const fetchChatSessions = useCallback(async (): Promise<ChatSessionSummary[]> => {
    if (!resolvedProjectId) {
      setChatSessions([]);
      chatSessionsRef.current = [];
      return [];
    }
    const seq = ++sessionListReqSeqRef.current;
    try {
      const data = await get<{ sessions?: ChatSessionSummary[] }>(
        `/api/ai-audit/projects/${encodeURIComponent(resolvedProjectId)}/chat-sessions`
      );
      if (sessionListReqSeqRef.current !== seq) return [];
      const list = Array.isArray(data?.sessions) ? data.sessions : [];
      // 运行中每 5 秒轮询一次（C3）：内容没变就不提交，避免整页无谓重渲染
      if (JSON.stringify(chatSessionsRef.current) !== JSON.stringify(list)) {
        chatSessionsRef.current = list;
        setChatSessions(list);
      }
      return list;
    } catch {
      // 会话列表拉取失败不阻塞对话主流程
      return [];
    }
  }, [resolvedProjectId]);

  // 侧栏里其他写入口（重命名）同步到 ref，轮询比较才准
  useEffect(() => { chatSessionsRef.current = chatSessions; }, [chatSessions]);

  // C3：有批次在跑时定时刷新会话列表——侧栏状态/百分比、顶栏状态、摘要带都靠它，
  // 否则停在「进入页面那一刻」的快照（转圈和百分比永远不动）
  const anyJobSessionRunning = chatSessions.some(
    (s) => (s.kind === 'batch' || s.kind === 'patrol') && jobSessionState(s) === 'running'
  );
  useEffect(() => {
    if (!anyJobSessionRunning) return;
    const timer = window.setInterval(() => { void fetchChatSessions(); }, 5000);
    return () => window.clearInterval(timer);
  }, [anyJobSessionRunning, fetchChatSessions]);

  // 摘要带的重新拉取触发器：批次刚结束、或出现了新批次时 +1
  const [stripRefreshKey, setStripRefreshKey] = useState(0);
  const bumpStripRefresh = useCallback(() => setStripRefreshKey((k) => k + 1), []);
  const prevSessionsRef = useRef<ChatSessionSummary[]>([]);
  useEffect(() => {
    const finished = newlyTerminalSessions(prevSessionsRef.current, chatSessions);
    prevSessionsRef.current = chatSessions;
    if (finished.length === 0) return;
    // A5：批次跑完主动告知（用户可能正停在别的会话里）；点通知跳到该批次
    for (const s of finished) {
      const { title, description } = completionNotice(s);
      antdNotification.open({
        message: title,
        description,
        duration: 8,
        onClick: () => handleSelectSessionRef.current(s.id),
      });
      sendSystemNotification(
        document,
        typeof window !== 'undefined' ? window : undefined,
        `${title} · ${resolvedProjectName || `项目 #${resolvedProjectId}`}`,
        description,
      );
    }
    bumpStripRefresh();
  }, [chatSessions, bumpStripRefresh, resolvedProjectId, resolvedProjectName]);

  // 项目切换：重置会话面板并选中最新会话（无会话则进入「新建会话」草稿态）
  useEffect(() => {
    applyActiveSessionId(null);
    setChatSessions([]);
    if (!resolvedProjectId) return;
    let cancelled = false;
    fetchChatSessions().then((list) => {
      if (!cancelled && list.length > 0) applyActiveSessionId(list[0].id);
    });
    return () => { cancelled = true; };
  }, [resolvedProjectId, fetchChatSessions, applyActiveSessionId]);

  const fetchChatHistory = useCallback(async (opts?: { force?: boolean; scene?: ChatScene; sessionId?: number | null }) => {
    const force = opts?.force ?? false;
    const scene = opts?.scene ?? chatSceneView;
    const reqSeq = ++chatHistoryReqSeqRef.current;
    const requestStartedAt = Date.now();
    const isBusy = () =>
      sendingRef.current || chatBusyRef.current.hitDefects;

    const params = new URLSearchParams({ userId });
    if (resolvedSystemId) params.append('systemId', String(resolvedSystemId));
    if (resolvedProjectId) params.append('projectId', String(resolvedProjectId));
    params.append('scene', scene);
    // 主聊天按当前会话精确拉取（草稿态不传，后端回落最新 active，首屏行为不变）
    if (opts?.sessionId != null) {
      params.append('sessionId', String(opts.sessionId));
    } else if (scene === 'audit_chat' && activeSessionIdRef.current != null) {
      params.append('sessionId', String(activeSessionIdRef.current));
    }
    // 内存整改 P1：只拉最近一页（更早的经「加载更早消息」按需 prepend），
    // 长会话（含内嵌缺陷审计的全量 prompt）不再整体进 state
    params.append('page', '0');
    params.append('size', String(CHAT_HISTORY_PAGE_SIZE));
    try {
      const data = await get<{ conversationId?: string | null; sessionId?: number | null; messages?: Array<Record<string, unknown>> }>(
        `/api/ai-audit/chat/history?${params.toString()}`
      );
      if (chatHistoryReqSeqRef.current !== reqSeq) return;
      historyPageRef.current = 0;
      setHistoryHasMore(Boolean(data?.hasMore));
      const history = Array.isArray(data?.messages) ? data.messages : [];
      const mapped = history.length > 0 ? mapHistoryToMessages(history) : [];
      const localActive = lastLocalMessageAtRef.current > requestStartedAt;
      if (!force && (isBusy() || localActive)) return;
      // 整体替换式刷新（非 prepend；通过上方 busy/本地活跃守卫后才到达）：
      // 虚拟列表 prepend 锚同步回到基数，与被替换的消息数组保持一致
      setHistoryFirstIndex(CHAT_LIST_FIRST_INDEX_BASE);
      // 未确认兜底合并：本轮回复/错误尚未落库（异常收口/连接中断/后台仍在跑）时，
      // 历史刷新保留本地已流出的内容；后端一旦补上对应记录（含后台慢跑完成后的落库），
      // 本地兜底让位，避免重复展示。
      const tailEntry = unconfirmedTailRef.current;
      const tailSessionId = opts?.sessionId != null
        ? opts.sessionId
        : (typeof data?.sessionId === 'number' ? data.sessionId : null);
      let tail: ChatMessage | null = null;
      if (scene === 'audit_chat' && tailEntry && tailEntry.sessionId === tailSessionId) {
        const superseded = mapped.some((m) => {
          if (m.role !== 'assistant') return false;
          if (tailEntry.msg.backendId != null) return m.backendId === tailEntry.msg.backendId;
          if (tailEntry.msg.category === 'error') {
            return m.category === 'error' || isModelFailureText(m.content);
          }
          return m.content === tailEntry.msg.content;
        });
        if (superseded) {
          unconfirmedTailRef.current = null;
        } else {
          tail = tailEntry.msg;
        }
      }
      if (mapped.length > 0) {
        setMessages((prev) => {
          // 历史行不含技能命中信息：按内容匹配把本地 skillHit 回填，避免刷新后「已命中技能」标签丢失
          const hitsByKey = new Map<string, NonNullable<ChatMessage['skillHit']>>();
          for (const m of prev) {
            if (m.skillHit) hitsByKey.set(`${m.role}::${m.content}`, m.skillHit);
          }
          const base = hitsByKey.size === 0
            ? mapped
            : mapped.map((m) => (m.skillHit || !hitsByKey.has(`${m.role}::${m.content}`)
              ? m
              : { ...m, skillHit: hitsByKey.get(`${m.role}::${m.content}`) }));
          return tail ? [...base, tail] : base;
        });
        setConversationId(data?.conversationId ?? null);
      } else if (!force) {
        setMessages(tail ? [WELCOME_MSG, tail] : [WELCOME_MSG]);
        setConversationId(data?.conversationId ?? null);
      } else {
        setMessages(tail ? [WELCOME_MSG, tail] : [WELCOME_MSG]);
        setConversationId(data?.conversationId ?? null);
      }
      // 主聊天场景同步当前会话 id：
      // - 显式路由（切换/删除重定位）：以后端确认为准；
      // - 冷启动回落：仅在尚无选中时采用——项目切换 effect 已按列表
      //   （含进行中的批量审计会话）选中 list[0] 时不覆盖
      if (scene === 'audit_chat') {
        if (opts?.sessionId !== undefined) {
          applyActiveSessionId(opts.sessionId);
        } else if (activeSessionIdRef.current == null && typeof data?.sessionId === 'number') {
          applyActiveSessionId(data.sessionId);
        }
      }
      if (force) lastLocalMessageAtRef.current = 0;
    } catch {
      if (chatHistoryReqSeqRef.current !== reqSeq) return;
      if (force && !isBusy()) {
        setMessages([WELCOME_MSG]);
        setHistoryFirstIndex(CHAT_LIST_FIRST_INDEX_BASE);
        setConversationId(null);
        lastLocalMessageAtRef.current = 0;
      }
    }
  }, [userId, resolvedSystemId, resolvedProjectId, chatSceneView, mapHistoryToMessages, applyActiveSessionId]);

  useEffect(() => {
    fetchChatHistory();
  }, [fetchChatHistory]);

  /**
   * 加载更早消息（P1 分页 prepend）：按 backendId 去重后前插；
   * 滚动锚点由虚拟列表的 firstItemIndex 锚定（prepend 时递减，Virtuoso 自动
   * 保持视口稳定——替代原 scrollHeight 差值手动补偿）。
   */
  const loadEarlierMessages = useCallback(async () => {
    if (loadingEarlier) return;
    const scene = chatSceneView;
    const nextPage = historyPageRef.current + 1;
    setLoadingEarlier(true);
    try {
      const params = new URLSearchParams({ userId });
      if (resolvedSystemId) params.append('systemId', String(resolvedSystemId));
      if (resolvedProjectId) params.append('projectId', String(resolvedProjectId));
      params.append('scene', scene);
      if (scene === 'audit_chat' && activeSessionIdRef.current != null) {
        params.append('sessionId', String(activeSessionIdRef.current));
      }
      params.append('page', String(nextPage));
      params.append('size', String(CHAT_HISTORY_PAGE_SIZE));
      const data = await get<{ messages?: Array<Record<string, unknown>>; hasMore?: boolean }>(
        `/api/ai-audit/chat/history?${params.toString()}`
      );
      const mapped = mapHistoryToMessages(Array.isArray(data?.messages) ? data.messages : []);
      if (mapped.length === 0) {
        setHistoryHasMore(false);
        return;
      }
      historyPageRef.current = nextPage;
      setHistoryHasMore(Boolean(data?.hasMore));
      const existKeys = new Set(messages.map((m) => (m.backendId != null ? `b:${m.backendId}` : m.id)));
      const fresh = mapped.filter((m) => !existKeys.has(m.backendId != null ? `b:${m.backendId}` : m.id));
      if (fresh.length > 0) {
        setMessages((prev) => [...fresh, ...prev]);
        // prepend 锚递减：虚拟列表据此保持视口不跳动
        setHistoryFirstIndex((v) => v - fresh.length);
      }
    } catch {
      antdMessage.error('加载更早消息失败');
    } finally {
      setLoadingEarlier(false);
    }
  }, [loadingEarlier, chatSceneView, userId, resolvedSystemId, resolvedProjectId, mapHistoryToMessages, messages]);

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
    setStreamingSkillHit(undefined);
    setStreamingToolTrace([]);
    unconfirmedTailRef.current = null;
    chatEsRef.current?.close();
    const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    activeChatRequestIdRef.current = requestId;
    activeChatFinalizeRef.current = () => finalizeOnce();
    const params = new URLSearchParams({ message: text, userId });
    if (resolvedSystemId) params.append('systemId', String(resolvedSystemId));
    if (resolvedProjectId) params.append('projectId', String(resolvedProjectId));
    if (conversationId) params.append('conversationId', conversationId);
    // 多会话：草稿态（无当前会话）要求后端新建会话，标题取自本条消息；否则精确路由到当前会话
    if (activeSessionIdRef.current == null) {
      params.append('newSession', 'true');
    } else {
      params.append('sessionId', String(activeSessionIdRef.current));
    }
    params.append('requestId', requestId);
    const es = createAuthEventSource(`/api/ai-audit/chat?${params.toString()}`);
    chatEsRef.current = es;
    let finalized = false;
    // 本轮流式期间的技能命中（闭包共享：SSE 事件写入 → finalize 时转挂到最终消息）
    let currentSkillHit: ChatMessage['skillHit'];
    // 本轮流式期间的 Agent 工具轨迹（SSE tool 事件 upsert → finalize 时转挂到最终消息）
    let currentToolTrace: ToolTraceEntry[] = [];
    // 工具轨迹合帧（整改 ④）：Agent 循环 running→done 事件成对密集到达，逐事件
    // setState 会放大整列表重渲染；攒 120ms 一次提交（finalize 前清表防迟到回写）
    let toolTraceTimer: number | null = null;
    const scheduleToolTraceCommit = () => {
      if (toolTraceTimer != null) return;
      toolTraceTimer = window.setTimeout(() => {
        toolTraceTimer = null;
        setStreamingToolTrace([...currentToolTrace]);
      }, 120);
    };
    // complete 事件回传的落库消息 id（消息级产物下载立即可用，不必等历史刷新）
    let backendMessageId: number | undefined;
    // 流式合帧缓冲（内存整改 C2）：thinking/answer chunk 批量应用，避免每 chunk 触发
    // setState → ReactMarkdown 整段重解析的写放大；finalize 前强制 flush 保证零丢帧
    type StreamOp = { kind: 'thinking' | 'answer' | 'full'; text: string };
    // 流式噪声过滤增量化（整改 ②）：只对新增片段跑正则，替代「每帧对累积全文重跑
    // 全局替换」的 O(L²)；finalize 折叠残余，最终文本与全量清洗逐字节一致
    const noiseFilter = createIncrementalNoiseFilter();
    const streamBuf = createStreamBuffer<StreamOp>((ops) => {
      if (ops.length === 0) return;
      let thinkingDelta = '';
      let answerDelta = '';
      let fullText: string | null = null;
      for (const op of ops) {
        if (op.kind === 'thinking') thinkingDelta += op.text;
        else if (op.kind === 'full') fullText = op.text;
        else answerDelta += op.text;
      }
      if (thinkingDelta) setStreamingThinking((prev) => (prev ?? '') + thinkingDelta);
      if (fullText != null) {
        setStreamingContent(noiseFilter.replace(fullText));
      } else if (answerDelta) {
        setStreamingContent(noiseFilter.push(answerDelta));
      }
    });
    const finalizeOnce = (opts?: { errorText?: string }) => {
      if (finalized) return;
      finalized = true;
      // 收口前冲刷合帧缓冲：残余 chunk 先落 streaming state，再由下方嵌套读取捕获
      streamBuf.flush();
      streamBuf.dispose();
      if (toolTraceTimer != null) {
        window.clearTimeout(toolTraceTimer);
        toolTraceTimer = null;
      }
      // 增量噪声过滤收口：折叠残余 overlap，下方嵌套读取拿到与全量清洗一致的结果
      setStreamingContent(noiseFilter.finalize());
      sendingRef.current = false;
      setStreamingContent((finalContent) => {
        setStreamingThinking((finalThinking) => {
          const content = finalContent ?? '';
          const errText = opts?.errorText?.trim();
          if (errText) {
            setLastFailedPrompt(text);
            const errMsg: ChatMessage = {
              id: `err-${Date.now()}`,
              role: 'assistant',
              category: 'error',
              content: errText,
              toolTrace: currentToolTrace.length > 0 ? currentToolTrace : undefined,
              timestamp: nowHHMM(),
            };
            unconfirmedTailRef.current = { msg: errMsg, sessionId: activeSessionIdRef.current };
            setMessages((prev) => [...prev, errMsg]);
          } else if (content || finalThinking) {
            const thinkingText = finalThinking ?? '';
            const fingerprint = `${conversationId ?? ''}::${content}::${thinkingText}`;
            const isError = isModelFailureText(content);
            if (isError) setLastFailedPrompt(text);
            const aiMsg: ChatMessage = {
              id: `a-${Date.now()}`,
              backendId: backendMessageId,
              role: 'assistant',
              category: isError ? 'error' : 'response',
              content,
              thinking: thinkingText || undefined,
              skillHit: currentSkillHit,
              toolTrace: currentToolTrace.length > 0 ? currentToolTrace : undefined,
              timestamp: nowHHMM(),
            };
            unconfirmedTailRef.current = { msg: aiMsg, sessionId: activeSessionIdRef.current };
            setMessages((prev) => {
              const last = prev[prev.length - 1];
              if (last?.role === 'assistant' && (last.content ?? '') === content) return prev;
              if (lastAssistantFingerprintRef.current === fingerprint) return prev;
              lastAssistantFingerprintRef.current = fingerprint;
              return [...prev, aiMsg];
            });
          } else {
            unconfirmedTailRef.current = null;
          }
          return null;
        });
        return null;
      });
      setIsSending(false);
      setStreamingSkillHit(undefined);
      // 工具轨迹已转挂到最终消息；清掉流式态，避免对话结束后残留一个空白气泡
      setStreamingToolTrace([]);
      activeChatRequestIdRef.current = null;
      activeChatFinalizeRef.current = null;
      es.close();
      if (chatEsRef.current === es) chatEsRef.current = null;
      inputRef.current?.focus();
      window.setTimeout(() => {
        fetchChatHistory({ force: true, scene: 'audit_chat' });
        // 新建会话在首条消息后落库，刷新列表使其出现
        fetchChatSessions();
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
        if (d.event === 'skill_ingest') {
          // 对话 SCA 快照已同步组件风险（taskId/components/vulns）
          antdMessage.success(`扫描快照已同步「组件漏洞」：${d.components ?? '?'} 个组件 / ${d.vulns ?? '?'} 条漏洞`);
          return;
        }
        if (d.event === 'skill_hit') {
          currentSkillHit = {
            skillIds: Array.isArray(d.skillIds) ? d.skillIds : [],
            skills: Array.isArray(d.skills) ? d.skills : [],
            matchedKeywords: Array.isArray(d.matchedKeywords) ? d.matchedKeywords : [],
            dataContexts: Array.isArray(d.dataContexts) ? d.dataContexts : [],
            scriptResult: d.scriptResult && typeof d.scriptResult === 'object'
              ? (d.scriptResult as VulnScriptResult)
              : undefined,
            export: d.export && typeof d.export === 'object'
              ? (d.export as NonNullable<ChatMessage['skillHit']>['export'])
              : undefined,
          };
          setStreamingSkillHit(currentSkillHit);
          return;
        }
        if (d.thinking) streamBuf.push({ kind: 'thinking', text: d.thinking });
        if (d.fullAnswer !== undefined && d.fullAnswer !== null) {
          const full = String(d.fullAnswer);
          if (full.length > 0) streamBuf.push({ kind: 'full', text: full });
        } else {
          const chunk = typeof d.answer === 'string' ? d.answer : (typeof d.message === 'string' ? d.message : '');
          const cleaned = stripWorkflowNoise(chunk);
          if (cleaned.length > 0) streamBuf.push({ kind: 'answer', text: cleaned });
        }
        if (d.conversation_id) setConversationId(d.conversation_id);
        // 新建会话在服务端落库后经 SSE 回传真实会话 id，草稿态立即转为已选会话
        if (typeof d.session_id === 'number') applyActiveSessionId(d.session_id);
      } catch {}
    });
    es.addEventListener('tool', (e) => {
      // Agent 工具循环轨迹（独立 SSE 事件名）：running → done/error 按 seq upsert
      try {
        const d = JSON.parse((e as MessageEvent).data);
        const seq = Number(d?.seq);
        if (!Number.isFinite(seq)) return;
        const entry: ToolTraceEntry = {
          seq,
          turn: typeof d.turn === 'number' ? d.turn : undefined,
          tool: typeof d.tool === 'string' ? d.tool : 'unknown',
          args: typeof d.args === 'string' ? d.args : undefined,
          status: d.status === 'done' || d.status === 'error' ? d.status : 'running',
          durationMs: typeof d.durationMs === 'number' ? d.durationMs : undefined,
          error: typeof d.error === 'string' ? d.error : undefined,
        };
        currentToolTrace = [
          ...currentToolTrace.filter((t) => t.seq !== seq),
          entry,
        ].sort((a, b) => a.seq - b.seq);
        scheduleToolTraceCommit();
      } catch {}
    });
    es.addEventListener('complete', (e) => { try { const d = JSON.parse((e as MessageEvent).data); if (d.conversation_id) setConversationId(d.conversation_id); if (typeof d.session_id === 'number') applyActiveSessionId(d.session_id); if (typeof d.message_id === 'number') backendMessageId = d.message_id; } catch {} finalizeOnce(); });
    es.addEventListener('error', (e) => { let t: string | undefined; try { const d = JSON.parse((e as MessageEvent).data); t = d.error || d.message || '未知错误'; } catch {} finalizeOnce({ errorText: t ? `请求出错：${t}` : undefined }); });
    es.addEventListener('heartbeat', () => {});
    es.onerror = () => {
      // EventSource 在断线重连阶段也会触发 onerror，此时不应立即判定失败
      if (es.readyState === EventSource.CONNECTING) return;
      finalizeOnce({ errorText: 'SSE 连接中断，请检查网络或稍后重试' });
    };
  }, [inputValue, isSending, userId, conversationId, resolvedSystemId, resolvedProjectId, chatSceneView, fetchChatHistory, fetchChatSessions, applyActiveSessionId]);

  const handleKeyDown = useCallback((e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleSend(); }
  }, [handleSend]);

  /**
   * 停止本轮对话：双路收口——
   * ① 前端立即恢复：本地 finalize（保留已流出的部分内容）并关闭 SSE，不再等后端；
   * ② 后端在轮次边界（或下一次 delta 检查）检出取消标志后停止继续调用模型并落库部分内容。
   */
  const handleStopChat = useCallback(() => {
    const requestId = activeChatRequestIdRef.current;
    if (requestId) {
      void post(`/api/ai-audit/chat/cancel?requestId=${encodeURIComponent(requestId)}`, {}).catch(() => {
        // 取消请求失败不重试：本地 finalize 已恢复 UI，后端循环按超时自然结束
      });
    }
    activeChatFinalizeRef.current?.();
  }, []);

  const flushDefectStreamToMessages = useCallback(() => {
    // 增量噪声过滤收口（整改 ②）：折叠残余与全量清洗一致后落消息；
    // 随即 reset——多轮审计（补码/修复轮）下一轮 flush 不得复读上一轮已折叠文本
    const filter = defectNoiseFilterRef.current;
    const content = filter ? filter.finalize() : defectStreamContentRef.current;
    filter?.reset();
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
        defectNoiseFilterRef.current?.reset();
        setStreamingThinking('');
        setStreamingContent('');
        setIsSending(true);
      },
      onThinking: (chunk) => {
        defectStreamThinkingRef.current += chunk;
        setStreamingThinking(defectStreamThinkingRef.current);
      },
      onAnswer: (chunk) => {
        // 增量噪声过滤（整改 ②）：每 chunk 只清洗新增片段，替代对累积全文重跑正则
        const next = defectNoiseFilterRef.current?.push(chunk) ?? '';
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
      if (payload?.status === 'failed') {
        // 批次没有完整收尾（如门禁未过）：目标可能全部审成功，提示按真实终态给，不报「已完成」
        const extra = skipped + failed > 0 ? `，跳过 ${skipped}，失败 ${failed}` : '';
        antdMessage.warning(`漏洞分析未完成（完成 ${defectsDone}/${total} 条${extra}）：${describeIncompleteBatch(payload)}`);
      } else if (total > 0 && defectsDone > 0) {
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
      defectNoiseFilterRef.current?.reset();
      setStreamingContent(null);
      setStreamingThinking(null);
      setStreamingSkillHit(undefined);
      setStreamingToolTrace([]);
      antdMessage.error(err);
      window.setTimeout(() => {
        fetchChatHistory({ force: true, scene: 'defect_audit' });
      }, 400);
    },
  });

  useEffect(() => {
    chatBusyRef.current.hitDefects = hitDefectsRunning;
  }, [hitDefectsRunning]);

  // ── 会话面板操作 ─────────────────────────────────────────────────────────
  /** 新建会话：仅清空本地视图为草稿态，首条消息发出时才在服务端创建 */
  const handleNewSession = useCallback(() => {
    if (isSending || hitDefectsRunning) {
      antdMessage.info('当前会话仍在处理，请稍后再切换');
      return;
    }
    chatEsRef.current?.close();
    chatEsRef.current = null;
    sendingRef.current = false;
    lastAssistantFingerprintRef.current = '';
    lastLocalMessageAtRef.current = 0;
    chatHistoryReqSeqRef.current += 1;
    applyActiveSessionId(null);
    setConversationId(null);
    setMessages([WELCOME_MSG]);
    setStreamingContent(null);
    setStreamingThinking(null);
    setStreamingSkillHit(undefined);
    setStreamingToolTrace([]);
    setChatSceneView('audit_chat');
    setInputValue('');
    inputRef.current?.focus();
  }, [isSending, hitDefectsRunning, applyActiveSessionId]);

  const handleSelectSession = useCallback((id: number) => {
    if (id === activeSessionIdRef.current) {
      setChatSceneView('audit_chat');
      return;
    }
    if (isSending || hitDefectsRunning) {
      antdMessage.info('当前会话仍在处理，请稍后再切换');
      return;
    }
    chatEsRef.current?.close();
    chatEsRef.current = null;
    sendingRef.current = false;
    lastAssistantFingerprintRef.current = '';
    lastLocalMessageAtRef.current = 0;
    chatHistoryReqSeqRef.current += 1;
    applyActiveSessionId(id);
    setConversationId(null);
    setStreamingContent(null);
    setStreamingThinking(null);
    setStreamingSkillHit(undefined);
    setStreamingToolTrace([]);
    setChatSceneView('audit_chat');
    // 批量审计会话：过程视图自取数据（job 状态 + 会话历史回放），不走聊天历史链路
    const target = chatSessions.find((s) => s.id === id);
    if (target != null && (target.scene ?? '').startsWith('batch_audit:')) {
      return;
    }
    fetchChatHistory({ force: true, scene: 'audit_chat', sessionId: id });
  }, [isSending, hitDefectsRunning, fetchChatHistory, applyActiveSessionId, chatSessions]);
  useEffect(() => { handleSelectSessionRef.current = handleSelectSession; }, [handleSelectSession]);

  const handleDeleteSession = useCallback((session: ChatSessionSummary) => {
    // 批量审计进行中的会话：消息仍被 BatchAuditSessionRecorder 持续写入，删除会话会造成孤儿消息
    if ((session.scene ?? '').startsWith('batch_audit:')
      && (session.jobStatus === 'running' || session.jobStatus === 'pending')) {
      antdMessage.info('批量审计进行中，暂不能删除该会话（可先在会话内取消批次）');
      return;
    }
    Modal.confirm({
      title: `删除会话「${session.title || '未命名会话'}」？`,
      content: '删除后该会话的全部消息记录不可恢复。',
      okText: '删除',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: async () => {
        await del(`/api/ai-audit/chat-sessions/${session.id}`).catch(() => {});
        const list = await fetchChatSessions();
        if (activeSessionIdRef.current === session.id) {
          const next = list.length > 0 ? list[0].id : null;
          applyActiveSessionId(next);
          if (next != null) {
            fetchChatHistory({ force: true, scene: 'audit_chat', sessionId: next });
          } else {
            chatHistoryReqSeqRef.current += 1;
            setMessages([WELCOME_MSG]);
            setConversationId(null);
          }
        }
      },
    });
  }, [fetchChatSessions, fetchChatHistory, applyActiveSessionId]);

  const handleRenameSession = useCallback(async () => {
    if (!renameTarget || !renameValue.trim()) return;
    setRenaming(true);
    try {
      const updated = await patch<{ id: number; title: string }>(
        `/api/ai-audit/chat-sessions/${renameTarget.id}`,
        { title: renameValue.trim() }
      );
      setChatSessions((prev) => prev.map((s) => (s.id === renameTarget.id ? { ...s, title: updated?.title ?? renameValue.trim() } : s)));
      antdMessage.success('会话已重命名');
      setRenameTarget(null);
    } catch {
      antdMessage.error('重命名失败，请稍后重试');
    } finally {
      setRenaming(false);
    }
  }, [renameTarget, renameValue]);

  /** 顶栏「删除会话」已随 2026-12-11 产品评审快赢4 移除（删除统一走侧栏会话项，含确认弹窗） */


  const handleAnalyzeVulnerabilities = useCallback(() => {
    if (!resolvedProjectId) {
      antdMessage.warning('请先选择项目');
      return;
    }
    if (hitDefectsRunning || isSending) return;
    chatEsRef.current?.close();
    chatEsRef.current = null;
    sendingRef.current = false;
    setStreamingSkillHit(undefined);
    setStreamingToolTrace([]);
    lastLocalMessageAtRef.current = Date.now();
    chatBusyRef.current.hitDefects = true;
    setChatSceneView('defect_audit');
    setMessages((prev) => [
      ...prev,
      { id: `u-defect-${Date.now()}`, role: 'user', content: '分析漏洞', timestamp: nowHHMM() },
    ]);
    setStreamDetailExpanded(false);
    // TODO-090：审计模型由后端按项目配置解析（项目覆盖 > 系统绑定），前端不再携带全局模型字段
    startHitDefectsAudit({
      projectId: String(resolvedProjectId),
      scene: 'defect_audit',
      systemId: resolvedSystemId,
      userId,
      skipAudited: true,
      force: false,
    });
  }, [resolvedProjectId, resolvedSystemId, userId, hitDefectsRunning, isSending, startHitDefectsAudit]);

  const visibleMessages = useMemo(
    () => coreOnlyMode ? messages.filter((m) => !m.category || m.category === 'prompt' || m.category === 'response') : messages,
    [messages, coreOnlyMode]
  );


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
  // B1：顶栏状态如实——项目里有哪些批次在跑（来自会话列表，轮询刷新），加上本页的对话/漏洞分析；
  // 都没有时不显示状态标签（原来的「当前空闲」占位置又不提供信息）
  const jobActivityLabel = projectActivityLabel(chatSessions);
  const liveStageLabel = [
    hitDefectsRunning ? '漏洞分析中' : null,
    jobActivityLabel,
    isSending ? '回复生成中' : null,
  ].filter(Boolean).join(' · ') || null;

  // I1：快捷问题随项目变化——取最近一次巡检里条数最多的风险类目生成第二条；没有巡检结果用通用项
  const [topRiskCategory, setTopRiskCategory] = useState<string | null>(null);
  useEffect(() => {
    if (!resolvedProjectId) { setTopRiskCategory(null); return; }
    let cancelled = false;
    void (async () => {
      try {
        const source = pickPatrolPromptSourceJob(await getPatrolJobs(resolvedProjectId, 3));
        if (cancelled) return;
        if (source == null) { setTopRiskCategory(null); return; }
        const results = await getPatrolJobResults(source.jobId);
        if (cancelled) return;
        setTopRiskCategory(topPatrolRiskCategory(results.results ?? []));
      } catch {
        if (!cancelled) setTopRiskCategory(null);
      }
    })();
    return () => { cancelled = true; };
  }, [resolvedProjectId, stripRefreshKey, anyJobSessionRunning]);
  const quickPrompts = useMemo(() => buildAiAuditQuickPrompts(topRiskCategory), [topRiskCategory]);
  const showWorkspaceIntro = !hitDefectsRunning && !isSending && messages.length <= 1;
  const applyQuickPrompt = useCallback((prompt: string) => {
    setInputValue(prompt);
    window.requestAnimationFrame(() => inputRef.current?.focus());
  }, []);

  // ── 消息渲染（整改 ①③：memo 行组件 + 虚拟列表）───────────────────────
  /** 错误气泡「重试」回填：最近失败提问优先，历史错误兜底取会话内最后一条用户消息 */
  const lastUserPromptText = useMemo(() => {
    for (let i = visibleMessages.length - 1; i >= 0; i -= 1) {
      const m = visibleMessages[i];
      if (m.role === 'user' && m.content.trim()) return m.content;
    }
    return undefined;
  }, [visibleMessages]);
  const retryPromptText = lastFailedPrompt ?? lastUserPromptText;
  const handleRetryFill = useCallback((text: string) => {
    setInputValue(text);
    window.requestAnimationFrame(() => inputRef.current?.focus());
  }, []);

  /** 流式/等待占位尾部项（合入虚拟列表数据，参与窗口化与贴底跟随） */
  const streamingBubbleActive = streamingContent !== null || streamingThinking !== null || streamingToolTrace.length > 0;
  const pendingBubbleActive = isSending && streamingContent === null && streamingThinking === null && streamingToolTrace.length === 0;
  const streamingMsg = useMemo<ChatMessage | null>(() => {
    if (!streamingBubbleActive) return null;
    return {
      id: 'streaming',
      role: 'assistant',
      content: streamingContent ?? '',
      thinking: streamingThinking ?? undefined,
      skillHit: streamingSkillHit,
      toolTrace: streamingToolTrace.length > 0 ? streamingToolTrace : undefined,
      timestamp: nowHHMM(),
    };
  }, [streamingBubbleActive, streamingContent, streamingThinking, streamingSkillHit, streamingToolTrace]);
  const pendingMsg = useMemo<ChatMessage | null>(
    () => (pendingBubbleActive ? { id: 'pending', role: 'assistant', content: '', timestamp: nowHHMM() } : null),
    [pendingBubbleActive]
  );
  const chatListItems = useMemo(() => {
    const tail = streamingMsg ?? pendingMsg;
    return tail ? [...visibleMessages, tail] : visibleMessages;
  }, [visibleMessages, streamingMsg, pendingMsg]);

  // ── 批量审计动态会话 ────────────────────────────────────────────────────
  /** 当前选中会话为 batch_audit:{jobId} 时，消息区切换为批次过程视图（进度/思考流/工具调用） */
  const activeBatchSession = useMemo(() => {
    if (activeChatSessionId == null) return null;
    const s = chatSessions.find((x) => x.id === activeChatSessionId);
    return s != null && (s.scene ?? '').startsWith('batch_audit:') ? s : null;
  }, [chatSessions, activeChatSessionId]);
  const activeBatchJobId = activeBatchSession != null
    ? (activeBatchSession.jobId ?? Number((activeBatchSession.scene ?? '').slice('batch_audit:'.length)))
    : null;
  /** §8.2b：选中巡检会话（entry_patrol:{jobId}）时切换为巡检会话视图（三态分桶 + 逐入口结论） */
  const activePatrolSession = useMemo(() => {
    if (activeChatSessionId == null) return null;
    const s = chatSessions.find((x) => x.id === activeChatSessionId);
    return s != null && (s.scene ?? '').startsWith('entry_patrol:') ? s : null;
  }, [chatSessions, activeChatSessionId]);
  const activePatrolJobId = activePatrolSession != null
    ? (activePatrolSession.jobId ?? Number((activePatrolSession.scene ?? '').slice('entry_patrol:'.length)))
    : null;
  /** 摘要带轨道②的实时进度（会话列表轮询，轻量）：覆盖摘要行里过期的百分比 */
  const livePatrolSession = chatSessions.find(
    (s) => s.kind === 'patrol' && jobSessionState(s) === 'running'
  ) ?? null;
  const livePatrolJobId = livePatrolSession != null
    ? (livePatrolSession.jobId ?? Number((livePatrolSession.scene ?? '').slice('entry_patrol:'.length)))
    : null;
  const livePatrolPercent = livePatrolSession?.jobProgress ?? 0;

  /** 批量审计发起交棒：刷新会话列表并切换到新创建的批次会话（实时过程视图） */
  const handleBatchStarted = useCallback((sessionId: number | null) => {
    setBatchModalOpen(false);
    if (sessionId == null) return;
    void (async () => {
      const list = await fetchChatSessions();
      if (list.some((s) => s.id === sessionId)) {
        applyActiveSessionId(sessionId);
      }
    })();
  }, [fetchChatSessions, applyActiveSessionId]);

  // ── JSX ──────────────────────────────────────────────────────────────────
  return (
    <div className="audit-root">
      <style>{globalCss}</style>

      <div className={`audit-workbench${sessionPanelOpen && resolvedProjectId ? ' with-session-panel' : ''}`}>
        {sessionPanelOpen && resolvedProjectId && (
          <ChatSessionPanel
            tokens={T}
            projectName={resolvedProjectName}
            sessions={chatSessions}
            activeSessionId={activeChatSessionId}
            busy={isSending || hitDefectsRunning}
            onSelect={handleSelectSession}
            onNew={handleNewSession}
            onRename={(s) => { setRenameTarget(s); setRenameValue(s.title || ''); }}
            onDelete={handleDeleteSession}
          />
        )}
        <main className="audit-main">
          <header className="audit-topbar">
            <div className="audit-topbar-title">
              <div className="audit-topbar-line">
                {backTo && (
                  <Button
                    type="text"
                    size="small"
                    className="audit-back-btn"
                    icon={<ArrowLeftOutlined />}
                    onClick={() => navigate(backTo.path)}
                  >
                    {backTo.label}
                  </Button>
                )}
                <AuditOutlined style={{ color: T.accent }} />
                <span
                  className="audit-topbar-title-text"
                  title="AI 审计两大作用：为 SAST 补充调用链上下文；以技能（SKILL）驱动代码审计（AI 模型为执行器）。对话为发起审计与追问的交互入口。"
                >
                  AI 审计工作台
                </span>
                {hasIncomingProjectId ? (
                  <>
                    <Pill className="audit-pill--accent">
                      <ProjectOutlined style={{ marginRight: 4 }} />
                      {resolvedProjectName || selectedProjectId || '未选择项目'}
                    </Pill>
                    {/* 版本与所属系统同名时（如都叫「java 漏洞测试」）只留一个标签，不并排两个一样的 */}
                    {resolvedSystemName && resolvedSystemName !== resolvedProjectName && (
                      <Pill>{resolvedSystemName || selectedSystemId || '未选择系统'}</Pill>
                    )}
                  </>
                ) : (
                  /* 独立进入本页（无 URL/state 直达）：提供系统/项目选择器，
                     否则"选择项目后开始审计"提示无落脚点（功能测试 BUG F10）。
                     B3：下拉按内容自适应宽度，选项不再被挤成「java 漏洞…」 */
                  <>
                    <Select
                      size="small"
                      showSearch
                      optionFilterProp="label"
                      popupMatchSelectWidth={false}
                      placeholder={systems.length ? '选择系统' : '系统加载中…'}
                      loading={systems.length === 0}
                      value={selectedSystemId || undefined}
                      onChange={(v) => selectSystemManually(v || '')}
                      options={systems.map((s) => ({ value: String(s.id), label: s.systemName }))}
                      style={{ minWidth: 150, maxWidth: 220 }}
                    />
                    <Select
                      size="small"
                      showSearch
                      optionFilterProp="label"
                      popupMatchSelectWidth={false}
                      placeholder={selectedSystemId ? (projects.length ? '选择项目' : '该项目组暂无版本') : '请先选择系统'}
                      disabled={!selectedSystemId}
                      value={selectedProjectId || undefined}
                      onChange={(v) => selectProjectManually(v || '')}
                      options={projects.map((p) => ({ value: String(p.id), label: p.version ? `${p.name} · ${p.version}` : p.name }))}
                      style={{ minWidth: 160, maxWidth: 240 }}
                    />
                  </>
                )}
                {/* B1：状态标签只说真事——有批次/对话在跑才出现 */}
                {liveStageLabel && (
                  <Tag color="blue" data-testid="workbench-activity">
                    <ClockCircleOutlined style={{ marginRight: 4 }} />
                    {liveStageLabel}
                  </Tag>
                )}
              </div>
              {/* B2：选中项目后这行「项目直达模式」不提供任何可操作信息，只在未选项目时保留指引 */}
              {!resolvedProjectId && (
                <div className="audit-topbar-subtext">
                  <Tooltip
                    title={
                      hasIncomingProjectId
                        ? `用户 ${resolvedUsername} · 未选择项目`
                        : '未通过 URL 直达本页'
                    }
                  >
                    <span>
                      {hasIncomingProjectId
                        ? '未定位到项目'
                        : '先选系统，再选项目'}
                    </span>
                  </Tooltip>
                </div>
              )}
            </div>
            {/* 右侧操作固定成一行：窄窗口下让左侧的项目标签换行，而不是把按钮拆成两排 */}
            <Space size={8} wrap className="audit-topbar-actions">
              {resolvedProjectId && (
                <Button
                  icon={<MessageOutlined />}
                  title="展开/收起左侧会话列表（一个项目可建多个会话）"
                  onClick={() => setSessionPanelOpen((v) => !v)}
                >
                  会话
                </Button>
              )}
              {defectAuditPath && canViewDefectAudit && (
                <Button
                  icon={<FileSearchOutlined />}
                  title="AI 审计结论回写漏洞台账后，在结果页逐条查看结论与详情"
                  onClick={() => defectAuditPath && navigate(defectAuditPath)}
                >
                  查看结果
                </Button>
              )}
              <Button
                icon={<ThunderboltOutlined />}
                type="primary"
                disabled={!resolvedProjectId || aiAuditDisabled}
                onClick={() => setBatchModalOpen(true)}
              >
                批量审计
              </Button>
            </Space>
          </header>

          {/* §8.2c 双轨摘要带：轨道① 命中缺陷审计 ｜ 轨道② 入口巡检（空态/零态引导 + 复核直达，评审 P0-3/快赢2） */}
          {resolvedProjectId ? (
            <DualTrackSummaryStrip
              projectId={resolvedProjectId}
              refreshKey={stripRefreshKey}
              livePatrol={
                livePatrolJobId != null
                  ? { jobId: livePatrolJobId, progressPercent: livePatrolPercent }
                  : null
              }
              onLaunchBatchAudit={aiAuditDisabled ? undefined : () => setBatchModalOpen(true)}
              onViewReviewList={
                () => navigate(`/defect-audit?projectId=${resolvedProjectId}&tab=entry-patrol&verdict=review`)
              }
              /* 驾驶舱阶段1：时间线点击 → 按 scene 切到批次会话（会话不存在则忽略，如已删除） */
              onSelectSession={(scene) => {
                const target = chatSessions.find((s) => (s.scene ?? '') === scene);
                if (target != null) handleSelectSession(target.id);
              }}
            />
          ) : null}

          {/* 批量审计（job 化，任务持久化不中断）——发起确认弹窗；成功后交棒切换到「批量审计会话」 */}
          <BatchExecutionPanel
            open={batchModalOpen}
            projectId={resolvedProjectId ? Number(resolvedProjectId) : null}
            projectName={resolvedProjectName ?? undefined}
            onStarted={(_startedJobId, startedSessionId) => handleBatchStarted(startedSessionId)}
            onClose={() => setBatchModalOpen(false)}
          />

          {/* 会话重命名 */}
          <Modal
            open={renameTarget != null}
            title="重命名会话"
            okText="保存"
            cancelText="取消"
            confirmLoading={renaming}
            onOk={handleRenameSession}
            onCancel={() => setRenameTarget(null)}
            destroyOnClose
          >
            <Input
              value={renameValue}
              maxLength={100}
              showCount
              placeholder="输入会话标题"
              onChange={(e) => setRenameValue(e.target.value)}
              onPressEnter={handleRenameSession}
            />
          </Modal>

          <div className="audit-content">
            {aiAuditDisabled && resolvedProjectId && (
              <HoverExpandAlert
                type="warning"
                style={{ marginBottom: 12 }}
                message={`项目 #${resolvedProjectId} 未启用 AI 审计（技能驱动的代码审计）`}
                description="对话问答与批量审计依赖 LLM 能力，当前不可用；开启后 SAST 候选将由 AI 按命中技能逐条复核，结论回写漏洞台账。"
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
              {activePatrolSession != null && activePatrolJobId != null && Number.isFinite(activePatrolJobId) && resolvedProjectId ? (
                <PatrolSessionView
                  sessionId={activePatrolSession.id}
                  jobId={Number(activePatrolJobId)}
                  projectId={Number(resolvedProjectId)}
                  onViewCoverage={
                    resolvedProjectId
                      ? () => navigate(`/defect-audit?projectId=${resolvedProjectId}&tab=entry-patrol`)
                      : undefined
                  }
                  onViewReviewList={
                    resolvedProjectId
                      ? () => navigate(`/defect-audit?projectId=${resolvedProjectId}&tab=entry-patrol&verdict=review`)
                      : undefined
                  }
                  // 批次跑完：刷新侧栏与摘要带（此前的零计数会一直停到下次进入页面）
                  onTerminal={() => { void fetchChatSessions(); bumpStripRefresh(); }}
                />
              ) : activeBatchSession != null && activeBatchJobId != null && Number.isFinite(activeBatchJobId) && resolvedProjectId ? (
                <BatchAuditSessionView
                  sessionId={activeBatchSession.id}
                  jobId={Number(activeBatchJobId)}
                  projectId={Number(resolvedProjectId)}
                  onViewAuditResult={
                    defectAuditPath && canViewDefectAudit ? () => defectAuditPath && navigate(defectAuditPath) : undefined
                  }
                  // 批次跑完：刷新左侧会话列表与摘要带（此前转圈/百分比/消息数会一直停在跑完前的旧值）
                  onTerminal={() => { void fetchChatSessions(); bumpStripRefresh(); }}
                  // 2026-12 暂停续跑：续跑成功后切到新批次会话（与发起交棒同一动线）
                  onResumed={(_newJobId, chatSessionId) => { handleBatchStarted(chatSessionId); }}
                />
              ) : (
                <>
              {/* 驾驶舱阶段2：空态着陆卡——按「首次审计 / 已有批次」区分动线；
                  普通对话会话（messages>1）不渲染，着陆行为不变 */}
              {showWorkspaceIntro && (
                <div className="audit-intro-panel">
                  <div className="audit-intro-head">
                    <div className="audit-intro-title">
                      {resolvedProjectId && chatSessions.length === 0
                        ? '开始第一次审计'
                        : '新会话'}
                      <span className="audit-intro-hint">悬停查看操作指引与快捷问题</span>
                    </div>
                  </div>
                  <div className="audit-intro-expand">
                    <div className="audit-intro-subtitle">
                      {resolvedProjectId
                        ? chatSessions.length === 0
                          ? '当前项目还没有审计记录：发起「批量审计」开始第一次 AI 审计（可选并行入口巡检），或先从快捷问题开始对话。'
                          : '顶部摘要带随时可见审计态势；左侧选择历史批次会话回顾结论，或直接发起新一轮批量审计。'
                        : '第一步在左侧选择项目，然后点击右上角「批量审计」进入执行视图；也可以先从快捷问题进入对话。'}
                    </div>
                    {resolvedProjectId && !aiAuditDisabled && (
                      <div className="audit-action-row" style={{ marginBottom: 8 }}>
                        <Button type="primary" size="small" icon={<ThunderboltOutlined />} onClick={() => setBatchModalOpen(true)}>
                          发起批量审计
                        </Button>
                        {chatSessions.length > 0 && !sessionPanelOpen && (
                          <Button size="small" onClick={() => setSessionPanelOpen(true)}>
                            查看历史批次
                          </Button>
                        )}
                      </div>
                    )}
                    <div className="audit-action-row">
                      {quickPrompts.map((prompt) => (
                        <button key={prompt} type="button" className="audit-action-chip" onClick={() => applyQuickPrompt(prompt)}>
                          {prompt}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              <div className="audit-message-list audit-scroll">
                <ChatVirtualMessageList
                  key={activeChatSessionId ?? 'draft'}
                  items={chatListItems}
                  streamingId={streamingMsg != null ? streamingMsg.id : null}
                  pendingId={pendingMsg != null ? pendingMsg.id : null}
                  firstItemIndex={historyFirstIndex}
                  theme={T}
                  retryPrompt={retryPromptText}
                  onRetry={handleRetryFill}
                  header={historyHasMore ? (
                    <div style={{ display: 'flex', justifyContent: 'center', padding: '6px 0 10px' }}>
                      <Button
                        size="small"
                        loading={loadingEarlier}
                        style={{ height: 26, fontSize: 12, color: T.textSub, borderColor: T.borderSub }}
                        onClick={() => { void loadEarlierMessages(); }}
                      >
                        加载更早消息
                      </Button>
                    </div>
                  ) : null}
                />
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
                </>
              )}
            </div>
          </div>

          <div className="audit-input-shell" data-testid="workbench-input-shell">
            {activeBatchSession != null || activePatrolSession != null ? (
              /* D1：系统批次会话是过程记录（只读）——在巡检会话里打字会把人的消息混进系统记录，
                 且真正的追问对象是对话；统一给出说明并一键回到对话 */
              <div
                style={{
                  display: 'flex', alignItems: 'center', gap: 8,
                  padding: '14px 18px',
                  borderTop: `1px solid ${T.border}`,
                  fontSize: 12, color: T.textMuted, fontFamily: T.fontSans,
                }}
              >
                {activePatrolSession != null ? <RadarChartOutlined style={{ color: T.accent }} /> : <ThunderboltOutlined style={{ color: T.accent }} />}
                <span style={{ flex: 1, minWidth: 0 }}>
                  {activePatrolSession != null
                    ? '入口巡检会话为系统过程记录（只读）——实时进度与逐入口结论见上方；要追问，请新建一个对话。'
                    : '批量审计会话为系统过程记录（只读）——实时进度见上方；如需对话追问，请新建一个对话。'}
                </span>
                <Button size="small" icon={<MessageOutlined />} onClick={handleNewSession} title="回到对话（不影响后台批次）">
                  新建对话
                </Button>
              </div>
            ) : (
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
                /* 项目未开启 AI 审计时对话同样不可用：不给一个发了必然失败的输入框 */
                disabled={isSending || chatSceneView !== 'audit_chat' || aiAuditDisabled}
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
                    onClick={() => setBatchModalOpen(true)}
                    disabled={!resolvedProjectId}
                    className="audit-action-chip"
                    style={{
                      borderColor: T.border,
                      background: T.bgSurface,
                      color: T.textSub,
                    }}
                  >
                    <ThunderboltOutlined />{' '}
                    批量审计
                  </button>
                  {/* 驾驶舱阶段3：输入区只留「发起动作」与「跨漏洞复盘」；
                      执行过程 / 批次报告改由批次会话与结果页进入，不占对话输入区 */}
                  <DebriefModal projectId={resolvedProjectId || null} />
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
                {isSending && (
                  <Button
                    icon={<ClockCircleOutlined />}
                    title="停止本轮 Agent 循环：后端在下一个轮次边界中断，已生成内容保留"
                    onClick={handleStopChat}
                  >
                    停止
                  </Button>
                )}
                <Button
                  type="primary"
                  icon={<MessageOutlined />}
                  onClick={handleSend}
                  disabled={isSending || !inputValue.trim() || chatSceneView !== 'audit_chat' || aiAuditDisabled}
                >
                  {isSending ? '发送中' : '发送'}
                </Button>
              </div>
            </div>
            )}
          </div>
        </main>


      </div>
    </div>
  );
};

export default AIAudit;
