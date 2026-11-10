import BlackboardModal from '../components/BlackboardModal';
import DebriefModal from '../components/DebriefModal';
import BatchReportModal from '../components/BatchReportModal';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { Button, Drawer, Input, Modal, Select, Space, Spin, Tag, Typography, message as antdMessage } from 'antd';
import HoverExpandAlert from '../components/HoverExpandAlert';
import AiAuditLogsPanel from './settings/AiAuditLogsPanel';
import { canViewAiAuditLogs } from '../utils/authz';
import {
  AuditOutlined,
  ClearOutlined,
  ClockCircleOutlined,
  FileSearchOutlined,
  HistoryOutlined,
  MessageOutlined,
  ProjectOutlined,
  RobotOutlined,
  ThunderboltOutlined,
  ArrowLeftOutlined,
} from '@ant-design/icons';
import { get, post, del, patch, createAuthEventSource, getToken } from '../utils/api';
import { formatStepMs } from '../utils/executionSteps';
import { hasMenu } from '../utils/authz';
import { useHitDefectsAudit, type HitDefectsDonePayload } from '../hooks/useHitDefectsAudit';
import ChatSessionPanel, { type ChatSessionSummary } from '../components/ChatSessionPanel';
import BatchExecutionPanel from '../components/BatchExecutionPanel';
import BatchAuditSessionView from '../components/BatchAuditSessionView';
import PatrolSessionView from '../components/entryPatrol/PatrolSessionView';
import DualTrackSummaryStrip from '../components/entryPatrol/DualTrackSummaryStrip';
import VulnFindingsTable, { type VulnScriptResult } from '../components/VulnFindingsTable';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { createStreamBuffer } from '../hooks/useStreamFlush';
import LazyDetails from '../components/LazyDetails';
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
    t.includes('模型不存在') ||
    t.includes('模型调用触发限流') ||
    t.includes('Dify 工作流执行失败') ||
    t.includes('模型未返回有效内容') ||
    /has no provider supported/i.test(t) ||
    /PluginInvokeError/i.test(t)
  );
}

/** 模型类错误对最终用户的指引（配置入口在项目配置页，本页无配置能力） */
const MODEL_FAILURE_GUIDE = '请到「应用列表 → 目标系统 → 项目配置 → 扫描策略」检查审计/RAG 模型绑定后，在下方输入框重试。';

// ── 长内容惰性渲染（内存整改 C1，见《开发设计方案-前端大内容内存崩溃整改.md》§3.3）────
// 内嵌缺陷审计会把完整 prompt/answer 写进消息（数据不截断），但 DOM 若随之线性膨胀
// 即崩溃主因——超阈值消息默认只挂载预览，首次展开才全文渲染，收起即释放 DOM。
const LAZY_CONTENT_THRESHOLD = 6 * 1024;
const LAZY_PREVIEW_CHARS = 2048;
/** 历史分页页大小（P1）：首屏只拉最近一页，更早的按需 prepend */
const CHAT_HISTORY_PAGE_SIZE = 50;

const LazyContent: React.FC<{ text: string; theme: AiAuditTokens; isStreaming?: boolean }> = ({ text, theme, isStreaming }) => {
  const [expanded, setExpanded] = useState(false);
  // 流式气泡始终直出（正在打字的内容不宜折叠；写放大已由 SSE 合帧节流控制）
  if (isStreaming || text.length <= LAZY_CONTENT_THRESHOLD) {
    return (
      <div className="audit-markdown">
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{text}</ReactMarkdown>
      </div>
    );
  }
  return (
    <>
      <div className="audit-markdown">
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{expanded ? text : `${text.slice(0, LAZY_PREVIEW_CHARS)}\n\n…（预览截断）`}</ReactMarkdown>
      </div>
      <Button
        size="small"
        style={{ height: 24, fontSize: 11, marginTop: 6, color: theme.accent, borderColor: theme.borderSub }}
        onClick={() => setExpanded((v) => !v)}
      >
        {expanded ? '收起完整内容' : `展开完整内容（共 ${text.length.toLocaleString()} 字符）`}
      </Button>
    </>
  );
};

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
/** chat Agent 工具循环轨迹项（SSE tool 事件实时 upsert / 历史行 toolTrace 字段回放） */
type ToolTraceEntry = {
  seq: number;
  turn?: number;
  tool: string;
  args?: string;
  status: 'running' | 'done' | 'error';
  durationMs?: number;
  error?: string;
};
type ChatMessage = {
  id: string;
  /** 后端消息行 id（complete 事件 message_id / 历史行 id）：消息级能力（技能产物下载）的定位键 */
  backendId?: number;
  role: 'user' | 'assistant';
  category?: 'prompt' | 'response' | 'progress' | 'system' | 'error';
  content: string;
  thinking?: string;
  timestamp: string;
  /** Agent 循环工具轨迹（chat-agent-loop 开启时本轮回复调用过的工具及其状态/耗时） */
  toolTrace?: ToolTraceEntry[];
  /** 对话技能命中（SSE skill_hit 事件回传 / 历史行 skillHit 字段；本轮回复被注入了对应技能规则段） */
  skillHit?: {
    skillIds: string[];
    skills: Array<{ id: string; name: string; version?: string }>;
    matchedKeywords: string[];
    dataContexts?: string[];
    scriptResult?: VulnScriptResult;
    /** 消息级产物摘要（脚本声明 data.export 时存在）：完整 CSV 报告可经消息 id 下载 */
    export?: { filename?: string; rows?: number };
  };
  modelSnapshot?: {
    llmModelAudit?: string | null;
    llmModelAuditProvider?: string | null;
    llmModelRag?: string | null;
    llmModelRagProvider?: string | null;
  };
};

type ChatScene = 'audit_chat' | 'stream_chat' | 'defect_audit' | 'all';

/** Agent 工具卡片展示元数据（未登记工具按通用 🔧 样式兜底） */
const TOOL_CARD_META: Record<string, { icon: string; label: string }> = {
  rag_search: { icon: '📚', label: '知识库检索' },
  get_project_context: { icon: '📦', label: '读取项目数据' },
  list_findings: { icon: '🗂️', label: '查询漏洞台账' },
  get_current_model: { icon: '🤖', label: '查询当前模型' },
};

/** 消息级技能产物下载：后端把脚本声明的 data.export 渲染成完整 CSV（BOM/分节），鉴权 fetch + blob 落地 */
const downloadSkillExport = async (backendId: number, fallbackName?: string) => {
  try {
    const response = await fetch(`/api/ai-audit/chat/messages/${backendId}/skill-export`, {
      headers: { Authorization: `Bearer ${getToken() || ''}` },
    });
    if (!response.ok) throw new Error(response.status === 404 ? '该消息无完整产物（脚本未声明导出）' : '导出失败');
    const disposition = response.headers.get('Content-Disposition') || '';
    const named = disposition.match(/filename="([^"]+)"/);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = named?.[1] || fallbackName || `skill-export-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    antdMessage.error(err instanceof Error ? err.message : '导出失败');
  }
};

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
  content: '准备就绪。AI 审计两大作用：为 SAST 补充调用链上下文、以技能（SKILL）驱动代码审计。\n本页对话为发起审计与追问的交互入口，选择审计目标后可直接提问：\n\n→ 梳理认证与鉴权链路\n→ 分析 upload 接口的文件上传风险\n→ 总结核心模块的依赖关系',
  timestamp: nowHHMM(),
};

// ── 小组件 ─────────────────────────────────────────────────────────────
const Dot = ({ color }: { color: string }) => (
  <span style={{ display: 'inline-block', width: 6, height: 6, borderRadius: '50%', background: color, flexShrink: 0 }} />
);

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
  const [selectedSystemId, setSelectedSystemId] = useState('');
  const [selectedProjectId, setSelectedProjectId] = useState('');
  // TODO-083 方案 B（弹窗化改造）：批量审计不再整页切换视图，改为 Modal 覆盖层承载执行面板，
  // 对话 DOM 全程保留；批次 job 化持久化，关闭弹窗 / 刷新均由后端续跑。
  const [batchModalOpen, setBatchModalOpen] = useState(false);
  // 项目级 AI 审计日志抽屉（与系统日志同权限）：查看本项目的技能命中/钩子执行/审计事件轨迹
  const [logsDrawerOpen, setLogsDrawerOpen] = useState(false);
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

  const resolvedProjectId   = effectiveSystemInfo?.projectId   || selectedProjectId;
  const resolvedProjectName = effectiveSystemInfo?.projectName  || selectedProject?.name;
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
  }, [messages, streamingContent, streamingThinking]);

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
      return {
        id: `h-${idx}-${String(item?.id ?? Date.now())}`,
        backendId: typeof item?.id === 'number' ? item.id : undefined,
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
  const fetchChatSessions = useCallback(async (): Promise<ChatSessionSummary[]> => {
    if (!resolvedProjectId) {
      setChatSessions([]);
      return [];
    }
    const seq = ++sessionListReqSeqRef.current;
    try {
      const data = await get<{ sessions?: ChatSessionSummary[] }>(
        `/api/ai-audit/projects/${encodeURIComponent(resolvedProjectId)}/chat-sessions`
      );
      if (sessionListReqSeqRef.current !== seq) return [];
      const list = Array.isArray(data?.sessions) ? data.sessions : [];
      setChatSessions(list);
      return list;
    } catch {
      // 会话列表拉取失败不阻塞对话主流程
      return [];
    }
  }, [resolvedProjectId]);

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
   * 保持滚动锚点（prepend 会把内容向下推，记录前后 scrollHeight 差值补偿）。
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
      const el = chatScrollRef.current;
      const prevHeight = el?.scrollHeight ?? 0;
      setMessages((prev) => {
        const existKeys = new Set(prev.map((m) => (m.backendId != null ? `b:${m.backendId}` : m.id)));
        const fresh = mapped.filter((m) => !existKeys.has(m.backendId != null ? `b:${m.backendId}` : m.id));
        return fresh.length > 0 ? [...fresh, ...prev] : prev;
      });
      window.requestAnimationFrame(() => {
        if (el) el.scrollTop += el.scrollHeight - prevHeight;
      });
    } catch {
      antdMessage.error('加载更早消息失败');
    } finally {
      setLoadingEarlier(false);
    }
  }, [loadingEarlier, chatSceneView, userId, resolvedSystemId, resolvedProjectId, mapHistoryToMessages]);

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
    // complete 事件回传的落库消息 id（消息级产物下载立即可用，不必等历史刷新）
    let backendMessageId: number | undefined;
    // 流式合帧缓冲（内存整改 C2）：thinking/answer chunk 批量应用，避免每 chunk 触发
    // setState → ReactMarkdown 整段重解析的写放大；finalize 前强制 flush 保证零丢帧
    type StreamOp = { kind: 'thinking' | 'answer' | 'full'; text: string };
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
        setStreamingContent(stripWorkflowNoise(fullText));
      } else if (answerDelta) {
        setStreamingContent((prev) => stripWorkflowNoise((prev ?? '') + answerDelta));
      }
    });
    const finalizeOnce = (opts?: { errorText?: string }) => {
      if (finalized) return;
      finalized = true;
      // 收口前冲刷合帧缓冲：残余 chunk 先落 streaming state，再由下方嵌套读取捕获
      streamBuf.flush();
      streamBuf.dispose();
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
          antdMessage.success(`扫描快照已同步「组件风险」：${d.components ?? '?'} 个组件 / ${d.vulns ?? '?'} 条漏洞`);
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
        setStreamingToolTrace(currentToolTrace);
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

  /** Agent 工具轨迹卡片（流式/历史共用视觉语言：running 蓝 spinner → done 绿 ✓+时长 → error 红 ✗） */
  const renderToolTrace = (entries: ToolTraceEntry[]) => (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginBottom: 8 }}>
      {entries.map((entry) => {
        const meta = TOOL_CARD_META[entry.tool] ?? { icon: '🔧', label: entry.tool };
        const isRunning = entry.status === 'running';
        const isDone = entry.status === 'done';
        const tone = isRunning ? '#1677ff' : isDone ? '#52c41a' : '#ff4d4f';
        return (
          <LazyDetails
            key={entry.seq}
            style={{
              border: `1px solid ${isRunning ? 'rgba(22,119,255,0.45)' : T.borderSub}`,
              borderLeft: `2px solid ${tone}`,
              borderRadius: T.radius,
              background: T.bgSurface,
              padding: '4px 10px',
              fontSize: 11,
              fontFamily: T.fontMono,
            }}
            summary={(
              <>
                <span style={{ fontSize: 12 }}>{meta.icon}</span>
                <span style={{ color: T.text, fontWeight: 600 }}>{meta.label}</span>
                {entry.args && entry.args !== '{}' && (
                  <span style={{ color: T.textMuted, opacity: 0.75, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 320 }}>
                    {entry.args}
                  </span>
                )}
                <span style={{ marginLeft: 'auto', display: 'inline-flex', alignItems: 'center', gap: 6, color: tone }}>
                  {isRunning && <Spin size="small" />}
                  {isDone && <span>✓ {formatStepMs(entry.durationMs)}</span>}
                  {entry.status === 'error' && <span title={entry.error}>✗ 失败</span>}
                </span>
              </>
            )}
            summaryStyle={{ display: 'flex', alignItems: 'center', gap: 8 }}
          >
            {(entry.args || entry.error) && (
              <div style={{ marginTop: 6, whiteSpace: 'pre-wrap', wordBreak: 'break-all', color: T.textSub, lineHeight: 1.6 }}>
                {entry.args && <div>参数：{entry.args}</div>}
                {entry.error && <div style={{ color: '#ff4d4f' }}>错误：{entry.error}</div>}
              </div>
            )}
          </LazyDetails>
        );
      })}
    </div>
  );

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

  /** 顶栏「删除会话」：作用于当前选中会话（草稿态无可删项） */
  const handleDeleteCurrentSession = useCallback(() => {
    const current = chatSessions.find((s) => s.id === activeChatSessionId);
    if (!current) {
      antdMessage.info('当前没有可删除的会话');
      return;
    }
    handleDeleteSession(current);
  }, [chatSessions, activeChatSessionId, handleDeleteSession]);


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
  const liveStageLabel = hitDefectsRunning
    ? '批量审计进行中'
    : isSending
      ? '主聊天进行中'
      : '当前空闲';
  const liveStageTone = hitDefectsRunning
    ? 'warn'
    : isSending
      ? 'accent'
      : 'default';
  const liveProgressPercent = hitDefectsRunning
    ? (hitDefectsProgress.total > 0
      ? Math.round((Math.min(hitDefectsProgress.current, hitDefectsProgress.total) / hitDefectsProgress.total) * 100)
      : 0)
    : 0;
  const liveProgressText = hitDefectsRunning
    ? hitDefectsProgress.total > 0
      ? `${Math.min(hitDefectsProgress.current, hitDefectsProgress.total)} / ${hitDefectsProgress.total}`
      : '等待任务总量'
    : '无后台任务';
  const quickPrompts = [
    '梳理认证与鉴权链路',
    '巡检访问控制面：逐入口检查鉴权/属主绑定/客户端信任',
    '分析 upload 接口的文件上传风险',
    '总结核心模块的依赖关系',
  ];
  const showWorkspaceIntro = !hitDefectsRunning && !isSending && messages.length <= 1;
  const applyQuickPrompt = useCallback((prompt: string) => {
    setInputValue(prompt);
    window.requestAnimationFrame(() => inputRef.current?.focus());
  }, []);

  // ── 消息渲染 ─────────────────────────────────────────────────────────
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

    const isErrorMsg = !isUser && msg.category === 'error';
    const modelFailure = isErrorMsg && isModelFailureText(parsed.content);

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

    // 内容卡片仅在确有内容（thinking/正文/模型快照/错误）时渲染，杜绝空白卡片
    const showCard = showThinking || modelMeta.length > 0 || Boolean(parsed.content) || isErrorMsg;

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

          {!isUser && msg.skillHit && msg.skillHit.skills.length > 0 && (
            <div
              title={`本轮回复已注入命中的审计技能规则段（命中关键词：${msg.skillHit.matchedKeywords.join('、') || '—'}）${msg.skillHit.dataContexts && msg.skillHit.dataContexts.length > 0 ? `；已注入项目数据：${msg.skillHit.dataContexts.join('、')}` : ''}；明细见项目「AI 审计日志」`}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                marginBottom: 6,
                padding: '2px 10px',
                borderRadius: 999,
                border: `1px solid ${T.accent}`,
                background: T.accentDim,
                fontSize: 11,
                fontFamily: T.fontMono,
                color: T.text,
                cursor: 'default',
              }}
            >
              <ThunderboltOutlined style={{ color: T.accent, fontSize: 11 }} />
              <span>
                已命中技能：{msg.skillHit.skills.map((s) => s.name || s.id).join(' / ')}
              </span>
            </div>
          )}

          {!isUser && msg.skillHit?.scriptResult && (
            <VulnFindingsTable
              result={msg.skillHit.scriptResult}
              theme={T}
              exportInfo={msg.skillHit.export}
              onDownload={msg.skillHit.export && msg.backendId != null
                ? () => void downloadSkillExport(msg.backendId as number, msg.skillHit?.export?.filename)
                : undefined}
            />
          )}

          {!isUser && msg.toolTrace && msg.toolTrace.length > 0 && renderToolTrace(msg.toolTrace)}

          {showCard && (
          <div className={`audit-message-card ${isUser ? 'is-user' : ''} ${msg.category ? `is-${msg.category}` : ''}`}>
            {showThinking && (
              <LazyDetails
                open={thinkingOpen}
                style={{ marginBottom: 10 }}
                summary={thinkingOpen ? '▾ thinking...' : '▸ show thinking'}
                summaryStyle={{
                  fontSize: 10,
                  color: T.textMuted,
                  fontFamily: T.fontMono,
                  letterSpacing: '0.05em',
                }}
              >
                <pre className="audit-message-thinking">
                  {parsed.thinking}
                </pre>
              </LazyDetails>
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
              {isErrorMsg ? (
                <>
                  <div style={{ fontWeight: 700, color: T.red, marginBottom: 6 }}>
                    {modelFailure ? 'AI 审计模型当前不可用' : '请求出错'}
                  </div>
                  {modelFailure && (
                    <div style={{ fontSize: 12, color: T.textSub, marginBottom: 8, lineHeight: 1.7 }}>
                      {MODEL_FAILURE_GUIDE}
                    </div>
                  )}
                  <LazyDetails
                    style={{ marginBottom: 8 }}
                    summary="▸ 技术详情"
                    summaryStyle={{
                      fontSize: 10,
                      color: T.textMuted,
                      fontFamily: T.fontMono,
                      letterSpacing: '0.05em',
                    }}
                  >
                    <pre className="audit-message-thinking">{parsed.content}</pre>
                  </LazyDetails>
                  {!isStreaming && (() => {
                    // 本轮失败记住的原文优先；历史错误兜底取会话里最后一条用户提问
                    const retryText = lastFailedPrompt
                      ?? [...visibleMessages].reverse().find((m) => m.role === 'user' && m.content.trim())?.content;
                    if (!retryText?.trim()) return null;
                    return (
                      <Button
                        size="small"
                        style={{ height: 26, fontSize: 12 }}
                        onClick={() => {
                          setInputValue(retryText);
                          window.requestAnimationFrame(() => inputRef.current?.focus());
                        }}
                      >
                        重试（回填输入框）
                      </Button>
                    );
                  })()}
                </>
              ) : (
                <>
                  <LazyContent text={parsed.content} theme={T} isStreaming={isStreaming} />
                  {isStreaming && <span className="cursor-blink" />}
                </>
              )}
            </div>
          </div>)}
        </div>
      </div>
    );
  };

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
                    <Pill>{resolvedSystemName || selectedSystemId || '未选择系统'}</Pill>
                  </>
                ) : (
                  /* 独立进入本页（无 URL/state 直达）：提供系统/项目选择器，
                     否则"选择项目后开始审计"提示无落脚点（功能测试 BUG F10） */
                  <>
                    <Select
                      size="small"
                      showSearch
                      optionFilterProp="label"
                      placeholder={systems.length ? '选择系统' : '系统加载中…'}
                      loading={systems.length === 0}
                      value={selectedSystemId || undefined}
                      onChange={(v) => { setSelectedSystemId(v || ''); setSelectedProjectId(''); }}
                      options={systems.map((s) => ({ value: String(s.id), label: s.systemName }))}
                      style={{ minWidth: 150, maxWidth: 220 }}
                    />
                    <Select
                      size="small"
                      showSearch
                      optionFilterProp="label"
                      placeholder={selectedSystemId ? (projects.length ? '选择项目' : '该项目组暂无版本') : '请先选择系统'}
                      disabled={!selectedSystemId}
                      value={selectedProjectId || undefined}
                      onChange={(v) => setSelectedProjectId(v || '')}
                      options={projects.map((p) => ({ value: String(p.id), label: p.version ? `${p.name} · ${p.version}` : p.name }))}
                      style={{ minWidth: 160, maxWidth: 240 }}
                    />
                  </>
                )}
                <Tag color={liveStageTone === 'warn' ? 'gold' : liveStageTone === 'success' ? 'green' : liveStageTone === 'accent' ? 'blue' : 'default'}>
                  <ClockCircleOutlined style={{ marginRight: 4 }} />
                  {liveStageLabel}
                </Tag>
              </div>
              <div className="audit-topbar-subtext">
                {hasIncomingProjectId
                  ? `${state?.from === 'defect-audit' ? '从漏洞审计进入' : '项目直达'} · 用户 ${resolvedUsername} · ${resolvedProjectId ? `项目 #${resolvedProjectId}` : '未选择项目'}`
                  : '选择项目后开始审计，或直接进入对话模式。'}
              </div>
            </div>
            <Space size={8} wrap>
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
                  title="AI 审计结论回写漏洞台账后，在漏洞审计页逐条查看结论与详情"
                  onClick={() => defectAuditPath && navigate(defectAuditPath)}
                >
                  查看漏洞审计
                </Button>
              )}
              {canViewAiAuditLogs() && resolvedProjectId && (
                <Button
                  icon={<HistoryOutlined />}
                  title="查看本项目的 AI 审计事件轨迹：技能命中、钩子执行、模型解析、审计完成/失败等"
                  onClick={() => setLogsDrawerOpen(true)}
                >
                  审计日志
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
              <Button
                icon={<ClearOutlined />}
                title="删除当前会话及其消息记录"
                onClick={handleDeleteCurrentSession}
                disabled={isSending || hitDefectsRunning || activeChatSessionId == null}
              >
                删除会话
              </Button>
            </Space>
          </header>

          {/* §8.2c 双轨摘要带：轨道① 命中缺陷审计 ｜ 轨道② 入口巡检 */}
          {resolvedProjectId ? (
            <DualTrackSummaryStrip projectId={resolvedProjectId} />
          ) : null}

          {/* 批量审计（job 化，任务持久化不中断）——发起确认弹窗；成功后交棒切换到「批量审计会话」 */}
          <BatchExecutionPanel
            open={batchModalOpen}
            projectId={resolvedProjectId ? Number(resolvedProjectId) : null}
            projectName={resolvedProjectName ?? undefined}
            onStarted={(_startedJobId, startedSessionId) => handleBatchStarted(startedSessionId)}
            onClose={() => setBatchModalOpen(false)}
          />

          {/* 项目级 AI 审计日志（与系统日志同权限）：锁定本项目，关闭即销毁避免筛选状态残留 */}
          <Drawer
            open={logsDrawerOpen}
            onClose={() => setLogsDrawerOpen(false)}
            width={960}
            title={`项目审计日志 · ${resolvedProjectName || `#${resolvedProjectId}`}`}
            destroyOnClose
          >
            <AiAuditLogsPanel fixedProjectId={resolvedProjectId ? Number(resolvedProjectId) : null} />
          </Drawer>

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
                />
              ) : activeBatchSession != null && activeBatchJobId != null && Number.isFinite(activeBatchJobId) && resolvedProjectId ? (
                <BatchAuditSessionView
                  sessionId={activeBatchSession.id}
                  jobId={Number(activeBatchJobId)}
                  projectId={Number(resolvedProjectId)}
                  onViewAuditResult={
                    defectAuditPath && canViewDefectAudit ? () => defectAuditPath && navigate(defectAuditPath) : undefined
                  }
                />
              ) : (
                <>
              {showWorkspaceIntro && (
                <div className="audit-intro-panel">
                  <div className="audit-intro-head">
                    <div className="audit-intro-title">
                      准备就绪
                      <span className="audit-intro-hint">悬停查看操作指引与快捷问题</span>
                    </div>
                  </div>
                  <div className="audit-intro-expand">
                    <div className="audit-intro-subtitle">
                      {resolvedProjectId
                        ? '当前项目可直接审计：点击右上角「批量审计」进入执行视图批量研判，或先从下面的快捷问题开始。'
                        : '第一步在左侧选择项目，然后点击右上角「批量审计」进入执行视图；也可以先从快捷问题进入对话。'}
                    </div>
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

              <div ref={chatScrollRef} className="audit-message-list audit-scroll">
                {historyHasMore && (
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
                )}
                {visibleMessages.map((m) => renderBubble(m))}

                {(streamingContent !== null || streamingThinking !== null || streamingToolTrace.length > 0) && renderBubble(
                  { id: 'streaming', role: 'assistant', content: streamingContent ?? '', thinking: streamingThinking ?? undefined, skillHit: streamingSkillHit, toolTrace: streamingToolTrace.length > 0 ? streamingToolTrace : undefined, timestamp: nowHHMM() },
                  true,
                )}
                {isSending && streamingContent === null && streamingThinking === null && streamingToolTrace.length === 0 && (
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
                </>
              )}
            </div>
          </div>

          <div className="audit-input-shell">
            {activeBatchSession != null ? (
              <div
                style={{
                  display: 'flex', alignItems: 'center', gap: 8,
                  padding: '14px 18px',
                  borderTop: `1px solid ${T.border}`,
                  fontSize: 12, color: T.textMuted, fontFamily: T.fontSans,
                }}
              >
                <ThunderboltOutlined style={{ color: T.accent }} />
                <span>批量审计会话为系统过程记录（只读）——实时进度见上方；如需对话追问，请切换或新建普通会话。</span>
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
                  disabled={isSending || !inputValue.trim() || chatSceneView !== 'audit_chat'}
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
