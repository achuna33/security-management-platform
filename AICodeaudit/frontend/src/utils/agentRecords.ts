export interface AgentRecordPage<T> {
  content: T[];
  totalElements: number;
  totalPages: number;
  currentPage: number;
  size: number;
}

export interface AgentRunRecord {
  runId: string;
  projectId?: number | null;
  taskId?: number | null;
  engine?: string | null;
  model?: string | null;
  status?: string | null;
  revision?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
  createdAt?: string | null;
  errorMessage?: string | null;
  metrics?: Record<string, unknown> | null;
  recordingAvailable?: boolean;
}

export interface AgentEventRecord {
  id: number | string;
  runId?: string;
  projectId?: number | null;
  taskId?: number | null;
  eventType: string;
  status?: string | null;
  turn?: number | null;
  role?: string | null;
  toolCallId?: string | null;
  toolName?: string | null;
  model?: string | null;
  durationMs?: number | null;
  createdAt?: string | null;
  payload?: Record<string, unknown> | null;
  truncated?: boolean;
}

export interface AgentSessionRecord {
  sessionId: number | string;
  projectId?: number | null;
  systemId?: number | null;
  userId?: string | number | null;
  scene?: string | null;
  provider?: string | null;
  status?: string | null;
  lastMessageAt?: string | null;
  createdAt?: string | null;
}

export interface AgentHistoryMessage {
  id: number | string;
  sessionId?: number | string;
  role?: string | null;
  category?: string | null;
  content?: string | null;
  thinking?: string | null;
  modelSnapshot?: Record<string, unknown> | null;
  contextMetadata?: Record<string, unknown> | null;
  timestamp?: string | null;
  truncated?: boolean;
}

export function agentRecordStatus(status?: string | null): { label: string; color: string; active: boolean } {
  const value = (status || '').toLowerCase();
  switch (value) {
    case 'pending': case 'queued': case 'submitted':
      return { label: '排队中', color: 'default', active: true };
    case 'running': case 'in_progress':
      return { label: '运行中', color: 'processing', active: true };
    case 'success': case 'succeeded': case 'completed':
      return { label: '已完成', color: 'success', active: false };
    case 'partial': case 'partial_success':
      return { label: '部分完成', color: 'warning', active: false };
    case 'incomplete':
      return { label: '未完成', color: 'warning', active: false };
    case 'failed': case 'error':
      return { label: '失败', color: 'error', active: false };
    case 'timeout': case 'timed_out':
      return { label: '超时', color: 'error', active: false };
    case 'cancelled': case 'canceled':
      return { label: '已取消', color: 'warning', active: false };
    default:
      return { label: status || '未知', color: 'default', active: false };
  }
}

export const AGENT_EVENT_LABELS: Record<string, string> = {
  RUN_START: '开始执行', RUN_END: '执行结束', MESSAGE: '对话消息',
  MODEL_REQUEST: '请求模型', MODEL_RESPONSE: '模型响应',
  TOOL_CALL: '调用工具', TOOL_RESULT: '工具结果',
};

export const AGENT_ROLE_LABELS: Record<string, string> = {
  system: '系统指令', user: '用户', assistant: 'Agent', tool: '工具',
};

export function formatAgentValue(value: unknown): string {
  if (value == null) return '';
  if (typeof value === 'string') return value;
  return JSON.stringify(value, null, 2) ?? '';
}

/** 不丢弃仅有工具调用或思考内容的消息，也不推断不存在的最终回答。 */
export function agentEventMessage(event: AgentEventRecord) {
  const payload = event.payload || {};
  return {
    role: event.role || 'unknown',
    content: formatAgentValue(payload.content),
    thinking: formatAgentValue(payload.reasoningContent),
    toolCalls: formatAgentValue(payload.toolCalls),
    toolName: event.toolName || '',
    toolCallId: event.toolCallId || '',
    truncated: event.truncated === true,
  };
}

export function agentRecordsUrl(filters: {
  projectId?: string | number | null;
  taskId?: string | number | null;
  runId?: string | null;
} = {}): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value != null && String(value).trim()) query.set(key, String(value).trim());
  }
  const suffix = query.toString();
  return `/agent-records${suffix ? `?${suffix}` : ''}`;
}

export function agentRecordsQuery(filters: Record<string, string | number | null | undefined>): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value != null && String(value).trim()) query.set(key, String(value).trim());
  }
  return query.toString();
}


/** 会话 provider 术语映射——Dify 已退役，历史会话如实标注（数据不清洗）。 */
export const providerLabel = (provider?: string | null): string => {
  const key = (provider ?? '').trim().toLowerCase();
  if (key === 'dify') return 'Dify（已退役）';
  if (key === 'native') return '自建 Agent';
  if (key === 'pi') return '自建 Agent（PI 循环）';
  return provider || '—';
};
