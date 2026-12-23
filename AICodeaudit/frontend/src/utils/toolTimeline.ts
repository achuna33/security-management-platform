/**
 * S4/TODO-072 前端工具时间线——渲染 Agent 工具调用事件（与 S7 台账 GraphListener
 * 数据源同构：工具名 + 时长 + 成败 + 越界标记）。
 * 数据来源：后端 ToolListener/GraphListener onToolStarted/onToolCompleted 事件。
 */

export interface ToolEvent {
  toolName: string;
  /** 入参摘要（对象/字符串，显示用） */
  argsSummary?: string | null;
  /** 执行时长 ms（进行中为 null） */
  durationMs?: number | null;
  /** 成功/失败/进行中 */
  status: 'running' | 'success' | 'error';
  /** 错误信息（status=error 时） */
  error?: string | null;
  /** S8：越界拒绝标记（SCOPE_DENIED） */
  scopeDenied?: boolean;
  /** 轮次 */
  turn?: number | null;
}

export const TOOL_META: Record<string, { label: string; icon: string }> = {
  supplement_methods: { label: '补码', icon: '📄' },
  expand_frontier: { label: '展开前沿', icon: '🔍' },
  query_callers: { label: '查调用者', icon: '🔗' },
  query_callees: { label: '查被调用者', icon: '🔗' },
  run_sast_rules: { label: 'SAST 传感器', icon: '🛡️' },
  read: { label: '读文件', icon: '📖' },
  grep: { label: '搜代码', icon: '🔎' },
  find: { label: '找文件', icon: '📁' },
  submit_findings: { label: '提交发现', icon: '✅' },
  emit_answer: { label: '输出答案', icon: '💡' },
};

export function toolLabel(name: string): string {
  return TOOL_META[name]?.label ?? name;
}

export function toolIcon(name: string): string {
  return TOOL_META[name]?.icon ?? '🔧';
}

export function formatMs(ms?: number | null): string {
  if (ms == null) return '…';
  if (ms < 100) return `${ms}ms`;
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

/** 工具状态颜色（antd Tag color / Timeline color） */
export function toolStatusColor(status: ToolEvent['status'], scopeDenied?: boolean): string {
  if (scopeDenied) return 'red';
  switch (status) {
    case 'running':
      return 'processing';
    case 'success':
      return 'success';
    case 'error':
      return 'error';
    default:
      return 'default';
  }
}

/** 后端 agent 事件记录（TODO-068 的 AiAuditLog eventType TOOL_CALL/TOOL_RESULT）→ ToolEvent */
export function fromAgentRecord(record: {
  eventType?: string | null;
  toolName?: string | null;
  detail?: Record<string, unknown> | null;
  durationMs?: number | null;
  errorCode?: string | null;
}): ToolEvent | null {
  const name = record.toolName;
  if (!name) return null;
  const isResult = record.eventType === 'TOOL_RESULT';
  const failed = isResult && (record.errorCode != null || record.detail?.failed === true);
  return {
    toolName: name,
    status: failed ? 'error' : isResult ? 'success' : 'running',
    durationMs: isResult ? record.durationMs ?? null : null,
    error: failed ? String(record.errorCode ?? record.detail?.errorMessage ?? '') : null,
    scopeDenied: name === 'SCOPE_DENIED',
    argsSummary: record.detail?.arguments ? JSON.stringify(record.detail.arguments).slice(0, 80) : null,
  };
}
