/**
 * AI 审计日志事件/状态的中文展示映射。
 * 键与后端常量对齐：backend-scan-orch AiAuditLogEventType、
 * SettingsUsageEventDTO（SETTINGS_*）、InProcessSecurityAgentReviewer（SECURITY_AGENT_REVIEW）。
 * 库表仍存英文稳定编码，中文仅在前端展示层翻译；未收录的新事件回退显示原始编码。
 */
export const AI_AUDIT_EVENT_LABELS: Record<string, string> = {
  BATCH_START: '批量审计开始',
  BATCH_COMPLETE: '批量审计完成',
  BATCH_JOB_CREATED: '批量任务创建',
  BATCH_JOB_CANCELLED: '批量任务取消',

  DEFECT_AUDIT_START: '漏洞审计开始',
  DEFECT_AUDIT_COMPLETE: '漏洞审计完成',
  DEFECT_AUDIT_FAILED: '漏洞审计失败',
  DEFECT_AUDIT_SKIPPED: '漏洞审计跳过',

  CHAT_REQUEST: '聊天请求',
  STREAM_CHAT: '流式聊天',
  HIT_DEFECTS_SSE: '命中漏洞 SSE 推送',

  DIFY_STREAM_COMPLETE: 'Dify 流式完成',
  DIFY_STREAM_FAILED: 'Dify 流式失败',

  SKILL_RESOLVED: '技能命中解析',
  SKILL_HOOK_EXECUTED: '技能钩子执行',
  SKILL_SCRIPT_RUN: '技能脚本试运行',
  SKILL_IMPORTED: '技能包导入',
  SKILL_REVIEWED: '技能包人工放行',
  SKILL_UNINSTALLED: '技能包卸载',
  SKILL_TOGGLED: '技能开关变更',

  MODEL_RESOLVED: '技能引擎模型解析',

  WORKFLOW_ENSURE: '就绪检查（历史编码）',
  // 历史事件编码：仅用于存量日志展示/筛选，新事件写 TEST_AGENT
  TEST_DIFY: '连通性测试（历史编码）',
  TEST_AGENT: 'Agent 连通性测试',

  CODE_STORE_IMPORT: '补码库导入',

  RAG_BUILD_START: 'RAG 构建开始',
  RAG_BUILD_COMPLETE: 'RAG 构建完成',
  RAG_BUILD_FAILED: 'RAG 构建失败',

  CHAT_HISTORY_CLEAR: '聊天记录清空',

  PI_AGENT_TURN: 'GLM 模型轮次调用',
  PI_AGENT_SCAN: '技能引擎扫描',

  CHAIN_CONTRACT_PASSED: '链级契约通过',
  CHAIN_CONTRACT_REPAIRED: '链级契约修复',
  CHAIN_CONTRACT_VIOLATION: '链级契约违规',

  EDGE_INTAKE: '边提议守门',
  PLAN_GATE_PASSED: '批末守门通过',
  PLAN_GATE_FAILED: '批末守门未过',
  AUDIT_PUBLISHED: '审计结果发布',

  DEBRIEF_COMPLETED: '跨缺陷复盘完成',

  CONCURRENCY_ADJUSTED: '并发自适应调整',

  CHAT_PROJECT_CONTEXT: '对话项目数据注入',
  CHAT_SKILL_SCAN_INGESTED: '对话扫描快照落库',

  SETTINGS_PANEL_VIEW: '设置面板访问',
  SETTINGS_ACTION: '设置操作',
  SECURITY_AGENT_REVIEW: '漏洞模型复核',
};

/** 筛选下拉顺序（与 AiAuditLogEventType 声明顺序一致）；值须存在于 AI_AUDIT_EVENT_LABELS */
export const AI_AUDIT_EVENT_FILTER_CODES: string[] = [
  'BATCH_START',
  'BATCH_COMPLETE',
  'BATCH_JOB_CREATED',
  'BATCH_JOB_CANCELLED',
  'DEFECT_AUDIT_START',
  'DEFECT_AUDIT_COMPLETE',
  'DEFECT_AUDIT_FAILED',
  'DEFECT_AUDIT_SKIPPED',
  'SKILL_RESOLVED',
  'SKILL_HOOK_EXECUTED',
  'SKILL_SCRIPT_RUN',
  'SKILL_IMPORTED',
  'SKILL_REVIEWED',
  'SKILL_UNINSTALLED',
  'SKILL_TOGGLED',
  'MODEL_RESOLVED',
  'HIT_DEFECTS_SSE',
  'CHAT_REQUEST',
  'STREAM_CHAT',
  'WORKFLOW_ENSURE',
  'TEST_AGENT',
  'TEST_DIFY',
  'DIFY_STREAM_COMPLETE',
  'DIFY_STREAM_FAILED',
  'RAG_BUILD_START',
  'RAG_BUILD_COMPLETE',
  'RAG_BUILD_FAILED',
  'CHAT_HISTORY_CLEAR',
  'CODE_STORE_IMPORT',
  'PI_AGENT_TURN',
  'PI_AGENT_SCAN',
  'CHAIN_CONTRACT_PASSED',
  'CHAIN_CONTRACT_REPAIRED',
  'CHAIN_CONTRACT_VIOLATION',
  'EDGE_INTAKE',
  'PLAN_GATE_PASSED',
  'PLAN_GATE_FAILED',
  'AUDIT_PUBLISHED',
  'DEBRIEF_COMPLETED',
  'CONCURRENCY_ADJUSTED',
  'CHAT_PROJECT_CONTEXT',
  'CHAT_SKILL_SCAN_INGESTED',
  'SETTINGS_PANEL_VIEW',
  'SETTINGS_ACTION',
  'SECURITY_AGENT_REVIEW',
];

/** 事件中文标签；未收录编码回退原始英文，便于对照服务器 ai.log */
export function aiAuditEventLabel(eventType?: string | null): string {
  if (!eventType) return '—';
  return AI_AUDIT_EVENT_LABELS[eventType] || eventType;
}

export const AI_AUDIT_STATUS_LABELS: Record<string, string> = {
  success: '成功',
  failed: '失败',
  skipped: '跳过',
  cancelled: '取消',
  running: '运行中',
};

export function aiAuditStatusColor(status?: string | null): string {
  switch ((status || '').toLowerCase()) {
    case 'success':
      return 'success';
    case 'failed':
      return 'error';
    case 'skipped':
      return 'default';
    case 'cancelled':
      return 'warning';
    case 'running':
      return 'processing';
    default:
      return 'default';
  }
}
