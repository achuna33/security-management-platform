import type { VulnScriptResult } from '../components/VulnFindingsTable';

/**
 * AI 审计对话消息的共享类型（工作台 AIAudit 页与消息行/虚拟列表组件共用）。
 * 从 pages/AIAudit.tsx 抽出（消息列表 memo 化 + 虚拟化整改），保持字段语义不变。
 */

/** chat Agent 工具循环轨迹项（SSE tool 事件实时 upsert / 历史行 toolTrace 字段回放） */
export type ToolTraceEntry = {
  seq: number;
  turn?: number;
  tool: string;
  args?: string;
  status: 'running' | 'done' | 'error';
  durationMs?: number;
  error?: string;
};

export type ChatMessage = {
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
