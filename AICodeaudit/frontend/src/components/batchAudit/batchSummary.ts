/**
 * 批量审计收尾总结（会话消息 category=batch_summary）的前端契约与行映射纯函数。
 *
 * 后端在批次结束时由 BatchAuditSummaryBuilder 生成、BatchAuditSessionRecorder 作为会话最后一条
 * 消息落库；/chat/history 对该类别行附带 summary 对象（见 ai-audit-v1 rest-chat-history-response）。
 * 本模块不依赖网络接口，供 BatchAuditSessionView 的冷回放与实时收尾共用。
 *
 * 口径：counts 按缺陷计数（与批次报告同口径）；顶部进度卡的完成/总数/跳过/失败按审计目标计数，
 * 多路径批次两者可能不同——卡片内只展示 counts。
 */

export type BatchSeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'other';

export interface BatchSeveritySplit {
  critical: number;
  high: number;
  medium: number;
  low: number;
  other: number;
}

export interface BatchSummaryCounts {
  defectTotal: number;
  confirmed: number;
  review: number;
  falsePositive: number;
  skipped: number;
  failed: number;
  /** 候选里没有任何终态事件的缺陷（批次被取消时出现） */
  unprocessed: number;
}

/** 确认 / 需复核清单条目 */
export interface BatchSummaryFinding {
  defectId: number;
  name?: string;
  type?: string;
  severity?: string | null;
  file?: string | null;
  methodName?: string | null;
  line?: number | string | null;
  /** 结论摘要（后端已压成单行并截断；完整结论在漏洞台账） */
  conclusion?: string | null;
}

/** 误报清单条目（只有定位信息，不带结论） */
export interface BatchSummaryFalsePositive {
  defectId: number;
  name?: string;
  severity?: string | null;
}

/** 失败 / 跳过清单条目 */
export interface BatchSummaryIssue {
  defectId: number;
  name?: string;
  severity?: string | null;
  code?: string | null;
  message?: string | null;
}

export type BatchSummaryListKey = 'confirmed' | 'review' | 'falsePositive' | 'failed' | 'skipped';

export interface BatchSummary {
  schema: string;
  /** 2026-12 暂停续跑：paused=token 预算熔断挂起（可续跑），未审目标不进复核台账 */
  status: 'done' | 'cancelled' | 'failed' | 'paused';
  finishedAt?: number;
  durationMs?: number | null;
  model?: { llmModelAudit?: string | null; llmModelAuditProvider?: string | null } | null;
  counts: BatchSummaryCounts;
  targets?: {
    total?: number;
    processed?: number;
    skipped?: number;
    failed?: number;
    paused?: number;
    budgetMaxTokens?: number;
    budgetUsedTokens?: number;
  };
  severity?: { confirmed?: BatchSeveritySplit; review?: BatchSeveritySplit };
  confirmed?: BatchSummaryFinding[];
  review?: BatchSummaryFinding[];
  falsePositive?: BatchSummaryFalsePositive[];
  failed?: BatchSummaryIssue[];
  skipped?: BatchSummaryIssue[];
  /** 各清单超出条数上限而未列出的条数 */
  truncated?: Partial<Record<BatchSummaryListKey, number>>;
}

export const BATCH_SUMMARY_CATEGORY = 'batch_summary';
export const BATCH_SUMMARY_SCHEMA_PREFIX = 'batch_summary/';

export const BATCH_SEVERITY_KEYS: BatchSeverityKey[] = ['critical', 'high', 'medium', 'low', 'other'];

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const countOrZero = (value: unknown): number =>
  typeof value === 'number' && Number.isFinite(value) ? value : 0;

/**
 * 从 /chat/history 的消息行取结构化总结。只有 category=batch_summary 且 summary 可用的行才算；
 * 其余返回 null（调用方退回普通文本行）。
 */
export const readBatchSummary = (row: Record<string, unknown>): BatchSummary | null => {
  if (row.category !== BATCH_SUMMARY_CATEGORY) return null;
  const summary = row.summary;
  if (!isRecord(summary) || !isRecord(summary.counts)) return null;
  if (typeof summary.schema !== 'string' || !summary.schema.startsWith(BATCH_SUMMARY_SCHEMA_PREFIX)) {
    return null;
  }
  return summary as unknown as BatchSummary;
};

/** 一页历史里的最后一条总结（批次只收尾一次；取最后一条是防御）。 */
export const pickBatchSummary = (rows: Array<Record<string, unknown>>): BatchSummary | null => {
  for (let i = rows.length - 1; i >= 0; i -= 1) {
    const summary = readBatchSummary(rows[i]);
    if (summary != null) return summary;
  }
  return null;
};

export const batchSummaryCount = (summary: BatchSummary, key: keyof BatchSummaryCounts): number =>
  countOrZero(summary.counts?.[key]);

/** 清单未列出的条数（后端因条数上限省略的部分）。 */
export const batchSummaryOmitted = (summary: BatchSummary, key: BatchSummaryListKey): number =>
  countOrZero(summary.truncated?.[key]);

export const formatBatchDuration = (ms?: number | null): string | null => {
  if (ms == null || !Number.isFinite(ms) || ms < 0) return null;
  const totalSeconds = Math.floor(ms / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours > 0) return `${hours} 小时 ${minutes} 分`;
  if (minutes > 0) return `${minutes} 分 ${seconds} 秒`;
  return `${seconds} 秒`;
};

/** 清单条目的位置文本：file:line；两者都没有返回空串。 */
export const batchFindingLocation = (item: { file?: string | null; line?: number | string | null }): string => {
  const file = item.file?.trim();
  if (!file) return '';
  const line = item.line;
  return line != null && String(line).trim() ? `${file}:${String(line).trim()}` : file;
};
