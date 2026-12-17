/**
 * 入口巡检 API 客户端（呈现设计 §7.3）。
 */
import { get, post } from '../../utils/api';
import type {
  EntryInventoryRow, PatrolJobBrief, PatrolResultsResponse, PatrolResultRow,
} from './types';

/** 项目最近巡检批次（含三态计数）。 */
export function getPatrolJobs(projectId: number | string, limit = 3): Promise<PatrolJobBrief[]> {
  return get<PatrolJobBrief[]>(`/api/ai-audit/entry-patrol/jobs?projectId=${projectId}&limit=${limit}`);
}

/**
 * TODO-228 / W4-2（INV-P9）：续跑因供应商配额耗尽暂停的批次——新建作业接续，
 * 原批次已有终态结论的入口不重审。非暂停批次 409、不存在 404。
 */
export function resumePatrolJob(jobId: number | string): Promise<{ jobId: number; resumedFromJobId: number }> {
  return post<{ jobId: number; resumedFromJobId: number }>(`/api/ai-audit/entry-patrol/jobs/${jobId}/resume`, {});
}

/**
 * 取消进行中的巡检批次（2026-12-17 工作台整改 A4）：已审入口的结论保留，
 * 其余入口本批次不再审计；取消后不能续跑（续跑只针对配额暂停）。不存在 404。
 */
export function cancelPatrolJob(jobId: number | string): Promise<{ cancelled?: boolean }> {
  return post<{ cancelled?: boolean }>(`/api/ai-audit/entry-patrol/jobs/${jobId}/cancel`, {});
}

/** 批次状态（含 resultSummary 汇总 JSON）。 */
export function getPatrolJobStatus(jobId: number | string): Promise<PatrolJobBrief> {
  return get<PatrolJobBrief>(`/api/ai-audit/entry-patrol/jobs/${jobId}`);
}

/** 批次逐入口结果全集（覆盖视图数据源）。 */
export function getPatrolJobResults(jobId: number | string): Promise<PatrolResultsResponse> {
  return get<PatrolResultsResponse>(`/api/ai-audit/entry-patrol/jobs/${jobId}/results`);
}

/** 项目最新批次结果（无 jobId 直达兜底）。 */
export function getLatestPatrolResults(projectId: number | string): Promise<PatrolResultsResponse> {
  return get<PatrolResultsResponse>(`/api/ai-audit/entry-patrol/results?projectId=${projectId}`);
}

/** 跨页反查（扫描漏洞页 LLM 行论证卡）：项目 + 文件 + 方法 → 最新巡检结果行。 */
export function findPatrolResult(
  projectId: number | string, file: string, method: string,
): Promise<PatrolResultRow> {
  return get<PatrolResultRow>(
    `/api/ai-audit/entry-patrol/results?projectId=${projectId}&file=${encodeURIComponent(file)}&method=${encodeURIComponent(method)}`);
}

/** 入口清单（entry_inventory，覆盖视图入口表兜底）。 */
export function getEntryInventory(projectId: number | string): Promise<EntryInventoryRow[]> {
  return get<EntryInventoryRow[]>(`/api/ai-audit/entry-patrol/entries?projectId=${projectId}`);
}

/** 采信 / 驳回的处置回执：findingId 与 snapshotId 为后端落台账后的标识。 */
export interface PatrolDispositionReceipt {
  findingId?: number | string | null;
  snapshotId?: number | string | null;
  /** 采信 → confirmed；驳回 → false_positive */
  status?: 'confirmed' | 'false_positive' | string | null;
}

/**
 * 采信 Agent 论证：把一条入口巡检发现确认为漏洞（处理状态改为已确认），并记入处置流水。
 * 404 = 结果不存在；409 = 该行结论不是「Agent 确认 / 需人工复核」；403 = 没有权限。
 */
export function adoptPatrolResult(resultId: number | string): Promise<PatrolDispositionReceipt> {
  return post<PatrolDispositionReceipt>(`/api/ai-audit/entry-patrol/results/${resultId}/adopt`, {});
}

/**
 * 驳回一条入口巡检发现（处理状态改为误报），理由必填（≤ REJECT_REASON_MAX 字）。
 * 404 / 409 / 403 语义同 adoptPatrolResult。
 */
export function rejectPatrolResult(
  resultId: number | string, reason: string,
): Promise<PatrolDispositionReceipt> {
  return post<PatrolDispositionReceipt>(`/api/ai-audit/entry-patrol/results/${resultId}/reject`, { reason });
}
