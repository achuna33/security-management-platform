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
