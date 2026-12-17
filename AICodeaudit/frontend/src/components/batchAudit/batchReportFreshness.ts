/**
 * 批次报告「是否落后于最新批次」的判定纯函数（2026-12-17 工作台整改 H1）。
 *
 * 报告只收「有审计结论」的数据（按项目配置的引擎口径取扫描任务），批次列表来自作业表；
 * 两者口径不同，最新批次可能一条也没进报告——报告页要如实说，而不是显示「暂无已审计的漏洞」。
 */

export type ReportBatchLike = { jobId: number; status?: string | null; createdAt?: string | null };

export type UnreportedBatch = { jobId: number; status?: string | null; running: boolean };

const toMs = (value?: string | null): number | null => {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
};

const isRunning = (status?: string | null): boolean => {
  const s = (status ?? '').trim().toLowerCase();
  return s === 'running' || s === 'pending';
};

/**
 * 报告基于的批次（completedAt）之后才开始、且尚未被报告计入的最新批次；
 * 列表按新→旧给出，只看第一个。判断不了（缺时间 / 没有批次）返回 null。
 */
export const findUnreportedBatch = (
  reportBatchCompletedAt?: string | null,
  jobs?: ReportBatchLike[] | null,
): UnreportedBatch | null => {
  const doneMs = toMs(reportBatchCompletedAt);
  if (doneMs == null || jobs == null || jobs.length === 0) return null;
  const latest = jobs[0];
  const startedMs = toMs(latest.createdAt);
  if (startedMs == null || startedMs <= doneMs) return null;
  return { jobId: latest.jobId, status: latest.status, running: isRunning(latest.status) };
};
