/**
 * 双轨摘要带文案（2026-12-17 工作台整改）。
 *
 * 两条轨道的数字单位不同：轨道① 批量审计的 完成/总数 按待审「路径」计，
 * 确认/复核/误报 按漏洞计；轨道② 入口巡检运行期间 confirmedCount 等恒为 0
 * （终态才汇总），进行中只写规模与进度，不摆一排 0。
 */
import { patrolJobStatusLabel } from './patrolJobStatus';
import type { PatrolJobBrief } from './types';

const isPatrolRunning = (status?: string | null): boolean => {
  const s = (status ?? '').trim().toLowerCase();
  return s === 'running' || s === 'pending';
};

export const patrolTrackSummary = (job: PatrolJobBrief | null): string => {
  if (job == null) return '尚未发起';
  // 入口总数在批次创建时即已知；三态计数要等终态才汇总，进行中不显示
  if (isPatrolRunning(job.status)) {
    const progress = job.progressPercent == null ? null : `进行中 ${job.progressPercent}%`;
    return [job.totalCount != null ? `入口 ${job.totalCount}` : null, `批次 #${job.jobId}`, progress]
      .filter(Boolean)
      .join(' · ');
  }
  return [
    job.totalCount != null ? `入口 ${job.totalCount}` : null,
    job.confirmedCount != null ? `确认 ${job.confirmedCount}` : null,
    job.reviewCount != null ? `需人工复核 ${job.reviewCount}` : null,
    job.rejectedCount != null ? `控制完备 ${job.rejectedCount}` : null,
    `批次 #${job.jobId}${job.status ? ` · ${patrolJobStatusLabel(job.status)}` : ''}`,
  ].filter(Boolean).join(' · ');
};

export type BatchTrackCounts = {
  processed?: number;
  total?: number;
  confirmed?: number;
  review?: number;
  falsePositive?: number;
};

export const batchTrackSummary = (counts: BatchTrackCounts): string => {
  if (counts.total != null) {
    const head = `引擎报出 ${counts.total} 条路径`;
    if (counts.processed == null) return head;
    const defects = [
      counts.confirmed != null ? `确认 ${counts.confirmed}` : null,
      counts.review != null ? `需人工复核 ${counts.review}` : null,
      counts.falsePositive != null ? `误报 ${counts.falsePositive}` : null,
    ].filter(Boolean).join(' · ');
    return defects ? `${head}，已处理 ${counts.processed}：${defects}` : `${head}，已处理 ${counts.processed}`;
  }
  return counts.processed != null ? `已处理 ${counts.processed} 条路径` : '';
};
