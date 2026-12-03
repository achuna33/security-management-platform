/**
 * 全局「扫描漏洞」页（跨项目台账）的纯函数：五个头数、severity 深链映射、深链 URL、
 * 「未展示」句式。不碰 React、不发请求，全部可单测。
 *
 * 口径（设计 v2 §6.1）：五个数都来自 `GET /api/finding-ledger/next-step-counts` 的台账口径——
 * 未关闭 = ΣopenBySeverity（待处理 / 已确认 / 疑似已修复）；高危及以上未关闭 = CRITICAL + HIGH；
 * 逾期 = overdue；待通报 / 待复测取 groups。取不到显示「—」，不冒充 0。
 */
import type { NextStepCounts } from '../../../types/finding';
import { clearFilters } from './queueModel';
import type { QueueFilters } from './queueTypes';
import { normalizeSeverity } from '../../../utils/severityDisplay';

export type GlobalHeadlineNumbers = {
  /** 未关闭（open / confirmed / fixed_candidate 之和）。 */
  unclosed: number | null;
  /** 未关闭里严重与高危的条数。 */
  highAndAboveUnclosed: number | null;
  /** 逾期（有截止日期且早于今天的待处理 / 已确认）。 */
  overdue: number | null;
  /** 待通报。 */
  pendingNotify: number | null;
  /** 待复测。 */
  pendingRetest: number | null;
};

const OPEN_SEVERITY_KEYS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'] as const;

/** 五个头数：任何一项取不到（缺字段）就是 null，界面显示「—」，不补 0。 */
export const globalHeadlineNumbers = (counts: NextStepCounts | null | undefined): GlobalHeadlineNumbers => {
  if (!counts) {
    return { unclosed: null, highAndAboveUnclosed: null, overdue: null, pendingNotify: null, pendingRetest: null };
  }
  const bySeverity = counts.openBySeverity;
  let unclosed: number | null = null;
  let highAndAbove: number | null = null;
  if (bySeverity && typeof bySeverity === 'object') {
    unclosed = 0;
    highAndAbove = 0;
    for (const key of OPEN_SEVERITY_KEYS) {
      const value = bySeverity[key];
      if (typeof value === 'number' && Number.isFinite(value)) {
        unclosed += value;
        if (key === 'CRITICAL' || key === 'HIGH') highAndAbove += value;
      }
    }
  }
  const group = (step: string): number | null => {
    const value = counts.groups?.[step];
    return typeof value === 'number' && Number.isFinite(value) ? value : null;
  };
  const overdue = typeof counts.overdue === 'number' && Number.isFinite(counts.overdue) ? counts.overdue : null;
  return {
    unclosed,
    highAndAboveUnclosed: highAndAbove,
    overdue,
    pendingNotify: group('pending_notify'),
    pendingRetest: group('pending_retest'),
  };
};

/**
 * 客户端模式（3000 条以内全量在本地）的五个头数：与 `globalHeadlineNumbers` 同口径，
 * 从派生分组计数与轻量行直接算，不依赖跨项目计数接口。
 */
export const globalHeadlineFromRows = (
  counts: Record<string, number>,
  rows: Array<{ status?: string | null; severity?: string | null; overdue?: boolean }>
): GlobalHeadlineNumbers => {
  const OPEN_STATUSES = new Set(['open', 'confirmed', 'fixed_candidate']);
  const unclosedRows = rows.filter((row) => OPEN_STATUSES.has((row.status || 'open').toLowerCase()));
  const highAndAbove = unclosedRows.filter((row) => {
    const severity = normalizeSeverity(row.severity);
    return severity === 'CRITICAL' || severity === 'HIGH';
  }).length;
  return {
    unclosed: unclosedRows.length,
    highAndAboveUnclosed: highAndAbove,
    overdue: rows.filter((row) => row.overdue === true).length,
    pendingNotify: counts.pending_notify ?? 0,
    pendingRetest: counts.pending_retest ?? 0,
  };
};

/**
 * 仪表盘深链 `/vulnerabilities?severity=critical|high` → 严重程度筛选。
 * 不认识的值不猜，返回空筛选（不打断进入页面）。
 */
export const severityParamToFilters = (value?: string | null): Partial<QueueFilters> => {
  const normalized = normalizeSeverity(value ?? null);
  if (normalized === 'CRITICAL' || normalized === 'HIGH' || normalized === 'MEDIUM' || normalized === 'LOW') {
    return { severities: [normalized] };
  }
  return {};
};

/** 初始筛选：severity 深链映射进空筛选。 */
export const initialLedgerFilters = (severityParam?: string | null): QueueFilters => ({
  ...clearFilters(),
  ...severityParamToFilters(severityParam),
});

/** 跨项目计数接口的筛选参数：与列表同口径（nextStep 除外），这里只下传接口明确支持的子集。 */
export const buildLedgerCountsParams = (filters: QueueFilters): Record<string, unknown> => {
  const params: Record<string, unknown> = {};
  if (filters.projectIds.length > 0) params.projectIds = filters.projectIds.join(',');
  if (filters.severities.length > 0) params.severities = filters.severities.join(',');
  if (filters.statuses.length > 0) params.statuses = filters.statuses.join(',');
  if (filters.overdue) params.overdue = true;
  return params;
};

/** 从队列定位某项目的台账：工作队列支持 URL keyword（按编号定位）。 */
export const ledgerQueueUrl = (row: { projectId?: number | null; vulnNo?: string | null }): string => {
  const params = new URLSearchParams({ tab: 'queue' });
  if (row.projectId != null) params.set('projectId', String(row.projectId));
  if (row.vulnNo) params.set('keyword', row.vulnNo);
  return `/defect-audit?${params.toString()}`;
};

/** 看证据：进漏洞审计工作台并定位到这条漏洞的快照行（2 击到证据）。 */
export const defectAuditDeepLink = (row: { projectId?: number | null; id: number; snapshotId?: number | null }): string | null => {
  if (row.projectId == null || row.snapshotId == null) return null;
  const params = new URLSearchParams({
    projectId: String(row.projectId),
    tab: 'defect',
    findingId: String(row.id),
    snapshotId: String(row.snapshotId),
  });
  return `/defect-audit?${params.toString()}`;
};

/**
 * 「未展示」统一句式（§8.3 两套文案合一）：
 * 已展示前 {shown} 条，共 {total} 条；未展示的 {hidden} 条不代表不存在——请缩小筛选范围查看。
 */
export const truncationNotice = (shown: number, total: number): string | null => {
  if (!Number.isFinite(total) || total <= shown || total <= 0) return null;
  const hidden = total - shown;
  return `已展示前 ${shown} 条，共 ${total} 条；未展示的 ${hidden} 条不代表不存在——请缩小筛选范围查看`;
};
