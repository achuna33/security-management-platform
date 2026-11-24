/**
 * 巡检覆盖口径（TODO-227 / W1，INV-P5）：批次摘要 `coverage` 字段的前端形态与文案。
 *
 * 后端恒等式：入口清单总数 = 本批已审（selected）+ 复用既有结论（reused）+ 未纳入（Σ excluded[].count）。
 * 未纳入按原因分组并带清单，漏斗必须如实展示——此前低于优先级门槛的入口不出现在任何计数里。
 */

export type PatrolExcludedGroup = {
  reason: string;
  count: number;
  entries?: string[];
};

export type PatrolCoverageInfo = {
  coverageState?: 'COMPLETE' | 'PARTIAL' | string;
  inventoryTotal?: number;
  selected?: number;
  dispatched?: number;
  reused?: number;
  deferred?: number;
  excluded?: PatrolExcludedGroup[];
};

/** 未纳入原因码 → 中文标签（与后端 PatrolCoverage.REASON_* 一一对应）。 */
export const EXCLUDED_REASON_LABELS: Record<string, string> = {
  PRIORITY_FLOOR: '门槛',
  ENTRY_CAP: '上限',
  BUDGET_TOKENS: 'token 预算',
  BUDGET_TIME: '时间预算',
  PROVIDER_QUOTA: '模型配额',
  CANCELLED: '已取消',
};

export type ExcludedDescription = { total: number; parts: string };

/** 汇总未纳入数量与分项文案；无 coverage（旧批次摘要）或无未纳入时 total=0、parts=''。 */
export const describeExcluded = (coverage?: PatrolCoverageInfo | null): ExcludedDescription => {
  const groups = coverage?.excluded ?? [];
  const total = groups.reduce((sum, group) => sum + (group.count ?? 0), 0);
  const parts = groups
    .filter((group) => (group.count ?? 0) > 0)
    .map((group) => `${EXCLUDED_REASON_LABELS[group.reason] ?? group.reason} ${group.count}`)
    .join(' · ');
  return { total, parts };
};
