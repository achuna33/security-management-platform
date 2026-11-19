/**
 * S6/TODO-074：审计计划展示类型与工具——计划页（AuditPlan.tsx）的数据层。
 * 与后端 AuditPlanViewController 的响应契约对齐（plans / units）。
 */

export type AuditPlanOrigin =
  | 'SAST_FINDING'
  | 'ENTRYPOINT'
  | 'TRUST_BOUNDARY'
  | 'CALLGRAPH_NEIGHBORHOOD'
  | 'HIGH_RISK_HEURISTIC'
  | 'INCREMENTAL_DIFF';

export interface AuditPlanSummary {
  id: number;
  projectId: number;
  contractVersion?: number;
  scene?: string | null;
  mode?: string | null;
  status?: string | null;
  totalBeforeCap?: number | null;
  truncated?: boolean | null;
  mandatoryCount?: number | null;
  createdAt?: string | null;
  unitCount?: number;
  originDist?: Record<string, number> | null;
  statusDist?: Record<string, number> | null;
  mandatoryMissing?: number;
  mandatoryDispositionRate?: number;
}

export interface AuditPlanUnitView {
  unitKey: string;
  origins: string[];
  mandatory: boolean;
  priority?: number | null;
  depth?: string | null;
  status?: string | null;
  evidenceJson?: string | null;
}

export interface PlanUnitsResponse {
  units?: AuditPlanUnitView[] | null;
}

export interface PlansResponse {
  plans?: AuditPlanSummary[] | null;
}

export const PLAN_ORIGIN_META: Record<string, { label: string; color: string }> = {
  SAST_FINDING: { label: 'SAST 发现', color: 'red' },
  ENTRYPOINT: { label: '入口点', color: 'blue' },
  TRUST_BOUNDARY: { label: '信任边界', color: 'purple' },
  CALLGRAPH_NEIGHBORHOOD: { label: '调用图邻域', color: 'cyan' },
  HIGH_RISK_HEURISTIC: { label: '高风险启发式', color: 'orange' },
  INCREMENTAL_DIFF: { label: '增量变更', color: 'green' },
  /** TODO-161/A3：巡检发现（discovery_source='LLM'）——非 mandatory，与漏洞列表 LLM 徽标同色 */
  LLM_FINDING: { label: 'LLM 巡检', color: 'purple' },
};

export const PLAN_UNIT_STATUS_META: Record<string, { label: string; color: string }> = {
  PENDING: { label: '待派发', color: 'default' },
  DISPATCHED: { label: '已派发', color: 'processing' },
  AUDITED: { label: '已审计', color: 'success' },
  SKIPPED: { label: '已跳过', color: 'warning' },
};

export function originLabel(origin: string): string {
  return PLAN_ORIGIN_META[origin]?.label ?? origin;
}

export function unitStatusLabel(status?: string | null): string {
  if (!status) return '未知';
  return PLAN_UNIT_STATUS_META[status]?.label ?? status;
}

export function unitStatusColor(status?: string | null): string {
  if (!status) return 'default';
  return PLAN_UNIT_STATUS_META[status]?.color ?? 'default';
}

/** INV-1 守门告警文案（mandatory 缺处置>0 时显示） */
export function mandatoryGapText(missing: number): string {
  if (missing <= 0) return '';
  return `mandatory 单元未处置 ${missing} 项（INV-1）——批不置完成`;
}

export interface DepthBucket {
  total: number;
  audited: number;
  skipped: number;
  rate: number;
}

export interface CoverageReport {
  totalUnits?: number;
  audited?: number;
  skipped?: number;
  dispatched?: number;
  pending?: number;
  coverageRate?: number;
  skipReasons?: Record<string, number> | null;
  cost?: { llmCalls?: number; durationMs?: number } | null;
  depthDist?: Record<string, DepthBucket> | null;
  uncoveredUnits?: {
    unitKey: string;
    origins?: string | null;
    mandatory?: boolean;
    status?: string | null;
    depth?: string | null;
  }[] | null;
}

export const SKIP_REASON_LABELS: Record<string, string> = {
  BUDGET_SAMPLE_UNSELECTED: '预算抽样未选中',
  BUDGET_DIFF_ONLY: '仅增量变更',
  CONTEXT_OVERFLOW: '上下文溢出',
  ENGINE_ERROR: '引擎错误',
  SUPERSET_VIOLATION_HOLD: '超集违规暂扣',
};

export function skipReasonLabel(reason: string): string {
  return SKIP_REASON_LABELS[reason] ?? reason;
}

export function formatDuration(ms?: number | null): string {
  if (ms == null || ms <= 0) return '--';
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
  return `${(ms / 60000).toFixed(1)}min`;
}

/** S7 双口径覆盖率：DEEP 口径 = DEEP 深度单元的 audited/total（含跳过） */
export function deepCaliberRate(dist?: Record<string, DepthBucket> | null): number | null {
  const deep = dist?.DEEP;
  if (!deep || deep.total === 0) return null;
  return deep.rate;
}

/** 全口径覆盖率（含所有深度单元） */
export function allCaliberRate(audited?: number, skipped?: number, total?: number): number | null {
  if (total == null || total === 0) return null;
  return ((audited ?? 0) + (skipped ?? 0)) / total;
}

/** 来源分布饼图数据 */
export function originPieData(dist: Record<string, number> | null | undefined): {
  name: string;
  value: number;
}[] {
  if (!dist) return [];
  return Object.entries(dist)
    .filter(([, value]) => value > 0)
    .map(([key, value]) => ({ name: originLabel(key), value }));
}

/** 覆盖率进度文案 */
export function coverageText(rate?: number | null): string {
  if (rate == null) return '--';
  return `${Math.round(rate * 100)}%`;
}
