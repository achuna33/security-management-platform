/**
 * S8/TODO-076：基准指标类型——与后端 BenchmarkMetrics.Summary 对齐。
 * 四组指标：召回（总体+规则外）、误报率、超集合规率、成本。
 */

export interface BenchmarkSummary {
  mode: string;
  overallRecall: number;
  beyondRuleRecall: number;
  falsePositiveRate: number;
  supersetComplianceRate: number;
  tokens: number;
  tokensPerRecall: number;
}

export interface BenchmarkReport {
  available: boolean;
  message?: string;
  fileName?: string;
  generatedAt?: number;
  /** TODO-162/A4：覆盖口径声明（harness 写入；缺失时后端注入 UNDECLARED——不得宣称 COMPLETE）。 */
  scope?: BenchmarkScope;
  /** TODO-159/A1：按来源双口径（SAST/LLM 分列，防混算）。 */
  bySource?: Record<string, { sampleScope?: string; note?: string }>;
  report?: {
    gatekeeper?: BenchmarkSummary;
    planRoam?: BenchmarkSummary;
    recallDelta?: number;
    beyondRuleRecallDelta?: number;
    seedCount?: number;
    runsPerMode?: number;
    modelSnapshot?: string;
    configFingerprint?: string;
    /** TODO-162/A4：样本版本（语料 manifest 哈希等——数字可追溯）。 */
    sampleVersion?: string;
  } | null;
}

/** 覆盖口径声明（A2/TODO-160 出口强制：COMPLETE/PARTIAL + bound，报告页如实展示）。 */
export interface BenchmarkScope {
  declared?: boolean;
  displayStatus?: string;
  note?: string;
}

export const MODE_LABELS: Record<string, string> = {
  GATEKEEPER: '守门人模式（SAST→LLM 复核）',
  PLAN_ROAM: '计划驱动+自由巡检',
};

export function modeLabel(mode?: string | null): string {
  return MODE_LABELS[mode ?? ''] ?? mode ?? '--';
}

export function percent(value?: number | null): string {
  if (value == null) return '--';
  return `${(value * 100).toFixed(1)}%`;
}

export function deltaColor(delta: number): string {
  if (delta > 0.001) return '#52c41a';
  if (delta < -0.001) return '#ff4d4f';
  return '#8c8c8c';
}

export function deltaText(delta?: number | null): string {
  if (delta == null) return '--';
  const sign = delta > 0 ? '+' : '';
  return `${sign}${(delta * 100).toFixed(1)}pp`;
}
