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
  report?: {
    gatekeeper?: BenchmarkSummary;
    planRoam?: BenchmarkSummary;
    recallDelta?: number;
    beyondRuleRecallDelta?: number;
    seedCount?: number;
    runsPerMode?: number;
    modelSnapshot?: string;
    configFingerprint?: string;
  } | null;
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
