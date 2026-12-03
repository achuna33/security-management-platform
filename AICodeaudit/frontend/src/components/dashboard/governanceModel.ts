/**
 * 仪表盘治理视角的纯函数：数字口径与文案集中在这里，便于测试。
 * 口径与后端 `/api/dashboard/governance` 一致（未关闭 = 待处理 / 已确认 / 疑似已修复）。
 */

export type GovernanceSystem = {
  systemId?: number | null;
  systemName?: string | null;
  businessLineId?: number | null;
  businessLineName?: string | null;
  projectCount?: number | null;
  open?: number | null;
  confirmed?: number | null;
  criticalOpen?: number | null;
  highOpen?: number | null;
  overdue?: number | null;
  dueWithin7Days?: number | null;
  pendingReverify?: number | null;
  riskAccepted?: number | null;
  lastScanAt?: string | null;
  lastScanComplete?: boolean | null;
  incompleteReasons?: string[] | null;
  diffFromPrevious?: { added?: number; fixed?: number; regressed?: number } | null;
};

export type GovernanceTotals = {
  systems?: number | null;
  projects?: number | null;
  criticalOpen?: number | null;
  highOpen?: number | null;
  overdue?: number | null;
  dueWithin7Days?: number | null;
  newSincePrevious?: number | null;
  incompleteScans?: number | null;
  pendingReverify?: number | null;
  riskAccepted?: number | null;
  /** 管理视角四指标（v2 设计 §6.5）：首次出现到第一条人工结论的中位数，单位小时 */
  firstConclusionMedianHours?: number | null;
  /** 已确认且本项目能通报、但还没通报出去的漏洞数 */
  pendingNotify?: number | null;
  /** 已确认、发起过复测、还没有完成正式扫描的漏洞数 */
  pendingRetest?: number | null;
  /** AI 一致率口径：AI 结论早于人工处置的样本里两者同向的比例；样本不足 30 条时 rate 为 null */
  aiAgreement?: AiAgreementSummary | null;
};

export type AiAgreementSummary = {
  samples?: number | null;
  agree?: number | null;
  /** 0..1 的小数（个别实现可能直接给百分数，展示层都兼容）；样本不足时为 null */
  rate?: number | null;
};

export type GovernanceResponse = {
  totals?: GovernanceTotals;
  systems?: GovernanceSystem[];
  businessLines?: Array<{
    businessLineId?: number | null;
    businessLineName?: string | null;
    systemCount?: number | null;
    criticalOpen?: number | null;
    highOpen?: number | null;
    overdue?: number | null;
    dueWithin7Days?: number | null;
  }>;
  /** 较上次新增是否对全部项目都可计算 */
  diffAvailable?: boolean | null;
};

/** 等宽计数：缺失显示「—」而不是无说明的 0。 */
export const countText = (value?: number | null): string =>
  value == null ? '—' : value.toLocaleString();

export const HIGH_OPEN_LABEL = '高危未关闭';
export const HIGH_OPEN_TIP =
  '处理状态为待处理、已确认或疑似已修复，且严重程度为严重或高危的漏洞（按台账计数，不含已修复、误报、已忽略与风险接受）';

/** 首次结论时延中位数：小时，保留 1 位小数；取不到显示「—」。 */
export const firstConclusionMedianHoursText = (hours?: number | null): string => {
  if (hours == null || !Number.isFinite(hours)) return '—';
  return `${hours.toFixed(1)} 小时`;
};

/**
 * AI 一致率的展示文案：措辞固定为「与人工一致的比例」，不写准确率/可信度。
 * rate 为 null（样本不足 30 条）显示「样本不足」而不是 0；整个字段缺失（旧后端）显示「—」。
 */
export const aiAgreementText = (agreement?: AiAgreementSummary | null): string => {
  if (!agreement) return '—';
  const rate = agreement.rate;
  if (rate == null || !Number.isFinite(rate)) return '样本不足';
  // 0..1 之间按比例换算成百分数；个别实现直接给百分数（>1）时按原值取整
  const percent = rate >= 0 && rate <= 1 ? Math.round(rate * 100) : Math.round(rate);
  return `${percent}%`;
};

/** AI 一致率的悬停说明：写清口径与样本量（n）。 */
export const aiAgreementTip = (agreement?: AiAgreementSummary | null): string => {
  const base = '近 30 天 AI 结论早于人工处置的样本中两者同向的比例';
  const n = agreement?.samples;
  return n != null && Number.isFinite(n) ? `${base}；n=${n}` : base;
};

/** 最近一次扫描的完整性标签：未报告不完整项才说"未报告"，不替引擎担保"完整"。 */
export const scanCompleteness = (system: Pick<GovernanceSystem, 'lastScanComplete' | 'lastScanAt' | 'incompleteReasons'>) => {
  if (!system.lastScanAt) {
    return { text: '尚无扫描', level: 'none' as const, tip: '该系统下还没有成功的扫描任务' };
  }
  if (system.lastScanComplete === false) {
    const reasons = (system.incompleteReasons ?? []).filter(Boolean);
    return {
      text: '部分完成',
      level: 'warn' as const,
      tip: reasons.length ? `未完成：${reasons.join('；')}` : '本次扫描有未完成的分析范围，未分析的范围不能当作没有漏洞',
    };
  }
  return { text: '未报告不完整项', level: 'ok' as const, tip: '扫描任务没有报告不完整项；未发现不代表不存在' };
};

/** "较上次"的简写：没有可比基线时如实说明。 */
export const diffText = (system: Pick<GovernanceSystem, 'diffFromPrevious'>, diffAvailable?: boolean | null): string => {
  const diff = system.diffFromPrevious;
  if (!diff) {
    return diffAvailable === false ? '无可比基线' : '—';
  }
  const parts: string[] = [];
  if (diff.added != null) parts.push(`+${diff.added} 新增`);
  if (diff.fixed != null) parts.push(`${diff.fixed} 已修复`);
  if (diff.regressed) parts.push(`${diff.regressed} 重开`);
  return parts.join(' · ');
};

/** 排序：逾期多 → 高危未关闭多 → 待复核修复多。 */
export const sortSystems = <T extends GovernanceSystem>(rows: T[]): T[] =>
  [...rows].sort((a, b) => {
    const overdue = (b.overdue ?? 0) - (a.overdue ?? 0);
    if (overdue !== 0) return overdue;
    const high = (b.criticalOpen ?? 0) + (b.highOpen ?? 0) - ((a.criticalOpen ?? 0) + (a.highOpen ?? 0));
    if (high !== 0) return high;
    return (b.pendingReverify ?? 0) - (a.pendingReverify ?? 0);
  });
