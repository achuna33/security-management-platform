import { classifyAiConclusion, type AiConclusionFilter } from './defectFilters';
import { reviewBucketOf, type ReviewBucket } from './reviewReason';
import { normalizeSeverity, severityLabel } from './severityDisplay';

/**
 * 「下一步」：把三条相互独立的判定轴——引擎判定、AI 结论、人工处置状态——派生成一个
 * 「建议先做什么」的分组。它只是只读的派生结果：不改状态、不替人下结论、不合成一个分。
 *
 * 规则与后端 `NextStepResolver`（超过 3000 条时的服务端计数）同源，测试向量见
 * `nextStep.vectors.test.ts` 与后端的同名契约测试，改规则时两端一起改。
 */

/** 引擎判定。NONE = 引擎没有给出判定（非污点型规则、巡检发现、存量无证据）。 */
export type EngineVerdict =
  | 'PROVEN'
  | 'CANDIDATE'
  | 'SANITIZED'
  | 'NOT_REACHABLE'
  | 'INCONCLUSIVE'
  | 'NONE';

/**
 * AI 结论的归一分类。前五类沿用 defectFilters 的分类口径；另有两类单列：
 * - `failed`：审计失败（复核原因落在「审计失败」桶：基础设施故障或被跳过，重审可解）；
 * - `exempt`：第三方/依赖代码豁免——AI 声明「没有审」，既不是肯定也不是否定。
 */
export type AiVerdict = AiConclusionFilter | 'failed' | 'exempt';

export type NextStep =
  | 'priority_confirm'
  | 'suspected_fp'
  | 'divergent'
  | 'needs_human'
  | 'pending_ai'
  | 'pending_reverify'
  /** 已确认，但还没有通报到漏洞运营（未通报、部分通报、通报失败）。 */
  | 'pending_notify'
  /** 已确认并发起过复测，之后还没有完成的正式扫描。 */
  | 'pending_retest'
  /** 已确认且已通报（或本项目不走通报），等整改；修好后发起复测。 */
  | 'follow_up'
  /** 已有终局结论：误报、已忽略、风险接受、已修复。 */
  | 'disposed';

export type NextStepInput = {
  status?: string | null;
  resolutionType?: string | null;
  aiAuditConclusion?: string | null;
  aiAuditResult?: string | null;
  reviewReasonCode?: string | null;
  proofStatus?: string | null;
  hit?: boolean | number | string | null;
  requiresLlmScreening?: boolean | null;
  /** 项目是否开启 AI 审计；缺省按开启。 */
  aiAuditEnabled?: boolean;
  /** 通报状态：synced / partial / failed / pending；没有记录为空。 */
  vulnOpsSyncStatus?: string | null;
  /**
   * 本项目能否通报到漏洞运营（系统已对齐且集成已配置）；缺省按不能——
   * 不能通报的项目里「已确认」不产生「待通报」，否则这一组永远清不掉。
   */
  notifyApplicable?: boolean;
  /**
   * 已确认、发起过复测，且之后还没有完成的正式扫描（后端在轻量行上算好，前端不自己推断）。
   */
  retestPending?: boolean;
};

/** 「需人工判断」的再分；none = 该分组不按复核原因细分。 */
export type NextStepReason = ReviewBucket | 'none';

export const NEXT_STEP_REASON_LABELS: Record<NextStepReason, string> = {
  supply: '送码缺口',
  evidence: '证据缺失',
  uncertain: '模型未决',
  parse: '无法解析',
  infra: '审计失败',
  none: '其他',
};

export type NextStepResult = {
  step: NextStep;
  engine: EngineVerdict;
  ai: AiVerdict;
  /** 仅「需人工判断」有意义：送码缺口 / 证据缺失 / 模型未决 / 无法解析 / 审计失败。 */
  reasonBucket: NextStepReason;
  /** 给人看的附注，例如「未审计」「部分通报」。 */
  note?: string;
  /** 人工已处置而 AI 结论相反。 */
  divergent: boolean;
  /** 已修复但未经复测（人工关闭）。 */
  unverifiedFix: boolean;
};

export const NEXT_STEP_LABELS: Record<NextStep, string> = {
  priority_confirm: '优先确认',
  suspected_fp: '疑似误报',
  divergent: '有分歧',
  needs_human: '需人工判断',
  pending_ai: '待 AI 审计',
  pending_reverify: '待复核修复',
  pending_notify: '待通报',
  pending_retest: '待复测',
  follow_up: '通报后待跟进',
  disposed: '已结案',
};

/**
 * 建议顺序里的分组先后（设计 v2 §4.3）：先判断真伪（优先确认 → 有分歧 → 需人工判断），
 * 再走确认之后的两站（待通报 → 待复测），然后是等机器的（待 AI 审计、待复核修复），
 * 疑似误报晚看代价最低所以靠后；已跟进与已结案不进队列的「本次扫描」范围。
 */
export const NEXT_STEP_ORDER: NextStep[] = [
  'priority_confirm',
  'divergent',
  'needs_human',
  'pending_notify',
  'pending_retest',
  'pending_ai',
  'pending_reverify',
  'suspected_fp',
  'follow_up',
  'disposed',
];

/** 「待你处理」的八个分组：都还没有人工结论或确认之后还有下一站。 */
export const ACTIVE_STEPS: NextStep[] = [
  'priority_confirm',
  'divergent',
  'needs_human',
  'pending_notify',
  'pending_retest',
  'pending_ai',
  'pending_reverify',
  'suspected_fp',
];

/** 处理状态已是「已确认」的两个分组：仍在跟进，只是不进「本次扫描」范围的默认分组列表。 */
export const isFollowUpStep = (step: NextStep): boolean => step === 'follow_up' || step === 'pending_notify' || step === 'pending_retest';

/** 分组的一句话说明：说清这一组是怎么来的，让人能反驳。 */
export const NEXT_STEP_DESCRIPTIONS: Record<NextStep, string> = {
  priority_confirm: '引擎与 AI 的结论都指向成立，先确认这批。',
  suspected_fp: '引擎与 AI 的结论都指向不成立，核对后可批量标误报。',
  divergent: 'AI 与引擎的结论相反，需要逐条看证据。',
  needs_human: 'AI 未能给出终局结论，需要人工判断。',
  pending_ai: '未审计，先发起再分诊。',
  pending_reverify: '上次报出、本次未报出，系统不能确认已修复，需要你确认。',
  pending_notify: '已确认，但还没有通报到漏洞运营（未通报、部分通报或通报失败）。',
  pending_retest: '已确认并发起过复测，还没有等到复测扫描。',
  follow_up: '已确认，等整改；修好后发起复测。',
  disposed: '已有终局结论：误报、已忽略、风险接受、已修复。',
};

/** 通报状态的用户语言（与后端 VulnOpsFindingSyncStatus 同值）；没有记录就是「未通报」。 */
export const NOTIFY_STATUS_LABELS: Record<string, string> = {
  synced: '已通报',
  partial: '部分通报',
  failed: '通报失败',
  pending: '待通报',
};

export const notifyStatusLabel = (status?: string | null): string =>
  NOTIFY_STATUS_LABELS[(status || '').trim().toLowerCase()] ?? '未通报';

/**
 * 通报状态要不要显示。这一列只在项目能通报时有意义：不能通报的项目里，台账新建 / 每次改动时
 * 照旧写 pending（同步发件箱的排队态，没有通道去推、也不会变），已确认的条目照原样渲染会永远挂着「待通报」。
 * 真实发生过的同步结果（已通报 / 部分通报 / 通报失败）不受影响，照常显示。
 */
export const notifyStatusShown = (row: { notifyApplicable?: boolean | null; vulnOpsSyncStatus?: string | null }): boolean => {
  if (row.notifyApplicable === true) return true;
  const status = (row.vulnOpsSyncStatus || '').trim().toLowerCase();
  return status !== '' && status !== 'pending';
};

const isSynced = (status?: string | null): boolean => (status || '').trim().toLowerCase() === 'synced';

export const ENGINE_VERDICT_LABELS: Record<EngineVerdict, string> = {
  PROVEN: '已证明',
  CANDIDATE: '候选',
  SANITIZED: '已净化',
  NOT_REACHABLE: '不可达',
  INCONCLUSIVE: '证据不足',
  NONE: '未给出判定',
};

const AI_VERDICT_LABELS: Record<AiVerdict, string> = {
  vulnerable: '存在漏洞',
  not_vulnerable: '不是漏洞',
  uncertain: '需人工复核',
  pending: '结论无法解析',
  unaudited: '未审计',
  failed: '审计失败',
  exempt: '第三方代码豁免',
};

export const aiVerdictLabel = (verdict: AiVerdict): string => AI_VERDICT_LABELS[verdict];

const DISPOSED_STATUSES = new Set(['confirmed', 'false_positive', 'ignored', 'risk_accepted', 'fixed']);

/** 引擎判定：优先取 proofStatus；旧数据回退 hit 布尔；两者皆无为 NONE（不冒充「候选」）。 */
export const engineVerdictOf = (
  proofStatus?: string | null,
  hit?: boolean | number | string | null
): EngineVerdict => {
  const normalized = (proofStatus || '').trim().toUpperCase();
  if (
    normalized === 'PROVEN' ||
    normalized === 'CANDIDATE' ||
    normalized === 'SANITIZED' ||
    normalized === 'NOT_REACHABLE' ||
    normalized === 'INCONCLUSIVE'
  ) {
    return normalized as EngineVerdict;
  }
  if (hit === true || hit === 1 || hit === '1' || hit === 'true') return 'PROVEN';
  if (hit === false || hit === 0 || hit === '0' || hit === 'false') return 'NOT_REACHABLE';
  return 'NONE';
};

const isExemptConclusion = (conclusion?: string | null): boolean =>
  Boolean(conclusion && (conclusion.includes('不适用') || conclusion.includes('代码豁免')));

/** AI 结论归一分类：沿用列表页的分类口径，再把「审计失败」「代码豁免」单独拆出来。 */
export const aiVerdictOf = (input: NextStepInput): AiVerdict => {
  const exempt =
    isExemptConclusion(input.aiAuditConclusion) ||
    Boolean(input.reviewReasonCode && input.reviewReasonCode.includes('EXEMPT_CODE_ZONE'));
  if (exempt) return 'exempt';
  const classified = classifyAiConclusion({
    aiAuditConclusion: input.aiAuditConclusion ?? undefined,
    aiAuditResult: input.aiAuditResult ?? undefined,
  });
  if (classified === 'unaudited') return 'unaudited';
  if (input.reviewReasonCode && reviewBucketOf(input.reviewReasonCode) === 'infra') {
    return 'failed';
  }
  return classified;
};

export const resolveNextStep = (input: NextStepInput): NextStepResult => {
  const engine = engineVerdictOf(input.proofStatus, input.hit);
  const ai = aiVerdictOf(input);
  const status = (input.status || 'open').trim().toLowerCase();
  const base = { engine, ai, divergent: false, unverifiedFix: false };

  if (status === 'fixed_candidate') {
    return { ...base, step: 'pending_reverify', reasonBucket: 'none' };
  }
  // 已确认：确认之后必须回答「通报了吗、要不要复测」。通报在前——没通报出去，复测也无从谈起
  if (status === 'confirmed') {
    const confirmed = { ...base, reasonBucket: 'none' as const, divergent: ai === 'not_vulnerable' };
    if (input.notifyApplicable === true && !isSynced(input.vulnOpsSyncStatus)) {
      return { ...confirmed, step: 'pending_notify', note: notifyStatusLabel(input.vulnOpsSyncStatus) };
    }
    if (input.retestPending === true) {
      return { ...confirmed, step: 'pending_retest' };
    }
    return { ...confirmed, step: 'follow_up' };
  }
  if (DISPOSED_STATUSES.has(status)) {
    return {
      ...base,
      step: 'disposed',
      reasonBucket: 'none',
      divergent: status === 'false_positive' && ai === 'vulnerable',
      unverifiedFix: status === 'fixed' && input.resolutionType === 'manual_closed',
    };
  }

  // 以下均为「待处理」
  if (ai === 'exempt') {
    return { ...base, step: 'needs_human', reasonBucket: 'none', note: '第三方/依赖代码，AI 未审计' };
  }
  if (ai === 'failed') {
    return { ...base, step: 'needs_human', reasonBucket: 'infra', note: '审计失败，可重审' };
  }
  if (ai === 'uncertain') {
    const bucket = input.reviewReasonCode ? reviewBucketOf(input.reviewReasonCode) : 'uncertain';
    return { ...base, step: 'needs_human', reasonBucket: bucket };
  }
  if (ai === 'pending') {
    return { ...base, step: 'needs_human', reasonBucket: 'parse', note: 'AI 结论无法解析' };
  }
  if (ai === 'unaudited') {
    if (input.aiAuditEnabled !== false) {
      return { ...base, step: 'pending_ai', reasonBucket: 'none' };
    }
    if (engine === 'PROVEN') {
      return { ...base, step: 'priority_confirm', reasonBucket: 'none', note: '未审计' };
    }
    return {
      ...base,
      step: 'needs_human',
      reasonBucket: 'none',
      note: input.requiresLlmScreening
        ? '项目未开启 AI 审计，引擎无法判定'
        : '未审计，引擎未给出确定判定',
    };
  }
  if (ai === 'vulnerable') {
    if (engine === 'SANITIZED' || engine === 'NOT_REACHABLE') {
      return { ...base, step: 'divergent', reasonBucket: 'none' };
    }
    return { ...base, step: 'priority_confirm', reasonBucket: 'none' };
  }
  // ai === 'not_vulnerable'
  if (engine === 'PROVEN' || engine === 'CANDIDATE') {
    return { ...base, step: 'divergent', reasonBucket: 'none' };
  }
  return {
    ...base,
    step: 'suspected_fp',
    reasonBucket: 'none',
    note: engine === 'NONE' || engine === 'INCONCLUSIVE' ? '引擎未给出判定' : undefined,
  };
};

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
const REACH_RANK: Record<string, number> = {
  WEB: 0,
  OTHER_SOURCE: 1,
  UNKNOWN: 2,
  NOT_APPLICABLE: 3,
};
const UNKNOWN_RANK = 9;

export type SuggestedOrderInput = NextStepInput & {
  severity?: string | null;
  inputSourceMark?: string | null;
  confidenceScore?: number | null;
  firstSeenAt?: string | null;
  /** 截止日期（ISO 日期），早于今天为逾期。 */
  dueDate?: string | null;
  /** 同一修复点下的条数，多者先。 */
  clusterSize?: number | null;
};

/** 是否逾期：有截止日期、早于今天、且状态是待处理或已确认。 */
export const isOverdue = (row: Pick<SuggestedOrderInput, 'dueDate' | 'status'>, today = new Date()): boolean => {
  if (!row.dueDate) return false;
  const status = (row.status || 'open').toLowerCase();
  if (status !== 'open' && status !== 'confirmed') return false;
  const due = Date.parse(row.dueDate.length <= 10 ? `${row.dueDate}T00:00:00` : row.dueDate);
  if (!Number.isFinite(due)) return false;
  const startOfToday = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime();
  return due < startOfToday;
};

/**
 * 建议顺序的排序键：下一步分组 → 逾期 → 严重程度 → 可达性 → 修复点大小 →
 * 引擎判定与置信度 → 首次出现早者先。
 *
 * 取舍：置信度不排最前（引擎口径，跨规则不可比）；严重程度在分组内只是并列项。
 */
export const suggestedOrderKey = (row: SuggestedOrderInput, step: NextStepResult) => {
  const overdue = isOverdue(row) ? 0 : 1;
  const reach = (row.inputSourceMark || 'UNKNOWN').toUpperCase();
  return [
    NEXT_STEP_ORDER.indexOf(step.step),
    overdue,
    SEVERITY_RANK[normalizeSeverity(row.severity)] ?? UNKNOWN_RANK,
    REACH_RANK[reach] ?? UNKNOWN_RANK,
    -(row.clusterSize ?? 1),
    step.engine === 'PROVEN' ? 0 : step.engine === 'CANDIDATE' ? 1 : 2,
    -(row.confidenceScore ?? 0),
    row.firstSeenAt ? Date.parse(row.firstSeenAt) || 0 : 0,
  ];
};

export const compareBySuggestedOrder = (a: SuggestedOrderInput, b: SuggestedOrderInput): number => {
  const ka = suggestedOrderKey(a, resolveNextStep(a));
  const kb = suggestedOrderKey(b, resolveNextStep(b));
  for (let i = 0; i < ka.length; i += 1) {
    if (ka[i] !== kb[i]) return ka[i] - kb[i];
  }
  return 0;
};

/** 就地按建议顺序排序；同序保持传入顺序。 */
export const sortBySuggestedOrder = <T extends SuggestedOrderInput>(rows: T[]): T[] =>
  rows.sort(compareBySuggestedOrder);

const INPUT_SOURCE_LABELS: Record<string, string> = {
  WEB: '外部可达',
  OTHER_SOURCE: '有输入源',
  UNKNOWN: '可达性未知',
  NOT_APPLICABLE: '不适用',
};

/** 「为什么排在这」：只列出命中的项，让人能核对、能反驳。 */
export const explainRank = (row: SuggestedOrderInput, step: NextStepResult): string[] => {
  const parts: string[] = [NEXT_STEP_LABELS[step.step]];
  if (isOverdue(row)) parts.push('已逾期');
  const severity = normalizeSeverity(row.severity);
  if (SEVERITY_RANK[severity] != null) {
    parts.push(severityLabel(severity));
  }
  const reach = (row.inputSourceMark || 'UNKNOWN').toUpperCase();
  parts.push(INPUT_SOURCE_LABELS[reach] ?? INPUT_SOURCE_LABELS.UNKNOWN);
  if (step.engine !== 'NONE') {
    parts.push(
      row.confidenceScore != null && row.confidenceScore >= 0
        ? `引擎${ENGINE_VERDICT_LABELS[step.engine]} ${Math.round(row.confidenceScore * 100)}%`
        : `引擎${ENGINE_VERDICT_LABELS[step.engine]}`
    );
  }
  if (step.ai !== 'unaudited') parts.push(`AI ${aiVerdictLabel(step.ai)}`);
  if ((row.clusterSize ?? 0) > 1) parts.push(`同一修复点 ${row.clusterSize} 条`);
  return parts;
};

export type MatrixCell = { ai: AiVerdict; engine: EngineVerdict; count: number; step: NextStep };

/** 判定矩阵：行是 AI 结论、列是引擎判定，格内条数与「下一步」同源。 */
export const buildVerdictMatrix = (items: Array<{ step: NextStepResult }>): MatrixCell[] => {
  const counts = new Map<string, MatrixCell>();
  for (const item of items) {
    const { ai, engine, step } = item.step;
    const key = `${ai}|${engine}`;
    const cell = counts.get(key);
    if (cell) {
      cell.count += 1;
    } else {
      counts.set(key, { ai, engine, count: 1, step });
    }
  }
  return [...counts.values()];
};

export const matrixCellKey = (ai: AiVerdict, engine: EngineVerdict): string => `${ai}|${engine}`;
