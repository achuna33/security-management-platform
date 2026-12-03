import type { FindingActivity, FindingStatus } from '../../../types/finding';
import type { NextStepResult } from '../../../utils/nextStep';

/**
 * 漏洞详情的处置模型（纯函数，无 React）：动作可用性、主按钮选择、右键改状态的规划、
 * 流水动作词表、「结论可能过期」与逾期判断。
 *
 * 依据：docs/vulnerability-result-experience-redesign.md §9.4 处置动作矩阵。
 * 矩阵只约束界面入口——后端对状态互转没有约束，这里也不替后端做校验。
 */

// ─────────────── 处理状态 ───────────────

const STATUS_ALIASES: Record<string, FindingStatus> = {
  open: 'open',
  confirmed: 'confirmed',
  fixed_candidate: 'fixed_candidate',
  fixedcandidate: 'fixed_candidate',
  false_positive: 'false_positive',
  falsepositive: 'false_positive',
  fixed: 'fixed',
  ignored: 'ignored',
  risk_accepted: 'risk_accepted',
  riskaccepted: 'risk_accepted',
};

/** 处理状态归一：容忍大小写、空白与连字符写法；无法识别返回 null（不冒充「待处理」）。 */
export const normalizeStatus = (raw?: string | null): FindingStatus | null => {
  const key = (raw ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  return STATUS_ALIASES[key] ?? null;
};

/** 归一后仍是未知时按「待处理」（与列表页 filterDefects 的缺省口径一致）。 */
export const statusOrDefault = (raw?: string | null): FindingStatus => normalizeStatus(raw) ?? 'open';

/** 终局处置：误报 / 已忽略 / 风险接受 / 已修复。 */
const CLOSED_STATUSES: ReadonlySet<FindingStatus> = new Set<FindingStatus>([
  'false_positive',
  'ignored',
  'risk_accepted',
  'fixed',
]);

// ─────────────── 处置动作 ───────────────

export const DISPOSITION_KINDS = [
  'confirm_assign',
  'false_positive',
  'ignored',
  'risk_accept',
  'assign',
  'retest',
  'confirm_fixed',
  'still_present',
  'accept_suggestion',
  'ai_dissent',
  'manual_close',
  'reopen',
] as const;

export type DispositionKind = (typeof DISPOSITION_KINDS)[number];

export const DISPOSITION_LABELS: Record<DispositionKind, string> = {
  confirm_assign: '确认并指派',
  false_positive: '误报',
  ignored: '已忽略',
  risk_accept: '风险接受',
  assign: '指派',
  retest: '发起复测',
  confirm_fixed: '确认已修复',
  still_present: '仍在',
  accept_suggestion: '采纳 AI 建议',
  ai_dissent: '不认同 AI',
  manual_close: '标记已修复（未经复测）',
  reopen: '重开',
};

/** 动作完成后的处理状态；null = 不改状态（只记流水，或结果取决于 AI 建议状态）。 */
export const DISPOSITION_RESULT_STATUS: Record<DispositionKind, FindingStatus | null> = {
  confirm_assign: 'confirmed',
  false_positive: 'false_positive',
  ignored: 'ignored',
  risk_accept: 'risk_accepted',
  assign: null,
  retest: null,
  confirm_fixed: 'fixed',
  still_present: 'open',
  accept_suggestion: null,
  ai_dissent: null,
  manual_close: 'fixed',
  reopen: 'open',
};

/** 矩阵：每个动作在哪些处理状态下可用。「指派」面向未关闭的漏洞。 */
const STATUS_RULES: Record<DispositionKind, readonly FindingStatus[]> = {
  confirm_assign: ['open', 'false_positive', 'ignored', 'risk_accepted'],
  false_positive: ['open', 'confirmed', 'fixed_candidate'],
  ignored: ['open', 'confirmed'],
  risk_accept: ['open', 'confirmed'],
  assign: ['open', 'confirmed', 'fixed_candidate'],
  retest: ['confirmed'],
  confirm_fixed: ['fixed_candidate'],
  still_present: ['fixed_candidate'],
  // 采纳 AI 建议另有「有建议且与当前状态不同」的前提，见 isDispositionAvailable
  accept_suggestion: ['open'],
  // 不认同 AI：有 AI 结论即可，与处理状态无关（七态全部列出）
  ai_dissent: ['open', 'confirmed', 'fixed_candidate', 'false_positive', 'fixed', 'ignored', 'risk_accepted'],
  manual_close: ['open', 'confirmed'],
  reopen: ['fixed'],
};

export type DispositionContext = {
  status?: string | null;
  /** 台账 id；为空的快照行只能走快照处置。 */
  findingId?: number | null;
  /** 有 AI 建议状态，且与当前状态不同。 */
  hasAiSuggestion?: boolean;
  /** 有 AI 结论（未审计为 false）。 */
  hasAiConclusion?: boolean;
};

export type DispositionAvailability = {
  /** 可用的台账处置动作，按 DISPOSITION_KINDS 的顺序。 */
  actions: DispositionKind[];
  /** 未关联台账：没有台账动作，只能改快照行状态。 */
  snapshotOnly: boolean;
};

export const hasLinkedFinding = (findingId?: number | null): boolean =>
  typeof findingId === 'number' && Number.isFinite(findingId) && findingId > 0;

/** 「指派」面向未关闭的漏洞——矩阵写的是「未关闭」，这里把四个终局处置状态视为已关闭。 */
export const isClosedStatus = (status?: string | null): boolean => {
  const normalized = normalizeStatus(status);
  return normalized != null && CLOSED_STATUSES.has(normalized);
};

export const isDispositionAvailable = (
  kind: DispositionKind,
  context: DispositionContext
): boolean => {
  if (!hasLinkedFinding(context.findingId)) {
    return false;
  }
  const status = statusOrDefault(context.status);
  if (kind === 'accept_suggestion') {
    return status === 'open' && context.hasAiSuggestion === true;
  }
  if (kind === 'ai_dissent') {
    return context.hasAiConclusion === true && STATUS_RULES.ai_dissent.includes(status);
  }
  return STATUS_RULES[kind].includes(status);
};

/** 给定处理状态与前提，返回可用动作列表。无 findingId 时只有快照处置（actions 为空）。 */
export const listAvailableActions = (context: DispositionContext): DispositionAvailability => {
  if (!hasLinkedFinding(context.findingId)) {
    return { actions: [], snapshotOnly: true };
  }
  return {
    actions: DISPOSITION_KINDS.filter((kind) => isDispositionAvailable(kind, context)),
    snapshotOnly: false,
  };
};

// ─────────────── 主按钮 ───────────────

export type PrimaryAction =
  /** 主按钮是一个处置动作（打开处置弹窗）。 */
  | { type: 'disposition'; kind: DispositionKind }
  /** 待 AI 审计：主按钮发起 AI 审计。 */
  | { type: 'start_ai_audit' }
  /** 待通报：把这个项目里已确认的漏洞通报到漏洞运营（项目级动作，二次确认）。 */
  | { type: 'notify' }
  /** 待复测：去发起扫描（上传修复后的代码包）。 */
  | { type: 'request_scan' }
  /** 已结案：不设主按钮，显示状态、操作人、时间与「撤销」。 */
  | { type: 'disposed' }
  /** 有分歧 / 需人工判断：无主按钮，给出提示语。 */
  | { type: 'none'; hint: string };

export const DIVERGENT_HINT = 'AI 与引擎结论不一致，请核对证据';
export const NEEDS_HUMAN_HINT = 'AI 未能给出终局结论';
export const NOTIFY_ACTION_HINT = '把这个项目里已确认的漏洞通报到漏洞运营；通报只推送台账，不改处理状态';
export const REQUEST_SCAN_HINT = '发起复测已记入名单；上传修复后的代码包并发起扫描，扫描完成后在扫描概览看复测结论单';

/** 主按钮随「下一步」变化（设计 §7.3 动作栏表）。 */
export const pickPrimaryAction = (step: NextStepResult): PrimaryAction => {
  switch (step.step) {
    case 'priority_confirm':
      return { type: 'disposition', kind: 'confirm_assign' };
    case 'suspected_fp':
      return { type: 'disposition', kind: 'false_positive' };
    case 'pending_reverify':
      return { type: 'disposition', kind: 'confirm_fixed' };
    case 'pending_ai':
      return { type: 'start_ai_audit' };
    case 'pending_notify':
      return { type: 'notify' };
    case 'pending_retest':
      return { type: 'request_scan' };
    case 'follow_up':
      // 已确认且已通报：等整改，下一站是修好后发起复测
      return { type: 'disposition', kind: 'retest' };
    case 'disposed':
      return { type: 'disposed' };
    case 'divergent':
      return { type: 'none', hint: DIVERGENT_HINT };
    case 'needs_human':
    default:
      return { type: 'none', hint: NEEDS_HUMAN_HINT };
  }
};

/** 与主按钮并排的次要动作（待复核修复时「仍在」与「确认已修复」并排）。 */
export const secondaryActionsOf = (step: NextStepResult): DispositionKind[] =>
  step.step === 'pending_reverify' ? ['still_present'] : [];

// ─────────────── 右键改状态的规划 ───────────────

export type StatusChangePlan =
  /** 矩阵内有对应动作的转换。 */
  | {
      action: DispositionKind;
      reason: 'required' | 'optional';
      /** 需要二次确认（标记已修复，未经复测）。 */
      doubleConfirm: boolean;
    }
  /** 矩阵未覆盖的转换：只给未关联台账的快照行保留「直接改状态」。 */
  | { action: 'direct' }
  /** 不允许的转换。 */
  | null;

/**
 * 把「从当前状态改到目标状态」规划成处置动作。
 * 「已修复」按当前状态分流：疑似已修复 → 确认已修复；待处理 / 已确认 → 标记已修复（未经复测）。
 */
export const planStatusChange = (
  currentStatus: string | null | undefined,
  targetStatus: string | null | undefined
): StatusChangePlan => {
  const from = statusOrDefault(currentStatus);
  const to = normalizeStatus(targetStatus);
  if (!to || to === from) {
    return null;
  }
  switch (to) {
    case 'confirmed':
      return STATUS_RULES.confirm_assign.includes(from)
        ? { action: 'confirm_assign', reason: 'optional', doubleConfirm: false }
        : null;
    case 'false_positive':
      return STATUS_RULES.false_positive.includes(from)
        ? { action: 'false_positive', reason: 'required', doubleConfirm: false }
        : null;
    case 'ignored':
      return STATUS_RULES.ignored.includes(from)
        ? { action: 'ignored', reason: 'optional', doubleConfirm: false }
        : null;
    case 'risk_accepted':
      return STATUS_RULES.risk_accept.includes(from)
        ? { action: 'risk_accept', reason: 'required', doubleConfirm: false }
        : null;
    case 'fixed':
      if (from === 'fixed_candidate') {
        return { action: 'confirm_fixed', reason: 'optional', doubleConfirm: false };
      }
      return STATUS_RULES.manual_close.includes(from)
        ? { action: 'manual_close', reason: 'required', doubleConfirm: true }
        : null;
    case 'open':
      if (from === 'fixed') {
        return { action: 'reopen', reason: 'required', doubleConfirm: false };
      }
      if (from === 'fixed_candidate') {
        return { action: 'still_present', reason: 'required', doubleConfirm: false };
      }
      return { action: 'direct' };
    case 'fixed_candidate':
    default:
      return { action: 'direct' };
  }
};

/**
 * 未关联台账的快照行可以从当前状态改到哪些状态。
 * 「风险接受」需要到期日与理由，快照行无处记录，故不提供。
 */
const SNAPSHOT_TARGETS: Record<FindingStatus, readonly FindingStatus[]> = {
  open: ['confirmed', 'false_positive', 'fixed', 'ignored'],
  confirmed: ['open', 'false_positive', 'fixed', 'ignored'],
  fixed_candidate: ['open', 'false_positive', 'fixed'],
  fixed: ['open'],
  false_positive: ['open', 'confirmed'],
  ignored: ['open', 'confirmed'],
  risk_accepted: ['open', 'confirmed'],
};

export const listSnapshotTargets = (currentStatus: string | null | undefined): FindingStatus[] => [
  ...SNAPSHOT_TARGETS[statusOrDefault(currentStatus)],
];

// ─────────────── 文案常量 ───────────────

/** 误报弹窗固定显示的守门文案（诚实原则：「未发现输入源」不得作为关闭依据）。 */
export const FALSE_POSITIVE_INPUT_SOURCE_HINT =
  '如理由是「未发现输入源」，请改用「已忽略」或补充依据——静态分析未识别到输入源，不等于不可达。';

/** 理由文本是否在拿「未发现输入源 / 未发现输入」当关闭依据。 */
export const isInputSourceClosureReason = (reason: string): boolean =>
  /未发现输入源|未发现输入/.test(reason);

/** 误报理由的预设选项：都指向可核对的证据，没有任何一条是「未发现输入源」。 */
export const FALSE_POSITIVE_REASON_PRESETS: readonly string[] = [
  '污点在到达危险函数前已被有效净化',
  '数据来源可信，不受外部输入控制',
  '危险函数的参数为常量或硬编码字面量',
  '框架或中间件已在该路径上统一校验',
  '已核对路由与鉴权，该入口业务上不可达',
];

export const MANUAL_CLOSE_WARNING = '未经扫描验证，建议改为发起复测。';

export const RETEST_HINT = '已记入复测名单。请上传修复后的代码包并发起扫描，扫描完成后在扫描概览看复测结论单；未再检出的仍要由你确认后才记为已修复';

/** 理由长度上限（与后端备注字段口径一致）。 */
export const REASON_MAX_LENGTH = 500;
export const COMMENT_MAX_LENGTH = 2000;

// ─────────────── 处置流水 ───────────────

/** 流水动作词表（后端 FindingTriageService 等写入的 action 值）。 */
export const ACTIVITY_ACTION_LABELS: Record<string, string> = {
  status_change: '处理状态变更',
  assign: '指派',
  comment: '评论',
  ai_suggest: 'AI 给出建议',
  ai_suggest_accepted: '采纳 AI 建议',
  ai_auto_apply: 'AI 建议自动生效',
  auto_close_confirm: '确认已修复',
  auto_close_reject: '仍在',
  candidate_withdrawn: '撤回疑似已修复',
  engine_switch: '引擎切换',
  scan_merge: '扫描合并',
  severity_change: '调整严重程度',
  retest_request: '发起复测',
  ai_dissent: '不认同 AI',
  // 设计文档 §11.2 A9 为不认同 AI 写的流水名；两种写法都认
  ai_consent_rejected: '不认同 AI',
};

/** 动作中文化；词表外的动作返回 null（界面显示原值并加灰色样式）。 */
export const activityActionLabel = (action?: string | null): string | null => {
  const key = (action ?? '').trim();
  return key ? ACTIVITY_ACTION_LABELS[key] ?? null : null;
};

export const isKnownActivityAction = (action?: string | null): boolean =>
  activityActionLabel(action) != null;

/** beforeJson / afterJson 是台账行快照（含 status / severity / assigneeUserId / dueDate / remark）。 */
export const parseActivitySnapshot = (json?: string | null): Record<string, unknown> | null => {
  if (!json || !json.trim()) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(json);
    return parsed != null && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
};

export type ActivityStatusChange = { before: FindingStatus | null; after: FindingStatus | null };

export const activityStatusChange = (activity: Pick<FindingActivity, 'beforeJson' | 'afterJson'>): ActivityStatusChange | null => {
  const before = parseActivitySnapshot(activity.beforeJson);
  const after = parseActivitySnapshot(activity.afterJson);
  if (!before && !after) {
    return null;
  }
  return {
    before: normalizeStatus((before?.status as string | undefined) ?? null),
    after: normalizeStatus((after?.status as string | undefined) ?? null),
  };
};

const activityOrderKey = (activity: FindingActivity): number => {
  const time = activity.createdAt ? Date.parse(activity.createdAt) : Number.NaN;
  return Number.isFinite(time) ? time : -1;
};

/** 倒序（最新在前）：先按时间，同一时间按 id；无法解析时间的排在最后。 */
export const sortActivityDesc = (activities: FindingActivity[] | null | undefined): FindingActivity[] =>
  [...(activities ?? [])].sort((left, right) => {
    const byTime = activityOrderKey(right) - activityOrderKey(left);
    if (byTime !== 0) return byTime;
    return (right.id ?? 0) - (left.id ?? 0);
  });

/**
 * 「撤销」的目标：流水里最近一条 status_change 的 before。
 * 找不到（没有流水、或快照里没有状态）返回 null——此时撤销不可用，不猜上一状态。
 */
export const previousStatusFromActivity = (
  activities: FindingActivity[] | null | undefined
): FindingStatus | null => {
  for (const activity of sortActivityDesc(activities)) {
    if ((activity.action ?? '').trim() !== 'status_change') continue;
    const change = activityStatusChange(activity);
    if (change?.before) {
      return change.before;
    }
    return null;
  }
  return null;
};

// ─────────────── 逾期 ───────────────

const startOfDay = (date: Date): number =>
  new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();

/** 逾期天数：有截止日期、早于今天、且状态是待处理或已确认；否则 null。 */
export const overdueDays = (
  dueDate?: string | null,
  status?: string | null,
  today: Date = new Date()
): number | null => {
  if (!dueDate || !dueDate.trim()) {
    return null;
  }
  const normalized = statusOrDefault(status);
  if (normalized !== 'open' && normalized !== 'confirmed') {
    return null;
  }
  const due = Date.parse(dueDate.length <= 10 ? `${dueDate}T00:00:00` : dueDate);
  if (!Number.isFinite(due)) {
    return null;
  }
  const diff = startOfDay(today) - startOfDay(new Date(due));
  return diff > 0 ? Math.round(diff / 86400000) : null;
};

// ─────────────── 结论可能过期 ───────────────

/**
 * AI 结论所基于的任务：pathResults[].auditTaskId 的最大值。
 * pathResults 缺失、为空、或全无有效任务号时返回 null（未知就说未知）。
 */
export const maxAuditedTaskId = (pathResults: unknown): number | null => {
  if (!Array.isArray(pathResults)) {
    return null;
  }
  let max: number | null = null;
  for (const row of pathResults) {
    if (row == null || typeof row !== 'object') continue;
    const raw = (row as Record<string, unknown>).auditTaskId;
    const value = typeof raw === 'number' ? raw : typeof raw === 'string' ? Number(raw) : Number.NaN;
    if (Number.isFinite(value) && value > 0 && (max == null || value > max)) {
      max = value;
    }
  }
  return max;
};

/**
 * 「结论可能过期」：AI 结论所基于的任务早于该漏洞再次报出的任务。
 * 任一侧任务号未知都不判过期。
 */
export const isConclusionStale = (
  auditedTaskId?: number | null,
  currentTaskId?: number | null
): boolean => {
  if (auditedTaskId == null || currentTaskId == null) {
    return false;
  }
  return Number.isFinite(auditedTaskId) && Number.isFinite(currentTaskId) && auditedTaskId < currentTaskId;
};

// ─────────────── 日期 ───────────────

/** 今天 + N 天，输出 YYYY-MM-DD（dueDate 为 LocalDate；statusExpiresAt 接受纯日期）。 */
export const addDaysIsoDate = (days: number, today: Date = new Date()): string => {
  const safe = Number.isFinite(days) && days >= 0 ? Math.floor(days) : 0;
  const target = new Date(today.getFullYear(), today.getMonth(), today.getDate() + safe);
  const month = String(target.getMonth() + 1).padStart(2, '0');
  const day = String(target.getDate()).padStart(2, '0');
  return `${target.getFullYear()}-${month}-${day}`;
};

/** 风险接受到期默认天数：ops-metrics 的 policy 给了就用，缺省 90。 */
export const riskAcceptanceDefaultDays = (policy?: { riskAcceptanceDefaultDays?: number } | null): number => {
  const days = policy?.riskAcceptanceDefaultDays;
  return typeof days === 'number' && Number.isFinite(days) && days > 0 ? Math.floor(days) : 90;
};
