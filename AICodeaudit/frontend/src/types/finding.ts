/**
 * 漏洞台账（project_findings）行类型。
 *
 * 三个展示面共用一套行：工作队列、扫描概览、详情页的处置流水。
 * 「路径」是引擎走出的一条数据流，「漏洞」是台账里的一条——列表一行就是一个漏洞。
 */

export type FindingKind = 'sast' | 'sca' | 'llm';

/** 处理状态（后端 FindingStatus；界面统一词表见 utils/vulnerabilityStatus.ts）。 */
export type FindingStatus =
  | 'open'
  | 'confirmed'
  | 'fixed_candidate'
  | 'false_positive'
  | 'fixed'
  | 'ignored'
  | 'risk_accepted';

/** 修复方式（后端 FindingResolutionTypes）。 */
export type FindingResolutionType =
  | 'code_fixed'
  | 'control_added'
  | 'upstream_covered'
  | 'risk_accepted'
  | 'manual_closed'
  | 'pending_code_fixed'
  | 'engine_switch';

/** 通报状态（后端 vulnOpsSyncStatus）。 */
export type VulnOpsSyncStatus = 'synced' | 'partial' | 'failed' | 'pending' | null;

/**
 * 台账轻量行：`GET /api/projects/{id}/findings?view=light` 的每一行。
 *
 * `aiAuditResult`（AI 审计全文）只在非 light 视图下发；列表、队列、概览一律用 light 视图，
 * 需要全文时按 id 单独取。
 */
export type ProjectFindingRow = {
  id: number;
  projectId?: number | null;
  kind?: string | null;
  fingerprint?: string | null;
  status?: string | null;
  resolutionType?: string | null;
  severity?: string | null;
  title?: string | null;
  /** 统一漏洞编号 AVUL-SAST-xxxxxxxx */
  vulnNo?: string | null;
  assigneeUserId?: number | null;
  /** 轻量行增强：负责人用户名（按 assigneeUserId 批量解析，解析不到为 null）。 */
  assigneeName?: string | null;
  dueDate?: string | null;
  remark?: string | null;
  statusExpiresAt?: string | null;
  aiAuditConclusion?: string | null;
  aiSuggestedStatus?: string | null;
  /** 轻量复核分桶码（后端从 AI 审计结果提取）。 */
  reviewReasonCode?: string | null;
  firstSeenTaskId?: number | null;
  firstSeenAt?: string | null;
  lastSeenTaskId?: number | null;
  lastSeenAt?: string | null;
  lastSeenEngine?: string | null;
  lastSeenBranch?: string | null;
  lastSeenFile?: string | null;
  lastSeenLine?: string | null;
  lastSeenMethod?: string | null;
  lastAbsentTaskId?: number | null;
  lastAbsentAt?: string | null;
  absentCount?: number | null;
  absenceEvidenceCode?: string | null;
  absenceEvidenceLabel?: string | null;
  absenceDismissedAt?: string | null;
  absenceDismissedBy?: string | null;
  fixedCandidateAt?: string | null;
  verifiedFixedAt?: string | null;
  occurrenceCount?: number | null;
  regressionCount?: number | null;
  diffStatus?: string | null;
  /** 代表快照行 id：有值时可以从台账行跳进漏洞审计工作台。 */
  snapshotId?: number | null;
  vulnOpsSyncStatus?: string | null;
  vulnOpsLastSyncAt?: string | null;
  vulnOpsLastSyncError?: string | null;
  requiresLlmScreening?: boolean | null;
  lastStatusChangedAt?: string | null;
  lastStatusChangedBy?: string | null;
  /** 轻量行增强：漏洞类型码（取自代表快照行）。 */
  vulnType?: string | null;
  /** 轻量行增强：引擎判定 PROVEN / CANDIDATE / SANITIZED / NOT_REACHABLE / INCONCLUSIVE；无值为 null。 */
  engineVerdict?: string | null;
  confidenceScore?: number | null;
  pathTotal?: number | null;
  pathCompleted?: number | null;
  inputSourceMark?: string | null;
  /** 轻量行增强：AI 结论所基于的扫描任务（取 pathResults[].auditTaskId 的最大值）。 */
  aiAuditedTaskId?: number | null;
  /**
   * 轻量行增强：AI 结论是否可能过期，后端算好（结论基于的任务早于最近一次报出的任务，且两个任务不是同一个代码包）。
   * 任一侧任务号未知为 null；旧后端不下发这个字段（undefined），前端退回按任务号比较。
   */
  conclusionStale?: boolean | null;
  /** 轻量行增强：同一台账下的快照行数。 */
  chainCount?: number | null;
  /** 轻量行增强：最近一次「发起复测」的时间（取自处置流水；没有发起过为 null）。 */
  retestRequestedAt?: string | null;
  /** 轻量行增强：已确认、发起过复测，且之后还没有完成的正式扫描（后端算好，前端不自己推断）。 */
  retestPending?: boolean | null;
  /**
   * 跨项目范围才有：这一行所属项目能否通报到漏洞运营、是否开启 AI 审计。
   * 单项目接口把它们放在响应层（FindingListResponse.notifyApplicable / aiAuditEnabled）。
   */
  notifyApplicable?: boolean | null;
  aiAuditEnabled?: boolean | null;
  /** 跨项目范围才有：所属项目与系统名称。 */
  projectName?: string | null;
  systemName?: string | null;
  /** AI 审计全文——仅非 light 视图下发。 */
  aiAuditResult?: string | null;
};

export type FindingListResponse = {
  projectId?: number;
  page?: number;
  size?: number;
  total?: number;
  items?: ProjectFindingRow[];
  /** 项目 AI 审计总开关（后端随列表下发）。 */
  aiAuditEnabled?: boolean;
  /**
   * 本项目能否通报到漏洞运营（系统已对齐且集成已配置）。
   * 只有为 true 时「已确认且未通报」才归入「待通报」；缺省按不能，不冒充。
   */
  notifyApplicable?: boolean;
};

/** `GET /api/projects/{id}/findings/next-step-counts` 的返回。键名与 utils/nextStep.ts 的 NextStep 一致。 */
export type NextStepCounts = {
  projectId?: number;
  taskId?: number | null;
  scopeTotal?: number;
  aiAuditEnabled?: boolean;
  /** 同 FindingListResponse.notifyApplicable。 */
  notifyApplicable?: boolean;
  /** 各「下一步」的条数。 */
  groups?: Partial<Record<string, number>>;
  /** 「需人工判断」按复核原因再分。 */
  reasonBuckets?: Partial<Record<string, number>>;
  /**
   * 跨项目计数（`GET /api/finding-ledger/next-step-counts`）另有：
   * 未关闭（待处理 / 已确认 / 疑似已修复）按严重程度分桶。
   */
  openBySeverity?: Partial<Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN', number>>;
  /** 跨项目计数另有：逾期（有截止日期且早于今天的待处理 / 已确认）条数。 */
  overdue?: number;
};

export type OpsMetrics = {
  detection?: {
    totalFindings?: number;
    sast?: number;
    sca?: number;
    critical?: number;
    high?: number;
    medium?: number;
    low?: number;
    bySeverity?: Record<string, number>;
  };
  triage?: {
    open?: number;
    confirmed?: number;
    falsePositive?: number;
    riskAccepted?: number;
    ignored?: number;
    fixed?: number;
    pendingAutoClose?: number;
  };
  ai?: {
    audited?: number;
    pending?: number;
    suggestionPending?: number;
    suggestionAccepted?: number;
  };
  sla?: { overdue?: number; dueWithin7Days?: number };
  /** 处置进度：回答「当天处理不完，还要多久」。任一项取不到为 null，不补 0。 */
  progress?: FindingProgress;
  scan?: {
    lastTaskId?: number | null;
    engine?: string | null;
    lastScanAt?: string | null;
    diffFromPrevious?: { added?: number; fixed?: number; regressed?: number } | null;
  };
  /** 处置策略（后端随指标下发）：风险接受默认天数等。 */
  policy?: {
    riskAcceptanceDefaultDays?: number;
    aiAutoApplySuggestion?: boolean;
  };
};

export type FindingActivity = {
  id: number;
  findingId?: number | null;
  action: string;
  beforeJson?: string | null;
  afterJson?: string | null;
  operatorUsername?: string | null;
  auditTaskId?: number | null;
  createdAt?: string | null;
};

export type FindingComment = {
  id: number;
  findingId?: number | null;
  authorUserId?: number | null;
  authorUsername?: string | null;
  content?: string | null;
  createdAt?: string | null;
};

export type AssignableUser = {
  id: number;
  username: string;
  displayName?: string | null;
};

/** 处置动作的入参：所有动作最终都落到台账。 */
export type DispositionAction =
  | { type: 'status'; status: FindingStatus; remark?: string; resolutionType?: string; statusExpiresAt?: string }
  | { type: 'assign'; assigneeUserId: number; dueDate?: string; remark?: string }
  | { type: 'accept_suggestion' }
  | { type: 'ai_dissent'; reason: string }
  | { type: 'retest_request'; remark?: string }
  | { type: 'comment'; content: string }
  | { type: 'confirm_auto_close' }
  | { type: 'reject_auto_close'; reason?: string };

/* ───────────────────────── 结果体验 v2（TODO-240）新增 ───────────────────────── */

/** 处置进度（随 ops-metrics 下发）。 */
export type FindingProgress = {
  /** 台账里还没有人工结论、或确认之后还有下一站的条数（八个「待你处理」分组之和）。 */
  pending?: number | null;
  /** 今天第一次拿到人工结论（确认 / 误报 / 已忽略 / 风险接受 / 修复）的条数。 */
  handledToday?: number | null;
  /** 近 7 天日均（同上口径）。 */
  dailyAverage7d?: number | null;
  /** 按近 7 天日均速度清完待处理还要多少天；日均为 0 或缺数据时为 null。 */
  daysRemaining?: number | null;
  /** 有截止日期且已逾期的待处理 / 已确认条数。 */
  overdue?: number | null;
  /** 首次人工结论时延中位数（小时）：首次出现 → 第一条人工结论；没有样本为 null。 */
  firstConclusionMedianHours?: number | null;
  /** 参与时延统计的样本数。 */
  firstConclusionSamples?: number | null;
};

/**
 * 复测结论的三态。固定为「未再检出 / 再次检出 / 无法判定」——
 * 复测只回答"这次有没有再检出"，不等于已修复；未再检出的仍要走「待复核修复」由人确认。
 */
export type RetestConclusion = 'not_detected' | 'detected' | 'undetermined';

export type RetestSummaryItem = {
  findingId: number;
  vulnNo?: string | null;
  title?: string | null;
  vulnType?: string | null;
  severity?: string | null;
  status?: string | null;
  snapshotId?: number | null;
  assigneeName?: string | null;
  dueDate?: string | null;
  retestRequestedAt?: string | null;
  conclusion: RetestConclusion;
  /** 无法判定的原因码：not_comparable / no_presence_record / lifecycle_blocked … */
  reasonCode?: string | null;
  /** 无法判定的原因（用户语言）。 */
  reason?: string | null;
  /** 未再检出时的缺席证据等级：strong / medium / weak / unknown。 */
  evidenceLevel?: string | null;
};

export type RetestComparabilityTag = { key: string; label: string; tone: 'same' | 'diff' | 'warn' | 'neutral' };

/** `GET /api/projects/{id}/retests/summary?taskId=`：一次扫描作为复测的结论单。 */
export type RetestSummary = {
  projectId: number;
  /** 被当作复测的那次扫描；没给 taskId 时是项目最近一次成功的正式扫描。 */
  taskId: number | null;
  /** 对比基线（上一次可比的正式扫描）；没有为 null。 */
  baselineTaskId: number | null;
  /** 本次与基线是否可比；false 时「未再检出」一律降级为「无法判定」并写原因。 */
  comparable: boolean;
  comparability: RetestComparabilityTag[];
  /** 名单条数；三态之和恒等于它。 */
  total: number;
  notDetected: number;
  detected: number;
  undetermined: number;
  items: RetestSummaryItem[];
  /** 名单过大时只给计数，items 只含前若干条。 */
  truncated?: boolean;
};

/** 一致率的分桶：样本数、一致数、比例（样本不足时 rate 为 null）。 */
export type AiCalibrationBucket = {
  samples: number;
  agree: number;
  /** 与人工一致的比例（0–1）；samples < minSamples 时为 null。 */
  rate: number | null;
};

/**
 * `GET /api/projects/{id}/ai-calibration?windowDays=`：AI 结论与人工结论的一致比例。
 * 只统计「AI 结论早于人工处置」的样本；人工结论本身可能有误，所以叫一致率，不叫准确率。
 */
export type AiCalibration = {
  projectId: number;
  windowDays: number;
  /** 样本不足阈值（默认 30）：低于它不显示比例。 */
  minSamples: number;
  overall: AiCalibrationBucket;
  byVerdict: { vulnerable?: AiCalibrationBucket; not_vulnerable?: AiCalibrationBucket };
  byType: Array<{ type: string; label?: string | null } & AiCalibrationBucket>;
};

/** 最小埋点事件：只记类型与 id，不带漏洞内容。 */
export type UsageEventType =
  | 'overview_open'
  | 'group_open'
  | 'row_open'
  | 'detail_action'
  | 'batch_action'
  | 'retest_conclusion_open';

export type UsageEventInput = {
  type: UsageEventType;
  projectId?: number | null;
  taskId?: number | null;
  findingId?: number | null;
  props?: Record<string, string | number | boolean | null>;
};
