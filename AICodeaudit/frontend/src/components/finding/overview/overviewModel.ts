import type { ProjectFindingRow, RetestConclusion, RetestSummary, RetestSummaryItem } from '../../../types/finding';
import { analysisEngineLabel, normalizeAnalysisEngine } from '../../../utils/analysisEngine';
import { fixClusterKeyOf } from '../../../utils/fixCluster';
import { humanizeTechnicalText } from '../../../utils/humanizeTechnicalText';
import {
  ACTIVE_STEPS,
  NEXT_STEP_DESCRIPTIONS,
  NEXT_STEP_LABELS,
  NEXT_STEP_ORDER,
  NEXT_STEP_REASON_LABELS,
  type NextStep,
} from '../../../utils/nextStep';
import { normalizeSeverity } from '../../../utils/severityDisplay';
import { getVulnerabilityTypeLabel, vulnerabilityTypeLabelOfTitlePart } from '../../../utils/vulnerabilityTypeDisplay';
import { findingLocation } from '../primitives/labels';

/**
 * 扫描概览、版本对比、待复核修复共用的纯函数：把接口数据变成"可以直接渲染的模型 + 用户语言"。
 *
 * 不发请求、不依赖 React，文案规则集中在这里，便于单测守住诚实原则：
 * 未分析范围不当零漏洞、未展示的条目给计数、取不到的写明取不到及原因、不替人下终审结论。
 */

/* ───────────────────────── 格式化 ───────────────────────── */

const pad2 = (value: number): string => String(value).padStart(2, '0');

const toDate = (value?: string | null): Date | null => {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
};

/** 短日期时间：11-11 00:36（页头"任务完成时间"）。取不到返回空串，调用方据此不渲染。 */
export const formatShortDateTime = (value?: string | null): string => {
  const date = toDate(value);
  if (!date) return '';
  return `${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
};

/** 短日期：11-11（版本对比头部）。 */
export const formatShortDate = (value?: string | null): string => {
  const date = toDate(value);
  if (!date) return '';
  return `${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;
};

/** 完整日期时间（待复核行的首次 / 最近出现时间）。 */
export const formatFullDateTime = (value?: string | null): string => {
  const date = toDate(value);
  if (!date) return '';
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
};

/** 计数：null / undefined / 非有限数一律给"—"，绝不把取不到渲染成 0。 */
export const fmtCount = (value?: number | null): string =>
  typeof value === 'number' && Number.isFinite(value) ? String(value) : '—';

const finiteInt = (value: unknown): number | null =>
  typeof value === 'number' && Number.isFinite(value) ? Math.max(0, Math.trunc(value)) : null;

/* ───────────────────────── 取数失败的用户语言 ───────────────────────── */

type ErrorLike = { status?: unknown; message?: unknown; errorCode?: unknown };

const API_FAILURE_TEXT = /^API请求失败:\s*(\d{3})$/;
/** 浏览器 fetch 断网 / 跨域失败时的原文，对用户没有信息量。 */
const NETWORK_FAILURE_TEXT = /^(Failed to fetch|NetworkError when attempting to fetch resource|Network request failed|Load failed|Network request failed\.?|Failed to load resource)$/i;

/**
 * 状态码：ApiError 带 status；共享的 useFindingScope 只给 `err.message` 字符串
 * （"API请求失败: 404"），所以也要能从字符串里认出状态码，否则 404 会被说成网络失败。
 */
const errorStatus = (err: unknown): number | null => {
  if (typeof err === 'string') {
    const match = err.trim().match(API_FAILURE_TEXT);
    return match ? Number(match[1]) : null;
  }
  const status = (err as ErrorLike | null | undefined)?.status;
  return typeof status === 'number' ? status : null;
};

const errorMessage = (err: unknown): string => {
  if (typeof err === 'string') return err.trim();
  const message = (err as ErrorLike | null | undefined)?.message;
  return typeof message === 'string' ? message.trim() : '';
};

/** `API请求失败: 400` 这类框架兜底文案：对用户没有信息量，不当作"后端说明"透出。 */
const isGenericApiMessage = (text: string): boolean => API_FAILURE_TEXT.test(text);

const backendDetail = (err: unknown): string | undefined => {
  const text = errorMessage(err);
  return text && !isGenericApiMessage(text) ? text : undefined;
};

/** 后端随错误返回的说明（JSON 体 `{message}`）；没有就返回 undefined。 */
export const diffErrorDetail = (err: unknown): string | undefined => backendDetail(err);

/** 失败原因本身（不含"什么取不到"）：按状态码给用户语言，取不到具体原因时如实说取不到。 */
export const describeErrorReason = (err: unknown): string => {
  const status = errorStatus(err);
  const text = typeof err === 'string' ? errorMessage(err) : '';
  if (text === '无权限执行此操作') return '当前账号没有查看权限';
  if (status === 404) return '接口不存在或尚未就绪（404）';
  if (status === 403) return '当前账号没有查看权限';
  if (status === 401) return '登录已过期，请重新登录';
  if (status === 500 || status === 502 || status === 503) return `服务端暂时不可用（${status}）`;
  const detail = backendDetail(err);
  if (detail && !NETWORK_FAILURE_TEXT.test(detail)) return detail;
  if (status != null) return `服务端返回 ${status}`;
  return '网络请求失败，请检查连接后重试';
};

/** 加载失败的一句话："{什么}取不到：{原因}"。 */
export const describeLoadError = (err: unknown, what: string): string => `${what}取不到：${describeErrorReason(err)}`;

/* ───────────────────────── 技术细节的用词 ───────────────────────── */

// 替换表已移到 utils/humanizeTechnicalText（扫描任务列表、任务监控、执行步骤条共用）；这里保留原导出名
export { humanizeTechnicalText };

/* ───────────────────────── 扫描任务 ───────────────────────── */

/** `GET /api/audit-tasks` 行与 `GET /api/audit-tasks/{id}` 详情共用的字段子集。 */
export type ScanTaskRecord = {
  id: number;
  status?: string | null;
  /** SCAN 正式扫描 / CHAT_SNAPSHOT 对话快照；存量任务为空，按正式扫描处理。 */
  taskKind?: string | null;
  engine?: string | null;
  scanType?: string | null;
  branchName?: string | null;
  revision?: string | null;
  artifactSha256?: string | null;
  scopeFingerprint?: string | null;
  errorMessage?: string | null;
  errorCode?: string | null;
  progressPercent?: number | null;
  progressStage?: string | null;
  progressDetail?: string | null;
  startTime?: string | null;
  endTime?: string | null;
  name?: string | null;
  /** 详情接口下是对象；存量数据或个别路径下可能是 JSON 字符串。 */
  resultSummary?: unknown;
};

export type ScanWarning = {
  code?: string | null;
  message?: string | null;
  severity?: string | null;
  stage?: string | null;
  count?: number | null;
  path?: string | null;
  ruleId?: number | null;
  details?: Record<string, unknown> | null;
};

export type ScanResultSummaryLike = {
  completeness?: string | null;
  /** 后端摘要超出存储上限、被裁成卡片时置 true：详情不完整。 */
  truncated?: boolean | null;
  error?: string | null;
  warnings?: ScanWarning[] | null;
  componentScan?: { totalComponents?: number | null; totalComponentVulns?: number | null } | null;
  findingLifecycle?: { absenceInferenceApplied?: boolean | null; guardReasons?: string[] | null } | null;
  analysis?: {
    requestedEngine?: string | null;
    effectiveEngine?: string | null;
    degradedReason?: string | null;
    warnings?: ScanWarning[] | null;
  } | null;
};

const isRecord = (value: unknown): value is Record<string, unknown> =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

const asWarnings = (value: unknown): ScanWarning[] =>
  Array.isArray(value) ? value.filter((item): item is ScanWarning => isRecord(item)) : [];

/** `resultSummary` 可能是对象、JSON 字符串或空；解析不了时给出 `error` 而不是静默当成"没有告警"。 */
export const parseScanSummary = (raw: unknown): ScanResultSummaryLike | null => {
  if (raw == null || raw === '') return null;
  let node: unknown = raw;
  if (typeof raw === 'string') {
    try {
      node = JSON.parse(raw);
    } catch {
      return { error: '结果摘要无法解析' };
    }
  }
  if (!isRecord(node)) return null;
  const warnings = [...asWarnings(node.warnings)];
  const analysis = isRecord(node.analysis) ? node.analysis : null;
  const lifecycle = isRecord(node.findingLifecycle) ? node.findingLifecycle : null;
  const componentScan = isRecord(node.componentScan) ? node.componentScan : null;
  return {
    completeness: typeof node.completeness === 'string' ? node.completeness : null,
    truncated: node.truncated === true,
    error: typeof node.error === 'string' ? node.error : null,
    warnings,
    componentScan: componentScan
      ? {
          totalComponents: finiteInt(componentScan.totalComponents),
          totalComponentVulns: finiteInt(componentScan.totalComponentVulns),
        }
      : null,
    findingLifecycle: lifecycle
      ? {
          absenceInferenceApplied: lifecycle.absenceInferenceApplied === true,
          guardReasons: Array.isArray(lifecycle.guardReasons)
            ? lifecycle.guardReasons.filter((item): item is string => typeof item === 'string')
            : [],
        }
      : null,
    analysis: analysis
      ? {
          requestedEngine: typeof analysis.requestedEngine === 'string' ? analysis.requestedEngine : null,
          effectiveEngine: typeof analysis.effectiveEngine === 'string' ? analysis.effectiveEngine : null,
          degradedReason: typeof analysis.degradedReason === 'string' ? analysis.degradedReason : null,
          warnings: asWarnings(analysis.warnings),
        }
      : null,
  };
};

export type ScanTaskState = 'success' | 'failed' | 'cancelled' | 'running' | 'pending' | 'unknown';

export const scanTaskState = (task?: Pick<ScanTaskRecord, 'status'> | null): ScanTaskState => {
  const status = String(task?.status ?? '').trim().toLowerCase();
  if (status === 'success' || status === 'completed' || status === 'succeeded') return 'success';
  if (status === 'failed' || status === 'error' || status === 'timeout') return 'failed';
  if (status === 'cancelled' || status === 'canceled') return 'cancelled';
  if (status === 'running') return 'running';
  if (status === 'pending') return 'pending';
  return 'unknown';
};

/** 对话快照（只有组件数据）不算正式扫描：既不做完整性结论，也不做版本对比的基线。 */
export const isFormalScan = (task: Pick<ScanTaskRecord, 'taskKind'>): boolean =>
  String(task.taskKind ?? '').trim().toUpperCase() !== 'CHAT_SNAPSHOT';

/** 内置引擎的快慢档是同一族；与后端"同引擎"判定一致。 */
export const engineFamilyKey = (engine?: string | null): string => {
  const key = normalizeAnalysisEngine(engine);
  return key === 'INTERNAL_FAST' ? 'INTERNAL' : key;
};

export const sameEngineFamily = (left?: string | null, right?: string | null): boolean =>
  engineFamilyKey(left) === engineFamilyKey(right);

const taskEndMillis = (task: Pick<ScanTaskRecord, 'endTime' | 'id'>): number =>
  toDate(task.endTime)?.getTime() || 0;

/** 没有传 taskId 时，取最近一次成功完成的正式扫描（给了 engine 则限同引擎族）——与后端指标接口的默认任务口径一致。 */
export const resolveLatestScanTask = <T extends ScanTaskRecord>(
  tasks: ReadonlyArray<T> | null | undefined,
  engine?: string | null
): T | null => {
  const candidates = (tasks ?? []).filter(
    (task) => task?.id != null && scanTaskState(task) === 'success' && isFormalScan(task) && sameEngineFamily(task.engine, engine || task.engine)
  );
  let best: T | null = null;
  for (const task of candidates) {
    if (!best || taskEndMillis(task) > taskEndMillis(best) || (taskEndMillis(task) === taskEndMillis(best) && task.id > best.id)) {
      best = task;
    }
  }
  return best;
};

/**
 * 版本对比的基线：成功、正式扫描、与目标任务同引擎族、id 小于目标任务，最近的排第一。
 * （与后端 diffFromPrevious 的取法同源；对话快照只有组件数据，不能作基线。）
 */
export const pickBaselineTasks = <T extends ScanTaskRecord>(
  tasks: ReadonlyArray<T> | null | undefined,
  target: { id: number; engine?: string | null }
): T[] =>
  (tasks ?? [])
    .filter(
      (task) =>
        task?.id != null &&
        task.id < target.id &&
        scanTaskState(task) === 'success' &&
        isFormalScan(task) &&
        sameEngineFamily(task.engine, target.engine ?? undefined)
    )
    .sort((left, right) => right.id - left.id);

/* ───────────────────────── ① 扫描完整性 ───────────────────────── */

export type IntegrityCategoryKey = 'analysis_incomplete' | 'engine_or_rule' | 'coverage_gap' | 'other';

export type IntegrityItem = {
  /** 稳定键：告警码、守卫原因码或合成键。 */
  key: string;
  label: string;
  /** 这一项意味着什么。 */
  hint: string;
  /** 涉及的数量；取不到为 null。 */
  count: number | null;
  /** 计数的单位；没有单位的项不显示数字。 */
  unit?: string;
  warnings: ScanWarning[];
};

export type IntegrityCategory = {
  key: IntegrityCategoryKey;
  label: string;
  description: string;
  items: IntegrityItem[];
};

export type IntegrityStatus = 'complete' | 'partial' | 'failed' | 'unknown';

export type IntegrityModel = {
  status: IntegrityStatus;
  headline: string;
  /** 标题旁的补充说明。 */
  subline?: string;
  /** 让扫描不完整的类别（非空，按固定顺序）。 */
  categories: IntegrityCategory[];
  /** "N 类问题未完成"：明细项的个数。 */
  problemKindCount: number;
  /** 本次与上次不可比——单独成行，不计入"未完成"。 */
  notComparable: { reasons: string[]; text: string } | null;
  /** 结果摘要被裁剪过：详情不完整。 */
  truncated: boolean;
  /** 摘要存在但解析不了。 */
  unparsable: boolean;
  /** 不进警示区的参考信息（INFO 级），在技术细节里给计数。 */
  infoWarnings: ScanWarning[];
  /** 去重后的全部告警（含 INFO），供"技术细节"原样列出。 */
  warnings: ScanWarning[];
  /** 告警明细可能被截断（后端最多保留 20 条）。 */
  warningsMayBeTrimmed: boolean;
};

type WarningClass = { category: IntegrityCategoryKey; label: string; hint: string; unit?: string };

/** 顺序即匹配优先级。码表取自后端各引擎与流水线的告警产出点；未知码走兜底，不静默丢弃。 */
const WARNING_CLASSES: Array<{ test: RegExp; class: WarningClass }> = [
  { test: /^TAINT_QUERY_TRUNCATED$/, class: { category: 'analysis_incomplete', label: '调用链查询被截断', hint: '触发了数量或深度上限，部分调用链没有分析完', unit: '项未分析' } },
  { test: /^TAINT_QUERY_TIMEOUT$/, class: { category: 'analysis_incomplete', label: '调用链查询超时', hint: '时间预算用完，部分调用链没有分析完', unit: '项未分析' } },
  { test: /PARSE_ERROR/, class: { category: 'analysis_incomplete', label: '文件解析失败', hint: '这些文件没有进入分析', unit: '个文件' } },
  { test: /DECODE_FAILED|DECOMPILE_FAILED/, class: { category: 'analysis_incomplete', label: '文件解析失败', hint: '这些文件没有进入分析', unit: '个文件' } },
  { test: /^CALL_GRAPH_INCOMPLETE$/, class: { category: 'analysis_incomplete', label: '调用图不完整', hint: '跨文件调用关系不全，依赖调用链的规则可能漏报', unit: '项' } },
  { test: /TAINT_TRACKING_FAILED/, class: { category: 'analysis_incomplete', label: '数据流分析失败', hint: '只保留了初步候选结果，没有验证数据流是否真的走通' } },
  { test: /_LIMIT_EXCEEDED$|_LIMIT_REACHED$/, class: { category: 'analysis_incomplete', label: '部分文件超出大小或数量上限', hint: '超限的文件或条目没有扫描', unit: '个' } },
  { test: /DETECTOR_OOM|DETECTOR_MEMORY_PRESSURE/, class: { category: 'analysis_incomplete', label: '附加检测内存不足', hint: '内存不足，附加检测被降级或停止' } },
  { test: /DETECTOR_RESOURCE_BUSY|DETECTOR_QUEUE_REJECTED|DETECTOR_TIMEOUT|DETECTOR_EMPTY_RESULT/, class: { category: 'analysis_incomplete', label: '附加检测未完整执行', hint: '资源繁忙、超时或没有返回结果，附加检测的结果不完整' } },
  { test: /PERSIST_FAILED|PERSIST_FAILURES_OMITTED|SAST_FINDING_INVALID/, class: { category: 'analysis_incomplete', label: '结果保存失败', hint: '引擎已报出但部分结果没能保存，本次检出可能偏少', unit: '条结果' } },
  { test: /AI_MEM_COVERAGE_MISSING|AI_MEM_COVERAGE_PARTIAL/, class: { category: 'analysis_incomplete', label: 'AI 审计覆盖不完整', hint: 'AI 审计没有读完它计划内的范围' } },
  { test: /NOT_MAIN_ENGINE_TAINT/, class: { category: 'analysis_incomplete', label: '部分语言只有轻量检测', hint: '这些语言没有做调用链和数据流分析', unit: '项' } },
  { test: /TAINT_TRACKING_DEGRADED$/, class: { category: 'engine_or_rule', label: '数据流分析降级', hint: '数据流分析没有完整执行，结果的精度可能下降' } },
  { test: /_FALLBACK$/, class: { category: 'engine_or_rule', label: '引擎回退', hint: '请求的引擎没有实际执行，改用内置检测完成' } },
  { test: /^CALL_GRAPH_INCREMENTAL_FAILED$/, class: { category: 'engine_or_rule', label: '调用图改为全量构建', hint: '增量构建调用图失败，已改为全量构建' } },
  { test: /^SAST_RULE_EXECUTION_FAILED$/, class: { category: 'engine_or_rule', label: '规则执行失败', hint: '这些规则没有产出结果', unit: '条规则' } },
  { test: /^SAST_RULE_QUERY_TIMEOUT$/, class: { category: 'engine_or_rule', label: '规则查询超时', hint: '这些规则没有产出结果', unit: '条规则' } },
  { test: /^SAST_RULE_STAGE_TIMEOUT$/, class: { category: 'engine_or_rule', label: '规则执行超时', hint: '部分规则的结果可能缺失', unit: '条规则' } },
  { test: /^SAST_RULE_NOT_FOUND$/, class: { category: 'engine_or_rule', label: '规则不存在', hint: '规则已被删除或停用，没有执行', unit: '条规则' } },
];

const CATEGORY_LABELS: Record<IntegrityCategoryKey, { label: string; description: string }> = {
  analysis_incomplete: { label: '分析未完成', description: '有范围没有被分析，或结果没有完整保存' },
  engine_or_rule: { label: '引擎或规则异常', description: '引擎降级、回退，或规则失败、超时' },
  coverage_gap: { label: '覆盖缺口', description: '入口巡检清单里有入口本批没有巡检' },
  other: { label: '其他问题', description: '引擎报告了尚未归类的问题' },
};

const INFO_CODES = new Set([
  'PHP_BASELINE_SUPPRESSED',
  'PHP_HTTP_TO_CLI',
  'SAST_FAKE_CHAIN_PRUNED',
  'ARTIFACT_DETECTOR_LIGHTWEIGHT',
]);

/** INFO 级告警不进警示区（设计 §7.1）。 */
export const isInfoWarning = (warning: ScanWarning): boolean => {
  const code = String(warning.code ?? '').trim().toUpperCase();
  if (INFO_CODES.has(code)) return true;
  return String(warning.severity ?? '').trim().toLowerCase() === 'info';
};

const clipText = (text: string, max: number): string => (text.length > max ? `${text.slice(0, max)}…` : text);

export const classifyWarning = (code?: string | null): WarningClass => {
  const key = String(code ?? '').trim().toUpperCase();
  for (const entry of WARNING_CLASSES) {
    if (entry.test.test(key)) return entry.class;
  }
  return {
    category: 'other',
    label: key ? '其他问题' : '未说明的告警',
    hint: key ? `告警码 ${code}` : '引擎没有给出告警码',
  };
};

const warningCount = (warnings: ScanWarning[]): number | null => {
  if (warnings.length === 0) return null;
  return warnings.reduce((sum, warning) => {
    const count = finiteInt(warning.count);
    return sum + (count != null && count > 0 ? count : 1);
  }, 0);
};

/** 合成项（引擎降级、覆盖缺口）不来自告警，计数由来源直接给出。 */
type IntegrityGroup = Omit<IntegrityItem, 'count' | 'warnings'> & {
  warnings: ScanWarning[];
  explicitCount?: number | null;
};

const buildCategory = (key: IntegrityCategoryKey, groups: Map<string, IntegrityGroup>): IntegrityCategory | null => {
  const items: IntegrityItem[] = [...groups.values()].map((group) => {
    const { explicitCount, ...rest } = group;
    return { ...rest, count: explicitCount !== undefined ? explicitCount : warningCount(group.warnings) };
  });
  if (items.length === 0) return null;
  return { key, ...CATEGORY_LABELS[key], items };
};

/** 守卫原因（后端 FindingLifecycleGuard 与合并服务写入的 guardReasons）→ 用户语言。 */
const GUARD_REASON_LABELS: Record<string, string> = {
  not_formal_scan: '不是正式扫描',
  newer_scan_exists: '已有更晚的扫描，本次结论不覆盖新版本',
  scope_changed: '扫描范围与上次不同',
  artifact_identical: '与上次是同一份制品',
  guard_check_failed: '可比性检查失败',
  no_comparable_baseline: '没有可比的上一次扫描',
  auto_close_disabled: '疑似已修复的自动判定未启用',
  link_only: '只建立关联，未做修复推断',
};

export const guardReasonLabel = (reason: string): string => GUARD_REASON_LABELS[reason] ?? reason;

/**
 * "本次与上次不可比"一句：写明原因，并写明后果——缺席的漏洞未做修复推断。
 * 原因为空返回 null（表示缺席推断已正常执行，不需要提示）。
 */
export const describeGuardReasons = (reasons?: string[] | null): { reasons: string[]; text: string } | null => {
  const unique = [...new Set((reasons ?? []).map((reason) => String(reason ?? '').trim()).filter(Boolean))];
  if (unique.length === 0) return null;
  return {
    reasons: unique,
    text: `本次与上次不可比：${unique.map(guardReasonLabel).join('；')}。因此缺席的漏洞未做修复推断，不会自动进入待复核修复。`,
  };
};

/** 入口清单里本批没有巡检的入口（取不到传 null，这一类不显示）。 */
export type IntegrityInput = {
  /** 任务详情的 resultSummary；没有任务传 null。 */
  summary: ScanResultSummaryLike | null;
  guardReasons?: string[] | null;
  patrolExcluded?: number | null;
};

export const INTEGRITY_PRINCIPLE = '未分析的范围不能当作没有漏洞。';

export const buildIntegrity = (input: IntegrityInput): IntegrityModel => {
  const summary = input.summary;
  const completeness = String(summary?.completeness ?? '').trim().toUpperCase();
  const allWarnings: ScanWarning[] = [...(summary?.warnings ?? []), ...(summary?.analysis?.warnings ?? [])];
  const deduped: ScanWarning[] = [];
  const seen = new Set<string>();
  for (const warning of allWarnings) {
    const key = `${warning.code ?? ''}|${warning.stage ?? ''}|${warning.message ?? ''}|${warning.count ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(warning);
  }
  const infoWarnings = deduped.filter(isInfoWarning);
  const alertWarnings = deduped.filter((warning) => !isInfoWarning(warning));

  const groups: Record<IntegrityCategoryKey, Map<string, IntegrityGroup>> = {
    analysis_incomplete: new Map(),
    engine_or_rule: new Map(),
    coverage_gap: new Map(),
    other: new Map(),
  };

  for (const warning of alertWarnings) {
    const classified = classifyWarning(warning.code);
    const key = String(warning.code ?? '').trim().toUpperCase() || '__no_code__';
    const bucket = groups[classified.category];
    const existing = bucket.get(key);
    const label =
      classified.category === 'other'
        ? clipText(humanizeTechnicalText(warning.message) || classified.label, 48)
        : classified.label;
    if (existing) {
      existing.warnings.push(warning);
    } else {
      bucket.set(key, { key, label, hint: classified.hint, unit: classified.unit, warnings: [warning] });
    }
  }

  // 引擎降级不在告警里，而在 analysis 的一对字段里
  const requested = summary?.analysis?.requestedEngine;
  const effective = summary?.analysis?.effectiveEngine;
  if (summary?.analysis?.degradedReason && requested && effective && !sameEngineFamily(requested, effective)) {
    groups.engine_or_rule.set('engine_degraded', {
      key: 'engine_degraded',
      label: '引擎降级',
      hint: `请求${analysisEngineLabel(requested)}，实际由${analysisEngineLabel(effective)}完成：${humanizeTechnicalText(summary.analysis.degradedReason)}`,
      warnings: [],
    });
  }

  const patrolExcluded = finiteInt(input.patrolExcluded);
  if (patrolExcluded != null && patrolExcluded > 0) {
    groups.coverage_gap.set('patrol_excluded', {
      key: 'patrol_excluded',
      label: '入口巡检有未覆盖的入口',
      hint: '清单里的这些入口本批没有巡检（低于优先级门槛、超出单批上限或预算用尽）',
      unit: '个入口',
      warnings: [],
      explicitCount: patrolExcluded,
    });
  }

  const categories: IntegrityCategory[] = [];
  for (const key of ['analysis_incomplete', 'engine_or_rule', 'coverage_gap', 'other'] as IntegrityCategoryKey[]) {
    const category = buildCategory(key, groups[key]);
    if (category) categories.push(category);
  }
  const problemKindCount = categories.reduce((sum, category) => sum + category.items.length, 0);

  let status: IntegrityStatus;
  let headline: string;
  let subline: string | undefined;
  if (completeness === 'FAILED') {
    status = 'failed';
    headline = problemKindCount > 0 ? `分析未完成 · ${problemKindCount} 类问题` : '分析未完成';
  } else if (problemKindCount > 0 || completeness === 'PARTIAL') {
    status = 'partial';
    headline =
      problemKindCount > 0 ? `部分完成 · ${problemKindCount} 类问题未完成` : '部分完成 · 引擎没有给出具体原因';
  } else if (completeness === 'COMPLETE') {
    status = 'complete';
    headline = '本次扫描未报告不完整项';
  } else {
    status = 'unknown';
    headline = '完整性信息缺失';
    subline = '该任务没有提供完整性结论，不能据此认为扫描完整';
  }

  return {
    status,
    headline,
    subline,
    categories,
    problemKindCount,
    notComparable: describeGuardReasons(input.guardReasons ?? summary?.findingLifecycle?.guardReasons),
    truncated: summary?.truncated === true,
    unparsable: Boolean(summary?.error),
    infoWarnings,
    warnings: deduped,
    warningsMayBeTrimmed: alertWarnings.length >= 20,
  };
};

/** 取不到任务时的完整性文案。 */
export const INTEGRITY_MISSING_TEXT = {
  noTask: '未找到可用的扫描任务',
  noProject: '未选择项目，无法判断扫描完整性',
} as const;

/* ───────────────────────── 入口巡检 ───────────────────────── */

export type PatrolJobLike = {
  jobId: number;
  status?: string | null;
  totalCount?: number | null;
  confirmedCount?: number | null;
  resultSummary?: string | null;
};

const patrolStatus = (job: PatrolJobLike): string => String(job.status ?? '').toUpperCase();
const isPatrolRunning = (job: PatrolJobLike): boolean => ['PENDING', 'RUNNING'].includes(patrolStatus(job));
const hasPatrolResults = (job: PatrolJobLike): boolean =>
  (job.totalCount ?? 0) > 0 || patrolStatus(job) === 'SUCCESS';

/**
 * 展示哪一批：进行中的最新批次始终展示；没有结果的最新批次（例如 0 入口的失败批次）
 * 回退到最近一次有结果的批次，并标注最新一次尝试。与漏洞审计工作台的入口巡检摘要带同一规则。
 */
export const pickPatrolJob = <T extends PatrolJobLike>(
  jobs: ReadonlyArray<T> | null | undefined
): { job: T; latestAttempt: T | null } | null => {
  const list = jobs ?? [];
  if (list.length === 0) return null;
  const latest = list[0];
  const shown = isPatrolRunning(latest) || hasPatrolResults(latest) ? latest : list.find(hasPatrolResults) ?? null;
  if (!shown) return null;
  return { job: shown, latestAttempt: shown === latest ? null : latest };
};

export type PatrolCoverage = {
  confirmed: number | null;
  running: boolean;
  /** 清单总数 · 已审 · 未纳入；旧批次没有覆盖口径时为 null。 */
  coverage: { inventoryTotal: number; selected: number; reused: number; excluded: number; excludedParts: string } | null;
};

/** 最近批次的确认数与覆盖口径。旧批次摘要不是 JSON 时只有批次计数，覆盖口径为 null。 */
export const patrolCoverageOf = (job: PatrolJobLike | null | undefined): PatrolCoverage | null => {
  if (!job) return null;
  let parsed: Record<string, unknown> | null = null;
  if (job.resultSummary) {
    try {
      const raw: unknown = JSON.parse(job.resultSummary);
      parsed = isRecord(raw) ? raw : null;
    } catch {
      parsed = null;
    }
  }
  const coverageRaw = parsed && isRecord(parsed.coverage) ? parsed.coverage : null;
  const excluded = Array.isArray(coverageRaw?.excluded)
    ? coverageRaw.excluded.filter(isRecord).map((group) => ({
        reason: String(group.reason ?? ''),
        count: finiteInt(group.count) ?? 0,
      }))
    : [];
  const excludedTotal = excluded.reduce((sum, group) => sum + group.count, 0);
  return {
    confirmed: finiteInt(parsed?.confirmed) ?? finiteInt(job.confirmedCount),
    running: isPatrolRunning(job),
    coverage: coverageRaw
      ? {
          inventoryTotal: finiteInt(coverageRaw.inventoryTotal) ?? 0,
          selected: finiteInt(coverageRaw.selected) ?? finiteInt(job.totalCount) ?? 0,
          reused: finiteInt(coverageRaw.reused) ?? 0,
          excluded: excludedTotal,
          excludedParts: excluded
            .filter((group) => group.count > 0)
            .map((group) => `${group.reason} ${group.count}`)
            .join(' · '),
        }
      : null,
  };
};

/** 最近批次里"未纳入巡检"的入口数；取不到返回 null（调用方不显示覆盖缺口这一类）。 */
export const patrolExcludedOf = (job: PatrolJobLike | null | undefined): number | null =>
  patrolCoverageOf(job)?.coverage?.excluded ?? null;

/* ───────────────────────── ② 规模与变化 ───────────────────────── */

export type SeveritySplit = { key: string; label: string; count: number };

const SEVERITY_BUCKETS: Array<{ key: string; label: string; match: string[] }> = [
  { key: 'CRITICAL', label: '严重', match: ['CRITICAL'] },
  { key: 'HIGH', label: '高危', match: ['HIGH'] },
  { key: 'MEDIUM', label: '中危', match: ['MEDIUM', 'MODERATE'] },
  { key: 'LOW', label: '低危', match: ['LOW'] },
];

/** 四档严重程度分布；落在四档之外的（未分级）单列，不并进任何一档。 */
export const severitySplitOf = (rows: ReadonlyArray<{ severity?: string | null }>): SeveritySplit[] => {
  const counts = new Map<string, number>(SEVERITY_BUCKETS.map((bucket) => [bucket.key, 0]));
  let ungraded = 0;
  for (const row of rows) {
    const key = normalizeSeverity(row.severity);
    const bucket = SEVERITY_BUCKETS.find((item) => item.match.includes(key));
    if (bucket) counts.set(bucket.key, (counts.get(bucket.key) ?? 0) + 1);
    else ungraded += 1;
  }
  const split: SeveritySplit[] = SEVERITY_BUCKETS.map((bucket) => ({ key: bucket.key, label: bucket.label, count: counts.get(bucket.key) ?? 0 }));
  if (ungraded > 0) split.push({ key: 'UNGRADED', label: '未分级', count: ungraded });
  return split;
};

export type ScanChange =
  | { kind: 'none'; text: string }
  | { kind: 'unavailable'; text: string; reason: string }
  | {
      kind: 'ok';
      added: number;
      fixed: number;
      regressed: number;
      /** 用于"较上次（#488）"；任务列表取不到时为 undefined。 */
      previousTaskId?: number | null;
    };

/**
 * "较上次"的文案。后端在没有上一次扫描时会返回一组 0（不是缺失），
 * 所以判断"首扫"只能靠任务列表：`previousTaskId === null` 表示确认没有，`undefined` 表示取不到任务列表、无法确认。
 * 指标缺失或无法确认时写"已修复数无法计算"，不显示 0。
 */
export const describeScanChange = (input: {
  diffFromPrevious?: { added?: number; fixed?: number; regressed?: number } | null;
  previousTaskId?: number | null;
}): ScanChange => {
  const diff = input.diffFromPrevious;
  if (input.previousTaskId === null) {
    return { kind: 'none', text: '没有可对比的上一次扫描' };
  }
  const added = finiteInt(diff?.added);
  const fixed = finiteInt(diff?.fixed);
  const regressed = finiteInt(diff?.regressed);
  if (!diff || added == null || fixed == null || regressed == null) {
    return { kind: 'unavailable', text: '已修复数无法计算', reason: '对比指标缺失' };
  }
  if (added === 0 && fixed === 0 && regressed === 0 && input.previousTaskId === undefined) {
    return {
      kind: 'unavailable',
      text: '已修复数无法计算',
      reason: '取不到任务列表，无法确认有没有可对比的上一次扫描',
    };
  }
  return { kind: 'ok', added, fixed, regressed, previousTaskId: input.previousTaskId ?? null };
};

export const SCAN_CHANGE_FIXED_UNAVAILABLE = '已修复数无法计算';

/** 台账一行里"逾期"的说明：没有人设置过截止日期时，0 不代表都按期。 */
export const overdueTooltip = (overdue: number | null | undefined, anyDueDate: boolean | null): string => {
  if (overdue != null && overdue > 0) return '截止日期早于今天、且处理状态是待处理或已确认的台账条数';
  if (anyDueDate === false) return '目前没有台账设置截止日期；设置截止日期后开始统计';
  if (anyDueDate === true) return '当前没有超过截止日期的待处理或已确认漏洞';
  return '当前没有逾期；如尚未设置截止日期，设置后开始统计';
};

/* ───────────────────────── ③ 从这里开始 ───────────────────────── */

/**
 * "待你处理"的八个分组（结果体验 v2）：确认之前的三组（优先确认 / 有分歧 / 需人工判断）、
 * 确认之后的两站（待通报 / 待复测）、等机器的两组（待 AI 审计 / 待复核修复）、疑似误报。
 * 与 utils/nextStep 的 ACTIVE_STEPS 同源；卡片顺序按 NEXT_STEP_ORDER，只显示非零组。
 */
export const OVERVIEW_GROUPS: NextStep[] = ACTIVE_STEPS;

/** 处理状态是待处理的五个分组（待复核修复的状态是疑似已修复）；"台账里另有 N 条"沿用这一口径。 */
const OPEN_GROUPS: NextStep[] = ['priority_confirm', 'suspected_fp', 'divergent', 'needs_human', 'pending_ai'];

const REASON_ORDER = ['evidence', 'supply', 'uncertain', 'parse', 'infra'] as const;

export type GroupAction = { key: string; label: string };

export type GroupCardModel = {
  step: NextStep;
  label: string;
  description: string;
  count: number;
  /** 副行事实；服务端模式（只加载了部分行）下没有可精确计算的事实时为空。 */
  facts: string[];
  actions: GroupAction[];
};

/** 只取分组卡片需要的行字段；工作队列的 ScopeRow 结构上兼容。 */
export type GroupFactRow = {
  step: { step: string; ai?: string | null };
  severity?: string | null;
  inputSourceMark?: string | null;
  overdue?: boolean;
  vulnType?: string | null;
  title?: string | null;
  lastSeenFile?: string | null;
  absenceEvidenceCode?: string | null;
};

export type GroupCardsInput = {
  counts?: Record<string, number> | null;
  reasonCounts?: Record<string, number> | null;
  rows?: ReadonlyArray<GroupFactRow> | null;
  /** rows 是否覆盖范围内全部条目；服务端模式传 false。 */
  exact?: boolean;
};

/**
 * 每个分组的卡片动作。`key` 是动作通道：调用方可以按 key 单独接回调
 * （例如「去发起扫描」是发起扫描而不是切分组），没有单独通道时回落到切到该分组。
 */
const GROUP_ACTIONS: Record<NextStep, GroupAction[]> = {
  priority_confirm: [{ key: 'start', label: '开始 →' }],
  divergent: [{ key: 'start', label: '逐条看证据' }],
  needs_human: [{ key: 'start', label: '人工判断' }],
  pending_notify: [{ key: 'start', label: '去通报 →' }],
  pending_retest: [{ key: 'start', label: '去发起扫描 →' }],
  pending_ai: [{ key: 'start', label: '为本批发起 AI 审计 →' }],
  pending_reverify: [{ key: 'start', label: '去确认' }],
  suspected_fp: [
    { key: 'start', label: '逐条核对' },
    { key: 'batch_fp', label: '批量标误报…' },
  ],
  follow_up: [],
  disposed: [],
};

const priorityFacts = (rows: GroupFactRow[]): string[] => {
  const critical = rows.filter((row) => normalizeSeverity(row.severity) === 'CRITICAL').length;
  const web = rows.filter((row) => String(row.inputSourceMark ?? '').toUpperCase() === 'WEB').length;
  return [`严重 ${critical}`, `外部可达 ${web}`];
};

const suspectedFpFacts = (rows: GroupFactRow[]): string[] => {
  const sizes = new Map<string, number>();
  for (const row of rows) {
    const key = fixClusterKeyOf({
      id: 0,
      vulnType: row.vulnType,
      title: row.title,
      lastSeenFile: row.lastSeenFile,
    });
    sizes.set(key, (sizes.get(key) ?? 0) + 1);
  }
  const largest = Math.max(0, ...sizes.values());
  const facts = [`${sizes.size} 个修复点`];
  if (largest >= 2) facts.push(`最大一处可覆盖 ${largest} 条`);
  return facts;
};

const divergentFacts = (rows: GroupFactRow[]): string[] => {
  const aiYes = rows.filter((row) => row.step.ai === 'vulnerable').length;
  const aiNo = rows.filter((row) => row.step.ai === 'not_vulnerable').length;
  const parts: string[] = [];
  if (aiYes > 0) parts.push(`AI 认为成立 ${aiYes}`);
  if (aiNo > 0) parts.push(`AI 认为不成立 ${aiNo}`);
  return parts;
};

const reasonFacts = (reasonCounts?: Record<string, number> | null): string[] => {
  const facts: string[] = [];
  for (const bucket of REASON_ORDER) {
    const count = finiteInt(reasonCounts?.[bucket]) ?? 0;
    if (count > 0) facts.push(`${NEXT_STEP_REASON_LABELS[bucket]} ${count}`);
  }
  return facts;
};

const reverifyFacts = (rows: GroupFactRow[]): string[] => {
  let batchable = 0;
  let manual = 0;
  for (const row of rows) {
    const level = absenceEvidenceLevel(row.absenceEvidenceCode);
    if (level === 'strong' || level === 'medium') batchable += 1;
    else manual += 1;
  }
  const facts: string[] = [];
  if (batchable > 0) facts.push(`证据强或中 ${batchable} 条，可批量确认`);
  if (manual > 0) facts.push(`证据弱或无法判断 ${manual} 条，需逐条确认`);
  return facts;
};

/** 八个分组的卡片模型：计数、说明、一个副行事实、动作。计数与工作队列读同一份 `counts`。 */
export const buildGroupCards = (input: GroupCardsInput): GroupCardModel[] => {
  const counts = input.counts ?? {};
  const rows = input.rows ?? [];
  const exact = input.exact !== false;
  const cards: GroupCardModel[] = [];
  for (const step of NEXT_STEP_ORDER) {
    if (!OVERVIEW_GROUPS.includes(step)) continue;
    const own = exact ? rows.filter((row) => row.step?.step === step) : [];
    const count = finiteInt(counts[step]) ?? 0;
    const facts: string[] = [];
    // 副行事实只在行覆盖了全部范围时才精确；服务端模式宁可不显示，也不给半截数字
    if (exact && step === 'priority_confirm') facts.push(...priorityFacts(own));
    if (exact && step === 'suspected_fp') facts.push(...suspectedFpFacts(own));
    if (exact && step === 'divergent') facts.push(...divergentFacts(own));
    if (step === 'needs_human') facts.push(...reasonFacts(input.reasonCounts));
    if (exact && step === 'pending_reverify') facts.push(...reverifyFacts(own));
    const overdue = own.filter((row) => row.overdue === true).length;
    if (step !== 'pending_reverify' && overdue > 0) facts.push(`逾期 ${overdue}`);
    cards.push({
      step,
      label: NEXT_STEP_LABELS[step],
      description: NEXT_STEP_DESCRIPTIONS[step],
      count,
      facts,
      actions: count > 0 ? GROUP_ACTIONS[step] : [],
    });
  }
  return cards;
};

/* ─────────────── ③ 从这里开始：三个决定 + 一行状态 ─────────────── */

/** 人要做的决定只有三种：确认、判断、判误报。其余分组不是人在判断，收成一行状态。 */
export type DecisionCard = {
  key: 'confirm' | 'judge' | 'reject';
  title: string;
  description: string;
  /** 成员分组计数之和。 */
  count: number;
  facts: string[];
  /** 卡片动作切到哪个分组：成员分组里第一个非零的；全为 0 时为 null。 */
  openStep: NextStep | null;
  actions: GroupAction[];
};

/** 状态行的一项：在等别人（等修复、等同步）或等机器（等 AI 审计），以及复测后要人确认的修复。 */
export type StatusLineItem = {
  step: NextStep;
  label: string;
  count: number;
  action: GroupAction;
};

export type DecisionView = {
  cards: DecisionCard[];
  status: StatusLineItem[];
  /** 首屏的「待处理」= 三张决定卡 + 复测后待确认（都是人要做的判断）。 */
  actionable: number;
};

/**
 * 八个分组 → 三张决定卡 + 一行状态。
 * 「有分歧」并入「需判断」：两者都是机器定不了、要人看证据，只是提示语不同；
 * 「待复测」「待通报」「待 AI 审计」不是人在判断，放在状态行里带动作。
 */
export const buildDecisionView = (cards: GroupCardModel[]): DecisionView => {
  const cardOf = (step: NextStep): GroupCardModel | undefined => cards.find((card) => card.step === step);
  const countOf = (step: NextStep): number => finiteInt(cardOf(step)?.count) ?? 0;

  const judgeFacts = [...(cardOf('needs_human')?.facts ?? [])];
  if (countOf('divergent') > 0) judgeFacts.push(`其中 AI 与引擎判断不一致 ${countOf('divergent')}`);

  const decisionCards: DecisionCard[] = [
    {
      key: 'confirm',
      title: '待确认',
      description: '引擎和 AI 都认为成立，等你点头后指派',
      count: countOf('priority_confirm'),
      facts: cardOf('priority_confirm')?.facts ?? [],
      openStep: countOf('priority_confirm') > 0 ? 'priority_confirm' : null,
      actions: [{ key: 'start', label: '开始 →' }],
    },
    {
      key: 'judge',
      title: '需判断',
      description: 'AI 定不了，需要你看证据后决定',
      count: countOf('needs_human') + countOf('divergent'),
      facts: judgeFacts,
      openStep: countOf('needs_human') > 0 ? 'needs_human' : countOf('divergent') > 0 ? 'divergent' : null,
      actions: [{ key: 'start', label: '人工判断' }],
    },
    {
      key: 'reject',
      title: '疑似误报',
      description: NEXT_STEP_DESCRIPTIONS.suspected_fp,
      count: countOf('suspected_fp'),
      facts: cardOf('suspected_fp')?.facts ?? [],
      openStep: countOf('suspected_fp') > 0 ? 'suspected_fp' : null,
      actions: GROUP_ACTIONS.suspected_fp,
    },
  ];

  const statusSpecs: Array<{ step: NextStep; label: string }> = [
    { step: 'pending_retest', label: '等修复后复测' },
    { step: 'pending_reverify', label: '复测后待你确认' },
    { step: 'pending_notify', label: '待同步到漏洞运营' },
    { step: 'pending_ai', label: '等 AI 审计' },
  ];
  const status: StatusLineItem[] = statusSpecs
    .map((spec) => ({ ...spec, count: countOf(spec.step), action: GROUP_ACTIONS[spec.step][0] }))
    .filter((item) => item.count > 0 && item.action);

  const reverify = countOf('pending_reverify');
  return {
    cards: decisionCards,
    status,
    actionable: decisionCards.reduce((sum, card) => sum + card.count, 0) + reverify,
  };
};

/* ─────────────── 扫描新鲜度 ─────────────── */

/** 结果超过这个天数就算不新鲜：首屏提醒，并给出重新扫描 */
export const SCAN_STALE_DAYS = 30;

const DAY_MS = 86_400_000;

/** 距上次扫描过了几天（完整天数，向下取整）；时间取不到为 null。 */
export const scanAgeDays = (finishedAt: string | null | undefined, now: number = Date.now()): number | null => {
  if (!finishedAt) return null;
  const time = new Date(finishedAt).getTime();
  if (!Number.isFinite(time)) return null;
  return Math.max(0, Math.floor((now - time) / DAY_MS));
};

/** 首屏那句「距上次扫描 …」。 */
export const scanFreshnessText = (days: number | null): string => {
  if (days == null) return '扫描时间取不到';
  if (days === 0) return '今天刚扫';
  if (days === 1) return '昨天扫的';
  return `距上次扫描 ${days} 天`;
};

/* ───────────────────────── 台账里另有 N 条 ───────────────────────── */

/**
 * "台账里另有 N 条待处理不在本次检出中"：台账全部待处理 − 本次检出里的待处理。
 * 本次检出里的待处理 = 待处理的五个分组之和（与分组卡片同一份计数）；取不到台账待处理数时返回 null。
 */
export const computeLedgerOverflow = (input: {
  triageOpen?: number | null;
  counts?: Record<string, number> | null;
}): { openInTask: number; otherOpen: number } | null => {
  const triageOpen = finiteInt(input.triageOpen);
  if (triageOpen == null) return null;
  const openInTask = OPEN_GROUPS.reduce((sum, step) => sum + (finiteInt(input.counts?.[step]) ?? 0), 0);
  return { openInTask, otherOpen: Math.max(0, triageOpen - openInTask) };
};

export const ledgerOverflowText = (otherOpen: number): string =>
  `另有 ${otherOpen} 条以前报出、这次没再报出，仍待处理`;

/* ───────────────────────── 文本下载 ───────────────────────── */

/** 把文本当文件下载（CSV 等）；浏览器端专用。 */
export const downloadTextFile = (filename: string, content: string, mime = 'text/csv;charset=utf-8'): void => {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
};

/* ───────────────────────── 复测结论 ───────────────────────── */

/** 复测三态的固定词表；不出现「通过 / 已验证」。 */
export const RETEST_CONCLUSION_LABELS: Record<RetestConclusion, string> = {
  not_detected: '未再检出',
  detected: '再次检出',
  undetermined: '无法判定',
};

export const RETEST_FIXED_SENTENCE = '复测只回答"这次有没有再检出"，不等于已修复。';
export const RETEST_NOT_DETECTED_SENTENCE = '逐条确认后才记为已修复';
export const RETEST_UNDETERMINED_SENTENCE = '仍在待复测，请核对扫描范围后重扫';

/** 未再检出的证据等级分布：强 / 中 / 弱 / 无法判断。 */
export type RetestEvidenceSplit = { strong: number; medium: number; weak: number; unknown: number };

export const retestEvidenceSplit = (items: ReadonlyArray<RetestSummaryItem>): RetestEvidenceSplit => {
  const split: RetestEvidenceSplit = { strong: 0, medium: 0, weak: 0, unknown: 0 };
  for (const item of items) {
    const key = String(item.evidenceLevel ?? '').trim().toLowerCase();
    if (key === 'strong' || key === 'medium' || key === 'weak') split[key] += 1;
    else split.unknown += 1;
  }
  return split;
};

/** 复测行的标题：中文类型名优先，没有类型映射时用标题；都没有时给编号。 */
export const retestItemTitle = (item: RetestSummaryItem): string => {
  const type = String(item.vulnType ?? '').trim();
  if (type) {
    const label = getVulnerabilityTypeLabel(type);
    if (label && label !== type) return label;
  }
  const title = String(item.title ?? '').trim();
  return title || item.vulnNo || `#${item.findingId}`;
};

/** 复测行的落点：标题里的「类名:L行」（后端轻量行没有位置快照）；解析不出如实写未记录。 */
export const retestItemLocation = (item: RetestSummaryItem): { text: string; exact: boolean } => {
  const match = String(item.title ?? '').trim().match(/^(.+?):L(\d+)/);
  if (match) return { text: `${match[1]}:L${match[2]}`, exact: false };
  return { text: '位置未记录', exact: false };
};

const startOfDayMs = (date: Date): number => new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();

/** 复测行的逾期天数：有截止日期、早于今天、且状态是待处理或已确认；否则 null。 */
export const retestOverdueDays = (dueDate?: string | null, status?: string | null, today: Date = new Date()): number | null => {
  const raw = String(dueDate ?? '').trim();
  if (!raw) return null;
  const normalized = String(status ?? 'open').trim().toLowerCase();
  if (normalized !== 'open' && normalized !== 'confirmed') return null;
  const due = Date.parse(raw.length <= 10 ? `${raw}T00:00:00` : raw);
  if (!Number.isFinite(due)) return null;
  const diff = startOfDayMs(today) - startOfDayMs(new Date(due));
  return diff > 0 ? Math.round(diff / 86400000) : null;
};

const csvCell = (value: unknown): string => {
  const text = value == null ? '' : String(value);
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
};

/**
 * 复测结论 CSV（带 BOM，Excel 直接打开不乱码）。列固定：
 * 结论 / 漏洞编号 / 类型 / 严重程度 / 落点 / 负责人 / 截止日期 / 发起复测时间 / 证据等级 / 原因。
 * 首行是三态小计的注释；这是导出用的独立实现，不改队列的 buildCsv。
 */
export const buildRetestCsv = (summary: RetestSummary, severityLabelOf: (severity?: string | null) => string): string => {
  const header = ['结论', '漏洞编号', '类型', '严重程度', '落点', '负责人', '截止日期', '发起复测时间', '证据等级', '原因'];
  const rows = summary.items.map((item) => {
    const evidence = String(item.evidenceLevel ?? '').trim().toLowerCase();
    const evidenceLabel =
      evidence === 'strong' ? '证据强' : evidence === 'medium' ? '证据中' : evidence === 'weak' ? '证据弱' : evidence ? evidence : '';
    return [
      RETEST_CONCLUSION_LABELS[item.conclusion] ?? item.conclusion,
      item.vulnNo || `#${item.findingId}`,
      retestItemTitle(item),
      severityLabelOf(item.severity),
      retestItemLocation(item).text,
      item.assigneeName ?? '',
      item.dueDate ?? '',
      item.retestRequestedAt ?? '',
      evidenceLabel,
      item.reason ?? '',
    ]
      .map(csvCell)
      .join(',');
  });
  const comment = `# 复测结论 · 共 ${summary.total} 条：未再检出 ${summary.notDetected} · 再次检出 ${summary.detected} · 无法判定 ${summary.undetermined}`;
  return `\uFEFF${comment}\n${header.map(csvCell).join(',')}\n${rows.join('\n')}`;
};

/** 看板 / 待复核行的标题兜底：headline 是裸类型码（如 SQL_INJECTION、带去重后缀的 CODE_EXECUTION-2）时换成中文名。 */
const TYPE_CODE_TEXT = /^[A-Z][A-Z0-9_]{2,}(?:-\d+)?$/;

export const vulnerabilityHeadlineText = (text?: string | null): string => {
  const trimmed = String(text ?? '').trim();
  if (!trimmed) return '';
  return TYPE_CODE_TEXT.test(trimmed) ? vulnerabilityTypeLabelOfTitlePart(trimmed) : trimmed;
};

/** 自动生成的标题形如「类.方法:行.类型」，与工作队列（queueModel.rowHeadline）同一种解析。 */
const AUTO_TITLE_PARTS = /^(.+?):(L\d+)(?:\.(.*))?$/s;

/**
 * 自动生成标题的展示拆分：类型名作主标题（换成中文名），类.方法:行作副行落点。
 * 不是这种形状返回 null，由调用方按自己的标题格式解析。
 */
export const autoTitleDisplay = (
  text?: string | null
): { headline: string; subtitle: string } | null => {
  const match = String(text ?? '').trim().match(AUTO_TITLE_PARTS);
  if (!match) return null;
  const typePart = (match[3] || '').trim();
  if (!typePart) return null;
  return { headline: vulnerabilityHeadlineText(typePart), subtitle: `${match[1].trim()}:${match[2]}` };
};

/* ───────────────────────── 待复核修复：证据与落点 ───────────────────────── */

export type AbsenceEvidenceLevel = 'strong' | 'medium' | 'weak' | 'unknown';

/** 证据等级：强 = 落点文件已删除 / 依赖包已移除；中 = 有改动；弱 = 未变；其余无法判断。 */
export const absenceEvidenceLevel = (code?: string | null): AbsenceEvidenceLevel => {
  const key = String(code ?? '').trim().toUpperCase();
  if (key === 'FILE_DELETED' || key === 'PACKAGE_REMOVED') return 'strong';
  if (key === 'FILE_MODIFIED' || key === 'PACKAGE_CHANGED') return 'medium';
  if (key === 'FILE_UNCHANGED' || key === 'PACKAGE_UNCHANGED') return 'weak';
  return 'unknown';
};

export const ABSENCE_LEVEL_LABELS: Record<AbsenceEvidenceLevel, string> = {
  strong: '证据强',
  medium: '证据中',
  weak: '证据弱',
  unknown: '无法判断',
};

const ABSENCE_CODE_LABELS: Record<string, string> = {
  FILE_DELETED: '落点文件已删除',
  FILE_MODIFIED: '落点文件已修改',
  FILE_UNCHANGED: '落点文件未变',
  PACKAGE_UNCHANGED: '组件版本未变',
  PACKAGE_CHANGED: '组件版本已变',
  PACKAGE_REMOVED: '依赖包已移除',
};

/** 用户语言的证据等级说明；后端的 UNKNOWN 文案是内部叫法，这里不透传。 */
export const absenceEvidenceLabel = (code?: string | null, backendLabel?: string | null): string => {
  const key = String(code ?? '').trim().toUpperCase();
  if (key && ABSENCE_CODE_LABELS[key]) return ABSENCE_CODE_LABELS[key];
  const fallback = String(backendLabel ?? '').trim();
  if (key && fallback && !fallback.includes('证据未知')) return fallback;
  return ABSENCE_LEVEL_LABELS.unknown;
};

const ABSENCE_CODE_EXPLANATIONS: Record<string, string> = {
  FILE_DELETED: '上次报出的文件在本次制品中已不存在，修复可能性高',
  FILE_MODIFIED: '落点文件有改动，可能已修复，请核对',
  FILE_UNCHANGED: '落点文件未变，无法区分真修复与检测丢失，请人工确认',
  PACKAGE_REMOVED: '依赖包已移除，修复可能性高',
  PACKAGE_CHANGED: '依赖版本有改动，可能已修复，请核对',
  PACKAGE_UNCHANGED: '依赖版本未变，无法区分真修复与检测丢失，请人工确认',
};

/** 一句用户语言的解释：按证据码说清"为什么可能已修复"或"为什么必须人工确认"。 */
export const absenceEvidenceExplanation = (code?: string | null): string =>
  ABSENCE_CODE_EXPLANATIONS[String(code ?? '').trim().toUpperCase()] ??
  '无法判断是否修复，请人工确认';

/** 弱或未知证据时，确认前必须说清的一句话。 */
export const REVERIFY_MANUAL_CONFIRM_TEXT = '证据不足以确认修复：请先人工核对代码，再决定是否标记为已修复。';

/** "自任务 #N 起未再报出 · 连续 M 次"；没有缺席任务时返回空串。 */
export const absenceLine = (row: Pick<ProjectFindingRow, 'lastAbsentTaskId' | 'absentCount'>): string => {
  const parts: string[] = [];
  if (row.lastAbsentTaskId) parts.push(`自任务 #${row.lastAbsentTaskId} 起未再报出`);
  if ((finiteInt(row.absentCount) ?? 0) > 1) parts.push(`连续 ${row.absentCount} 次`);
  return parts.join(' · ');
};

export type PendingLocation = { text: string; tooltip?: string };

type LocationSource = Parameters<typeof findingLocation>[0];

/**
 * 待复核行的落点及说明。位置快照优先；其次是标题里解析出的"类名:行号"（没有文件路径）；
 * 都没有时如实写"位置未记录"，并在悬停说明里讲清原因。
 */
export const pendingLocation = (row: LocationSource): PendingLocation => {
  const location = findingLocation(row);
  if (location.exact) return { text: location.text };
  if (location.text === '位置未记录') {
    return { text: location.text, tooltip: '位置未记录：这条漏洞没有保存落点，无法直接定位到代码' };
  }
  if (location.text === '入口巡检发现') {
    return { text: location.text, tooltip: '入口巡检发现没有代码落点，以入口为准' };
  }
  return { text: location.text, tooltip: '位置来自标题解析，没有文件路径' };
};

/* ───────────────────────── 版本对比 ───────────────────────── */

export type DiffRow = Record<string, unknown> & {
  findingId?: number | null;
  id?: number | null;
  kind?: string | null;
  severity?: string | null;
  title?: string | null;
  vulnNo?: string | null;
  file?: string | null;
  line?: number | string | null;
  methodName?: string | null;
  type?: string | null;
  vulnId?: string | null;
  packageName?: string | null;
  version?: string | null;
  module?: string | null;
  previousStatus?: string | null;
  lifecycleStatus?: string | null;
  comparisonStatus?: string | null;
};

export const asDiffRows = (list: unknown): DiffRow[] =>
  Array.isArray(list) ? list.filter((row): row is DiffRow => isRecord(row)) : [];

const text = (value: unknown): string => (typeof value === 'string' || typeof value === 'number') && String(value).trim() ? String(value).trim() : '';

export type DiffRowLocation = { text: string; exact: boolean };

/** 对比行落点：代码漏洞 文件:行 · 方法；组件风险 包@版本 · 漏洞编号；都没有时如实写"位置未记录"。 */
export const diffRowLocation = (row: DiffRow): DiffRowLocation => {
  const kind = String(row.kind ?? '').toLowerCase();
  if (kind === 'sca') {
    const pkg = [text(row.packageName), text(row.version) ? `@${text(row.version)}` : ''].join('');
    const parts = [pkg, text(row.vulnId)].filter(Boolean);
    return parts.length > 0 ? { text: parts.join(' · '), exact: true } : { text: '位置未记录', exact: false };
  }
  const file = text(row.file);
  const line = text(row.line);
  const method = text(row.methodName) || text(row.module);
  if (!file && !method) return { text: '位置未记录', exact: false };
  const head = file ? `${file}${line ? `:L${line}` : ''}` : '';
  return { text: [head, method].filter(Boolean).join(' · '), exact: Boolean(file) };
};

/** 中文名优先（漏洞类型 → 词表），没有映射时用标题；都没有时用类型码，不编造名字。 */
export const diffRowTitle = (row: DiffRow, ledgerTitle?: string | null): string => {
  const type = text(row.type);
  if (type) {
    const label = getVulnerabilityTypeLabel(type);
    if (label && label !== type) return label;
  }
  return text(row.title) || text(ledgerTitle) || type || '未命名漏洞';
};

/** 统一编号：对比行自带（后端补齐后）→ 台账行 → 回退 #台账 id。 */
export const diffRowVulnNo = (row: DiffRow, ledgerVulnNo?: string | null): string => {
  const no = text(row.vulnNo) || text(ledgerVulnNo);
  if (no) return no;
  return row.findingId != null ? `#${row.findingId}` : '—';
};

export type DiffTypeCount = { type: string; label: string; count: number };

/** 按漏洞类型聚合（"新增"的计数行）；条数降序，同数按名称。 */
export const aggregateDiffByType = (rows: ReadonlyArray<DiffRow>): DiffTypeCount[] => {
  const counts = new Map<string, DiffTypeCount>();
  for (const row of rows) {
    const type = text(row.type) || '未分类';
    const existing = counts.get(type);
    if (existing) existing.count += 1;
    else counts.set(type, { type, label: type === '未分类' ? type : diffRowTitle(row), count: 1 });
  }
  return [...counts.values()].sort((left, right) => right.count - left.count || left.label.localeCompare(right.label, 'zh-CN'));
};

/** "已修复"里由系统凭强证据自动确认的：状态已修复，且最后一次状态变更是扫描合并写入的。 */
export const isSystemAutoConfirmed = (row: {
  status?: string | null;
  resolutionType?: string | null;
  lastStatusChangedBy?: string | null;
  autoConfirmed?: boolean | null;
}): boolean =>
  row.autoConfirmed === true ||
  (String(row.status ?? '').toLowerCase() === 'fixed' && String(row.lastStatusChangedBy ?? '') === 'scan_merge');

/** 已修复行的处理状态来源（previousStatus / 当前状态）→ 用户语言；没有字段时返回 null，不猜。 */
export const describePreviousStatus = (previousStatus?: string | null): string | null => {
  const key = String(previousStatus ?? '').trim().toLowerCase();
  if (!key) return null;
  const labels: Record<string, string> = {
    open: '上次待处理',
    confirmed: '上次已确认',
    fixed_candidate: '上次疑似已修复',
    false_positive: '上次误报',
    fixed: '上次已修复',
    ignored: '上次已忽略',
    risk_accepted: '上次风险接受',
  };
  return labels[key] ?? `上次状态：${key}`;
};

export type ComparabilityTag = { key: string; label: string; tone: 'same' | 'diff' | 'warn' | 'neutral' };

const clipMiddle = (value: string, max = 18): string =>
  value.length > max ? `${value.slice(0, Math.ceil(max / 2))}…${value.slice(-Math.floor(max / 2))}` : value;

const SCAN_TYPE_LABELS: Record<string, string> = { full: '全量', incremental: '增量' };

/** 可比性标签：两个任务的引擎、分支、制品哈希、修订与扫描方式——字段有什么就显示什么，没有的不显示。 */
export const buildComparabilityTags = (
  base: Pick<ScanTaskRecord, 'engine' | 'branchName' | 'artifactSha256' | 'revision' | 'scanType'> | null | undefined,
  target: Pick<ScanTaskRecord, 'engine' | 'branchName' | 'artifactSha256' | 'revision' | 'scanType'> | null | undefined
): ComparabilityTag[] => {
  const tags: ComparabilityTag[] = [];
  const bEngine = base?.engine ?? null;
  const tEngine = target?.engine ?? null;
  if (bEngine || tEngine) {
    if (bEngine && tEngine && !sameEngineFamily(bEngine, tEngine)) {
      tags.push({ key: 'engine', label: `引擎不同：${analysisEngineLabel(bEngine)} → ${analysisEngineLabel(tEngine)}`, tone: 'diff' });
    } else {
      tags.push({ key: 'engine', label: `同引擎 · ${analysisEngineLabel(tEngine || bEngine)}`, tone: 'same' });
    }
  }
  const bBranch = String(base?.branchName ?? '').trim();
  const tBranch = String(target?.branchName ?? '').trim();
  if (bBranch && tBranch) {
    tags.push(
      bBranch === tBranch
        ? { key: 'branch', label: `同分支 · ${clipMiddle(bBranch)}`, tone: 'same' }
        : { key: 'branch', label: `分支不同：${clipMiddle(bBranch)} → ${clipMiddle(tBranch)}`, tone: 'diff' }
    );
  }
  const bSha = String(base?.artifactSha256 ?? '').trim();
  const tSha = String(target?.artifactSha256 ?? '').trim();
  if (bSha && tSha) {
    tags.push(
      bSha.toLowerCase() === tSha.toLowerCase()
        ? { key: 'artifact', label: '制品相同', tone: 'warn' }
        : { key: 'artifact', label: '制品不同', tone: 'same' }
    );
  }
  const bRev = String(base?.revision ?? '').trim();
  const tRev = String(target?.revision ?? '').trim();
  if (bRev && tRev && bRev.toLowerCase() !== tRev.toLowerCase()) {
    tags.push({ key: 'revision', label: `修订 ${clipMiddle(bRev, 12)} → ${clipMiddle(tRev, 12)}`, tone: 'neutral' });
  }
  const bScan = SCAN_TYPE_LABELS[String(base?.scanType ?? '').trim().toLowerCase()];
  const tScan = SCAN_TYPE_LABELS[String(target?.scanType ?? '').trim().toLowerCase()];
  if (bScan && tScan && base && target) {
    tags.push({ key: 'scanType', label: `基线${bScan} · 本次${tScan}`, tone: 'neutral' });
  }
  return tags;
};

export const DIFF_BASELINE_UNAVAILABLE_TEXT = '基线不可得，已修复数不可信';

/** 重开 = 上次已结案（已修复、误报、已忽略等）的漏洞本次又报出；行上会写明上次的状态。 */
export const DIFF_REGRESSED_TEXT = '上次已结案（已修复、误报等），本次又报出';

/** 对比接口出错（400 / 404 / 409 等）→ 一句用户语言；后端带 `message` 时附在后面。 */
export const describeDiffError = (err: unknown): { title: string; detail?: string } => {
  const status = errorStatus(err);
  const detail = diffErrorDetail(err);
  if (status === 400) return { title: '两次任务不可比：分析引擎不同、是同一个任务，或其中之一不是正式扫描。', detail };
  if (status === 404) return { title: '任务不存在，或已不属于该项目。', detail };
  if (status === 409) return { title: '任务尚未成功完成，无法对比；请选择已成功完成的扫描。', detail };
  if (status === 401 || status === 403) return { title: '没有权限查看这次对比。' };
  return { title: '版本对比取不到，请稍后重试。', detail: detail ?? (err instanceof Error && err.message ? err.message : undefined) };
};

/** 确认 / 驳回失败的用户语言：403 是没有处置权限，400 多半是这条已被别人处置过。 */
export const describeDisposeError = (err: unknown): string => {
  const status = errorStatus(err);
  if (status === 403) return '没有处置权限：服务端拒绝了这次操作';
  if (status === 401) return '登录已过期，请重新登录后再操作';
  if (status === 400) return '这条漏洞已不在待复核修复里，可能刚被处置过，请刷新后重试';
  if (status === 404) return '没有找到这条漏洞，可能已被删除';
  const detail = backendDetail(err);
  return `处置没有成功：${detail ?? (status != null ? `服务端返回 ${status}` : '网络请求失败，请检查连接后重试')}`;
};

/* ───────────────────────── 待复核修复：排序与分页 ───────────────────────── */

const PENDING_SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
const PENDING_EVIDENCE_RANK: Record<AbsenceEvidenceLevel, number> = { strong: 0, medium: 1, weak: 2, unknown: 3 };

/** 待复核行的顺序：严重程度 → 证据强 → 最近未再报出的任务。 */
export const sortPendingRows = <T extends ProjectFindingRow>(rows: ReadonlyArray<T>): T[] =>
  [...rows].sort(
    (left, right) =>
      (PENDING_SEVERITY_RANK[normalizeSeverity(left.severity)] ?? 9) - (PENDING_SEVERITY_RANK[normalizeSeverity(right.severity)] ?? 9) ||
      PENDING_EVIDENCE_RANK[absenceEvidenceLevel(left.absenceEvidenceCode)] -
        PENDING_EVIDENCE_RANK[absenceEvidenceLevel(right.absenceEvidenceCode)] ||
      (finiteInt(right.lastAbsentTaskId) ?? 0) - (finiteInt(left.lastAbsentTaskId) ?? 0) ||
      (left.id ?? 0) - (right.id ?? 0)
  );
