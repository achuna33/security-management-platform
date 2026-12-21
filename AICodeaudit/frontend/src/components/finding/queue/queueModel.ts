/**
 * 工作队列的纯函数模型：分组、筛选、排序、选择规则、修复点折叠、CSV 行、服务端模式参数。
 *
 * 这里不做任何请求、不碰 React；界面只负责把结果画出来，规则全部可以单测。
 * 「下一步」一律用范围层已派生好的 `row.step`，不在这里重新判定——队列、概览、详情同源。
 */
import type { FindingListParams } from '../../../api/findings';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import type { ProjectFindingRow } from '../../../types/finding';
import { fixClusterKeyOf } from '../../../utils/fixCluster';
import {
  aiVerdictLabel,
  ENGINE_VERDICT_LABELS,
  isOverdue,
  NEXT_STEP_DESCRIPTIONS,
  NEXT_STEP_LABELS,
  notifyStatusLabel,
  notifyStatusShown,
  resolveNextStep,
  suggestedOrderKey,
  type EngineVerdict,
  type NextStep,
} from '../../../utils/nextStep';
import { normalizeSeverity, severityLabel } from '../../../utils/severityDisplay';
import { VULNERABILITY_STATUS_OPTIONS, vulnerabilityStatusLabel } from '../../../utils/vulnerabilityStatus';
import { getVulnerabilityTypeLabel, vulnerabilityTypeLabelOfTitlePart } from '../../../utils/vulnerabilityTypeDisplay';
import { findingLocation, reachLabel } from '../primitives/labels';
import {
  FOLDED_GROUP_STEPS,
  MAX_BATCH,
  NEEDS_REVIEW_ONE_BY_ONE,
  NO_SNAPSHOT_AI_TOOLTIP,
  QUEUE_GROUP_ORDER,
} from './queueVocabulary';
import {
  type QueueFilters,
  type QueueGroup,
  type QueueScopeKind,
  type QueueSortKey,
  type SimpleQueueSortKey,
} from './queueTypes';

// ---------------------------------------------------------------------------
// 分组
// ---------------------------------------------------------------------------

const VALID_STATUSES = new Set<string>(VULNERABILITY_STATUS_OPTIONS.map((item) => item.key));
/** 合法的分组键：八个待处理分组（QUEUE_GROUP_ORDER）加折叠的两组（follow_up / disposed），与 NEXT_STEP_ORDER 同源覆盖全部 10 个。 */
const VALID_STEPS = new Set<string>([...QUEUE_GROUP_ORDER, ...FOLDED_GROUP_STEPS]);

// ---------------------------------------------------------------------------
// 范围
// ---------------------------------------------------------------------------

/** 解析 props 的 `initialScope` / URL `scope`：只认 task 与 all，其余返回 null。 */
export const readQueueScope = (value: string | null): QueueScopeKind | null => (value === 'task' || value === 'all' ? value : null);

/**
 * 队列范围的初值：props 指定的 > 地址里的 > 默认「本次扫描检出」。
 * 默认值不看当前任务号在不在：任务号是页面异步加载来的，挂载那一刻多半还没到。
 * 拿它当依据，直接用地址进来的（应用列表「查看扫描结果」、旧链接 ?tab=defect）就都落到了全部台账，
 * 和从页头点「漏洞」进去不一样。没有任务的情况由页面的 effectiveScope 退回全部台账。
 */
export const initialQueueScope = (fromProps: QueueScopeKind | undefined, fromUrl: string | null): QueueScopeKind =>
  fromProps ?? readQueueScope(fromUrl) ?? 'task';

/** 项目未开启 AI 审计时「需人工判断」组的附注：说清是引擎判不了，不是没人看。 */
export const NEEDS_HUMAN_NO_AI_NOTE = '项目未开启 AI 审计，引擎无法判定';

export const stepGroup = (step: NextStep): QueueGroup => ({ kind: 'step', step });
export const statusGroup = (status: string): QueueGroup => ({ kind: 'status', status });

export const groupKeyOf = (group: QueueGroup): string => (group.kind === 'step' ? group.step : `status:${group.status}`);

export const groupLabel = (group: QueueGroup): string =>
  group.kind === 'step' ? NEXT_STEP_LABELS[group.step] : vulnerabilityStatusLabel(group.status);

/** 解析 `initialGroup` / URL `group`：非法值返回 null，由调用方回退到默认分组。 */
export const parseGroupKey = (key?: string | null): QueueGroup | null => {
  const text = (key || '').trim();
  if (!text) return null;
  if (text.startsWith('status:')) {
    const status = text.slice('status:'.length);
    return VALID_STATUSES.has(status) ? statusGroup(status) : null;
  }
  return VALID_STEPS.has(text) ? stepGroup(text as NextStep) : null;
};

export type GroupOption = {
  group: QueueGroup;
  key: string;
  label: string;
  count: number;
  description: string;
  /** 「通报后待跟进 / 已结案」：只在全部台账（含跨项目）范围出现，默认收起。 */
  folded: boolean;
};

export const groupDescription = (group: QueueGroup, aiAuditEnabled: boolean): string => {
  if (group.kind === 'status') return `处理状态为「${vulnerabilityStatusLabel(group.status)}」的台账项。`;
  if (group.step === 'needs_human' && !aiAuditEnabled) {
    return `${NEXT_STEP_DESCRIPTIONS.needs_human}（${NEEDS_HUMAN_NO_AI_NOTE}）`;
  }
  return NEXT_STEP_DESCRIPTIONS[group.step];
};

const toOption = (group: QueueGroup, count: number, aiAuditEnabled: boolean, folded = false): GroupOption => ({
  group,
  key: groupKeyOf(group),
  label: groupLabel(group),
  count,
  description: groupDescription(group, aiAuditEnabled),
  folded,
});

/** 队列分组的先后（项目未开启 AI 审计时没有「待 AI 审计」组）。 */
export const visibleQueueSteps = (aiAuditEnabled: boolean): NextStep[] =>
  QUEUE_GROUP_ORDER.filter((step) => step !== 'pending_ai' || aiAuditEnabled);

/**
 * 分组下拉的条目：八个待处理分组按建议顺序排列（task 与 all 范围一致）；
 * 「通报后待跟进 / 已结案」只在全部台账（scope !== 'task'）范围出现，默认折叠在展开入口后面。
 */
export const queueGroupOptions = (
  counts: Record<string, number>,
  scope: QueueScopeKind,
  aiAuditEnabled: boolean
): GroupOption[] => {
  const options = visibleQueueSteps(aiAuditEnabled).map((step) => toOption(stepGroup(step), counts[step] ?? 0, aiAuditEnabled));
  if (scope !== 'task') {
    for (const step of FOLDED_GROUP_STEPS) {
      options.push(toOption(stepGroup(step), counts[step] ?? 0, aiAuditEnabled, true));
    }
  }
  return options;
};

/** 当前分组在范围里的条数：服务端模式下按处理状态分组没有聚合计数，如实返回 null。 */
export const groupCount = (
  group: QueueGroup,
  scope: { counts: Record<string, number>; mode: 'client' | 'server'; rows: ScopeRow[] }
): number | null => {
  if (group.kind === 'step') return scope.counts[group.step] ?? 0;
  if (scope.mode === 'server') return null;
  return scope.rows.filter((row) => (row.status || 'open') === group.status).length;
};

export const rowsOfGroup = (rows: ScopeRow[], group: QueueGroup): ScopeRow[] =>
  group.kind === 'step'
    ? rows.filter((row) => row.step.step === group.step)
    : rows.filter((row) => (row.status || 'open') === group.status);

/** 默认分组：第一个非空的队列分组；都为空时落在「优先确认」，让人看到空组说明。 */
export const defaultGroupKey = (counts: Record<string, number>, aiAuditEnabled = true): string =>
  visibleQueueSteps(aiAuditEnabled).find((step) => (counts[step] ?? 0) > 0) ?? 'priority_confirm';

/** 「下一组」：除当前分组外，建议顺序里第一个非空的队列分组。 */
export const nextGroupWithCount = (
  counts: Record<string, number>,
  current: QueueGroup,
  aiAuditEnabled = true
): GroupOption | null => {
  const currentKey = groupKeyOf(current);
  const step = visibleQueueSteps(aiAuditEnabled).find((item) => groupKeyOf(stepGroup(item)) !== currentKey && (counts[item] ?? 0) > 0);
  return step ? toOption(stepGroup(step), counts[step] ?? 0, aiAuditEnabled) : null;
};

// ---------------------------------------------------------------------------
// 筛选
// ---------------------------------------------------------------------------

/**
 * 关键字搜索的取词范围（E1：一个搜索框搜 编号 / 文件 / CVE / 入口名 / 类型名），大小写不敏感的子串匹配：
 * - 漏洞编号：统一编号 vulnNo（AVUL-SAST-…）与内部数字 id（同时放进 `#42` 写法与裸数字，
 *   别的页面只拿到 id 也能定位到队列）；
 * - 落点 / 文件：lastSeenFile、lastSeenMethod，以及拼好的位置文本（文件缺失时标题里的「类:行」兜底）；
 * - CVE：台账轻量行没有独立的 CVE 字段——SCA 行的 CVE 编号写在 title 里（包名 + CVE，
 *   见后端 FindingScaTitleHelper），title 已覆盖；
 * - 入口名：入口巡检（llm）行没有独立的入口 / 路由字段——后端把巡检漏洞名（含入口信息）写进
 *   title（FindingMergeService 的 linkRow 传 row.getName()），title 已覆盖；
 * - 类型名：行上显示的是标准化后的类型名（rowHeadline / vulnType 的中文标签），与引擎原始标题可能不同。
 */
export const rowSearchHaystack = (row: ScopeRow): string =>
  [
    findingLocation(row).text,
    row.lastSeenFile,
    row.lastSeenMethod,
    row.vulnNo,
    row.id != null ? String(row.id) : '',
    row.id != null ? `#${row.id}` : '',
    row.title,
    // 行上显示的是标准化后的类型名（与引擎原始标题可能不同）：用户照着看到的字搜也要能搜到
    rowHeadline(row),
    (row.vulnType || '').trim() ? getVulnerabilityTypeLabel(row.vulnType) : '',
  ]
    .filter(Boolean)
    .join(' ');

export const matchesFilters = (row: ScopeRow, filters: QueueFilters): boolean => {
  if (filters.severities.length > 0 && !filters.severities.includes(normalizeSeverity(row.severity))) return false;
  if (filters.kinds.length > 0 && !filters.kinds.includes((row.kind || '').toLowerCase())) return false;
  if (filters.assigneeUserIds.length > 0 && !filters.assigneeUserIds.includes(row.assigneeUserId ?? 0)) return false;
  if (filters.statuses.length > 0 && !filters.statuses.includes(row.status || 'open')) return false;
  if (filters.aiVerdicts.length > 0 && !filters.aiVerdicts.includes(row.step.ai)) return false;
  if (filters.reaches.length > 0 && !filters.reaches.includes((row.inputSourceMark || 'UNKNOWN').toUpperCase())) return false;
  if (filters.projectIds.length > 0 && !filters.projectIds.includes(row.projectId ?? 0)) return false;
  if (filters.stale && !aiConclusionStale(row)) return false;
  if (filters.overdue && !row.overdue) return false;
  const keyword = filters.keyword.trim().toLowerCase();
  if (keyword) {
    if (!rowSearchHaystack(row).toLowerCase().includes(keyword)) return false;
  }
  return true;
};

/** 生效的筛选项个数（「结论可能过期」「逾期」「项目」各计 1）。 */
export const countActiveFilters = (filters: QueueFilters): number =>
  [
    filters.severities,
    filters.kinds,
    filters.assigneeUserIds,
    filters.statuses,
    filters.aiVerdicts,
    filters.reaches,
    filters.projectIds,
  ].filter((list) => list.length > 0).length +
  (filters.keyword.trim() ? 1 : 0) +
  (filters.stale ? 1 : 0) +
  (filters.overdue ? 1 : 0);

export const isFilterActive = (filters: QueueFilters): boolean => countActiveFilters(filters) > 0;

export const clearFilters = (): QueueFilters => ({
  severities: [],
  kinds: [],
  keyword: '',
  assigneeUserIds: [],
  statuses: [],
  aiVerdicts: [],
  reaches: [],
  stale: false,
  overdue: false,
  projectIds: [],
});

// ---------------------------------------------------------------------------
// 排序
// ---------------------------------------------------------------------------

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
const SEVERITY_KEYS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

/**
 * 单项目队列（A7）只保留「建议顺序 / 严重程度」两个排序；页面读 URL `sort` 参数时先过这里，
 * 让旧分享链接落在一个合法排序上而不是落空：
 * - `severity` → 原样保留；
 * - 旧排序键 `firstSeen` / `lastSeen` / `dueDate` → `severity`（三个旧键里与「先看严重的」最近似，
 *   且与跨项目台账服务端 SEVERITY_FIRST_ORDER 的兜底口径一致）；
 * - 空值 / 无法识别的值 → `suggested`（默认建议顺序）。
 * 比较前统一小写，`firstSeen` 与 `firstseen` 都能识别。
 */
export const normalizeQueueSort = (raw: string | null | undefined): SimpleQueueSortKey => {
  const value = (raw || '').trim().toLowerCase();
  if (value === 'severity' || value === 'firstseen' || value === 'lastseen' || value === 'duedate') {
    return 'severity';
  }
  return 'suggested';
};

const compareKey = (a: number[], b: number[]): number => {
  const length = Math.min(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
};

const timestamp = (value?: string | null): number => {
  if (!value) return 0;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : 0;
};

const severityRank = (severity?: string | null): number => SEVERITY_RANK[normalizeSeverity(severity)] ?? 9;

export type SortContext = {
  /** 当前分组内每个修复点的条数：排序时「修复点大的在前」按分组内口径算，而不是全范围口径。 */
  clusterSizeById?: Map<number, number>;
  /** 传入「今天」让逾期相关的排序可复现。 */
  today?: Date;
};

/**
 * 队列排序。建议顺序沿用 nextStep 的排序键（下一步 → 逾期 → 严重程度 → 可达性 → 修复点大小 →
 * 引擎判定与置信度 → 首次出现）；其余排序只是把某一维提到最前，并列时仍按建议顺序。
 */
export const sortQueueRows = <T extends ScopeRow>(rows: T[], sort: QueueSortKey, context: SortContext = {}): T[] => {
  const { clusterSizeById, today } = context;
  const suggested = (row: T): number[] => {
    const key = suggestedOrderKey({ ...row, clusterSize: clusterSizeById?.get(row.id) ?? row.clusterSize ?? 1 }, row.step);
    // 建议顺序键里的逾期位按「今天」重算，保证同一份数据在任何时刻排序一致
    if (today) key[1] = isOverdue(row, today) ? 0 : 1;
    return key;
  };
  const bySuggested = (a: T, b: T): number => compareKey(suggested(a), suggested(b)) || (a.id ?? 0) - (b.id ?? 0);

  const copy = [...rows];
  switch (sort) {
    case 'severity':
      copy.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || bySuggested(a, b));
      break;
    case 'firstSeen':
      copy.sort((a, b) => {
        const ta = timestamp(a.firstSeenAt);
        const tb = timestamp(b.firstSeenAt);
        if ((ta === 0) !== (tb === 0)) return ta === 0 ? 1 : -1;
        return ta - tb || bySuggested(a, b);
      });
      break;
    case 'lastSeen':
      copy.sort((a, b) => {
        const ta = timestamp(a.lastSeenAt);
        const tb = timestamp(b.lastSeenAt);
        if ((ta === 0) !== (tb === 0)) return ta === 0 ? 1 : -1;
        return tb - ta || bySuggested(a, b);
      });
      break;
    case 'dueDate': {
      const ref = today ?? new Date();
      copy.sort((a, b) => {
        const oa = isOverdue(a, ref) ? 0 : 1;
        const ob = isOverdue(b, ref) ? 0 : 1;
        if (oa !== ob) return oa - ob;
        const da = timestamp(a.dueDate);
        const db = timestamp(b.dueDate);
        // 没有截止日期的排最后
        if ((da === 0) !== (db === 0)) return da === 0 ? 1 : -1;
        return da - db || bySuggested(a, b);
      });
      break;
    }
    default:
      copy.sort(bySuggested);
  }
  return copy;
};

/** 逾期天数：截止日期早于今天的天数；不逾期返回 0。 */
export const overdueDays = (row: Pick<ScopeRow, 'dueDate' | 'status'>, today = new Date()): number => {
  if (!row.dueDate || !isOverdue(row, today)) return 0;
  const due = Date.parse(row.dueDate.length <= 10 ? `${row.dueDate}T00:00:00` : row.dueDate);
  if (!Number.isFinite(due)) return 0;
  const startOfToday = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime();
  return Math.max(0, Math.round((startOfToday - due) / 86_400_000));
};

// ---------------------------------------------------------------------------
// 标题与修复点
// ---------------------------------------------------------------------------

/** 自动生成的标题形如「类.方法:行.类型」；类型部分单独取出来，类与方法在副行里当落点显示。 */
const titleTypePart = (title?: string | null): string => {
  const match = (title || '').trim().match(/^(.+?):L\d+(?:\.(.*))?$/s);
  return match ? (match[2] || '').trim() : '';
};

/**
 * 结论可能过期：AI 结论所基于的任务早于该漏洞最近一次被报出的任务，且两个任务不是同一个代码包。
 * 后端算好时（2026-12-21 起下发 conclusionStale）以后端为准——同一个包重扫、多引擎扇出带来的更大任务号不算过期；
 * 旧后端不下发这个字段时，退回只按任务号比较。
 */
export const aiConclusionStale = (
  row: Pick<ProjectFindingRow, 'aiAuditedTaskId' | 'lastSeenTaskId' | 'conclusionStale'>,
): boolean =>
  typeof row.conclusionStale === 'boolean'
    ? row.conclusionStale
    : row.aiAuditedTaskId != null && row.lastSeenTaskId != null && row.aiAuditedTaskId < row.lastSeenTaskId;

/** 统一编号；没有编号时才回退内部数字 id。 */
export const findingNumber = (row: Pick<ProjectFindingRow, 'id' | 'vulnNo'>): string => row.vulnNo || `#${row.id}`;

/** 行的主标题：标题里的类型名；没有标题显示漏洞类型；再没有显示编号。 */
export const rowHeadline = (row: Pick<ProjectFindingRow, 'id' | 'title' | 'vulnType' | 'vulnNo'>): string => {
  const typePart = titleTypePart(row.title);
  if (typePart) return vulnerabilityTypeLabelOfTitlePart(typePart);
  const title = (row.title || '').trim();
  if (title) return title;
  if ((row.vulnType || '').trim()) return getVulnerabilityTypeLabel(row.vulnType);
  return findingNumber(row);
};

/** 修复点组的标题：组内共用同一规则，取漏洞类型名。 */
export const clusterHeadline = (rows: ScopeRow[]): string => {
  const type = rows.find((row) => (row.vulnType || '').trim())?.vulnType;
  if (type) return getVulnerabilityTypeLabel(type);
  return rows.length > 0 ? rowHeadline(rows[0]) : '';
};

/** 「同一修复点」的落点：同一方法时写「类.方法」，否则写文件。 */
export const clusterFixPoint = (rows: ScopeRow[]): string => {
  const file = rows.find((row) => (row.lastSeenFile || '').trim())?.lastSeenFile?.trim();
  if (!file) {
    const match = (rows[0]?.title || '').match(/^(.+?):L\d+/);
    return match ? match[1] : '';
  }
  const leaf = file.split(/[\\/]/).pop() || file;
  const base = leaf.replace(/\.[^.]+$/, '');
  const methods = new Set(rows.map((row) => (row.lastSeenMethod || '').trim()).filter(Boolean));
  if (methods.size === 1) return `${base}.${[...methods][0]}`;
  return file;
};

/** 组内最高严重程度。 */
export const clusterSeverity = (rows: ScopeRow[]): string =>
  SEVERITY_KEYS[rows.reduce((best, row) => Math.min(best, severityRank(row.severity)), 9)] ?? 'LOW';

export type QueueDisplayItem =
  | { kind: 'row'; key: string; row: ScopeRow; indent: 0 | 1; inCluster: boolean }
  | {
      kind: 'cluster';
      key: string;
      clusterKey: string;
      rows: ScopeRow[];
      severity: string;
      headline: string;
      fixPoint: string;
    };

const rowItem = (row: ScopeRow, indent: 0 | 1, inCluster: boolean): QueueDisplayItem => ({
  kind: 'row',
  key: `r:${row.id}`,
  row,
  indent,
  inCluster,
});

/**
 * 把排好序的行折叠成展示项：修复点（同规则同文件）下有 2 条及以上时折叠成组行，
 * 组行出现在该组排序最靠前成员的位置，展开时成员紧随其后。只在「优先确认」分组折叠。
 */
export const buildDisplayItems = (
  rows: ScopeRow[],
  options: { foldClusters: boolean; expandedClusterKeys: ReadonlySet<string> }
): QueueDisplayItem[] => {
  if (!options.foldClusters) return rows.map((row) => rowItem(row, 0, false));
  const byCluster = new Map<string, ScopeRow[]>();
  for (const row of rows) {
    const key = fixClusterKeyOf(row);
    const bucket = byCluster.get(key);
    if (bucket) bucket.push(row);
    else byCluster.set(key, [row]);
  }
  const emitted = new Set<string>();
  const items: QueueDisplayItem[] = [];
  for (const row of rows) {
    const clusterKey = fixClusterKeyOf(row);
    if (emitted.has(clusterKey)) continue;
    emitted.add(clusterKey);
    const members = byCluster.get(clusterKey) ?? [row];
    if (members.length < 2) {
      items.push(rowItem(row, 0, false));
      continue;
    }
    items.push({
      kind: 'cluster',
      key: `c:${clusterKey}`,
      clusterKey,
      rows: members,
      severity: clusterSeverity(members),
      headline: clusterHeadline(members),
      fixPoint: clusterFixPoint(members),
    });
    if (options.expandedClusterKeys.has(clusterKey)) {
      for (const member of members) items.push(rowItem(member, 1, true));
    }
  }
  return items;
};

/** 当前分组内每个修复点的条数（按分组内口径，供排序「修复点大的在前」使用）。 */
export const clusterSizeById = (rows: ScopeRow[]): Map<number, number> => {
  const counts = new Map<string, number>();
  for (const row of rows) {
    const key = fixClusterKeyOf(row);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const sizes = new Map<number, number>();
  for (const row of rows) sizes.set(row.id, counts.get(fixClusterKeyOf(row)) ?? 1);
  return sizes;
};

// ---------------------------------------------------------------------------
// 选择规则
// ---------------------------------------------------------------------------

export type SelectCheck = { ok: boolean; reason?: string };

/** 已结案组不给批量入口的原因：终局结论不再批量翻动，重开请逐条撤销处置并留痕。 */
export const DISPOSED_NO_BATCH_TEXT = '已结案的条目不批量处置；如需重开请逐条撤销处置并写明原因';

/** 能否勾选进批量：有分歧与需人工判断两组不允许批量；已结案不给批量入口（重开走逐条撤销处置）；待 AI 审计组里没有快照行的不能发起 AI 审计。 */
export const canSelectRow = (row: ScopeRow, group: QueueGroup | null): SelectCheck => {
  const step = group && group.kind === 'step' ? group.step : null;
  if (step === 'divergent' || step === 'needs_human') return { ok: false, reason: NEEDS_REVIEW_ONE_BY_ONE };
  if (step === 'disposed') return { ok: false, reason: DISPOSED_NO_BATCH_TEXT };
  if (step === 'pending_ai' && row.snapshotId == null) return { ok: false, reason: NO_SNAPSHOT_AI_TOOLTIP };
  return { ok: true };
};

export const selectableRows = (rows: ScopeRow[], group: QueueGroup | null): ScopeRow[] =>
  rows.filter((row) => canSelectRow(row, group).ok);

export const batchGuard = (selectedCount: number): SelectCheck =>
  selectedCount > MAX_BATCH ? { ok: false, reason: `单次最多处理 ${MAX_BATCH} 条，请分批` } : { ok: true };

export const toggleSelection = (selected: ReadonlySet<number>, ids: number[], next: boolean): Set<number> => {
  const result = new Set(selected);
  for (const id of ids) {
    if (next) result.add(id);
    else result.delete(id);
  }
  return result;
};

/** 发起 AI 审计的对象：只有带快照行的行；没有快照行的单独报数，不静默丢掉。 */
export const aiAuditTargets = (rows: ScopeRow[]): { targets: ScopeRow[]; skipped: ScopeRow[] } => {
  const targets: ScopeRow[] = [];
  const skipped: ScopeRow[] = [];
  for (const row of rows) {
    if (row.snapshotId != null) targets.push(row);
    else skipped.push(row);
  }
  return { targets, skipped };
};

/** 「已修复」永远不能批量标记：任何批量状态请求里出现即拒绝。 */
export const batchStatusAllowed = (status: string): boolean => status !== 'fixed';

// ---------------------------------------------------------------------------
// 行的派生文案
// ---------------------------------------------------------------------------

/** 引擎判定的文案：判定 + 置信度百分比；没有判定时如实说「未给出判定」。 */
export const engineVerdictText = (verdict?: string | null, confidence?: number | null): string => {
  const key = (verdict || '').toUpperCase() as EngineVerdict;
  if (!key || key === 'NONE') return `引擎${ENGINE_VERDICT_LABELS.NONE}`;
  const pct = confidence != null && confidence >= 0 ? ` ${Math.round(confidence * 100)}%` : '';
  return `${ENGINE_VERDICT_LABELS[key] ?? key}${pct}`;
};

/** 待复核行的必显字段：严重程度、统一编号、落点、证据等级、连续未报出次数。 */
export const pendingReverifyFields = (row: ScopeRow) => {
  const location = findingLocation(row);
  return {
    severity: severityLabel(row.severity),
    vulnNo: row.vulnNo || null,
    location: location.text,
    locationExact: location.exact,
    evidence: (row.absenceEvidenceLabel || '').trim() || '无法判断',
    absentCount: row.absentCount ?? 0,
  };
};

// ---------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------

export const CSV_HEADERS = [
  '编号',
  '项目',
  '严重程度',
  '漏洞',
  '位置',
  '下一步',
  'AI 结论',
  '引擎判定',
  '可达性',
  '处理状态',
  '通报状态',
  '负责人',
  '截止日期',
  '首次出现',
  '最近出现',
  '路径数',
] as const;

export const csvEscape = (value: unknown): string => {
  const text = value == null ? '' : String(value);
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
};

export const csvLine = (values: readonly unknown[]): string => values.map(csvEscape).join(',');

/** 路径数：「走通/总数」；没有路径信息时不编造。 */
export const pathCountText = (row: Pick<ProjectFindingRow, 'pathTotal' | 'pathCompleted'>): string => {
  const total = row.pathTotal;
  if (!total || total <= 0) return '';
  return `${row.pathCompleted ?? 0}/${total}`;
};

/** 项目列：跨项目台账写项目名，单项目写不出名字时退回项目 id，都没有留空。 */
export const csvProjectText = (row: Pick<ProjectFindingRow, 'projectName' | 'projectId'>): string =>
  (row.projectName || '').trim() || (row.projectId != null ? String(row.projectId) : '');

/**
 * 通报状态：只对已确认、且项目能通报（或真的同步过）的条目有意义，其余留空——与界面上的标签同一口径
 * （不能通报的项目里台账列缺省就是 pending，导出成「待通报」同样会永远挂着）。
 */
export const csvNotifyStatusText = (
  row: Pick<ProjectFindingRow, 'status' | 'vulnOpsSyncStatus' | 'notifyApplicable'>,
): string =>
  (row.status || '').toLowerCase() === 'confirmed' && notifyStatusShown(row)
    ? notifyStatusLabel(row.vulnOpsSyncStatus)
    : '';

/** CSV 的一行：严重程度与处理状态一律走统一词表，导出与界面一致。 */
export const buildCsvRow = (row: ScopeRow): string[] => [
  findingNumber(row),
  csvProjectText(row),
  severityLabel(row.severity),
  rowHeadline(row),
  findingLocation(row).text,
  NEXT_STEP_LABELS[row.step.step],
  aiVerdictLabel(row.step.ai),
  engineVerdictText(row.step.engine, row.confidenceScore),
  reachLabel(row.inputSourceMark),
  vulnerabilityStatusLabel(row.status),
  csvNotifyStatusText(row),
  row.assigneeName || '',
  row.dueDate || '',
  row.firstSeenAt || '',
  row.lastSeenAt || '',
  pathCountText(row),
];

export const buildCsv = (rows: ScopeRow[]): string =>
  [csvLine(CSV_HEADERS), ...rows.map((row) => csvLine(buildCsvRow(row)))].join('\r\n');

// ---------------------------------------------------------------------------
// 范围计数与服务端模式
// ---------------------------------------------------------------------------

/**
 * 「待处理」（处理状态 open）对应的分组：八个待你处理的分组里扣掉三个已确认 / 疑似已修复站
 * （待通报、待复测、待复核修复）。范围内待处理数的口径是它们之和。
 */
const OPEN_STEPS: NextStep[] = QUEUE_GROUP_ORDER.filter(
  (step) => step !== 'pending_notify' && step !== 'pending_retest' && step !== 'pending_reverify'
);

/** 范围内待处理数：客户端直接数；服务端模式用聚合的分组计数（五个待处理分组之和）。 */
export const openCountInScope = (scope: { mode: 'client' | 'server'; rows: ScopeRow[]; counts: Record<string, number> }): number => {
  if (scope.mode === 'server') return OPEN_STEPS.reduce((sum, step) => sum + (scope.counts[step] ?? 0), 0);
  return scope.rows.filter((row) => (row.status || 'open') === 'open').length;
};

/** 台账里「以前报过、这次没报」的待处理数：指标里的待处理减去范围内待处理，不为负。 */
export const hiddenOpenCount = (triageOpen: number | null | undefined, openInScope: number): number =>
  typeof triageOpen === 'number' && Number.isFinite(triageOpen) ? Math.max(0, triageOpen - openInScope) : 0;

const SERVER_ORDER_BY: Record<QueueSortKey, FindingListParams['orderBy']> = {
  suggested: undefined,
  severity: 'severity',
  firstSeen: 'firstSeen',
  lastSeen: 'lastSeen',
  dueDate: 'dueDate',
};

/** 接口的 AI 结论分类值（与列表筛选口径一致）；「审计失败」「代码豁免」是前端归一分类，服务端不收。 */
const SERVER_AI_VALUES = new Set<string>(['vulnerable', 'not_vulnerable', 'uncertain', 'pending', 'unaudited']);

export type ServerParamsInput = {
  scope: QueueScopeKind;
  taskId: number | null;
  group: QueueGroup;
  filters: QueueFilters;
  sort: QueueSortKey;
  page: number;
  size: number;
};

/** 服务端模式的列表参数：多值筛选只取第一个值（单项目接口只收单值，界面在分页模式下也只给单选）。 */
export const buildServerParams = (input: ServerParamsInput): FindingListParams => {
  const { scope, taskId, group, filters, sort, page, size } = input;
  const params: FindingListParams = { page, size };
  if (scope === 'task' && taskId != null) params.seenInTaskId = taskId;
  if (group.kind === 'step') params.nextStep = group.step;
  else params.status = group.status;
  if (filters.severities.length > 0) params.severity = filters.severities[0];
  if (group.kind !== 'status' && filters.statuses.length > 0) params.status = filters.statuses[0];
  if (filters.kinds.length > 0) params.kind = filters.kinds[0];
  const ai = filters.aiVerdicts.find((value) => SERVER_AI_VALUES.has(value));
  if (ai) params.aiConclusion = ai;
  const assignee = filters.assigneeUserIds.find((id) => id > 0);
  if (assignee != null) params.assigneeUserId = assignee;
  const keyword = filters.keyword.trim();
  if (keyword) params.keyword = keyword;
  // 逾期有服务端参数，如实下传；「结论可能过期」没有对应参数，只能在客户端筛（分页模式下禁用）
  if (filters.overdue) params.overdue = true;
  // 跨项目台账接口支持按项目集合过滤；单项目队列该筛选恒为空
  if (filters.projectIds.length > 0) params.projectIds = [...filters.projectIds];
  const orderBy = SERVER_ORDER_BY[sort];
  if (orderBy) params.orderBy = orderBy;
  return params;
};

export type ToScopeRowOptions = {
  /** 项目 AI 审计总开关（跨项目行上有逐行的，优先用行上的）。 */
  aiAuditEnabled: boolean;
  /** 本项目能否通报到漏洞运营（跨项目行上有逐行的，优先用行上的）；缺省按不能。 */
  notifyApplicable?: boolean;
  /** 同一修复点的条数（排序用）。 */
  clusterSize?: number;
  /** 行的来源：本次扫描检出还是仅待复核（疑似已修复）。 */
  source?: 'task' | 'pending';
};

/** 服务端返回的轻量行 → 队列行（派生下一步与逾期）。派生入参逐行喂入，范围层的值只作缺省。 */
export const toScopeRow = (row: ProjectFindingRow, options: ToScopeRowOptions): ScopeRow => ({
  ...row,
  source: options.source ?? 'task',
  step: resolveNextStep({
    status: row.status,
    resolutionType: row.resolutionType,
    aiAuditConclusion: row.aiAuditConclusion,
    reviewReasonCode: row.reviewReasonCode,
    proofStatus: row.engineVerdict,
    requiresLlmScreening: row.requiresLlmScreening,
    vulnOpsSyncStatus: row.vulnOpsSyncStatus,
    notifyApplicable: row.notifyApplicable ?? options.notifyApplicable,
    retestPending: row.retestPending === true,
    aiAuditEnabled: row.aiAuditEnabled ?? options.aiAuditEnabled,
  }),
  overdue: isOverdue(row),
  clusterSize: options.clusterSize ?? 1,
});
