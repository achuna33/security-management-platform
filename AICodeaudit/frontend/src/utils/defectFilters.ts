import { extractAiAuditConclusion } from './aiAuditContent';
import { severityLabel } from './severityDisplay';

export type AiConclusionFilter = 'vulnerable' | 'not_vulnerable' | 'uncertain' | 'pending' | 'unaudited';
export type HitFilter = 'proven' | 'candidate' | 'sanitized' | 'not_reachable' | 'inconclusive';
/** TODO-159 发现来源：SAST（规则引擎，含空值缺省）/ LLM（Agent 巡检）/ HYBRID（双源同 sink 合并）。 */
export type DiscoverySourceFilter = 'SAST' | 'LLM' | 'HYBRID';

/** TODO-159：来源展示/筛选项。 */
export const DISCOVERY_SOURCE_FILTER_OPTIONS: { label: string; value: DiscoverySourceFilter }[] = [
  { label: 'SAST 规则', value: 'SAST' },
  { label: 'LLM 巡检', value: 'LLM' },
  { label: '双源合并', value: 'HYBRID' },
];

/** TODO-159：来源归一（空值/缺省按 SAST，与后端 discovery_source 口径一致）。 */
export const normalizeDiscoverySource = (source?: string | null): DiscoverySourceFilter => {
  const value = (source ?? '').trim().toUpperCase();
  return value === 'LLM' || value === 'HYBRID' ? value : 'SAST';
};

/**
 * TODO-226 / W0-3：漏洞列表页的数据范围说明。后端分页视图并入巡检行后
 * （ai.audit.defect-view-union-patrol-enabled），"仅展示当前扫描任务结果"不再准确；
 * 前端不知道开关状态，按已加载行里是否出现 LLM 来源行判断（HYBRID 主行已计入任务结果）。
 */
export const describeDefectScope = (items: ReadonlyArray<{ discoverySource?: string | null }>): string =>
  items.some((item) => normalizeDiscoverySource(item.discoverySource) === 'LLM')
    ? '当前扫描任务结果 + 入口巡检发现'
    : '仅展示当前扫描任务结果';
/**
 * TODO-138 Web 输入源标记（攻击者可控性分层，界面统一叫「可达性」）：
 * WEB=污点数据源自 HTTP 请求面（参数/路径变量/请求体/Header/Cookie/上传）；
 * OTHER_SOURCE=有输入源但非 Web；UNKNOWN=未发现输入源（未发现≠不存在）；NOT_APPLICABLE=非污点型规则。
 */
export type InputSourceMarkFilter = 'WEB' | 'OTHER_SOURCE' | 'UNKNOWN' | 'NOT_APPLICABLE';

export type DefectFilterable = {
  id?: number;
  findingId?: number | null;
  /** 统一漏洞编号：AVUL-{KIND}-{8位findingId} */
  vulnNo?: string;
  name?: string;
  title?: string;
  ruleName?: string;
  ruleType?: string;
  type?: string;
  file?: string;
  methodName?: string;
  className?: string;
  severity?: string;
  status?: string;
  hit?: boolean | number | string | null;
  proofStatus?: string | null;
  aiAuditConclusion?: string;
  /** 分页列表行剥离 aiAuditResult 后（P2），结论分类依赖该短字段；aiAuditResult 仅在带全文时存在 */
  aiAuditResult?: string;
  /** 后端提取的轻量复核分桶码（分页行替代 aiAuditResult 支撑复核标签） */
  reviewReasonCode?: string | null;
  aiSuggestedStatus?: string;
  /** 污点路径统计（无证据时为 null/缺省，视为单路径） */
  pathTotal?: number | null;
  pathCompleted?: number | null;
  pathSinkConfirmed?: number | null;
  /** TODO-138：Web 输入源标记（后端聚合；null/缺省按 UNKNOWN 口径） */
  inputSourceMark?: string | null;
  /** TODO-159：发现来源（SAST/LLM/HYBRID；null/缺省按 SAST 口径） */
  discoverySource?: string | null;
  /**
   * 是否「需 LLM 鉴别的 SAST 候选」（控制缺失型：越权/鉴权绕过等，SAST 文本级检测器产出）。
   * 后端下发（DefectScreeningPolicy，与 AI 审计准入旁路同源）；null/缺省按否。
   */
  requiresLlmScreening?: boolean | null;
};

export type DefectFilterState = {
  keyword: string;
  ruleTypes: string[];
  severities: string[];
  statuses: string[];
  aiConclusions: AiConclusionFilter[];
  hits: HitFilter[];
  suggestionMismatch: boolean;
  /** 多路径漏洞：pathTotal > 1 */
  pathMulti: boolean;
  /** 部分路径走通：0 < pathCompleted < pathTotal（重点排查对象） */
  pathPartial: boolean;
  /** TODO-138：Web 输入源标记筛选（空=全部） */
  inputSourceMark: InputSourceMarkFilter[];
  /** TODO-159：发现来源筛选（空=全部；空值来源行归 SAST） */
  discoverySources: DiscoverySourceFilter[];
};

export const EMPTY_DEFECT_FILTERS: DefectFilterState = {
  keyword: '',
  ruleTypes: [],
  severities: [],
  statuses: [],
  aiConclusions: [],
  hits: [],
  suggestionMismatch: false,
  pathMulti: false,
  pathPartial: false,
  inputSourceMark: [],
  discoverySources: [],
};

export const AI_CONCLUSION_FILTER_OPTIONS: { label: string; value: AiConclusionFilter }[] = [
  { label: '存在漏洞', value: 'vulnerable' },
  { label: '不是漏洞', value: 'not_vulnerable' },
  { label: '需人工复核', value: 'uncertain' },
  { label: '结论无法解析', value: 'pending' },
  { label: '未审计', value: 'unaudited' },
];

export const HIT_FILTER_OPTIONS: { label: string; value: HitFilter }[] = [
  { label: '已证明', value: 'proven' },
  { label: '候选', value: 'candidate' },
  { label: '已净化', value: 'sanitized' },
  { label: '不可达', value: 'not_reachable' },
  { label: '证据不足', value: 'inconclusive' },
];

/**
 * TODO-138：输入源标记（界面统一叫「可达性」）的筛选选项。措辞与工作队列的
 * REACH_LABELS（components/finding/primitives/labels.ts）保持同词表：同一个
 * inputSourceMark 值在筛选、筛选芯片与队列里读起来必须一致。
 * null/缺省按 UNKNOWN 口径——未发现 ≠ 不存在。
 */
export const INPUT_SOURCE_MARK_OPTIONS: { label: string; value: InputSourceMarkFilter }[] = [
  { label: '外部可达', value: 'WEB' },
  { label: '有输入源', value: 'OTHER_SOURCE' },
  { label: '可达性未知', value: 'UNKNOWN' },
  { label: '不适用', value: 'NOT_APPLICABLE' },
];

export const normalizeInputSourceMark = (mark?: string | null): InputSourceMarkFilter => {
  switch (mark) {
    case 'WEB':
    case 'OTHER_SOURCE':
    case 'NOT_APPLICABLE':
      return mark;
    default:
      return 'UNKNOWN';
  }
};

/** TODO-138：标记徽标口径（色板对齐 TODO-135 入口徽标：Web 蓝 / 其他青 / 未知灰）。 */
export const INPUT_SOURCE_MARK_META: Record<
  InputSourceMarkFilter,
  { label: string; color: string; title: string }
> = {
  WEB: {
    label: '外部可达',
    color: 'blue',
    title: '污点数据源自攻击者可控的 Web 输入面（参数/请求体/Header/Cookie/路径变量/上传），优先复核',
  },
  OTHER_SOURCE: {
    label: '有输入源',
    color: 'cyan',
    title: '有输入源但非 Web 信任边界（RPC/MQ/定时任务/反序列化/环境配置）',
  },
  UNKNOWN: {
    label: '可达性未知',
    color: 'default',
    title: '静态分析未识别到可达输入源（未发现 ≠ 不存在），仅降低优先级、不作为关闭依据',
  },
  NOT_APPLICABLE: {
    label: '不适用',
    color: 'default',
    title: '非污点型规则（弱加密/硬编码等），无输入源概念',
  },
};

/** TODO-138：细档类别的中文展示。 */
export const INPUT_SOURCE_CATEGORY_LABELS: Record<string, string> = {
  HTTP_PARAMETER: '参数',
  HTTP_BODY: '请求体',
  HTTP_HEADER: 'Header',
  COOKIE: 'Cookie',
  PATH_VARIABLE: '路径变量',
  FILE_UPLOAD: '文件上传',
  SERVER_META: '请求元信息',
  ENVIRONMENT_VARIABLE: '环境变量',
  CONFIG_FILE: '配置',
  DATABASE_INPUT: '数据库',
  EXTERNAL_API_INPUT: '外部 API',
  FILE_INPUT: '文件读取',
  OTHER: '其他',
};

export const inputSourceCategoryLabel = (category: string): string =>
  INPUT_SOURCE_CATEGORY_LABELS[category] ?? category;

/** 严重度筛选项：标签取统一词表（严重/高危/中危/低危），不再写成 严重/高/中/低。 */
export const SEVERITY_FILTER_OPTIONS = [
  { label: severityLabel('CRITICAL'), value: 'CRITICAL' },
  { label: severityLabel('HIGH'), value: 'HIGH' },
  { label: severityLabel('MEDIUM'), value: 'MEDIUM' },
  { label: severityLabel('LOW'), value: 'LOW' },
];

export const classifyAiConclusion = (record: DefectFilterable): AiConclusionFilter => {
  const conclusion = extractAiAuditConclusion(record.aiAuditResult, record.aiAuditConclusion);
  if (!conclusion) {
    return record.aiAuditResult?.trim() ? 'pending' : 'unaudited';
  }
  if (conclusion.includes('不是漏洞')) return 'not_vulnerable';
  // G14（2026-11-05）：代码豁免态（第三方/依赖区）按"不是漏洞"口径归组展示，不占复核池
  if (conclusion.includes('不适用') || conclusion.includes('代码豁免')) return 'not_vulnerable';
  if (conclusion.includes('还不确定') || conclusion.includes('需要人工复核')) return 'uncertain';
  if (conclusion.includes('存在漏洞')) return 'vulnerable';
  return 'pending';
};

/** 漏洞甄别结论：是漏洞 / 不是漏洞 / 待甄别（未审查、待人工复核、结论待解析）。 */
export type ScreeningVerdict = 'vulnerable' | 'not_vulnerable' | 'staged';
/** 判定依据：AI（LLM 审计结论）/ HUMAN（人工处置状态）/ null（尚无判定）。 */
export type ScreeningBasis = 'AI' | 'HUMAN' | null;
/**
 * 展示面模式：results=结果视图（漏洞列表、发现看板），workbench=缺陷审计页工作区
 * （重审与人工判定的唯一入口，保留全量）。
 */
export type ScreeningMode = 'results' | 'workbench';

export type DefectScreeningOptions = {
  /** 项目 AI 审计总开关（aiAuditEnabled）：LLM 能力是否开启 */
  aiAuditEnabled: boolean;
  mode: ScreeningMode;
};

/**
 * 漏洞甄别口径（后端同源判定见 DefectScreeningPolicy）：
 * - 人工处置优先：处置状态即判定结论——「已确认」=是漏洞、「误报」=不是漏洞；
 *   人工判定是最终裁量，可把「需要人工复核」收敛为是/不是；
 * - 否则取 AI 审计结论（存在漏洞 / 不是漏洞，含代码豁免）；
 * - 其余（未审查、待人工复核、结论待解析）均为待甄别。
 */
export const screeningOf = (record: DefectFilterable): { verdict: ScreeningVerdict; by: ScreeningBasis } => {
  const status = record.status || 'open';
  if (status === 'confirmed') return { verdict: 'vulnerable', by: 'HUMAN' };
  if (status === 'false_positive') return { verdict: 'not_vulnerable', by: 'HUMAN' };
  const conclusion = classifyAiConclusion(record);
  if (conclusion === 'vulnerable') return { verdict: 'vulnerable', by: 'AI' };
  if (conclusion === 'not_vulnerable') return { verdict: 'not_vulnerable', by: 'AI' };
  return { verdict: 'staged', by: null };
};

/** 人工判定行的结论标签（「AI 结论」列对人工处置过的行改显示判定依据）。 */
export const HUMAN_SCREENING_LABELS: Record<'vulnerable' | 'not_vulnerable', string> = {
  vulnerable: '是漏洞（人工确认）',
  not_vulnerable: '不是漏洞（人工判定）',
};

/** 待甄别的 AI 结论筛选项——LLM 开启时结果视图不再出现这些条目，选项随之隐藏。 */
export const STAGED_AI_CONCLUSION_FILTERS: AiConclusionFilter[] = ['uncertain', 'pending', 'unaudited'];

/**
 * 条目在给定开关与展示面下是否展示：
 * - LLM 未开启：需 LLM 鉴别的 SAST 候选不展示——SAST 判不了这类问题，展示即误导；
 * - LLM 开启：结果视图只显示已鉴别（是/不是漏洞）；工作区保留全量。
 */
export const passesScreening = (record: DefectFilterable, options: DefectScreeningOptions): boolean => {
  if (!options.aiAuditEnabled) return !record.requiresLlmScreening;
  if (options.mode === 'workbench') return true;
  return screeningOf(record).verdict !== 'staged';
};

/**
 * 结果视图里被甄别口径隐藏、且本应满足其余筛选条件的条目数。
 *
 * 未展示不等于不存在：这类条目此前被静默剔除，列表看起来就像「没有漏洞」，
 * 所以凡是有甄别口径的视图都必须把这个数量常驻显示出来。
 * 只统计「口径隐藏」造成的缺口——被用户自己的筛选条件排除的条目不算。
 */
export const countHiddenByScreening = <T extends DefectFilterable>(
  items: T[],
  passesUserFilters: (item: T) => boolean,
  options: DefectScreeningOptions
): number => {
  let hidden = 0;
  for (const item of items) {
    if (!passesScreening(item, options) && passesUserFilters(item)) {
      hidden += 1;
    }
  }
  return hidden;
};

/** 隐藏条目的提示文案；没有隐藏条目时返回 null。 */
export const describeScreeningHidden = (count: number, aiAuditEnabled: boolean): string | null => {
  if (count <= 0) return null;
  return aiAuditEnabled
    ? `另有 ${count} 条尚未得出结论（未审计或需人工复核），未在此显示，不代表不存在。请到「漏洞审计」处理。`
    : `另有 ${count} 条引擎无法判定的候选未在此显示（项目未开启 AI 审计）。它们既不是已确认的漏洞，也未被排除。`;
};

export const coerceHit = (hit: unknown): boolean | undefined => {
  if (hit === true || hit === 1 || hit === '1' || hit === 'true') return true;
  if (hit === false || hit === 0 || hit === '0' || hit === 'false') return false;
  return undefined;
};

export const classifyHit = (
  hit?: boolean | number | string | null,
  proofStatus?: string | null
): HitFilter => {
  const normalizedProof = proofStatus?.trim().toUpperCase();
  if (normalizedProof === 'PROVEN') return 'proven';
  if (normalizedProof === 'CANDIDATE') return 'candidate';
  if (normalizedProof === 'SANITIZED') return 'sanitized';
  if (normalizedProof === 'NOT_REACHABLE') return 'not_reachable';
  if (normalizedProof === 'INCONCLUSIVE') return 'inconclusive';
  const value = coerceHit(hit);
  if (value === true) return 'proven';
  if (value === false) return 'not_reachable';
  return 'candidate';
};

export const countActiveDefectFilters = (filters: DefectFilterState): number => {
  let count = 0;
  if (filters.keyword.trim()) count += 1;
  if (filters.ruleTypes.length) count += 1;
  if (filters.severities.length) count += 1;
  if (filters.statuses.length) count += 1;
  if (filters.aiConclusions.length) count += 1;
  if (filters.hits.length) count += 1;
  if (filters.suggestionMismatch) count += 1;
  if (filters.pathMulti) count += 1;
  if (filters.pathPartial) count += 1;
  if (filters.inputSourceMark.length) count += 1;
  if (filters.discoverySources.length) count += 1;
  return count;
};

export const filterDefects = <T extends DefectFilterable>(
  defects: T[],
  filters: DefectFilterState,
  screening?: DefectScreeningOptions
): T[] => {
  const keyword = filters.keyword.trim().toLowerCase();
  const severitySet = new Set(filters.severities.map((s) => s.toUpperCase()));
  const statusSet = new Set(filters.statuses);
  const ruleTypeSet = new Set(filters.ruleTypes);
  const aiConclusionSet = new Set(filters.aiConclusions);
  const hitSet = new Set(filters.hits);
  const inputSourceMarkSet = new Set(filters.inputSourceMark);
  const discoverySourceSet = new Set(filters.discoverySources);

  return defects.filter((item) => {
    // 甄别口径先于用户筛选：被口径隐藏的条目不参与任何筛选维度
    if (screening && !passesScreening(item, screening)) return false;
    const ruleType = item.ruleType || item.type || '';
    if (ruleTypeSet.size > 0 && !ruleTypeSet.has(ruleType)) return false;
    if (severitySet.size > 0 && !severitySet.has((item.severity || '').toUpperCase())) return false;
    if (statusSet.size > 0 && !statusSet.has(item.status || 'open')) return false;
    if (aiConclusionSet.size > 0 && !aiConclusionSet.has(classifyAiConclusion(item))) return false;
    if (hitSet.size > 0 && !hitSet.has(classifyHit(item.hit, item.proofStatus))) return false;
    // TODO-138：输入源标记筛选（null/缺省按 UNKNOWN 口径）
    if (inputSourceMarkSet.size > 0 && !inputSourceMarkSet.has(normalizeInputSourceMark(item.inputSourceMark))) {
      return false;
    }
    // TODO-159：发现来源筛选（null/缺省按 SAST 口径）
    if (discoverySourceSet.size > 0 && !discoverySourceSet.has(normalizeDiscoverySource(item.discoverySource))) {
      return false;
    }
    if (
      filters.suggestionMismatch &&
      !(item.aiSuggestedStatus && item.aiSuggestedStatus !== (item.status || 'open'))
    ) {
      return false;
    }
    // 多路径筛选：无路径统计（存量/无证据）一律不匹配，避免混入单路径漏洞
    if (filters.pathMulti && !((item.pathTotal ?? 0) > 1)) return false;
    if (
      filters.pathPartial &&
      !((item.pathCompleted ?? 0) > 0 && (item.pathCompleted ?? 0) < (item.pathTotal ?? 0))
    ) {
      return false;
    }

    if (!keyword) return true;
    // 编号支持三种输入习惯：完整编号 avul-sast-00001042、纯数字 1042、井号 #1042
    const searchableFields = [
      item.name,
      item.title,
      item.ruleName,
      ruleType,
      item.file,
      item.methodName,
      item.className,
      item.vulnNo,
      item.findingId != null ? `#${item.findingId}` : undefined,
      item.findingId != null ? String(item.findingId) : undefined,
      item.id != null ? `#${item.id}` : undefined,
      item.id != null ? String(item.id) : undefined,
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return searchableFields.includes(keyword);
  });
};
