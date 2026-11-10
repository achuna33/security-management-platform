import { extractAiAuditConclusion } from './aiAuditContent';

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
 * TODO-138 Web 输入源标记（攻击者可控性分层）：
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
  { label: '待确认/需人工复核', value: 'uncertain' },
  { label: '结论待解析', value: 'pending' },
  { label: '未审查', value: 'unaudited' },
];

export const HIT_FILTER_OPTIONS: { label: string; value: HitFilter }[] = [
  { label: '已证明', value: 'proven' },
  { label: '候选', value: 'candidate' },
  { label: '已净化', value: 'sanitized' },
  { label: '不可达', value: 'not_reachable' },
  { label: '证据不足', value: 'inconclusive' },
];

/** TODO-138：输入源标记展示口径（null/缺省按 UNKNOWN——未发现 ≠ 不存在）。 */
export const INPUT_SOURCE_MARK_OPTIONS: { label: string; value: InputSourceMarkFilter }[] = [
  { label: 'Web 输入源', value: 'WEB' },
  { label: '其他输入源', value: 'OTHER_SOURCE' },
  { label: '未发现输入源', value: 'UNKNOWN' },
  { label: '不适用（非污点型）', value: 'NOT_APPLICABLE' },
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
    label: 'Web 输入源',
    color: 'blue',
    title: '污点数据源自攻击者可控的 Web 输入面（参数/请求体/Header/Cookie/路径变量/上传），优先复核',
  },
  OTHER_SOURCE: {
    label: '其他输入源',
    color: 'cyan',
    title: '有输入源但非 Web 信任边界（RPC/MQ/定时任务/反序列化/环境配置）',
  },
  UNKNOWN: {
    label: '未发现输入源',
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

export const SEVERITY_FILTER_OPTIONS = [
  { label: '严重', value: 'CRITICAL' },
  { label: '高', value: 'HIGH' },
  { label: '中', value: 'MEDIUM' },
  { label: '低', value: 'LOW' },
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
  filters: DefectFilterState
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
