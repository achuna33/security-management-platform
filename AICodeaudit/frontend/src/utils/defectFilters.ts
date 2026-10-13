import { extractAiAuditConclusion } from './aiAuditContent';

export type AiConclusionFilter = 'vulnerable' | 'not_vulnerable' | 'uncertain' | 'pending' | 'unaudited';
export type HitFilter = 'proven' | 'candidate' | 'sanitized' | 'not_reachable' | 'inconclusive';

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
  aiAuditResult?: string;
  aiSuggestedStatus?: string;
  /** 污点路径统计（无证据时为 null/缺省，视为单路径） */
  pathTotal?: number | null;
  pathCompleted?: number | null;
  pathSinkConfirmed?: number | null;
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

  return defects.filter((item) => {
    const ruleType = item.ruleType || item.type || '';
    if (ruleTypeSet.size > 0 && !ruleTypeSet.has(ruleType)) return false;
    if (severitySet.size > 0 && !severitySet.has((item.severity || '').toUpperCase())) return false;
    if (statusSet.size > 0 && !statusSet.has(item.status || 'open')) return false;
    if (aiConclusionSet.size > 0 && !aiConclusionSet.has(classifyAiConclusion(item))) return false;
    if (hitSet.size > 0 && !hitSet.has(classifyHit(item.hit, item.proofStatus))) return false;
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
