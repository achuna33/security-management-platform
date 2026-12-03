import { normalizeInputSourceMark } from './defectFilters';
import { normalizeSeverity } from './severityDisplay';

/** 默认排序用到的行字段：严重程度与输入源标记。 */
export type PrioritySortable = {
  severity?: string | null;
  inputSourceMark?: string | null;
};

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
const INPUT_SOURCE_RANK: Record<string, number> = {
  WEB: 0,
  OTHER_SOURCE: 1,
  UNKNOWN: 2,
  NOT_APPLICABLE: 3,
};
const UNKNOWN_RANK = 9;

/**
 * 漏洞默认排序：严重程度降序，同级内 Web 输入源优先（攻击者可控性分层），
 * 同档保持传入顺序（依赖 Array.sort 的稳定排序）。
 *
 * 漏洞列表与漏洞审计工作台共用这一把尺子：此前工作台按主键顺序展示，
 * 同一批漏洞在两个页面先后不一。
 */
export const compareDefectsByPriority = <T extends PrioritySortable>(a: T, b: T): number => {
  const bySeverity =
    (SEVERITY_RANK[normalizeSeverity(a.severity)] ?? UNKNOWN_RANK) -
    (SEVERITY_RANK[normalizeSeverity(b.severity)] ?? UNKNOWN_RANK);
  if (bySeverity !== 0) {
    return bySeverity;
  }
  return (
    (INPUT_SOURCE_RANK[normalizeInputSourceMark(a.inputSourceMark)] ?? UNKNOWN_RANK) -
    (INPUT_SOURCE_RANK[normalizeInputSourceMark(b.inputSourceMark)] ?? UNKNOWN_RANK)
  );
};

/** 就地按默认顺序排序并返回原数组。 */
export const sortByPriority = <T extends PrioritySortable>(rows: T[]): T[] => {
  rows.sort(compareDefectsByPriority);
  return rows;
};
