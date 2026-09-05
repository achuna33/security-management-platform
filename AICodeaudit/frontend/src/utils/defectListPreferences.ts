/**
 * 漏洞列表：展示列 / 高级筛选项 / 快捷筛选项的用户偏好（localStorage）。
 */

export type DefectColumnKey =
  | 'vulnNo'
  | 'ruleType'
  | 'file'
  | 'name'
  | 'severity'
  | 'aiAudit'
  | 'aiSuggestedStatus'
  | 'status'
  | 'hit';

export type DefectAdvancedFilterKey =
  | 'ruleTypes'
  | 'severities'
  | 'statuses'
  | 'aiConclusions'
  | 'hits'
  | 'suggestionMismatch';

export type DefectQuickFilterKey =
  | 'high-pending'
  | 'unaudited'
  | 'taint-hit'
  | 'ai-pending'
  | 'suggestion-mismatch'
  | 'multi-path'
  | 'partial-path';

export const DEFECT_COLUMN_OPTIONS: Array<{ key: DefectColumnKey; label: string }> = [
  { key: 'vulnNo', label: '漏洞编号' },
  { key: 'ruleType', label: '漏洞类型' },
  { key: 'file', label: '文件' },
  { key: 'name', label: '漏洞名称' },
  { key: 'severity', label: '严重程度' },
  { key: 'aiAudit', label: 'AI 结论' },
  { key: 'aiSuggestedStatus', label: '建议状态' },
  { key: 'status', label: '处理状态' },
  { key: 'hit', label: '分析判定' },
];

export const DEFECT_ADVANCED_FILTER_OPTIONS: Array<{
  key: DefectAdvancedFilterKey;
  label: string;
}> = [
  { key: 'ruleTypes', label: '漏洞类型' },
  { key: 'severities', label: '严重程度' },
  { key: 'statuses', label: '处理状态' },
  { key: 'aiConclusions', label: 'AI 结论' },
  { key: 'hits', label: '分析判定（污点）' },
  { key: 'suggestionMismatch', label: '建议状态不一致' },
];

export const DEFECT_QUICK_FILTER_OPTIONS: Array<{
  key: DefectQuickFilterKey;
  label: string;
}> = [
  { key: 'high-pending', label: '高危待处理' },
  { key: 'unaudited', label: '未 AI 审查' },
  { key: 'taint-hit', label: '污点命中' },
  { key: 'ai-pending', label: 'AI 确认漏洞待处理' },
  { key: 'suggestion-mismatch', label: '建议状态待确认' },
  { key: 'multi-path', label: '多路径漏洞' },
  { key: 'partial-path', label: '部分路径走通' },
];

export const DEFAULT_DEFECT_COLUMN_KEYS: DefectColumnKey[] =
  DEFECT_COLUMN_OPTIONS.map((item) => item.key);

export const DEFAULT_DEFECT_ADVANCED_FILTER_KEYS: DefectAdvancedFilterKey[] =
  DEFECT_ADVANCED_FILTER_OPTIONS.map((item) => item.key);

export const DEFAULT_DEFECT_QUICK_FILTER_KEYS: DefectQuickFilterKey[] =
  DEFECT_QUICK_FILTER_OPTIONS.map((item) => item.key);

export function loadPreferenceKeys<T extends string>(
  storageKey: string | null,
  validKeys: readonly T[],
  defaults: T[]
): T[] {
  if (!storageKey) {
    return [...defaults];
  }
  try {
    const stored = localStorage.getItem(storageKey);
    if (!stored) {
      return [...defaults];
    }
    const parsed = JSON.parse(stored);
    if (!Array.isArray(parsed)) {
      return [...defaults];
    }
    const validSet = new Set(validKeys);
    const next = parsed.filter((key): key is T => typeof key === 'string' && validSet.has(key as T));
    return next.length > 0 ? next : [...defaults];
  } catch {
    return [...defaults];
  }
}

export function savePreferenceKeys(storageKey: string | null, keys: string[]): void {
  if (!storageKey) {
    return;
  }
  try {
    localStorage.setItem(storageKey, JSON.stringify(keys));
  } catch {
    // 忽略配额等写入失败
  }
}
