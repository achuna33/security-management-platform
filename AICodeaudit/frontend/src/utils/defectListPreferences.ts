/**
 * 漏洞列表：展示列 / 高级筛选项 / 快捷筛选项的用户偏好（localStorage）。
 *
 * 存储格式 v2 保存“隐藏项”（{ version: 2, hidden: [...] }）而非可见项：
 * 后续代码新增筛选项/列时，已保存过偏好的浏览器默认能看到新键，
 * 不会因旧快照里缺少新键而永远不显示（v1 可见列表格式的缺陷）。
 * v1 的可见列表数据在首次读取时一次性迁移为 v2（按全部可见处理，
 * 曾被手动隐藏的项会重新出现一次，重新隐藏后以 v2 精确记录）。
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
  | 'hit'
  | 'inputSource'
  | 'discoverySource';

export type DefectAdvancedFilterKey =
  | 'ruleTypes'
  | 'severities'
  | 'statuses'
  | 'aiConclusions'
  | 'hits'
  | 'suggestionMismatch'
  | 'inputSourceMark'
  | 'discoverySources';

export type DefectQuickFilterKey =
  | 'high-pending'
  | 'unaudited'
  | 'taint-hit'
  | 'ai-pending'
  | 'suggestion-mismatch'
  | 'multi-path'
  | 'partial-path'
  | 'web-source';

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
  { key: 'inputSource', label: '输入源' },
  { key: 'discoverySource', label: '发现来源' },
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
  { key: 'inputSourceMark', label: 'Web 输入源' },
  { key: 'discoverySources', label: '发现来源' },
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
  { key: 'web-source', label: '有 Web 输入源' },
];

export const DEFAULT_DEFECT_COLUMN_KEYS: DefectColumnKey[] =
  DEFECT_COLUMN_OPTIONS.map((item) => item.key);

export const DEFAULT_DEFECT_ADVANCED_FILTER_KEYS: DefectAdvancedFilterKey[] =
  DEFECT_ADVANCED_FILTER_OPTIONS.map((item) => item.key);

export const DEFAULT_DEFECT_QUICK_FILTER_KEYS: DefectQuickFilterKey[] =
  DEFECT_QUICK_FILTER_OPTIONS.map((item) => item.key);

const PREFERENCE_STORAGE_VERSION = 2;

type HiddenPreferencePayload = {
  version: number;
  hidden: unknown;
};

const isHiddenPreferencePayload = (value: unknown): value is HiddenPreferencePayload =>
  typeof value === 'object'
  && value !== null
  && !Array.isArray(value)
  && (value as HiddenPreferencePayload).version === PREFERENCE_STORAGE_VERSION
  && Array.isArray((value as HiddenPreferencePayload).hidden);

const writeHiddenPreference = (storageKey: string, hiddenKeys: string[]): void => {
  try {
    localStorage.setItem(
      storageKey,
      JSON.stringify({ version: PREFERENCE_STORAGE_VERSION, hidden: hiddenKeys })
    );
  } catch {
    // 忽略配额等写入失败
  }
};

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
    const parsed: unknown = JSON.parse(stored);
    if (isHiddenPreferencePayload(parsed)) {
      const hiddenSet = new Set(
        parsed.hidden.filter((key): key is T =>
          typeof key === 'string' && validKeys.includes(key as T)
        )
      );
      const visible = validKeys.filter((key) => !hiddenSet.has(key));
      return visible.length > 0 ? visible : [...defaults];
    }
    if (Array.isArray(parsed)) {
      // v1 可见列表：一次性迁移为 v2 隐藏格式，按全部可见处理，让新增键浮出
      writeHiddenPreference(storageKey, []);
      return [...validKeys];
    }
    return [...defaults];
  } catch {
    return [...defaults];
  }
}

export function savePreferenceKeys<T extends string>(
  storageKey: string | null,
  visibleKeys: T[],
  allKeys: readonly T[]
): void {
  if (!storageKey) {
    return;
  }
  const visibleSet = new Set(visibleKeys);
  writeHiddenPreference(storageKey, allKeys.filter((key) => !visibleSet.has(key)));
}
