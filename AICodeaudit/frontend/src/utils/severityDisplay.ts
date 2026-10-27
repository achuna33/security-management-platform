/**
 * 严重度统一口径：后端权威值为大写枚举（CRITICAL/HIGH/MEDIUM/LOW，见后端
 * FindingSeverity.normalize）。存量/外部来源可能存在小写（low）或别名
 * （informational、moderate），前端展示与统计一律先归一化再匹配，
 * 禁止直接用原始字符串做相等比较（历史 BUG：HIGH 行被渲染成"低危"）。
 */

export type SeverityTokenKey = 'critical' | 'high' | 'medium' | 'low';

/** 归一化：trim + 大写；空值返回空串。 */
export const normalizeSeverity = (raw?: string | null): string =>
  (raw ?? '').trim().toUpperCase();

/** 严重度 → 中文标签（严重/高危/中危/低危/提示）。 */
export const severityLabel = (raw?: string | null): string => {
  const key = normalizeSeverity(raw);
  if (key === 'CRITICAL') return '严重';
  if (key === 'HIGH') return '高危';
  if (key === 'MEDIUM' || key === 'MODERATE') return '中危';
  if (key === 'LOW') return '低危';
  if (key === 'INFORMATIONAL' || key === 'INFO' || key === 'NOTE') return '提示';
  return raw && raw.trim() ? raw.trim() : '未知';
};

/** 严重度 → 主题色阶 key（critical/high/medium/low；未知归 low 色系）。 */
export const severityTokenKey = (raw?: string | null): SeverityTokenKey => {
  const key = normalizeSeverity(raw);
  if (key === 'CRITICAL') return 'critical';
  if (key === 'HIGH') return 'high';
  if (key === 'MEDIUM' || key === 'MODERATE') return 'medium';
  return 'low';
};

/**
 * 聚合计数 key 归一化：后端 group by 返回的是 DB 原值（历史存量大小写混杂，
 * 如 bySeverity 同时出现 "HIGH" 与 "low"）。将 key 统一大写并合并计数。
 */
export const normalizeCountMap = (
  map?: Record<string, number> | null
): Record<string, number> => {
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(map ?? {})) {
    const key = (k ?? '').trim().toUpperCase() || 'UNKNOWN';
    out[key] = (out[key] ?? 0) + v;
  }
  return out;
};
