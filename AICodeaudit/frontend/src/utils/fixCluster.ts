import { normalizeSeverity } from './severityDisplay';

/**
 * 修复点：同一条规则、同一个文件下的一组漏洞，通常改一处就能全部消除。
 *
 * 面对一次扫描数百上千条、绝大多数同一等级的结果，按修复点折叠是唯一能让它被处理完的杠杆：
 * 一行代表一组，批量确认或指派一次覆盖多条。台账实体不存漏洞类型，这里用后端在轻量行上
 * 补的 `vulnType`（取自代表快照行）；没有时退回标题去掉位置后的前缀。
 */
export type FixClusterInput = {
  id: number;
  vulnType?: string | null;
  title?: string | null;
  lastSeenFile?: string | null;
  severity?: string | null;
};

export type FixCluster<T extends FixClusterInput = FixClusterInput> = {
  key: string;
  rule: string;
  file: string;
  /** 组内条数。 */
  count: number;
  /** 组内最高严重程度。 */
  severity: string;
  rows: T[];
};

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

/** 标题里「类.方法:行.规则」这类自动生成名的规则部分：取第一个「:行」之前的类名，再去掉方法。 */
const ruleOfTitle = (title?: string | null): string => {
  const text = (title || '').trim();
  if (!text) return '';
  const colon = text.indexOf(':L');
  const head = colon > 0 ? text.slice(0, colon) : text;
  const dot = head.indexOf('.');
  return dot > 0 ? head.slice(0, dot) : head;
};

export const fixClusterKeyOf = (row: FixClusterInput): string => {
  const rule = (row.vulnType || ruleOfTitle(row.title) || 'unknown').trim();
  const file = (row.lastSeenFile || '').trim() || 'no-file';
  return `${rule}|${file}`;
};

const severityOf = (rows: FixClusterInput[]): string => {
  let best = 'LOW';
  let bestRank = 99;
  for (const row of rows) {
    const key = normalizeSeverity(row.severity);
    const rank = SEVERITY_RANK[key];
    if (rank != null && rank < bestRank) {
      best = key;
      bestRank = rank;
    }
  }
  return best;
};

/** 按修复点归组；保持首次出现的顺序。 */
export const buildFixClusters = <T extends FixClusterInput>(rows: T[]): FixCluster<T>[] => {
  const map = new Map<string, FixCluster<T>>();
  for (const row of rows) {
    const key = fixClusterKeyOf(row);
    const existing = map.get(key);
    if (existing) {
      existing.rows.push(row);
    } else {
      map.set(key, {
        key,
        rule: (row.vulnType || ruleOfTitle(row.title) || 'unknown').trim(),
        file: (row.lastSeenFile || '').trim(),
        count: 0,
        severity: 'LOW',
        rows: [row],
      });
    }
  }
  const clusters = [...map.values()];
  for (const cluster of clusters) {
    cluster.count = cluster.rows.length;
    cluster.severity = severityOf(cluster.rows);
  }
  return clusters;
};

/** 每个修复点的条数：按 id 回填到行上，供排序（修复点大的在前）。 */
export const clusterSizeById = (clusters: FixCluster[]): Map<number, number> => {
  const sizes = new Map<number, number>();
  for (const cluster of clusters) {
    for (const row of cluster.rows) {
      sizes.set(row.id, cluster.count);
    }
  }
  return sizes;
};
