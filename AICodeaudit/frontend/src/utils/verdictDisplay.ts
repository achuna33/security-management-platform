/**
 * 分析判定（污点引擎 verdict）的统一展示映射，全站颜色语义以此为准。
 *
 * 与后端 FindingVerdict / TaintEvidenceVerdictPolicy 保持一致，改语义时两端同步：
 * - 已证明：污点贯通 sink 危险参数位且证据链完整（无假设源/弱绑定）→ 红（确认漏洞，危险）
 * - 候选：污点到达 sink，但链路含假设污点源或跨跳弱绑定 → 橙（待人工复核）
 * - 已净化：污点流被净化函数截断 → 青
 * - 不可达：污点未到达 sink 危险参数位 → 绿（误报/无需处理）
 * - 证据不足：未达 sink 且链路含假设成分 → 灰
 */

export type FindingVerdictKey =
  | 'PROVEN'
  | 'CANDIDATE'
  | 'SANITIZED'
  | 'NOT_REACHABLE'
  | 'INCONCLUSIVE';

export interface VerdictDisplayMeta {
  label: string;
  /** antd Tag 预设色 */
  color: string;
  /** 图例/悬停说明：该判定的确切含义 */
  description: string;
}

export const VERDICT_META: Record<FindingVerdictKey, VerdictDisplayMeta> = {
  PROVEN: {
    label: '已证明',
    color: 'red',
    description: '污点贯通至 sink 危险参数位，证据链完整（无假设源/弱绑定），确认漏洞',
  },
  CANDIDATE: {
    label: '候选',
    color: 'orange',
    description: '污点到达 sink，但链路含假设污点源或跨跳弱绑定，需人工复核',
  },
  SANITIZED: {
    label: '已净化',
    color: 'cyan',
    description: '污点流在链内被净化函数截断，未进入 sink',
  },
  NOT_REACHABLE: {
    label: '不可达',
    color: 'green',
    description: '污点未到达 sink 危险参数位，判定为误报/无需处理',
  },
  INCONCLUSIVE: {
    label: '证据不足',
    color: 'default',
    description: '未到达 sink 且链路含假设成分，无法给出结论',
  },
};

const VERDICT_KEYS: FindingVerdictKey[] = [
  'PROVEN',
  'CANDIDATE',
  'SANITIZED',
  'NOT_REACHABLE',
  'INCONCLUSIVE',
];

/** 图例条目（按危险度排序），供 VerdictLegend 等集中说明处使用 */
export const VERDICT_LEGEND_ITEMS: (VerdictDisplayMeta & { key: FindingVerdictKey })[] =
  VERDICT_KEYS.map((key) => ({ key, ...VERDICT_META[key] }));

/**
 * 与后端 FindingVerdict.resolve 对齐：优先 proofStatus，
 * 旧数据回退 hit 布尔投影（true→PROVEN，false→NOT_REACHABLE，无值→CANDIDATE）。
 */
export function resolveFindingVerdict(proofStatus?: string | null, hit?: unknown): FindingVerdictKey {
  const normalized = (proofStatus || '').trim().toUpperCase();
  if ((VERDICT_KEYS as string[]).includes(normalized)) {
    return normalized as FindingVerdictKey;
  }
  if (hit === true || hit === 1 || hit === '1' || hit === 'true') return 'PROVEN';
  if (hit === false || hit === 0 || hit === '0' || hit === 'false') return 'NOT_REACHABLE';
  return 'CANDIDATE';
}

/** 可信度 0..1 → 百分比文案；无效值返回 null（徽章仅显示判定文案） */
export function confidencePercent(score?: number | null): string | null {
  if (score == null || score < 0) return null;
  return `${Math.round(score * 100)}%`;
}

/** 可信度分档文案，与详情抽屉阈值一致（≥100 贯通确认 / ≥80 高 / ≥50 中 / 其余低） */
export function confidenceGrade(score?: number | null): string | null {
  if (score == null || score < 0) return null;
  const pct = Math.round(score * 100);
  if (pct >= 100) return '污点贯通确认';
  if (pct >= 80) return '高';
  if (pct >= 50) return '中';
  return '低';
}
