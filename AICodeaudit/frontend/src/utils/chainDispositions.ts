/**
 * S2/TODO-070 PR-3：链级处置（chain disposition）展示映射与匹配工具。
 *
 * 与后端 audit-chain-v1 契约对齐（ChainVerdict.Verdict / RefuteReason）：
 * 这是与污点引擎判定（verdictDisplay.ts）**并立的第二个判定维度**——
 * 引擎判定回答「污点是否贯通」，链级处置回答「模型对该条调用链的审计结论」。
 * 改语义时两端同步。
 */
import { normalizeChainNodeIdentity } from './callGraphPaths';

export type ChainVerdictKey = 'CONFIRMED' | 'REFUTED' | 'INCONCLUSIVE';

export interface ChainVerdictDisplayMeta {
  label: string;
  /** antd Tag 预设色（与引擎判定色系区分：链级用轮廓语义） */
  color: string;
  description: string;
}

export const CHAIN_VERDICT_META: Record<ChainVerdictKey, ChainVerdictDisplayMeta> = {
  CONFIRMED: {
    label: '确认',
    color: 'volcano',
    description: '模型确认该调用链可达且构成风险（结合上下文的链级审计结论）',
  },
  REFUTED: {
    label: '已否决',
    color: 'green',
    description: '模型以证据否决该链（每条路径均有净化/入口不可达等），须给出原因与 file:line 证据',
  },
  INCONCLUSIVE: {
    label: '存疑',
    color: 'default',
    description: '模型无法就该链给出结论（信息不足），需人工复核',
  },
};

/** 否决原因枚举的中文文案（后端 RefuteReason） */
export const REFUTE_REASON_LABELS: Record<string, string> = {
  SANITIZER_ON_ALL_PATHS: '每条路径均有净化',
  UNREACHABLE_ENTRY: '入口不可达',
  TAINT_LOSS: '污点中途丢失',
  OTHER: '其他',
};

/** 后端 ChainContractMarker 追加进 aiAuditResult 的违规标记 */
export const CHAIN_VIOLATION_MARKER = '<!--CHAIN_CONTRACT:CHAIN_SUPERSET_VIOLATION';

/** 违规标记计数项 → 用户可读名称（parseViolationMarker 返回的 key） */
export const CHAIN_VIOLATION_KIND_LABELS: Record<string, string> = {
  missing: '待处理的调用链',
  refutedNoEvidence: '已否决缺少证据',
};

export interface ChainEvidenceRefView {
  file?: string | null;
  lineStart?: number | null;
  lineEnd?: number | null;
}

export interface ChainDispositionView {
  chainId: string;
  chainIdShort?: string | null;
  entryType?: string | null;
  entryRef?: string | null;
  /** 入口→sink 的节点键序列（logicalId 或 file#method 键），与前端调用链路径节点同构 */
  nodeKeys?: string[] | null;
  /** S5：等价类键（折叠分组维度；空键各自成类） */
  eqClassKey?: string | null;
  source?: string | null;
  verdict?: ChainVerdictKey | string | null;
  refuteReason?: string | null;
  evidenceRefs?: ChainEvidenceRefView[] | null;
  note?: string | null;
  model?: string | null;
  /** TODO-250：判定是否继承（等价类代表/全局证据），非模型直接判定 */
  verdictInherited?: boolean | null;
  /** TODO-250：继承来源（等价类代表元的 chainId；全局证据继承时为空） */
  representativeOf?: string | null;
}

export interface ChainDispositionResponse {
  chains?: ChainDispositionView[] | null;
  summary?: Record<string, number> | null | undefined;
}

/** 证据引用 → 展示文案（file:lineStart[-lineEnd]） */
export function chainEvidenceText(ref: ChainEvidenceRefView): string {
  const file = (ref.file || '').trim();
  if (!file) return '';
  const start = ref.lineStart != null ? String(ref.lineStart) : '';
  const end = ref.lineEnd != null && ref.lineEnd !== ref.lineStart ? `-${ref.lineEnd}` : '';
  return start ? `${file}:${start}${end}` : file;
}

/** aiAuditResult 是否携带链契约违规标记（repair 后仍违规） */
export function hasSupersetViolationMarker(aiAuditResult?: string | null): boolean {
  return Boolean(aiAuditResult && aiAuditResult.includes(CHAIN_VIOLATION_MARKER));
}

/** 解析违规标记的计数明细（missing=N refutedNoEvidence=M ...），无标记返回 null */
export function parseViolationMarker(
  aiAuditResult?: string | null,
): Record<string, number> | null {
  if (!aiAuditResult) return null;
  const index = aiAuditResult.indexOf(CHAIN_VIOLATION_MARKER);
  if (index < 0) return null;
  const end = aiAuditResult.indexOf('-->', index);
  const segment = aiAuditResult.slice(
    index + CHAIN_VIOLATION_MARKER.length,
    end > index ? end : index + CHAIN_VIOLATION_MARKER.length + 200,
  );
  const counts: Record<string, number> = {};
  const pattern = /([A-Za-z]+)=(\d+)/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(segment)) !== null) {
    counts[match[1]] = Number(match[2]);
  }
  return Object.keys(counts).length > 0 ? counts : null;
}

function normalizeNodeKey(key: unknown): string {
  return normalizeChainNodeIdentity(
    String(key ?? '')
      .trim()
      .replace(/\\/g, '/')
      .replace(/\s+/g, '')
  );
}

/**
 * 按「节点键序列一致」把前端调用链路径匹配到链级处置（同一漏洞内）。
 * 后端链节点与前端路径节点同为 logicalId 序列（Java stainClassTrack / PHP reach nodes），
 * 顺序与空白归一后逐项比较；不匹配返回 null（不强猜）。
 */
export function matchChainDisposition<T extends Pick<ChainDispositionView, 'nodeKeys'>>(
  pathNodes: unknown,
  chains: T[] | null | undefined,
): T | null {
  if (!chains || chains.length === 0) return null;
  const pathKeys = (Array.isArray(pathNodes) ? pathNodes : [])
    .map(normalizeNodeKey)
    .filter((key) => key.length > 0);
  if (pathKeys.length === 0) return null;
  for (const chain of chains) {
    const chainKeys = (chain.nodeKeys || []).map(normalizeNodeKey).filter((key) => key.length > 0);
    if (chainKeys.length !== pathKeys.length) continue;
    const equal = chainKeys.every((key, i) => key === pathKeys[i]);
    if (equal) return chain;
  }
  return null;
}

/** 等价类折叠分组（S5/TODO-073）：同 eqClassKey 归一类，无键各自成类；类不丢。 */
export interface FoldedChainClass {
  eqClassKey: string;
  representative: ChainDispositionView;
  members: ChainDispositionView[];
}

export function foldChainDispositions(
  chains: ChainDispositionView[] | null | undefined,
): FoldedChainClass[] {
  const byKey = new Map<string, FoldedChainClass>();
  const order: string[] = [];
  for (const chain of chains || []) {
    const key = chain.eqClassKey || chain.chainId;
    let group = byKey.get(key);
    if (!group) {
      group = { eqClassKey: key, representative: chain, members: [] };
      byKey.set(key, group);
      order.push(key);
    }
    group.members.push(chain);
  }
  return order.map((key) => {
    const group = byKey.get(key)!;
    // 代表元：有判定者优先（判定继承自代表元），同类取首个有判定者
    const judged = group.members.find((m) => Boolean(m.verdict));
    if (judged) group.representative = judged;
    return group;
  });
}

export interface ChainDispositionSummary {
  total: number;
  CONFIRMED: number;
  REFUTED: number;
  INCONCLUSIVE: number;
  undisposed: number;
  /** 节点序列能对应到给定路径清单的链数（没给路径清单时为 0） */
  matched: number;
}

/**
 * 链级处置计数（确认 n / 已否决 m / 存疑 k / 待处理），供区块标题汇总。
 * 给了 paths（展示中的调用图路径，节点键序列）时一并数出能对应上的链数：
 * 链按后端保存的调用链逐条计数，路径清单来自调用图，两边条数不必相等，对不上的不强行匹配。
 */
export function summarizeChainDispositions(
  chains: ChainDispositionView[] | null | undefined,
  paths?: Array<{ nodeKeys?: string[] | null }> | null,
): ChainDispositionSummary {
  const result: ChainDispositionSummary = { total: 0, CONFIRMED: 0, REFUTED: 0, INCONCLUSIVE: 0, undisposed: 0, matched: 0 };
  const pathList = (paths ?? []).filter((path) => Array.isArray(path.nodeKeys) && path.nodeKeys.length > 0);
  for (const chain of chains || []) {
    result.total += 1;
    const verdict = chain.verdict;
    if (verdict === 'CONFIRMED' || verdict === 'REFUTED' || verdict === 'INCONCLUSIVE') {
      result[verdict] += 1;
    } else {
      result.undisposed += 1;
    }
    if (pathList.some((path) => matchChainDisposition(path.nodeKeys, [chain]))) {
      result.matched += 1;
    }
  }
  return result;
}

/**
 * 汇总文案：「链处置：确认 x · 已否决 y · 存疑 z · 待处理 w（共 N 条链，其中 M 条对应<pathNoun>）」。
 * pathNoun 说明路径清单在哪（如「左侧路径列表」）；不给时只写总数。
 */
export function chainDispositionSummaryText(summary: ChainDispositionSummary, pathNoun?: string | null): string {
  // TODO-250：「待处理」→「AI 未判定」——与人工通道的「待处理/需人工复核」措辞彻底区分
  const head = `链处置：确认 ${summary.CONFIRMED} · 已否决 ${summary.REFUTED} · 存疑 ${summary.INCONCLUSIVE} · AI 未判定 ${summary.undisposed}`;
  const tail = pathNoun
    ? `（共 ${summary.total} 条链，其中 ${summary.matched} 条对应${pathNoun}）`
    : `（共 ${summary.total} 条链）`;
  return `${head}${tail}`;
}
