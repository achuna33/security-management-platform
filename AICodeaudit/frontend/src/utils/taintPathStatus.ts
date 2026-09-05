/**
 * 逐链污点轨迹（pathChains）：与 callGraph 路径的匹配 + 状态徽章口径。
 * 数据来自 finding_evidence.finding.chains（引擎按 ChainTrace 快照落库）。
 */

export type TaintPathChain = {
  verdict?: string | null;
  sinkConfirmed?: boolean;
  fullyPropagated?: boolean;
  brokenHopIndex?: number;
  totalHops?: number;
  propagatedHops?: number;
  propagatedFraction?: number;
  /** 单链口径可信度（0..1），引擎 resolveChainConfidence 产出 */
  confidence?: number;
  bindingCauses?: string[];
  /** 首节点压缩名 simpleClass.method（无括号） */
  entryNode?: string;
  /** 尾节点压缩名 */
  sinkNode?: string;
};

export type PathTaintStatus = {
  color: string;
  text: string;
  /** tooltip 补充（断因等） */
  title?: string;
};

/** callGraph 路径展示名（"OrderController.getOrderBySearch()"）归一为链节点口径（无括号）。 */
const normalizeNodeName = (name: string): string => name.replace(/\(\)$/, '');

/**
 * 把污点链匹配到 callGraph 路径：按首节点压缩名精确匹配，多候选时取节点数最接近者；
 * 每条链最多匹配一次。返回 path.key -> chain 的映射。
 */
export const matchChainsToPaths = (
  paths: Array<{ key: string; label: string; nodeCount: number }>,
  chains: TaintPathChain[] | null | undefined
): Map<string, TaintPathChain> => {
  const result = new Map<string, TaintPathChain>();
  if (!chains || chains.length === 0 || paths.length === 0) {
    return result;
  }
  const remaining = chains.slice();
  for (const path of paths) {
    const [rawEntry] = path.label.split(' -> ');
    const entry = normalizeNodeName((rawEntry || '').trim());
    if (!entry) continue;
    let bestIndex = -1;
    let bestDistance = Number.MAX_SAFE_INTEGER;
    for (let i = 0; i < remaining.length; i++) {
      const chain = remaining[i];
      if (!chain.entryNode || chain.entryNode !== entry) continue;
      // 链节点数 = totalHops + 1；与路径节点数越接近越可信
      const chainNodes = (chain.totalHops ?? 0) + 1;
      const distance = Math.abs(chainNodes - path.nodeCount);
      if (distance < bestDistance) {
        bestDistance = distance;
        bestIndex = i;
      }
    }
    if (bestIndex >= 0) {
      result.set(path.key, remaining[bestIndex]);
      remaining.splice(bestIndex, 1);
    }
  }
  return result;
};

/**
 * 单链状态徽章口径（与引擎 verdict 强度一致）：
 * sink 确认 > 走通 > 已净化 > 断链（含断点跳号与断因）> 其它判定。
 * 有单链置信度时徽章文本带百分比（如 "sink 确认 · 100%"）。
 */
export const describeChainStatus = (chain: TaintPathChain): PathTaintStatus => {
  const pct = chain.confidence != null && chain.confidence >= 0
    ? ` · ${Math.round(chain.confidence * 100)}%`
    : '';
  if (chain.sinkConfirmed) {
    return { color: 'green', text: `sink 确认${pct}` };
  }
  const verdict = (chain.verdict || '').toUpperCase();
  if (verdict === 'SANITIZED') {
    return { color: 'orange', text: `已净化切断${pct}`, title: '污点在第 ' + ((chain.brokenHopIndex ?? 0) + 1) + ' 跳被 sanitizer 切断，该路径可排除' };
  }
  if (chain.fullyPropagated) {
    return { color: 'lime', text: `走通${pct}` };
  }
  if (chain.brokenHopIndex != null) {
    const cause = chain.bindingCauses && chain.bindingCauses.length > 0
      ? chain.bindingCauses.join('、')
      : undefined;
    return {
      color: 'red',
      text: `断于第 ${chain.brokenHopIndex + 1} 跳${pct}`,
      title: cause ? `断因：${cause}` : undefined,
    };
  }
  if (verdict === 'NOT_REACHABLE') {
    return { color: 'red', text: `不可达${pct}` };
  }
  if (verdict === 'PROVEN') {
    return { color: 'green', text: `已证明${pct}` };
  }
  if (verdict === 'INCONCLUSIVE') {
    return { color: 'gold', text: `证据不足${pct}` };
  }
  return { color: 'default', text: verdict || '未知' };
};
