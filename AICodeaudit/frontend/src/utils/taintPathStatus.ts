/**
 * 逐链污点轨迹（pathChains）：与 callGraph 路径的匹配 + 状态徽章口径。
 * 数据来自 finding_evidence.finding.chains（引擎按 ChainTrace 快照落库）。
 */
import { normalizeChainNodeIdentity } from './callGraphPaths';

export type TaintPathChain = {
  /** 端到端稳定路径键（GO-008：引擎按节点序列 + 参数位派生） */
  pathKey?: string;
  /** 链节点 logicalId 序列（源 → 各跳 → sink），与 callGraph 路径 key 精确对齐 */
  nodes?: string[];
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

/** 链节点序列 key：与 callGraphPaths.callGraphPathKey 同构（logicalId 归一后以 -> 连接）。 */
const chainNodesKey = (chain: TaintPathChain): string | null =>
  Array.isArray(chain.nodes) && chain.nodes.length > 0
    ? chain.nodes.map((node) => normalizeChainNodeIdentity(node)).join('->')
    : null;

/**
 * 把污点链匹配到 callGraph 路径（GO-008）：按链节点序列与路径 key 精确匹配，
 * 每条链只消费一次。找不到精确匹配时不做"入口名 + 节点数"模糊回退——
 * 错配的状态徽章比没有徽章更危险；未匹配的路径由调用方显示"链路未匹配"。
 */
export const matchChainsToPaths = (
  paths: Array<{ key: string }>,
  chains: TaintPathChain[] | null | undefined
): Map<string, TaintPathChain> => {
  const result = new Map<string, TaintPathChain>();
  if (!chains || chains.length === 0 || paths.length === 0) {
    return result;
  }
  const remaining = chains.slice();
  for (const path of paths) {
    if (!path.key) continue;
    const index = remaining.findIndex((chain) => chainNodesKey(chain) === path.key);
    if (index >= 0) {
      result.set(path.key, remaining[index]);
      remaining.splice(index, 1);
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
