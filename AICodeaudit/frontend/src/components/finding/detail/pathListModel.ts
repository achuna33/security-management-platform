import {
  callGraphNodeCompactDisplayName,
  callGraphPathKey,
  callGraphPathNodes,
  selectLongestCallGraph,
  type CallGraphRecord,
} from '../../../utils/callGraphPaths';
import {
  CHAIN_VERDICT_META,
  matchChainDisposition,
  type ChainDispositionView,
  type ChainVerdictKey,
} from '../../../utils/chainDispositions';
import { describeChainStatus, matchChainsToPaths, type PathTaintStatus, type TaintPathChain } from '../../../utils/taintPathStatus';
import { ENGINE_VERDICT_LABELS, type EngineVerdict } from '../../../utils/nextStep';

/**
 * 详情左栏的路径清单（纯函数）：每条调用图路径一行，带两个相互独立的通道——
 * 引擎通道（走通 / 断于第 N 跳 / 被净化切断）与 AI 通道（确认 / 已否决 / 存疑）。
 * 「已否决」是 AI 的结论，永远不写成「净化截断」。
 */

export type PathListItem = {
  key: string;
  /** 展示序号（从 1 起，最长链在前） */
  index: number;
  /** 首节点 -> 末节点（紧凑类名.方法名()） */
  label: string;
  /** 逐跳方法名：upload→save→digest；跳数多时首尾从略 */
  compactLabel: string;
  /** 节点数（「N 节点」） */
  hopCount: number;
  /** 节点键序列（logicalId 优先）：与链级处置的 nodeKeys 同构，反向找「对应路径」也用它 */
  nodeKeys: string[];
  isLongest: boolean;
  /** 引擎通道；没有逐链证据时为 null（不猜） */
  taintStatus: PathTaintStatus | null;
  /** 链处置里有节点序列与这条路径一致的调用链 */
  chainMatched: boolean;
  /** AI 通道（链级处置）；没有匹配到链级处置、或该链尚未给出结论时为 null */
  aiVerdict: ChainVerdictKey | null;
  aiLabel: string | null;
  aiColor: string | null;
};

export type PathListSummary = {
  /** 列出的路径条数；清单为空时退回行上的污点路径总数 */
  total: number;
  /** 引擎通道逐链证据判定为走通的条数（只统计有逐链证据的路径） */
  walked: number;
  /** 有逐链证据的路径条数 */
  withTaint: number;
  /** 清单被截断：还有同级链没列出来 */
  truncated: boolean;
  /** 同漏洞编号下的链路行数（截断提示用）；接口没给为 null */
  totalAvailable: number | null;
  /** 写进 note 的引擎整体判定文案；没写为 null */
  engineOverall: string | null;
  note: string;
};

export type PathListSummaryOptions = {
  /** 行上的污点路径总数（引擎证据，代表快照行）：清单为空时的兜底 */
  pathTotal?: number | null;
  truncated?: boolean;
  totalAvailable?: number | null;
  /** 引擎对整条链路的判定（如「已净化 40%」）：没有逐链证据时如实写它；未给出判定传 null */
  engineOverall?: string | null;
};

const CIRCLED = ['①', '②', '③', '④', '⑤', '⑥', '⑦', '⑧', '⑨', '⑩', '⑪', '⑫', '⑬', '⑭', '⑮', '⑯', '⑰', '⑱', '⑲', '⑳'];

/** 路径序号：①～⑳；清单最多 21 条（主链 + 20 条同级链），第 21 条写成 (21)。 */
export const pathBadge = (index: number): string => CIRCLED[index - 1] ?? `(${index})`;

const methodNameOf = (path: CallGraphRecord, nodeKey: string): string => {
  const display = callGraphNodeCompactDisplayName(path, nodeKey);
  const match = display.match(/\.([^.]+)\(\)$/);
  return match?.[1] ?? display.replace(/\(\)$/, '');
};

const compactLabelOf = (path: CallGraphRecord): string => {
  const names = callGraphPathNodes(path).map((nodeKey) => methodNameOf(path, nodeKey)).filter(Boolean);
  if (names.length === 0) return '';
  if (names.length <= 4) return names.join('→');
  return `${names[0]}→…→${names[names.length - 1]}`;
};

/** 路径节点键序列（logicalId 优先）——与 renderCallChain 里链级处置匹配用的键同构。 */
const logicalIdSeqOf = (path: CallGraphRecord): string[] =>
  callGraphPathNodes(path).map((nodeKey) => {
    const node = path[nodeKey] as { properties?: { logicalId?: unknown } } | undefined;
    const logicalId = node?.properties?.logicalId;
    return typeof logicalId === 'string' ? logicalId : nodeKey;
  });

/** 解析 callGraph：根链 + mapperCallerGraph.chains 去重，按路径键排序；最长链的键单独给出。 */
const buildCandidates = (
  callGraphJson: string | null | undefined
): { keyed: Array<{ key: string; path: CallGraphRecord }>; longestKey: string } => {
  if (!callGraphJson) return { keyed: [], longestKey: '' };
  let raw: CallGraphRecord;
  try {
    raw = JSON.parse(callGraphJson) as CallGraphRecord;
  } catch {
    return { keyed: [], longestKey: '' };
  }
  const candidates = [raw, ...(raw.mapperCallerGraph?.chains || [])].filter((candidate) =>
    Boolean(candidate?.relationship)
  );
  const unique = new Map<string, CallGraphRecord>();
  candidates.forEach((candidate) => {
    const key = callGraphPathKey(candidate);
    if (key && !unique.has(key)) unique.set(key, candidate);
  });
  const keyed = [...unique.entries()]
    .map(([key, path]) => ({ key, path }))
    .sort((left, right) => left.key.localeCompare(right.key));
  return { keyed, longestKey: callGraphPathKey(selectLongestCallGraph(raw)) };
};

const isChainVerdictKey = (value: unknown): value is ChainVerdictKey =>
  value === 'CONFIRMED' || value === 'REFUTED' || value === 'INCONCLUSIVE';

const toListItem = (path: CallGraphRecord, key: string, index: number, isLongest: boolean, taintByKey: Map<string, TaintPathChain>, chainDispositions: ChainDispositionView[] | null | undefined): PathListItem => {
  const nodeKeys = logicalIdSeqOf(path);
  const chainMatch = matchChainDisposition(nodeKeys, chainDispositions);
  const verdict = isChainVerdictKey(chainMatch?.verdict) ? chainMatch.verdict : null;
  const taint = taintByKey.get(key) ?? null;
  const nodes = callGraphPathNodes(path);
  return {
    key,
    index: index + 1,
    label: `${callGraphNodeCompactDisplayName(path, nodes[0] || '')} -> ${callGraphNodeCompactDisplayName(path, nodes[nodes.length - 1] || '')}`,
    compactLabel: compactLabelOf(path),
    hopCount: nodes.length,
    nodeKeys,
    isLongest,
    taintStatus: taint ? describeChainStatus(taint) : null,
    chainMatched: chainMatch != null,
    aiVerdict: verdict,
    aiLabel: verdict ? CHAIN_VERDICT_META[verdict].label : null,
    aiColor: verdict ? CHAIN_VERDICT_META[verdict].color : null,
  };
};

export const buildPathList = (
  callGraphJson?: string | null,
  pathChains?: Array<Record<string, unknown>> | null,
  chainDispositions?: ChainDispositionView[] | null
): PathListItem[] => {
  const { keyed, longestKey } = buildCandidates(callGraphJson);
  if (keyed.length === 0) return [];
  const taintByKey = matchChainsToPaths(keyed, (pathChains ?? []) as TaintPathChain[]);
  return keyed
    .sort((left, right) => {
      if (left.key === longestKey) return -1;
      if (right.key === longestKey) return 1;
      return left.key.localeCompare(right.key);
    })
    .map(({ path, key }, index) => toListItem(path, key, index, key === longestKey, taintByKey, chainDispositions));
};

/** 引擎整体判定文案：与页头引擎标签同一口径（判定名 + 置信度百分比）；未给出判定为 null。 */
export const engineOverallText = (verdict?: string | null, confidence?: number | null): string | null => {
  const key = (verdict || '').trim().toUpperCase();
  if (!key || key === 'NONE') return null;
  const pct = confidence != null && confidence >= 0 ? ` ${Math.round(confidence * 100)}%` : '';
  return `${ENGINE_VERDICT_LABELS[key as EngineVerdict] ?? key}${pct}`;
};

/**
 * 「调用图路径 3 条 · 走通 3」：走通数只统计有逐链证据、且引擎判定走通 / sink 确认的路径。
 * 没有逐链证据时不写走通数——那是指望不上的猜测；改写引擎对整条链路的判定，并注明没有分解到单条路径。
 * 清单被截断时条数写成「N+ 条」。
 */
export const summarizePathList = (
  items: PathListItem[],
  { pathTotal = null, truncated = false, totalAvailable = null, engineOverall = null }: PathListSummaryOptions = {}
): PathListSummary => {
  const total = items.length || pathTotal || 0;
  const withTaint = items.filter((item) => item.taintStatus).length;
  const walked = items.filter(
    (item) => item.taintStatus && /^(走通|sink 确认)/.test(item.taintStatus.text)
  ).length;
  const engineText = withTaint > 0 ? null : engineOverall;
  let note = `调用图路径 ${truncated ? `${total}+` : total} 条`;
  if (withTaint > 0) {
    note += ` · 走通 ${walked}`;
    if (withTaint < items.length) note += `（${items.length - withTaint} 条无逐链证据）`;
  } else if (engineText) {
    note += ` · 引擎整体结论：${engineText}（未分解到单条路径）`;
  }
  return {
    total,
    walked,
    withTaint,
    truncated,
    totalAvailable: truncated && totalAvailable != null && totalAvailable > total ? totalAvailable : null,
    engineOverall: engineText,
    note,
  };
};
