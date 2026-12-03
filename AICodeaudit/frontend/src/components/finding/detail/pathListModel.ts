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

/**
 * 详情左栏的路径清单（纯函数）：每条调用链路径一行，带两个相互独立的通道——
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
  hopCount: number;
  isLongest: boolean;
  /** 引擎通道；没有逐链证据时为 null（不猜） */
  taintStatus: PathTaintStatus | null;
  /** AI 通道（链级处置）；没有匹配到链级处置时为 null */
  aiVerdict: ChainVerdictKey | null;
  aiLabel: string | null;
  aiColor: string | null;
};

export type PathListSummary = {
  total: number;
  /** 引擎通道判定走通的条数 */
  walked: number;
  note: string;
};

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
  const chainMatch = matchChainDisposition(logicalIdSeqOf(path), chainDispositions);
  const verdict = isChainVerdictKey(chainMatch?.verdict) ? chainMatch.verdict : null;
  const taint = taintByKey.get(key) ?? null;
  const nodes = callGraphPathNodes(path);
  return {
    key,
    index: index + 1,
    label: `${callGraphNodeCompactDisplayName(path, nodes[0] || '')} -> ${callGraphNodeCompactDisplayName(path, nodes[nodes.length - 1] || '')}`,
    compactLabel: compactLabelOf(path),
    hopCount: nodes.length,
    isLongest,
    taintStatus: taint ? describeChainStatus(taint) : null,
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

/** 「路径 3 条 · 走通 3」：走通数只统计引擎通道判定为走通 / sink 确认的路径；没有逐链证据时不写走通数。 */
export const summarizePathList = (items: PathListItem[], pathTotal?: number | null, pathCompleted?: number | null): PathListSummary => {
  const total = items.length || pathTotal || 0;
  const withTaint = items.filter((item) => item.taintStatus).length;
  const walked = items.filter(
    (item) => item.taintStatus && /^(走通|sink 确认)/.test(item.taintStatus.text)
  ).length;
  let note = `路径 ${total} 条`;
  if (withTaint > 0) {
    note += ` · 走通 ${walked}`;
  } else if (pathTotal != null && pathTotal > 0 && pathCompleted != null) {
    note += ` · 走通 ${pathCompleted}`;
  }
  return { total, walked, note };
};
