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
import { parseAiAuditResult } from '../../../utils/aiAuditContent';
import { aiPathDispositionOf, type AiPathDisposition } from './aiConclusionModel';

/**
 * 详情左栏的路径清单（纯函数）：每条调用图路径一行，带两个相互独立的通道——
 * 引擎通道（走通 / 断于第 N 跳 / 被净化切断）与 AI 通道（确认 / 已否决 / 存疑）。
 * 「已否决」是 AI 的结论，永远不写成「净化截断」。
 *
 * AI 通道有两个数据源，按优先级取：链处置（audit-chain 契约，节点序列一致才匹配）；
 * 链处置没有判定时回退到 AI 审计单元（aiAuditResult.pathResults，单元自带调用链）——
 * 链契约通道未启用/未覆盖的部署里，AI 的逐路径结论只在审计单元里，不回退会整列写
 * 「AI 未判定」，与 AI 结论卡、复核结论互相矛盾（findingId=22816 形态）。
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
  /** AI 通道；链处置与 AI 审计单元都没给出结论时为 null */
  aiVerdict: ChainVerdictKey | null;
  aiLabel: string | null;
  aiColor: string | null;
  /** TODO-250：该链判定为继承（等价类代表/全局证据），非模型直接判定 */
  aiInherited: boolean;
  /** 判定来自 AI 审计单元（pathResults）回退，而非链处置通道 */
  aiFromUnit: boolean;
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

/* ───────── AI 审计单元回退（pathResults → 路径 AI 通道） ───────── */

/** AI 审计单元里能落到路径 AI 通道标签上的处置（失败/跳过/未出结论不算判定，不回退）。 */
const unitDispositionToChainVerdict = (disposition: AiPathDisposition): ChainVerdictKey | null => {
  if (disposition === 'confirmed') return 'CONFIRMED';
  if (disposition === 'refuted') return 'REFUTED';
  if (disposition === 'uncertain') return 'INCONCLUSIVE';
  return null;
};

/** 与 chainDispositions.normalizeNodeKey 同口径的节点键归一。 */
const normalizeNodeKey = (key: unknown): string =>
  String(key ?? '').trim().replace(/\\/g, '/').replace(/\s+/g, '');

/** 去掉方法描述符（参数/返回类型）的 `类.方法` 键：同一方法在不同链路行可能带/不带描述符。 */
const methodOnlyKey = (key: string): string => {
  const paren = key.indexOf('(');
  return paren > 0 ? key.slice(0, paren) : key;
};

/** AI 审计单元（pathResults 行）里可作为路径 AI 通道回退源的视图。 */
export type AiPathUnitView = {
  /** 审计单元序号（pathIndex，缺省按出现顺序） */
  index: number;
  /** 单元自带调用链的节点键序列（logicalId 优先） */
  nodeKeys: string[];
  disposition: AiPathDisposition;
  conclusionText: string | null;
};

/** 审计单元行自带 callGraphJson 的节点键序列；行缺失/损坏返回空数组，不猜。 */
const unitNodeKeysOf = (row: Record<string, unknown>): string[] => {
  if (typeof row.callGraphJson !== 'string' || !row.callGraphJson) return [];
  let graph: CallGraphRecord;
  try {
    graph = JSON.parse(row.callGraphJson) as CallGraphRecord;
  } catch {
    return [];
  }
  const relationship = typeof graph?.relationship === 'string' ? graph.relationship : '';
  if (!relationship) return [];
  return relationship.split('->').map((nodeKey) => {
    const node = graph[nodeKey] as { properties?: { logicalId?: unknown } } | undefined;
    const logicalId = node?.properties?.logicalId;
    return typeof logicalId === 'string' && logicalId ? logicalId : nodeKey;
  });
};

/**
 * 从聚合 aiAuditResult 里解析可回退的 AI 审计单元（pathResults）。
 * 结论取行上的 aiAuditConclusion，缺时回退到单元自身 aiAuditResult 的 is_vulnerable。
 */
export const parseAiPathUnits = (aiAuditResult?: string | null): AiPathUnitView[] => {
  const json = parseAiAuditResult(aiAuditResult)?.parsedJson ?? null;
  const rows = Array.isArray(json?.pathResults) ? (json.pathResults as unknown[]) : [];
  const units: AiPathUnitView[] = [];
  rows.forEach((raw, idx) => {
    if (!raw || typeof raw !== 'object') return;
    const row = raw as Record<string, unknown>;
    const nodeKeys = unitNodeKeysOf(row);
    if (nodeKeys.length === 0) return;
    const nested = parseAiAuditResult(
      typeof row.aiAuditResult === 'string' ? row.aiAuditResult : null
    )?.parsedJson ?? null;
    const conclusion =
      (typeof row.aiAuditConclusion === 'string' && row.aiAuditConclusion) ||
      (nested && typeof nested.is_vulnerable === 'string' ? nested.is_vulnerable : null);
    units.push({
      index: typeof row.pathIndex === 'number' ? row.pathIndex : idx + 1,
      nodeKeys,
      disposition: aiPathDispositionOf(
        conclusion || null,
        typeof row.status === 'string' ? row.status : null,
        typeof row.lastErrorCode === 'string' ? row.lastErrorCode : null
      ),
      conclusionText: conclusion || null,
    });
  });
  return units;
};

/**
 * 路径节点序列 ↔ 审计单元：先按归一键序列精确对应；对应不上再按去描述符的
 * `类.方法` 序列对应（同一方法带/不带返回类型的记录形态差异）。都没有返回 null（不强猜）。
 */
const matchAiPathUnit = (nodeKeys: string[], units: AiPathUnitView[] | null | undefined): AiPathUnitView | null => {
  if (!units || units.length === 0) return null;
  const keys = nodeKeys.map(normalizeNodeKey).filter((key) => key.length > 0);
  if (keys.length === 0) return null;
  const candidates = units.filter(
    (unit) => unit.nodeKeys.length === keys.length && unitDispositionToChainVerdict(unit.disposition) != null
  );
  const exact = candidates.find((unit) => {
    const unitKeys = unit.nodeKeys.map(normalizeNodeKey).filter((key) => key.length > 0);
    return unitKeys.length === keys.length && unitKeys.every((key, i) => key === keys[i]);
  });
  if (exact) return exact;
  const methods = keys.map(methodOnlyKey);
  return (
    candidates.find((unit) => {
      const unitMethods = unit.nodeKeys.map((key) => methodOnlyKey(normalizeNodeKey(key)));
      return unitMethods.length === methods.length && unitMethods.every((key, i) => key === methods[i]);
    }) ?? null
  );
};

const toListItem = (
  path: CallGraphRecord,
  key: string,
  index: number,
  isLongest: boolean,
  taintByKey: Map<string, TaintPathChain>,
  chainDispositions: ChainDispositionView[] | null | undefined,
  aiPathUnits: AiPathUnitView[] | null | undefined
): PathListItem => {
  const nodeKeys = logicalIdSeqOf(path);
  const chainMatch = matchChainDisposition(nodeKeys, chainDispositions);
  // 链处置优先；链处置没有判定时回退 AI 审计单元（描述符差异按方法序列对应）
  const unitMatch = isChainVerdictKey(chainMatch?.verdict) ? null : matchAiPathUnit(nodeKeys, aiPathUnits);
  const verdict = isChainVerdictKey(chainMatch?.verdict)
    ? chainMatch.verdict
    : unitMatch
      ? unitDispositionToChainVerdict(unitMatch.disposition)
      : null;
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
    aiInherited: Boolean(chainMatch?.verdictInherited),
    aiFromUnit: unitMatch != null,
  };
};

export const buildPathList = (
  callGraphJson?: string | null,
  pathChains?: Array<Record<string, unknown>> | null,
  chainDispositions?: ChainDispositionView[] | null,
  aiPathUnits?: AiPathUnitView[] | null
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
    .map(({ path, key }, index) =>
      toListItem(path, key, index, key === longestKey, taintByKey, chainDispositions, aiPathUnits)
    );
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
