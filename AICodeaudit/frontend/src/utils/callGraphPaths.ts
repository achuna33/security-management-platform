/**
 * 调用图（callGraph JSON）多路径解析：供缺陷审计侧栏与项目漏洞列表行展开共用。
 * callGraph 结构：{ relationship: "k1->k2->...", "<nodeKey>": {properties, name...},
 *                  mapperCallerGraph?: { chains: CallGraphRecord[] } }
 */

export type CallGraphRecord = {
  relationship?: string;
  mapperCallerGraph?: {
    chains?: Array<CallGraphRecord>;
    pathCount?: number;
    callerCount?: number;
    directCallerCount?: number;
    limit?: number;
    maxDepth?: number;
    truncated?: boolean;
    /** 未截断时的路径总数（含主链；同级链被上限截断时由接口给出） */
    total?: number;
  };
  [key: string]: unknown;
};

export type CallGraphPathCoverage = {
  /** 实际列出的路径条数（主链 + 同级链按节点序列去重后） */
  shown: number;
  /** 还有同级链没列出来（只认接口的 truncated 标志） */
  truncated: boolean;
  /** 同漏洞编号下的链路行数（含代表行）；接口没给为 null */
  total: number | null;
};

/**
 * 路径清单有没有被截断：只认接口的 truncated / total，不按条数推断——
 * 链路行按节点序列去重后，列出条数本来就可能少于链路行数。
 */
export const describeCallGraphPathCoverage = (
  callGraphJson: string | null | undefined,
  shown: number
): CallGraphPathCoverage | null => {
  if (!callGraphJson) return null;
  let raw: CallGraphRecord;
  try {
    raw = JSON.parse(callGraphJson) as CallGraphRecord;
  } catch {
    return null;
  }
  const meta = raw.mapperCallerGraph;
  if (!meta) return null;
  const total = typeof meta.total === 'number' && Number.isFinite(meta.total) && meta.total > 0
    ? Math.floor(meta.total)
    : null;
  return { shown, truncated: meta.truncated === true, total };
};

export type CallGraphPathItem = {
  key: string;
  /** 展示标题：首节点 -> 末节点（紧凑类名.方法名()） */
  label: string;
  /** 展示副标题：N 个节点[ · 最长调用链] */
  subtitle: string;
  nodeCount: number;
  isLongest: boolean;
};

const JVM_PRIMITIVE_PARAMS = new Set(['Z', 'B', 'C', 'D', 'F', 'I', 'J', 'S']);

/** JVM 参数描述符段 → 归一参数数组（保留各参数原始描述符文本）；非 JVM 描述符（解析失败）返回 null。 */
const parseJvmParamDescriptors = (desc: string): string[] | null => {
  if (!desc) return [];
  const params: string[] = [];
  let i = 0;
  while (i < desc.length) {
    const start = i;
    while (desc[i] === '[') {
      i += 1;
    }
    const c = desc[i];
    if (c === 'L') {
      const semi = desc.indexOf(';', i);
      if (semi < 0) return null;
      i = semi + 1;
    } else if (c && JVM_PRIMITIVE_PARAMS.has(c)) {
      i += 1;
    } else {
      return null;
    }
    params.push(desc.slice(start, i));
  }
  return params;
};

/**
 * 链节点 JVM 逻辑键归一（只用于展示侧路径身份，不回写任何数据）：
 * - 去返回类型尾巴：`m(La;)V` ≡ `m(La;)`——存量图对同一方法存在「字节码声明（含返回类型）」
 *   与「源码调用点（不含返回类型）」两种登记形态（JvmMethodIds 统一前的数据，如 finding 22816）；
 * - 折叠末位数组参数：`copy(In;Path;[Opt;)` ≡ `copy(In;Path;)`——invoke 描述符含变长参数一维，
 *   源码调用点形态在空实参时不落该维，同一 sink 由此裂成两个节点身份、链路翻倍；
 * - 去 projectId 存储前缀（`62\u001f…`）。
 * 非 JVM 形态（`path/to/C.java#m`、PHP/Go 键）与解析失败的键原样返回，不做猜测。
 */
export const normalizeChainNodeIdentity = (rawId: string): string => {
  const raw = (rawId || '').trim();
  if (!raw) return raw;
  const sep = raw.indexOf('\u001f');
  const id = sep >= 0 ? raw.slice(sep + 1) : raw;
  const open = id.indexOf('(');
  if (open < 0) return id;
  const close = id.lastIndexOf(')');
  if (close <= open) return id;
  const params = parseJvmParamDescriptors(id.slice(open + 1, close));
  if (params == null) return id;
  if (params.length > 0 && params[params.length - 1].startsWith('[')) params.pop();
  return `${id.slice(0, open)}(${params.join('')})`;
};

export const callGraphPathKey = (callGraph: CallGraphRecord): string => {
  if (!callGraph.relationship) return '';
  return callGraph.relationship
    .split('->')
    .map((nodeKey) => {
      const node = callGraph[nodeKey] as {
        properties?: Record<string, unknown>;
        id?: string | number;
      } | undefined;
      const properties = node?.properties || {};
      return normalizeChainNodeIdentity(
        String(properties.logicalId || properties.id || node?.id || nodeKey)
      );
    })
    .join('->');
};

export const callGraphNodeCompactDisplayName = (callGraph: CallGraphRecord, nodeKey: string): string => {
  const node = callGraph[nodeKey] as {
    properties?: Record<string, unknown>;
    name?: string;
  } | undefined;
  const properties = node?.properties || {};
  const className = typeof properties.className === 'string' ? properties.className : '';
  const methodName =
    (typeof properties.name === 'string' ? properties.name : '') || node?.name || '';
  const simpleClassName = className.split(/[./\\]/).filter(Boolean).pop() || className;
  if (simpleClassName && methodName) return `${simpleClassName}.${methodName}()`;
  return methodName || simpleClassName || nodeKey;
};

export const callGraphPathNodes = (callGraph: CallGraphRecord): string[] =>
  callGraph.relationship
    ? callGraph.relationship.split('->').map((nodeKey) => nodeKey.trim()).filter(Boolean)
    : [];

/** Mapper 结果包含多条证据链，但主视图沿用 SAST：只展示最长、最完整的一条链。 */
export const selectLongestCallGraph = (callGraph: CallGraphRecord): CallGraphRecord => {
  const candidates = [
    callGraph,
    ...(callGraph.mapperCallerGraph?.chains || []),
  ].filter((candidate) => Boolean(candidate?.relationship));
  if (candidates.length <= 1) return callGraph;

  return candidates.slice(1).reduce((longest, candidate) => {
    const longestDepth = longest.relationship?.split('->').length || 0;
    const candidateDepth = candidate.relationship?.split('->').length || 0;
    if (candidateDepth > longestDepth) return candidate;
    if (candidateDepth < longestDepth) return longest;
    return callGraphPathKey(candidate).localeCompare(callGraphPathKey(longest)) < 0
      ? candidate
      : longest;
  }, candidates[0]);
};

/** 按路径 key 定位链；pathKey 为空或找不到时回退最长链。 */
export const resolveCallGraphForPath = (
  callGraph: CallGraphRecord,
  pathKey: string | null
): CallGraphRecord => {
  if (!pathKey) {
    return selectLongestCallGraph(callGraph);
  }
  const candidates = [
    callGraph,
    ...(callGraph.mapperCallerGraph?.chains || []),
  ].filter((candidate) => Boolean(candidate?.relationship));
  return candidates.find((candidate) => callGraphPathKey(candidate) === pathKey)
    || selectLongestCallGraph(callGraph);
};

/**
 * 从 callGraph JSON 字符串提取去重后的路径列表（最长链排第一）。
 * 解析失败或无链时返回空数组——调用方按单路径/无路径兼容展示。
 */
export const extractCallGraphPaths = (callGraphJson?: string | null): CallGraphPathItem[] => {
  if (!callGraphJson) return [];
  try {
    const rawCallGraph = JSON.parse(callGraphJson) as CallGraphRecord;
    if (!rawCallGraph.mapperCallerGraph?.chains?.length) return [];
    const candidates = [
      rawCallGraph,
      ...rawCallGraph.mapperCallerGraph.chains,
    ].filter((candidate) => Boolean(candidate?.relationship));
    const unique = new Map<string, CallGraphRecord>();
    candidates.forEach((candidate) => {
      const key = callGraphPathKey(candidate);
      if (key && !unique.has(key)) unique.set(key, candidate);
    });
    const paths = Array.from(unique.values());
    const longestKey = callGraphPathKey(selectLongestCallGraph(rawCallGraph));
    return paths
      .map((path) => {
        const nodes = callGraphPathNodes(path);
        const firstNode = nodes[0] || '';
        const lastNode = nodes[nodes.length - 1] || '';
        const isLongest = callGraphPathKey(path) === longestKey;
        return {
          key: callGraphPathKey(path),
          label: `${callGraphNodeCompactDisplayName(path, firstNode)} -> ${callGraphNodeCompactDisplayName(path, lastNode)}`,
          subtitle: `${nodes.length} 个节点${isLongest ? ' · 最长调用链' : ''}`,
          nodeCount: nodes.length,
          isLongest,
        };
      })
      .sort((left, right) => {
        if (left.key === longestKey) return -1;
        if (right.key === longestKey) return 1;
        return left.key.localeCompare(right.key);
      });
  } catch {
    // 单条漏洞的调用图异常不影响其它内容
    return [];
  }
};

export type SanitizerInfo = {
  /** 链上 Sanitizer 函数名列表 */
  names: string[];
  /** EFFECTIVE=该名单截断了污点（SANITIZED）；INSUFFICIENT=已遇到但未覆盖该 Sink 档 */
  status: 'EFFECTIVE' | 'INSUFFICIENT';
};

/**
 * §15.2 Sanitizer 判断：从 php-call-graph/v1 envelope 提取 sanitizers 名单与生效状态。
 * 非 PHP 引擎或无名单时返回 null（调用方不渲染面板）。
 */
export const extractSanitizers = (callGraphJson?: string | null): SanitizerInfo | null => {
  if (!callGraphJson) return null;
  try {
    const parsed = JSON.parse(callGraphJson) as CallGraphRecord;
    const raw = parsed.sanitizers;
    if (!Array.isArray(raw) || raw.length === 0) return null;
    const names = raw.map((item) => String(item)).filter(Boolean);
    if (names.length === 0) return null;
    const status = parsed.sanitizerStatus === 'EFFECTIVE' ? 'EFFECTIVE' : 'INSUFFICIENT';
    return { names, status };
  } catch {
    return null;
  }
};
