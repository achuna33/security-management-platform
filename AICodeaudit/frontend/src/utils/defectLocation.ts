import { normalizeChainNodeIdentity } from './callGraphPaths';

export type DefectLocationRecord = {
  className?: string;
  file?: string;
  sourceLink?: string;
  methodName?: string;
  lineNumber?: number | string;
  location?: string;
  callGraph?: string;
};

type CallGraphNodeInfo = {
  className: string;
  methodName: string;
  line: number;
  /** 进入该节点的 CALLS 边行号（共享逻辑 sink 如 Logger.error 的调用点定位来源）。 */
  callSiteLine?: number;
  /** 节点逻辑签名（JVM 形态带参数描述符）：同名重载靠它区分。 */
  logicalId?: string;
};

export type ResolvedDefectLocation = CallGraphNodeInfo & {
  simpleClassName: string;
  displayTitle: string;
  displaySubtitle: string;
  displayLocation: string;
};

const normalizePath = (value?: string): string => (value || '').replace(/\\/g, '/').trim();

const SOURCE_EXTENSIONS = /\.(java|xml|class|php|go|py|js|jsx|ts|tsx|cs|kt|scala|rb|rs)$/i;

const simpleClassName = (value?: string): string => {
  const normalized = normalizePath(value);
  if (!normalized) return '';
  const leaf = normalized.split('/').pop() || normalized;
  // 必须先剥扩展名再按 '.' 取末段，否则 uploadfunction.php → php
  const withoutExtension = leaf.replace(SOURCE_EXTENSIONS, '');
  return withoutExtension.split('.').pop() || withoutExtension;
};

export const isFileScopeMethod = (methodName?: string): boolean => {
  const normalized = (methodName || '').trim().toLowerCase();
  return normalized === 'file-scope' || normalized === 'php-file-scope';
};

/** 逻辑 id（lang:path#method[#line]）展示分解；非该形态返回 null。path/method 段不含 #。 */
export const parseScopedLogicalId = (
  raw?: string,
): { lang: string; path: string; method: string; line?: number } | null => {
  const value = (raw || '').trim();
  const match = value.match(/^([a-z][a-z0-9]*):([^#]+)#([^#]+?)(?:#(\d+))?$/i);
  if (!match) return null;
  const [, lang, path, method, line] = match;
  return { lang, path, method, line: line ? positiveLine(line) : undefined };
};

/**
 * 「漏洞方法」字段展示归一（对齐 Java 的可读方法名规则）：
 * - 逻辑 id 形态（js:path#file-scope#85）：file-scope 显示文件叶名+行号，否则显示 method()；
 * - 裸 file-scope 字面量：回退文件叶名；
 * - 其余按普通方法名补 ()。
 */
export const displayVulnerabilityMethod = (raw?: string, file?: string): string => {
  const value = (raw || '').trim();
  if (!value) return '';
  const logical = parseScopedLogicalId(value);
  if (logical) {
    if (isFileScopeMethod(logical.method)) {
      const leaf = logical.path.split('/').pop() || logical.path;
      return logical.line ? `${leaf} L${logical.line}` : leaf;
    }
    return logical.method.includes('(') ? logical.method : `${logical.method}()`;
  }
  if (isFileScopeMethod(value)) {
    return (file || '').split('/').pop() || file || '';
  }
  return displayMethodName(value);
};

const displayMethodName = (methodName?: string): string => {
  const normalized = (methodName || '').trim();
  if (!normalized || isFileScopeMethod(normalized)) return '';
  return /[()]/.test(normalized) ? normalized : `${normalized}()`;
};

const positiveLine = (value: unknown): number => {
  if (typeof value === 'number') return value > 0 ? value : 0;
  if (typeof value !== 'string') return 0;
  const parsed = parseInt(value, 10);
  return parsed > 0 ? parsed : 0;
};

const fallbackLine = (record: DefectLocationRecord): number => {
  const line = positiveLine(record.lineNumber);
  if (line > 0) return line;
  const match = record.location?.match(/:(\d+)$/);
  return match?.[1] ? positiveLine(match[1]) : 0;
};

const nodeInfo = (node: unknown): CallGraphNodeInfo => {
  if (!node || typeof node !== 'object') {
    return { className: '', methodName: '', line: 0 };
  }
  const nodeRecord = node as Record<string, unknown>;
  const properties =
    nodeRecord.properties && typeof nodeRecord.properties === 'object'
      ? (nodeRecord.properties as Record<string, unknown>)
      : {};
  // 链节点契约统一：非 JVM 引擎节点带 language+file，定位/取源码一律用完整文件路径
  // （Go 包路径、PHP/C# 类名片段都无法走 FQN 检索）；Java 节点保持 className 原优先级。
  const nodeLanguage =
    typeof properties.language === 'string' ? properties.language.toLowerCase() : '';
  const nonJvmFile =
    nodeLanguage && nodeLanguage !== 'java' && nodeLanguage !== 'jvm'
    && typeof properties.file === 'string' && properties.file
      ? properties.file
      : '';
  const className =
    nonJvmFile
    || (typeof properties.className === 'string' ? properties.className : '')
    || (typeof properties.file === 'string' ? properties.file : '');
  const methodName =
    typeof properties.name === 'string'
      ? properties.name
      : typeof properties.methodName === 'string'
        ? properties.methodName
        : typeof nodeRecord.name === 'string'
          ? nodeRecord.name
          : '';
  return {
    className: normalizePath(className),
    methodName: methodName.trim(),
    line:
      positiveLine(properties.lineNumber)
      || positiveLine(properties.startLine)
      || positiveLine(properties.line),
    callSiteLine: positiveLine(properties.callSiteLine),
    logicalId: typeof properties.logicalId === 'string' ? properties.logicalId : undefined,
  };
};

const parseCallGraph = (value?: string): Record<string, unknown> | null => {
  if (!value) return null;
  try {
    const parsed = JSON.parse(value) as unknown;
    if (!parsed || typeof parsed !== 'object') return null;
    const graph = parsed as Record<string, unknown>;
    if (typeof graph.relationship === 'string') return graph;
    if (typeof graph.callGraph === 'string') return parseCallGraph(graph.callGraph);
    if (graph.callGraph && typeof graph.callGraph === 'object') {
      return graph.callGraph as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
};

/**
 * 调用链路径 key：relationship 各段的 logicalId/id 归一后串联
 * （归一规则见 callGraphPaths.normalizeChainNodeIdentity：去返回类型尾巴、折叠末位变长参数——
 * 存量图同一方法的双登记形态不能算两条路径）。
 * 侧栏路径列表与后端 audit path 行的 callGraphJson 都可用此函数计算，作为两端路径身份对齐的匹配键。
 */
export const callGraphPathKey = (graph: Record<string, unknown>): string => {
  if (typeof graph.relationship !== 'string') return '';
  return graph.relationship
    .split('->')
    .map((key) => {
      const node = graph[key];
      if (!node || typeof node !== 'object') return key;
      const record = node as Record<string, unknown>;
      const properties =
        record.properties && typeof record.properties === 'object'
          ? (record.properties as Record<string, unknown>)
          : {};
      return normalizeChainNodeIdentity(
        String(properties.logicalId || properties.id || record.id || key)
      );
    })
    .join('->');
};

/** 链末跳是否带调用点行号（进入 sink 的 CALLS 边 line）——有定位证据的链优先展示。 */
const hasSinkCallSiteLine = (graph: Record<string, unknown>): boolean => {
  if (typeof graph.relationship !== 'string') return false;
  const keys = graph.relationship.split('->').map((key) => key.trim()).filter(Boolean);
  if (!keys.length) return false;
  const last = graph[keys[keys.length - 1]];
  if (!last || typeof last !== 'object') return false;
  const record = last as Record<string, unknown>;
  const properties =
    record.properties && typeof record.properties === 'object'
      ? (record.properties as Record<string, unknown>)
      : {};
  return positiveLine(properties.callSiteLine) > 0;
};

const selectLongestCallGraph = (graph: Record<string, unknown>): Record<string, unknown> => {
  const mapperGraph = graph.mapperCallerGraph;
  const chains = mapperGraph && typeof mapperGraph === 'object'
    ? (mapperGraph as Record<string, unknown>).chains
    : undefined;
  const candidates = [
    graph,
    ...(Array.isArray(chains) ? chains : []),
  ].filter((candidate): candidate is Record<string, unknown> => (
    Boolean(candidate)
    && typeof candidate === 'object'
    && typeof (candidate as Record<string, unknown>).relationship === 'string'
  ));
  if (candidates.length <= 1) return graph;

  return candidates.slice(1).reduce((longest, candidate) => {
    const longestDepth = String(longest.relationship).split('->').length;
    const candidateDepth = String(candidate.relationship).split('->').length;
    // 带 SINK 调用点行号的链优先于纯最长链：最长链往往是共享逻辑 sink 的旁路误报链
    const longestLocated = hasSinkCallSiteLine(longest);
    const candidateLocated = hasSinkCallSiteLine(candidate);
    if (candidateLocated !== longestLocated) return candidateLocated ? candidate : longest;
    if (candidateDepth > longestDepth) return candidate;
    if (candidateDepth < longestDepth) return longest;
    return callGraphPathKey(candidate).localeCompare(callGraphPathKey(longest)) < 0
      ? candidate
      : longest;
  }, candidates[0]);
};

const callGraphLocations = (
  callGraph?: string
): { primary: CallGraphNodeInfo; sink: CallGraphNodeInfo; primaryIsSink: boolean } | null => {
  const graph = parseCallGraph(callGraph);
  if (!graph || typeof graph.relationship !== 'string') return null;
  const displayGraph = selectLongestCallGraph(graph);
  const nodeKeys = String(displayGraph.relationship).split('->').map((key) => key.trim()).filter(Boolean);
  if (nodeKeys.length === 0) return null;

  const nodes = nodeKeys.map((key) => nodeInfo(displayGraph[key]));
  const sink = nodes[nodes.length - 1];
  const sinkHasOwnLocation = sink.line > 0 && /[\\/]/.test(sink.className);
  // 共享逻辑 sink（如 Logger.error，无自有文件/行号）带调用点行号时，
  // 位置合成到「调用方类 + 调用行」——侧栏/标题展示真实调用点而非退回链首
  const callerHop = nodes.length > 1 ? nodes[nodes.length - 2] : null;
  const callSitePrimary =
    !sinkHasOwnLocation
    && (sink.callSiteLine ?? 0) > 0
    && callerHop?.className
      ? {
          className: callerHop.className,
          methodName: callerHop.methodName || sink.methodName,
          line: sink.callSiteLine ?? 0,
          logicalId: callerHop.logicalId,
        }
      : null;
  const sinkIsFileBacked = Boolean(callSitePrimary) || sinkHasOwnLocation;
  const primaryCandidates = nodes.length > 1 ? nodes.slice(0, -1) : nodes;
  const primary = sinkIsFileBacked
    ? (callSitePrimary || sink)
    : primaryCandidates.find((node) => node.className || node.methodName) || sink;
  if (!primary.className && !primary.methodName) return null;
  return { primary, sink, primaryIsSink: sinkIsFileBacked };
};

export const resolveDefectDisplayLocation = (
  record: DefectLocationRecord
): ResolvedDefectLocation => {
  const fallbackClass =
    normalizePath(record.className)
    || normalizePath(record.file)
    || normalizePath(record.sourceLink)
    || '未知文件';
  // 方法名为逻辑 id 形态（js:path#method[#line]）时拆解：file-scope 无真实方法、
  // 行号取尾段——展示层不透出原始 logicalId（对齐 Java 的可读「类.方法()」规则）
  let recordMethod = (record.methodName || '').trim();
  let scopedLine = 0;
  const scoped = parseScopedLogicalId(recordMethod);
  if (scoped) {
    recordMethod = isFileScopeMethod(scoped.method) ? '' : scoped.method;
    scopedLine = scoped.line || 0;
  }
  const graphLocations = callGraphLocations(record.callGraph);
  const primary = graphLocations?.primary || {
    className: fallbackClass,
    methodName: recordMethod,
    line: fallbackLine(record) || scopedLine,
  };
  const resolvedClass = primary.className || fallbackClass;
  const resolvedMethod = primary.methodName || recordMethod || '';
  const resolvedLine = primary.line
    || (graphLocations && !graphLocations.primaryIsSink ? 0 : (fallbackLine(record) || scopedLine));
  const resolvedSimpleClass = simpleClassName(resolvedClass) || '未知位置';
  const formattedMethod = displayMethodName(resolvedMethod);
  const title = formattedMethod ? `${resolvedSimpleClass}.${formattedMethod}` : resolvedSimpleClass;

  const sink = graphLocations?.sink;
  const sinkSimpleClass = simpleClassName(sink?.className);
  const sinkMethod = displayMethodName(sink?.methodName);
  const sinkTitle = sinkSimpleClass && sinkMethod ? `${sinkSimpleClass}.${sinkMethod}` : '';
  const primarySignature = `${resolvedClass}|${resolvedMethod}`;
  const sinkSignature = `${sink?.className || ''}|${sink?.methodName || ''}`;
  const subtitle = sinkTitle && primarySignature !== sinkSignature
    ? `${resolvedClass} -> ${sinkTitle}`
    : resolvedClass;
  const locationWithMethod = resolvedMethod ? `${resolvedClass}.${resolvedMethod}` : resolvedClass;

  return {
    className: resolvedClass,
    methodName: resolvedMethod,
    line: resolvedLine,
    logicalId: primary.logicalId,
    simpleClassName: resolvedSimpleClass,
    displayTitle: title,
    displaySubtitle: subtitle,
    displayLocation: `${locationWithMethod}${resolvedLine > 0 ? `:L${resolvedLine}` : ''}`,
  };
};
