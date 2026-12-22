import type { Node } from 'reactflow';
import type React from 'react';
import dagre from '@dagrejs/dagre';

/**
 * 关系图查询页的图模型：把 Neo4j 结果行转成「卡片节点 + 细线边」，并做 dagre 分层布局。
 * 与 neo4jRelationGraphUtils（嵌入 CPG 面板的旧视图）相互独立，互不影响。
 */

export type GraphNodeKind = 'method' | 'class' | 'route' | 'file' | 'package' | 'project' | 'cpg' | 'node';

/** 悬停/选中聚焦时节点与边的角色：聚焦源、相邻、被压暗。 */
export type FocusRole = 'source' | 'related' | 'dim';

export type RelationEdgeCategory = 'calls' | 'alternate' | 'structural';

export type LayoutDirection = 'LR' | 'TB';

export const RELATION_NODE_TYPE = 'relationCard';
export const RELATION_EDGE_TYPE = 'relationFlow';

/** 卡片尺寸固定：dagre 排布与自适应视口都按它计算，不依赖 DOM 测量。 */
export const RELATION_NODE_WIDTH = 232;
export const RELATION_NODE_HEIGHT = { full: 80, sub: 62, plain: 42 } as const;

/**
 * 卡片内各行的字符上限：按等宽字体 0.6em 字宽估算（标题 13px 与徽章同行、可用 178px ≈ 22 字；
 * 副标题 11px 通栏、可用 208px ≈ 31 字），留一点余量并由 CSS ellipsis 兜底。
 */
const TITLE_MAX_CHARS = 22;
const SUBTITLE_MAX_CHARS = 30;
const DETAIL_MAX_CHARS = 30;

export type KindVisual = { kind: GraphNodeKind; label: string; color: string };

/** 节点类别视觉：苹果系统色系（在浅/深色表面都够鲜明）。 */
export const KIND_VISUALS: Record<GraphNodeKind, KindVisual> = {
  method: { kind: 'method', label: '方法', color: '#5E5CE6' },
  class: { kind: 'class', label: '类', color: '#0A84FF' },
  route: { kind: 'route', label: '路由', color: '#FF9F0A' },
  file: { kind: 'file', label: '文件', color: '#34C759' },
  package: { kind: 'package', label: '包', color: '#30B0C7' },
  project: { kind: 'project', label: '项目', color: '#FF375F' },
  cpg: { kind: 'cpg', label: 'CPG', color: '#BF5AF2' },
  node: { kind: 'node', label: '节点', color: '#8E8E93' },
};

const LABEL_KINDS: Record<string, GraphNodeKind> = {
  Method: 'method',
  Function: 'method',
  Class: 'class',
  PhpClass: 'class',
  Interface: 'class',
  Trait: 'class',
  PhpRoute: 'route',
  Route: 'route',
  PhpFile: 'file',
  File: 'file',
  Package: 'package',
  Project: 'project',
  CPGNode: 'cpg',
};

export function kindOfLabel(label: string): GraphNodeKind {
  return LABEL_KINDS[label] ?? 'node';
}

/** 关系类型的中文名；未知类型原样显示。 */
export const RELATION_LABELS: Record<string, string> = {
  CALLS: '调用',
  CONTAINS: '包含',
  DECLARED_IN: '声明于',
  EXTENDS: '继承',
  IMPLEMENTS: '实现',
  USES_TRAIT: '使用 Trait',
  ROUTES_TO: '路由到',
  extends: '继承',
  implements: '实现',
  uses: '使用',
  creates: '创建',
  returns: '返回',
};

const JVM_PRIMITIVES: Record<string, string> = {
  B: 'byte',
  C: 'char',
  D: 'double',
  F: 'float',
  I: 'int',
  J: 'long',
  S: 'short',
  Z: 'boolean',
  V: 'void',
};

function jvmTypeLabel(raw: string): string {
  // raw 形如 org/opengis/feature/Attribute 或 java/util/Map$Entry：只留简单名，内部类 $ 还原为 .
  const simple = raw.slice(raw.lastIndexOf('/') + 1);
  return simple.replace(/\$/g, '.');
}

/**
 * JVM 描述符转可读签名：`(Lorg/opengis/feature/Attribute;)` → `(Attribute)`，
 * `(ILjava/lang/String;[I)V` → `(int, String, int[]): void`。非描述符原样返回。
 * 同名重载方法只靠参数区分，卡片与详情都靠它把节点分辨开。
 */
export function prettifyJvmSignature(signature: string): string {
  const s = signature.trim();
  if (!s.startsWith('(')) return s;
  const end = s.indexOf(')');
  if (end < 0) return s;

  const params = s.slice(1, end);
  const parts: string[] = [];
  let i = 0;
  while (i < params.length) {
    let arrays = 0;
    while (params[i] === '[') {
      arrays += 1;
      i += 1;
    }
    const ch = params[i];
    if (ch === 'L') {
      const semi = params.indexOf(';', i);
      if (semi < 0) return s;
      parts.push(jvmTypeLabel(params.slice(i + 1, semi)) + '[]'.repeat(arrays));
      i = semi + 1;
    } else if (ch !== undefined && ch in JVM_PRIMITIVES) {
      parts.push(JVM_PRIMITIVES[ch] + '[]'.repeat(arrays));
      i += 1;
    } else {
      return s;
    }
  }

  const ret = s.slice(end + 1).trim();
  let retLabel = '';
  if (ret) {
    let arrays = 0;
    let r = ret;
    while (r.startsWith('[')) {
      arrays += 1;
      r = r.slice(1);
    }
    if (r.startsWith('L') && r.endsWith(';')) {
      retLabel = jvmTypeLabel(r.slice(1, -1)) + '[]'.repeat(arrays);
    } else if (r in JVM_PRIMITIVES && r !== 'V') {
      retLabel = JVM_PRIMITIVES[r] + '[]'.repeat(arrays);
    } else if (r !== 'V') {
      return s;
    }
  }
  return `(${parts.join(', ')})${retLabel ? `: ${retLabel}` : ''}`;
}

/** 中间省略：保留开头与结尾，用于方法名这类开头更有辨识度的标题。 */
export function fitMiddle(text: string, max: number): string {
  if (max < 2 || text.length <= max) return text;
  const head = Math.max(1, Math.ceil((max - 1) * 0.45));
  const tail = Math.max(1, max - 1 - head);
  return `${text.slice(0, head)}…${text.slice(text.length - tail)}`;
}

/**
 * 保尾省略：类全名、文件路径这类结尾才是关键信息的文本，丢掉开头包名。
 * 断点尽量落在分隔符上（`org.geoserver.ows.util.CaseInsensitiveMap` → `…ows.util.CaseInsensitiveMap`）：
 * 先看能不能退到前一个分隔符（尾部得装得下），不行就进到后一个分隔符之后。
 */
export function fitTail(text: string, max: number): string {
  if (max < 3 || text.length <= max) return text;
  const budget = max - 1;
  const start = text.length - budget;
  if (isSeparator(text[start - 1]) || isSeparator(text[start])) return `…${text.slice(start)}`;
  for (let back = start - 1; back >= 0 && start - back <= 12; back -= 1) {
    if (isSeparator(text[back]) && text.length - back - 1 <= budget) return `…${text.slice(back + 1)}`;
  }
  for (let forward = start; forward < text.length && forward - start <= 12; forward += 1) {
    if (isSeparator(text[forward])) return `…${text.slice(forward + 1)}`;
  }
  return `…${text.slice(start)}`;
}

function isSeparator(ch: string | undefined): boolean {
  return ch === '.' || ch === '/' || ch === '\\' || ch === ':';
}

function asString(value: unknown): string {
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return '';
}

/** 取最后一段（类名/文件名）；`seps` 为分隔符集合。 */
function lastSegment(value: string, seps: string): string {
  let idx = -1;
  for (const sep of seps) idx = Math.max(idx, value.lastIndexOf(sep));
  return idx >= 0 ? value.slice(idx + 1) : value;
}

/**
 * 拆解带归属的成员 id：
 * - PHP：`php:app/Http/Controllers/UserController.php#UserController::show`
 * - Go 等：`github.com/x/y/pkg.Type::Method`
 */
function splitMemberId(logicalId: string): { member: string; owner: string } | null {
  const hash = logicalId.indexOf('#');
  if (hash > 0 && hash < logicalId.length - 1) {
    const owner = logicalId.slice(0, hash).replace(/^[a-z][a-z0-9]*:/i, '');
    return { member: logicalId.slice(hash + 1), owner };
  }
  const colon = logicalId.lastIndexOf('::');
  if (colon > 0) return { member: logicalId.slice(colon + 2), owner: logicalId.slice(0, colon) };
  return null;
}

export type NodeDescription = {
  kind: GraphNodeKind;
  title: string;
  fullTitle: string;
  subtitle?: string;
  fullSubtitle?: string;
  detail?: string;
};

/** 后端返回的节点对象（execute-query 的原生行与 PHP 图合成行共用此形态）。 */
export type Neo4jNodeValue = {
  id: string | number;
  labels?: string[];
  properties?: Record<string, unknown>;
  name?: unknown;
};

/** 后端返回的关系对象。 */
export type Neo4jRelationshipValue = {
  id: string | number;
  type: string;
  startNodeId: string | number;
  endNodeId: string | number;
  properties?: Record<string, unknown>;
};

/** 把一个 Neo4j 节点值描述成卡片三行：标题 / 归属 / 签名。 */
export function describeGraphNode(value: Neo4jNodeValue, fallbackId: string): NodeDescription {
  const labels: string[] = Array.isArray(value.labels) ? value.labels.map(String) : [];
  const primaryLabel = labels[0] ?? '';
  const kind = kindOfLabel(primaryLabel);
  const source: Record<string, unknown> = { ...(value as unknown as Record<string, unknown>) };
  const props: Record<string, unknown> =
    source.properties && typeof source.properties === 'object' ? (source.properties as Record<string, unknown>) : {};
  const logicalId = asString(props.logicalId) || asString(props.id);
  const name = asString(props.name) || asString(props.methodName) || asString(source.name);
  const className = asString(props.className) || asString(props.class);
  const signature = asString(props.signature);

  let title = name || logicalId || fallbackId;
  let fullSubtitle = '';
  let detail = '';

  if (kind === 'method') {
    if (!name && logicalId) {
      const member = splitMemberId(logicalId);
      if (member) {
        title = member.member;
        fullSubtitle = member.owner;
      } else if (!name) {
        const dot = logicalId.lastIndexOf('.');
        if (dot > 0) {
          title = logicalId.slice(dot + 1);
          fullSubtitle = logicalId.slice(0, dot);
        } else {
          title = logicalId;
        }
      }
    } else if (className) {
      fullSubtitle = className;
    }
    // 无参无返回值的 "()" 不携带信息，不占卡片一行
    if (signature) {
      const pretty = prettifyJvmSignature(signature);
      if (pretty && pretty !== '()') detail = pretty;
    }
  } else if (kind === 'class') {
    const raw = name || logicalId || fallbackId;
    title = lastSegment(raw, './\\');
    const cut = raw.length - title.length;
    fullSubtitle = cut > 0 ? raw.slice(0, cut - 1) : primaryLabel;
  } else if (kind === 'route') {
    title = asString(props.uri) || name || logicalId || fallbackId;
    fullSubtitle = [asString(props.httpMethod) || asString(props.method), asString(props.framework)]
      .filter(Boolean)
      .join(' · ');
  } else if (kind === 'file') {
    const raw = logicalId || name || fallbackId;
    title = lastSegment(raw, '/');
    const cut = raw.length - title.length;
    fullSubtitle = cut > 0 ? raw.slice(0, cut - 1) : primaryLabel;
  } else if (kind === 'project') {
    fullSubtitle = '';
  } else {
    fullSubtitle = labels.join(', ');
  }

  return {
    kind,
    title: fitMiddle(title, TITLE_MAX_CHARS),
    fullTitle: title,
    subtitle: fullSubtitle ? fitTail(fullSubtitle, SUBTITLE_MAX_CHARS) : undefined,
    fullSubtitle: fullSubtitle || undefined,
    detail: detail ? fitMiddle(detail, DETAIL_MAX_CHARS) : undefined,
  };
}

export type RelationNodeData = {
  neo4jId: string;
  labels: string[];
  properties: Record<string, unknown>;
  kind: GraphNodeKind;
  title: string;
  fullTitle: string;
  subtitle?: string;
  fullSubtitle?: string;
  /** 可读签名等补充行（已按卡片宽度省略；完整值取 properties）。 */
  detail?: string;
  /** 结果集内的被调用数 / 调用数。 */
  fanIn: number;
  fanOut: number;
  focus?: FocusRole;
  index: number;
};

export type RelationNode = Node<RelationNodeData>;

export type RelationEdgeData = {
  type: string;
  label: string;
  category: RelationEdgeCategory;
  properties: Record<string, unknown>;
  neo4jId?: string;
  startNodeId: string;
  endNodeId: string;
  /** 多态 / 聚合 / 备选 等标记。 */
  flags: string[];
  /** 被悬停 / 选中的节点或关系本身时为 source，用于高亮。 */
  focus?: 'source';
  /** 用户打开了「显示关系标签」。 */
  forceLabel?: boolean;
};

/**
 * 关系边的结构类型：与 reactflow 的 Edge 结构兼容，但不采用它的联合类型，
 * 这样补间 / 聚焦时做对象展开不会掉进联合类型的推断泥潭。
 */
export type RelationEdge = {
  id: string;
  type?: string;
  source: string;
  target: string;
  data?: RelationEdgeData;
  className?: string;
  selected?: boolean;
  style?: React.CSSProperties;
  animated?: boolean;
  hidden?: boolean;
  zIndex?: number;
  interactionWidth?: number;
  focusable?: boolean;
  ariaLabel?: string;
};

export type RelationGraphModel = {
  nodes: RelationNode[];
  edges: RelationEdge[];
  /** 结果里出现过的节点类别计数（图例只列这些）。 */
  nodeKinds: Map<GraphNodeKind, number>;
  /** 结果里出现过的关系类型计数。 */
  edgeTypes: Map<string, { count: number; category: RelationEdgeCategory; label: string }>;
};

export function isNeo4jNode(value: unknown): value is Neo4jNodeValue {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Record<string, unknown>;
  return candidate.id != null && Array.isArray(candidate.labels);
}

export function isNeo4jRelationship(value: unknown): value is Neo4jRelationshipValue {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Record<string, unknown>;
  return typeof candidate.type === 'string' && candidate.startNodeId != null && candidate.endNodeId != null && !candidate.labels;
}

function nodeHeight(desc: NodeDescription): number {
  if (desc.detail) return RELATION_NODE_HEIGHT.full;
  return desc.subtitle ? RELATION_NODE_HEIGHT.sub : RELATION_NODE_HEIGHT.plain;
}

/**
 * 把查询结果行转成图模型。行内任意键下的 Neo4j 节点对象、关系对象都会被识别，
 * 兼容 execute-query 的原生行与 PHP 图查询的合成行（{m, r, n} / {a, r, b} 等）。
 */
export function buildRelationGraph(rows: unknown): RelationGraphModel {
  const nodes: RelationNode[] = [];
  const edges: RelationEdge[] = [];
  const nodeKinds = new Map<GraphNodeKind, number>();
  const edgeTypes = new Map<string, { count: number; category: RelationEdgeCategory; label: string }>();
  const nodeIndex = new Map<string, number>();
  const seenEdges = new Set<string>();
  const pendingRels: Neo4jRelationshipValue[] = [];

  const addNode = (value: Neo4jNodeValue, forcedLabel?: string) => {
    const id = `n-${value.id}`;
    if (nodeIndex.has(id)) return;
    const labels: string[] = forcedLabel ? [forcedLabel] : Array.isArray(value.labels) ? value.labels.map(String) : [];
    const desc = describeGraphNode({ ...value, labels }, String(value.id));
    nodeIndex.set(id, nodes.length);
    nodeKinds.set(desc.kind, (nodeKinds.get(desc.kind) ?? 0) + 1);
    nodes.push({
      id,
      type: RELATION_NODE_TYPE,
      position: { x: 0, y: 0 },
      width: RELATION_NODE_WIDTH,
      height: nodeHeight(desc),
      data: {
        neo4jId: String(value.id),
        labels,
        properties: value.properties ?? {},
        ...desc,
        fanIn: 0,
        fanOut: 0,
        index: nodes.length,
      },
    });
  };

  const addRelationship = (rel: Neo4jRelationshipValue) => {
    // 两端节点可能出现在后面的行里：先收集，全部行读完后再连边
    pendingRels.push(rel);
  };

  if (Array.isArray(rows)) {
    // `MATCH p = ... RETURN nodes(p), relationships(p)` 这类查询返回的是数组，展开后同样识别
    const scan = (value: unknown) => {
      if (Array.isArray(value)) {
        value.forEach(scan);
        return;
      }
      if (isNeo4jNode(value)) addNode(value);
      else if (isNeo4jRelationship(value)) addRelationship(value);
      else if (typeof value === 'string' && value.startsWith('node<') && value.endsWith('>')) {
        // 旧版结果里的占位写法 node<id>
        const rawId = value.slice(5, -1);
        addNode({ id: rawId, labels: ['Method'], properties: { id: rawId, logicalId: `Method ${rawId}` } });
      }
    };
    rows.forEach((row: unknown) => {
      if (!row || typeof row !== 'object') return;
      const record = row as Record<string, unknown>;
      // relationship 是后端附带的 "a->b" 摘要，不是数据
      Object.keys(record).forEach((key) => {
        if (key !== 'relationship') scan(record[key]);
      });
    });
  }

  pendingRels.forEach((rel) => {
    const source = `n-${rel.startNodeId}`;
    const target = `n-${rel.endNodeId}`;
    const edgeId = `e-${rel.id}`;
    if (seenEdges.has(edgeId)) return;
    const sourceIdx = nodeIndex.get(source);
    const targetIdx = nodeIndex.get(target);
    if (sourceIdx === undefined || targetIdx === undefined) return;
    seenEdges.add(edgeId);

    const props: Record<string, unknown> = rel.properties ?? {};
    const aggregated = props.aggregated === true;
    const polymorphic = props.polymorphic === true;
    // 聚合 > 备选(primary=false) > 主边；旧图无 primary 时回退 polymorphic（与旧视图口径一致）
    const alternate = aggregated || props.primary === false || (!('primary' in props) && polymorphic);
    const targetsCount = typeof props.targetsCount === 'number' ? props.targetsCount : undefined;
    const flags: string[] = [];
    if (aggregated) flags.push('聚合');
    if (polymorphic) flags.push('多态');
    if (props.primary === false) flags.push('备选');
    const category: RelationEdgeCategory = rel.type === 'CALLS' ? (alternate ? 'alternate' : 'calls') : 'structural';
    const label = aggregated && targetsCount != null
      ? `多态 ×${targetsCount}`
      : RELATION_LABELS[rel.type] ?? rel.type;

    nodes[sourceIdx].data.fanOut += 1;
    nodes[targetIdx].data.fanIn += 1;

    const entry = edgeTypes.get(rel.type);
    edgeTypes.set(rel.type, {
      count: (entry?.count ?? 0) + 1,
      category: entry?.category ?? category,
      label: entry?.label ?? label,
    });

    edges.push({
      id: edgeId,
      source,
      target,
      type: RELATION_EDGE_TYPE,
      data: {
        type: rel.type,
        label,
        category,
        properties: props,
        neo4jId: rel.id != null ? String(rel.id) : undefined,
        startNodeId: String(rel.startNodeId),
        endNodeId: String(rel.endNodeId),
        flags,
      },
    });
  });

  return { nodes, edges, nodeKinds, edgeTypes };
}

/** 某节点的相邻节点与关联边（悬停/选中聚焦用）。 */
export function neighborhoodOf(nodeId: string, edges: RelationEdge[]): { nodeIds: Set<string>; edgeIds: Set<string> } {
  const nodeIds = new Set<string>([nodeId]);
  const edgeIds = new Set<string>();
  edges.forEach((edge) => {
    if (edge.source === nodeId || edge.target === nodeId) {
      edgeIds.add(edge.id);
      nodeIds.add(edge.source);
      nodeIds.add(edge.target);
    }
  });
  return { nodeIds, edgeIds };
}

export type GraphRect = { x: number; y: number; width: number; height: number };

/** 图内容包围盒（按节点位置与固定卡片尺寸计算，不依赖 DOM 测量）。 */
export function relationGraphBounds(nodes: RelationNode[]): GraphRect | null {
  if (nodes.length === 0) return null;
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  nodes.forEach((node) => {
    const width = node.width ?? RELATION_NODE_WIDTH;
    const height = node.height ?? RELATION_NODE_HEIGHT.sub;
    minX = Math.min(minX, node.position.x);
    minY = Math.min(minY, node.position.y);
    maxX = Math.max(maxX, node.position.x + width);
    maxY = Math.max(maxY, node.position.y + height);
  });
  return { x: minX, y: minY, width: maxX - minX, height: maxY - minY };
}

/** 布局间距（像素）：顺着调用方向的层间、同一列内节点间、同一层折成多列后的列间、子图之间。 */
const FLOW_GAP = 84;
const CROSS_GAP = 18;
const WRAP_GAP = 48;
const COMPONENT_GAP = 72;
/** 一层里最多排多少个节点，超过就折到下一列 / 行，避免 1 → 75 → 75 这类扇出排成细长条。 */
const MAX_PER_LINE = 14;
/** 多个子图打包时每一「排」的目标长度。 */
const SHELF_TARGET = 1360;
const ISOLATED_GAP = 28;

type Along = 'x' | 'y';
type Positions = Map<string, { x: number; y: number }>;

type Box = { nodes: RelationNode[]; width: number; height: number; positions: Positions };

function connectedComponents(nodes: RelationNode[], edges: RelationEdge[]): RelationNode[][] {
  const parent = new Map<string, string>();
  nodes.forEach((node) => parent.set(node.id, node.id));
  const find = (id: string): string => {
    let root = id;
    while (parent.get(root) !== root) root = parent.get(root)!;
    let cursor = id;
    while (parent.get(cursor) !== cursor) {
      const next = parent.get(cursor)!;
      parent.set(cursor, root);
      cursor = next;
    }
    return root;
  };
  edges.forEach((edge) => {
    if (!parent.has(edge.source) || !parent.has(edge.target)) return;
    const a = find(edge.source);
    const b = find(edge.target);
    if (a !== b) parent.set(a, b);
  });
  const groups = new Map<string, RelationNode[]>();
  nodes.forEach((node) => {
    const root = find(node.id);
    const list = groups.get(root);
    if (list) list.push(node);
    else groups.set(root, [node]);
  });
  return Array.from(groups.values());
}

/**
 * 单个连通分量的分层布局：dagre 负责分层与层内排序（减少交叉），
 * 这里按「along = 调用方向」摆放，过长的层折成多列，各列在垂直方向居中。
 * 左→右与上→下共用这一套：上→下相当于在转置坐标系里做左→右。
 */
function layoutComponent(
  nodes: RelationNode[],
  edges: RelationEdge[],
  along: Along,
): Box {
  const graph = new dagre.graphlib.Graph();
  graph.setGraph({ rankdir: 'LR', nodesep: CROSS_GAP, ranksep: FLOW_GAP, marginx: 0, marginy: 0 });
  graph.setDefaultEdgeLabel(() => ({}));
  nodes.forEach((node) => graph.setNode(node.id, { width: node.width ?? RELATION_NODE_WIDTH, height: node.height ?? RELATION_NODE_HEIGHT.sub }));
  edges.forEach((edge) => graph.setEdge(edge.source, edge.target));
  dagre.layout(graph);

  const sizeAlong = (node: RelationNode): number => (along === 'x' ? node.width ?? RELATION_NODE_WIDTH : node.height ?? RELATION_NODE_HEIGHT.sub);
  const sizeAcross = (node: RelationNode): number => (along === 'x' ? node.height ?? RELATION_NODE_HEIGHT.sub : node.width ?? RELATION_NODE_WIDTH);

  const ranks = new Map<number, RelationNode[]>();
  nodes.forEach((node) => {
    const label = graph.node(node.id) as { rank?: number; order?: number } | undefined;
    const rank = typeof label?.rank === 'number' ? label.rank : 0;
    const list = ranks.get(rank);
    if (list) list.push(node);
    else ranks.set(rank, [node]);
  });

  type Column = { along: number; items: Array<{ node: RelationNode; across: number }>; total: number; depth: number };
  const columns: Column[] = [];
  let cursorAlong = 0;
  let extentAcross = 0;
  Array.from(ranks.keys())
    .sort((a, b) => a - b)
    .forEach((rank) => {
      const members = ranks.get(rank)!.sort((a, b) => {
        const oa = (graph.node(a.id) as { order?: number })?.order ?? 0;
        const ob = (graph.node(b.id) as { order?: number })?.order ?? 0;
        return oa - ob;
      });
      members.forEach((node, index) => {
        if (index % MAX_PER_LINE === 0) columns.push({ along: cursorAlong, items: [], total: 0, depth: 0 });
        const column = columns[columns.length - 1];
        column.items.push({ node, across: 0 });
        column.total += sizeAcross(node) + (column.items.length > 1 ? CROSS_GAP : 0);
        column.depth = Math.max(column.depth, sizeAlong(node));
        if (index % MAX_PER_LINE === MAX_PER_LINE - 1 || index === members.length - 1) cursorAlong += column.depth + WRAP_GAP;
      });
      // 层与层之间留更大的间距
      cursorAlong += FLOW_GAP - WRAP_GAP;
    });
  columns.forEach((column) => {
    extentAcross = Math.max(extentAcross, column.total);
  });
  // 各列整体居中
  const positions: Positions = new Map();
  columns.forEach((column) => {
    let cursorAcross = (extentAcross - column.total) / 2;
    column.items.forEach(({ node }) => {
      positions.set(node.id, along === 'x' ? { x: column.along, y: cursorAcross } : { x: cursorAcross, y: column.along });
      cursorAcross += sizeAcross(node) + CROSS_GAP;
    });
  });
  const alongExtent = columns.length > 0 ? columns[columns.length - 1].along + columns[columns.length - 1].depth : 0;
  const members = nodes.filter((node) => positions.has(node.id));
  return along === 'x'
    ? { nodes: members, width: alongExtent, height: extentAcross, positions }
    : { nodes: members, width: extentAcross, height: alongExtent, positions };
}

function chunk<T>(list: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < list.length; i += size) out.push(list.slice(i, i + size));
  return out;
}

/**
 * 图布局：按连通分量各自分层（左→右，调用方在前；或上→下），
 * 再把各分量像书架一样打包；无边节点单独排成网格放在最后一排右侧或下方。
 * `LIMIT N` 查询常见「几十个互不相连的小片段」，逐片段布局才不会全挤进同两列。
 */
export function layoutRelationGraph(
  nodes: RelationNode[],
  edges: RelationEdge[],
  direction: LayoutDirection = 'LR',
): RelationNode[] {
  const copy = nodes.map((node) => ({ ...node, position: { ...node.position } }));
  if (copy.length === 0) return copy;
  const along: Along = direction === 'LR' ? 'x' : 'y';

  const components = connectedComponents(copy, edges);
  const boxes: Box[] = [];
  const isolated: RelationNode[] = [];
  components.forEach((members) => {
    if (members.length === 1) {
      isolated.push(members[0]);
      return;
    }
    const ids = new Set(members.map((n) => n.id));
    const own = edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target));
    boxes.push({ nodes: members, ...layoutComponent(members, own, along) });
  });
  // 大的排前面，打包更紧；同尺寸保持出现顺序
  boxes.sort((a, b) => Math.max(b.width, b.height) - Math.max(a.width, a.height));

  const alongSize = (box: Box): number => (along === 'x' ? box.width : box.height);
  const acrossSize = (box: Box): number => (along === 'x' ? box.height : box.width);
  const shelfLength = Math.max(SHELF_TARGET, ...boxes.map((box) => alongSize(box) + COMPONENT_GAP));

  // 无边节点排成网格，作为最后一个小块一起打包
  if (isolated.length > 0) {
    const gridColumns = Math.max(1, Math.min(5, Math.ceil(Math.sqrt(isolated.length * 1.3))));
    const rows = chunk(isolated, gridColumns);
    const positions: Positions = new Map();
    rows.forEach((row, r) => {
      row.forEach((node, c) => {
        positions.set(node.id, {
          x: c * (RELATION_NODE_WIDTH + ISOLATED_GAP),
          y: r * (RELATION_NODE_HEIGHT.full + ISOLATED_GAP),
        });
      });
    });
    boxes.push({
      nodes: isolated,
      width: gridColumns * (RELATION_NODE_WIDTH + ISOLATED_GAP) - ISOLATED_GAP,
      height: rows.length * (RELATION_NODE_HEIGHT.full + ISOLATED_GAP) - ISOLATED_GAP,
      positions,
    });
  }

  // 书架打包：沿着调用方向逐个摆，超出一排的目标长度就换排；同排内垂直居中
  const rows: Box[][] = [];
  let rowLength = 0;
  boxes.forEach((box) => {
    const current = rows[rows.length - 1];
    if (current && current.length > 0 && rowLength + alongSize(box) > shelfLength) {
      rows.push([box]);
      rowLength = alongSize(box) + COMPONENT_GAP;
      return;
    }
    if (!current) rows.push([box]);
    else current.push(box);
    rowLength += alongSize(box) + COMPONENT_GAP;
  });
  let cursorAcross = 0;
  rows.forEach((row) => {
    const rowDepth = Math.max(...row.map(acrossSize));
    let cursorAlong = 0;
    row.forEach((box) => {
      const offsetAcross = cursorAcross + (rowDepth - acrossSize(box)) / 2;
      box.nodes.forEach((node) => {
        const point = box.positions.get(node.id)!;
        node.position = along === 'x'
          ? { x: cursorAlong + point.x, y: offsetAcross + point.y }
          : { x: offsetAcross + point.x, y: cursorAlong + point.y };
      });
      cursorAlong += alongSize(box) + COMPONENT_GAP;
    });
    cursorAcross += rowDepth + COMPONENT_GAP;
  });
  return copy;
}
