import type { Node, Edge } from 'reactflow';

export function getNodeColor(label: string): string {
  const colorMap: { [key: string]: string } = {
    Method: '#7c3aed',
    Class: '#3b82f6',
    PhpClass: '#2563eb',
    PhpRoute: '#dc2626',
    PhpFile: '#059669',
    Package: '#10b981',
    Project: '#f59e0b',
    CPGNode: '#ea580c',
    Default: '#6b7280',
  };
  return colorMap[label] || colorMap.Default;
}

export function adjustColorBrightness(color: string, percent: number): string {
  const num = parseInt(color.replace('#', ''), 16);
  const amt = Math.round(2.55 * percent);
  const R = (num >> 16) + amt;
  const G = ((num >> 8) & 0x00ff) + amt;
  const B = (num & 0x0000ff) + amt;
  return (
    '#' +
    (
      0x1000000 +
      (R < 255 ? (R < 1 ? 0 : R) : 255) * 0x10000 +
      (G < 255 ? (G < 1 ? 0 : G) : 255) * 0x100 +
      (B < 255 ? (B < 1 ? 0 : B) : 255)
    )
      .toString(16)
      .slice(1)
  );
}

function isNeo4jRelationship(value: any): boolean {
  return (
    value &&
    typeof value === 'object' &&
    typeof value.type === 'string' &&
    value.startNodeId != null &&
    value.endNodeId != null &&
    !value.labels
  );
}

function isNeo4jNode(value: any): boolean {
  return value && typeof value === 'object' && value.id != null && Array.isArray(value.labels);
}

function getRelationshipLabel(type: string): string {
  const labelMap: Record<string, string> = {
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
  return labelMap[type] || type;
}

function methodDisplayId(node: any): string {
  const p = node.properties || {};
  if (p.logicalId && typeof p.logicalId === 'string') return p.logicalId;
  if (p.id && typeof p.id === 'string') return p.id;
  if (p.signature && p.className && p.name) return `${p.className}.${p.name}${p.signature}`;
  if (p.className && p.name) return `${p.className}.${p.name}`;
  return String(node.id);
}

function buildNodeLabel(value: any): string {
  if (value.properties) {
    const pr = value.properties;
    if (pr.logicalId && typeof pr.logicalId === 'string') {
      return pr.logicalId.length > 48 ? pr.logicalId.substring(0, 48) + '...' : pr.logicalId;
    }
    if (pr.name && pr.className) return `${pr.className}.${pr.name}`;
    if (pr.methodName && pr.className) return `${pr.className}.${pr.methodName}`;
    if (pr.name) return String(pr.name);
    if (pr.methodName) return String(pr.methodName);
    if (pr.className) return String(pr.className);
    if (pr.signature && typeof pr.signature === 'string') {
      return pr.signature.length > 40 ? pr.signature.substring(0, 40) + '...' : pr.signature;
    }
  }
  return `Node ${value.id}`;
}

function pushEdge(
  graphEdges: Edge[],
  edgeIds: Set<string>,
  relationship: any,
  sourceId: string,
  targetId: string
): void {
  const edgeId = `edge-${relationship.id}-${sourceId}-${targetId}`;
  if (edgeIds.has(edgeId)) return;
  edgeIds.add(edgeId);
  const props = relationship.properties || {};
  const aggregated = props.aggregated === true;
  const primary = props.primary === true;
  const polymorphic = props.polymorphic === true;
  // M-R2a：聚合 > 备选(primary=false|polymorphic) > 主边；旧图无 primary 时回退 polymorphic
  const isAltOrOverflow = aggregated || props.primary === false || (!('primary' in props) && polymorphic);
  const targetsCount = typeof props.targetsCount === 'number' ? props.targetsCount : undefined;
  const relationshipLabel = aggregated && targetsCount != null
    ? `多态 ${targetsCount}`
    : getRelationshipLabel(relationship.type);
  const accent = isAltOrOverflow ? '#f59e0b' : '#10b981';
  graphEdges.push({
    id: edgeId,
    source: sourceId,
    target: targetId,
    label: relationshipLabel,
    style: {
      stroke: accent,
      strokeWidth: isAltOrOverflow ? 2.5 : 2,
      strokeDasharray: isAltOrOverflow ? '6 4' : '',
    },
    labelBgStyle: {
      fill: accent,
      color: '#fff',
      borderRadius: '4px',
      padding: '2px 8px',
      fontSize: '10px',
      fontWeight: 500,
      boxShadow: '0 1px 3px rgba(0,0,0,0.1)',
    },
    labelBgPadding: [4, 8],
    data: {
      type: relationship.type,
      properties: relationship.properties,
      neo4jId: relationship.id,
      startNodeId: relationship.startNodeId,
      endNodeId: relationship.endNodeId,
      displayLabel: relationshipLabel,
      polymorphic,
      primary,
      aggregated,
      targetsCount,
      targetsSample: props.targetsSample,
    },
    animated: false,
  });
}

export function applyHierarchicalLayout(nodes: Node[], edges: Edge[]): Node[] {
  const nodeDependencies = new Map<string, { in: Set<string>; out: Set<string> }>();
  nodes.forEach((node) => {
    nodeDependencies.set(node.id, { in: new Set(), out: new Set() });
  });
  edges.forEach((edge) => {
    if (nodeDependencies.has(edge.source) && nodeDependencies.has(edge.target)) {
      nodeDependencies.get(edge.source)?.out.add(edge.target);
      nodeDependencies.get(edge.target)?.in.add(edge.source);
    }
  });
  const nodeLevels = new Map<string, number>();
  const visited = new Set<string>();
  const calculateLevel = (nodeId: string, currentLevel: number) => {
    if (visited.has(nodeId)) {
      const existingLevel = nodeLevels.get(nodeId) || 0;
      if (currentLevel > existingLevel) nodeLevels.set(nodeId, currentLevel);
      return;
    }
    visited.add(nodeId);
    nodeLevels.set(nodeId, currentLevel);
    const dependencies = nodeDependencies.get(nodeId);
    if (dependencies) {
      dependencies.out.forEach((targetId) => calculateLevel(targetId, currentLevel + 1));
    }
  };
  nodes.forEach((node) => {
    if (!visited.has(node.id)) calculateLevel(node.id, 0);
  });
  const levelNodes = new Map<number, string[]>();
  nodeLevels.forEach((level, nodeId) => {
    if (!levelNodes.has(level)) levelNodes.set(level, []);
    levelNodes.get(level)?.push(nodeId);
  });
  const levelWidth = 250;
  const nodeHeight = 120;
  return nodes.map((node) => {
    const level = nodeLevels.get(node.id) || 0;
    const levelNodeList = levelNodes.get(level) || [];
    const nodeIndex = levelNodeList.indexOf(node.id);
    const levelCount = levelNodeList.length;
    const x = level * levelWidth + 100;
    const y = (nodeIndex - levelCount / 2) * nodeHeight + 300;
    return { ...node, position: { x, y } };
  });
}

export type BuildGraphResult = {
  nodes: Node[];
  edges: Edge[];
};

export type PhpGraphQueryMode =
  | 'entry-chains'
  | 'paths'
  | 'neighborhood'
  | 'semantic-neighborhood';

type SyntheticNode = {
  id: string;
  labels: string[];
  properties: Record<string, unknown>;
};

type SyntheticRelationship = {
  id: string;
  type: string;
  startNodeId: string;
  endNodeId: string;
  properties: Record<string, unknown>;
};

function syntheticNode(
  id: unknown,
  label: string,
  properties: Record<string, unknown> = {},
): SyntheticNode | null {
  if (id == null || String(id).trim() === '') return null;
  const logicalId = String(id);
  return {
    id: logicalId,
    labels: [label],
    properties: {
      logicalId,
      id: logicalId,
      ...properties,
    },
  };
}

function syntheticRelationship(
  id: string,
  type: string,
  startNodeId: string,
  endNodeId: string,
  properties: Record<string, unknown> = {},
): SyntheticRelationship {
  return {
    id,
    type,
    startNodeId,
    endNodeId,
    properties,
  };
}

function pathToGraphRows(path: unknown, row: any, mode: PhpGraphQueryMode): any[] {
  if (!Array.isArray(path) || path.length === 0) return [];
  const nodes = path
    .map((logicalId) => syntheticNode(logicalId, 'Method', { name: logicalId }))
    .filter((node): node is SyntheticNode => node !== null);
  const graphRows: any[] = [];

  nodes.forEach((node, index) => {
    if (index === 0) graphRows.push({ m: node });
    if (index >= nodes.length - 1) return;
    const next = nodes[index + 1];
    graphRows.push({
      m: node,
      r: syntheticRelationship(
        `${mode}:calls:${node.id}:${next.id}`,
        'CALLS',
        node.id,
        next.id,
        {
          polymorphic: row?.polymorphic === true,
          ...(row?.primary !== undefined ? { primary: row.primary === true } : {}),
          ...(row?.aggregated !== undefined ? { aggregated: row.aggregated === true } : {}),
          ...(typeof row?.targetsCount === 'number' ? { targetsCount: row.targetsCount } : {}),
          ...(row?.targetsSample != null ? { targetsSample: row.targetsSample } : {}),
        },
      ),
      n: next,
    });
  });

  if (mode === 'entry-chains' && row?.routeUri) {
    const routeId = [
      'route',
      row.routeFramework || 'php',
      row.routeHttpMethod || '*',
      row.routeUri,
    ].join(':');
    const route = syntheticNode(routeId, 'PhpRoute', {
      name: row.routeUri,
      uri: row.routeUri,
      httpMethod: row.routeHttpMethod,
      framework: row.routeFramework,
    });
    const first = nodes[0];
    if (route && first) {
      graphRows.push({
        m: route,
        r: syntheticRelationship(
          `${mode}:route:${route.id}:${first.id}`,
          'ROUTES_TO',
          route.id,
          first.id,
          {},
        ),
        n: first,
      });
    }
  }

  return graphRows;
}

/**
 * 将 PHP 结构化查询的标量路径结果转换为 Neo4jRelationGraphView 可消费的
 * 原生节点/关系行。semantic-neighborhood 本身已返回原生 Neo4j 行。
 */
export function buildPhpGraphResults(
  results: any[],
  mode: PhpGraphQueryMode,
): any[] {
  if (mode === 'semantic-neighborhood') return results;
  const graphRows: any[] = [];
  results.forEach((row) => {
    if (mode === 'paths' || mode === 'entry-chains') {
      graphRows.push(...pathToGraphRows(row?.path, row, mode));
      return;
    }
    const rootId = row?.rootLogicalId;
    const neighborId = row?.logicalId;
    const root = syntheticNode(rootId, 'Method', { name: row?.rootName || rootId });
    const neighbor = syntheticNode(neighborId, 'Method', {
      name: row?.name || neighborId,
      file: row?.file,
      className: row?.className,
    });
    if (!root) return;
    if (!neighbor) {
      graphRows.push({ m: root });
      return;
    }
    graphRows.push({
      m: root,
      r: syntheticRelationship(
        `${mode}:calls:${root.id}:${neighbor.id}`,
        'CALLS',
        root.id,
        neighbor.id,
        { polymorphic: row?.polymorphic === true },
      ),
      n: neighbor,
    });
  });
  return graphRows;
}

/**将 /api/neo4j/execute-query 的 results 转为 ReactFlow 节点与边 */
export function buildGraphFromNeo4jResults(results: any[]): BuildGraphResult {
  const graphNodes: Node[] = [];
  const graphEdges: Edge[] = [];
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();
  let nodeCounter = 0;

  const addNodeFromValue = (value: any) => {
    if (!isNeo4jNode(value)) return;
    const nodeId = `node-${value.id}`;
    if (nodeIds.has(nodeId)) return;
    nodeIds.add(nodeId);
    const label = buildNodeLabel(value);
    const labelColor = getNodeColor(value.labels[0] || 'Method');
    graphNodes.push({
      id: nodeId,
      type: 'default',
      data: {
        label: label.length > 20 ? label.substring(0, 20) + '...' : label,
        fullLabel: label,
        labels: value.labels,
        properties: value.properties,
        neo4jId: value.id,
      },
      position: {
        x: (nodeCounter % 6) * 180 + 80,
        y: Math.floor(nodeCounter / 6) * 160 + 60,
      },
      style: {
        background: labelColor,
        color: '#fff',
        border: `1px solid ${adjustColorBrightness(labelColor, -20)}`,
        borderRadius: '8px',
        padding: '8px',
        fontSize: '11px',
        fontWeight: 500,
        minWidth: '120px',
        maxWidth: '180px',
        textAlign: 'center',
      },
    });
    nodeCounter++;
  };

  results.forEach((row: any) => {
    Object.keys(row).forEach((k) => {
      if (k === 'relationship') return;
      const value = row[k];
      if (typeof value === 'object' && value !== null && isNeo4jNode(value)) {
        addNodeFromValue(value);
      } else if (typeof value === 'string' && value.startsWith('node<')) {
        const nodeIdStr = value.replace('node<', '').replace('>', '');
        const nodeId = `node-${nodeIdStr}`;
        if (!nodeIds.has(nodeId)) {
          nodeIds.add(nodeId);
          const label = `Method ${nodeIdStr}`;
          const labelColor = getNodeColor('Method');
          graphNodes.push({
            id: nodeId,
            type: 'default',
            data: {
              label: label.length > 25 ? label.substring(0, 25) + '...' : label,
              fullLabel: label,
              labels: ['Method'],
              properties: { id: nodeIdStr, name: label },
              neo4jId: nodeIdStr,
            },
            position: {
              x: (nodeCounter % 6) * 180 + 80,
              y: Math.floor(nodeCounter / 6) * 160 + 60,
            },
            style: {
              background: labelColor,
              color: '#fff',
              border: `1px solid ${adjustColorBrightness(labelColor, -20)}`,
              borderRadius: '8px',
              padding: '10px',
              fontSize: '12px',
              fontWeight: 500,
            },
          });
          nodeCounter++;
        }
      }
    });

    if (row.r && isNeo4jRelationship(row.r)) {
      const r = row.r;
      const startId = `node-${r.startNodeId}`;
      const endId = `node-${r.endNodeId}`;
      if (graphNodes.some((n) => n.id === startId) && graphNodes.some((n) => n.id === endId)) {
        pushEdge(graphEdges, edgeIds, r, startId, endId);
      }
    }
  });

  const layoutNodes = applyHierarchicalLayout(graphNodes, graphEdges);

  return { nodes: layoutNodes, edges: graphEdges };
}

/** 从查询结果提取「调用方 -> 被调用方」文本行（使用业务方法 id 优先） */
export function extractCallRelationshipLines(results: any[]): string[] {
  const lines: string[] = [];
  const seen = new Set<string>();

  const addLine = (caller: any, callee: any) => {
    if (!caller || !callee) return;
    const a = methodDisplayId(caller);
    const b = methodDisplayId(callee);
    const key = `${a} -> ${b}`;
    if (seen.has(key)) return;
    seen.add(key);
    lines.push(key);
  };

  results.forEach((row: any) => {
    if (row.m && row.r && row.n && isNeo4jRelationship(row.r)) {
      addLine(row.m, row.n);
    }
    if (row.m && row.r && row.other && isNeo4jRelationship(row.r)) {
      const r = row.r;
      const start = String(r.startNodeId);
      const end = String(r.endNodeId);
      const mId = String(row.m.id);
      const oId = String(row.other.id);
      let caller: any;
      let callee: any;
      if (start === mId && end === oId) {
        caller = row.m;
        callee = row.other;
      } else if (start === oId && end === mId) {
        caller = row.other;
        callee = row.m;
      } else {
        caller = row.m;
        callee = row.other;
      }
      addLine(caller, callee);
    }
    if (row.r && isNeo4jRelationship(row.r)) {
      const nodesInRow: any[] = [];
      Object.keys(row).forEach((k) => {
        if (k === 'relationship' || k === 'r') return;
        const v = row[k];
        if (isNeo4jNode(v)) nodesInRow.push(v);
      });
      const byInternalId = new Map<string, any>();
      nodesInRow.forEach((n) => byInternalId.set(String(n.id), n));
      const a = byInternalId.get(String(row.r.startNodeId));
      const b = byInternalId.get(String(row.r.endNodeId));
      if (a && b) addLine(a, b);
    }
  });

  return lines;
}
