import type { Node, Edge } from 'reactflow';

export function getNodeColor(label: string): string {
  const colorMap: { [key: string]: string } = {
    Method: '#7c3aed',
    Class: '#3b82f6',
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
  const relationshipLabel = getRelationshipLabel(relationship.type);
  graphEdges.push({
    id: edgeId,
    source: sourceId,
    target: targetId,
    label: relationshipLabel,
    style: { stroke: '#10b981', strokeWidth: 2, strokeDasharray: '' },
    labelBgStyle: {
      fill: '#10b981',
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
