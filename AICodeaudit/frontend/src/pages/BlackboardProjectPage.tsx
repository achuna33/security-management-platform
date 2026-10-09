/**
 * TODO-095 项目黑板总览 v5——平台原生风格（v4 修复版）。
 * 修复：①ChartNode 移回模块级（ReactFlow 要求 nodeTypes 引用稳定——组件内定义会
 * 每渲染重建导致节点不可拖动）；②边默认色加深（v4 用 border.default 在白卡上不可见）。
 * 颜色经 node.data 传入（保持三皮肤 token 派生），联动/编号/布局逻辑不变。
 */
import React from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Breadcrumb, Card, Empty, Spin, Tag } from 'antd';
import { ApartmentOutlined, HomeOutlined } from '@ant-design/icons';
import ReactFlow, {
  Background, Controls, Handle, MiniMap, Position, ReactFlowProvider,
  useEdgesState, useNodesState,
  type Edge, type Node, type NodeProps,
} from 'reactflow';
import 'reactflow/dist/style.css';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { withReactFlowProvider } from '../components/ReactFlowShell';

const MONO = "ui-monospace, 'SF Mono', 'JetBrains Mono', Menlo, Consolas, monospace";

interface GraphVulnRef { id: number; severity?: string | null; name?: string | null; verdict?: string | null }
interface GraphNode { key: string; label: string; isEntry: boolean; isSink: boolean; vulns: GraphVulnRef[] }
interface GraphEdge { from: string; to: string; chainCount: number; vulnIds?: number[] | null; verdicts?: string[] | null }
interface GraphVuln { id: number; name?: string | null; severity?: string | null; file?: string | null; chainCount: number; verdict?: string | null }
interface GraphData { nodes: GraphNode[]; edges: GraphEdge[]; vulns: GraphVuln[]; truncated: number; totalChains: number }

interface ChartNodeData extends Record<string, unknown> {
  label: string;
  role: 'entry' | 'sink' | 'path';
  status?: string;
  glow: boolean;
  count: number;
  code?: string;
  /** 平台 token 色（三皮肤适配——组件须留在模块级，色值经 data 传入） */
  c: {
    text: string; textTertiary: string; surface: string; muted: string;
    border: string; borderSubtle: string; divider: string; primary: string;
    sinkBg: string; sinkBorder: string;
  };
}

const SEVERITY_ORDER: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

function nodeStatus(vulns: GraphVulnRef[]): string | null {
  if (!vulns?.length) return null;
  const vs = vulns.map((v) => v.verdict || 'UNDISPOSED');
  if (vs.includes('CONFIRMED')) return 'CONFIRMED';
  if (vs.includes('INCONCLUSIVE')) return 'INCONCLUSIVE';
  if (vs.includes('UNDISPOSED')) return 'UNDISPOSED';
  return 'REFUTED';
}

/* ---- 智能布局：dagre 自动 DAG（左入口右 sink，间距随图规模自适应） ----
   dagre 负责分层与同层正交排布（不会跨层穿插重叠）；节点统一 192 宽（超长截断），
   间距按规模分档：小图宽松、大图紧凑但保不重叠下限。 */
import dagre from '@dagrejs/dagre';

const NODE_W = 192;
const NODE_H = 34;

function layoutSmart(nodes: GraphNode[], edges: GraphEdge[]): Map<string, { x: number; y: number }> {
  const pos = new Map<string, { x: number; y: number }>();
  if (!nodes.length) return pos;
  const total = nodes.length;
  const ranksep = total > 120 ? 70 : total > 40 ? 110 : 170;
  const nodesep = total > 120 ? 24 : total > 40 ? 36 : 56;
  const g = new dagre.graphlib.Graph();
  g.setGraph({ rankdir: 'LR', ranksep, nodesep, edgesep: 18, marginx: 8, marginy: 8 });
  g.setDefaultEdgeLabel(() => ({}));
  nodes.forEach((n) => g.setNode(n.key, { width: NODE_W, height: NODE_H }));
  edges.forEach((e) => { if (g.hasNode(e.from) && g.hasNode(e.to)) g.setEdge(e.from, e.to); });
  dagre.layout(g);
  g.nodes().forEach((id) => {
    const n = g.node(id);
    if (n) pos.set(id, { x: (n.x ?? 0) - NODE_W / 2, y: (n.y ?? 0) - NODE_H / 2 });
  });
  return pos;
}

/* ---- 节点组件：模块级稳定引用（ReactFlow nodeTypes 契约，颜色经 data.c 传入）。
   Handle 为边渲染的硬前置（@reactflow/core EdgeRenderer：无 handle bounds 直接 return null），
   以 1px 隐形形式存在，不参与视觉。 ---- */
const ChartNode = ({ data }: NodeProps) => {
  const d = data as ChartNodeData;
  const { c } = d;
  const active = d.glow;
  const ghost = { opacity: 0, width: 1, height: 1, border: 'none', minWidth: 0, minHeight: 0 };
  if (d.role === 'path') {
    return (
      <div style={{
        fontFamily: MONO, fontSize: 10.5,
        color: active ? c.text : c.textTertiary,
        background: active ? c.surface : c.muted,
        border: `1px solid ${active ? c.border : c.borderSubtle}`,
        borderLeft: `2.5px solid ${active ? c.primary : c.border}`,
        borderRadius: 4, padding: '2px 9px',
        width: 192, boxSizing: 'border-box', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis',
      }}>
        <Handle type="target" position={Position.Left} isConnectable={false} style={ghost} />
        {d.label}
        <Handle type="source" position={Position.Right} isConnectable={false} style={ghost} />
      </div>
    );
  }
  if (d.role === 'entry') {
    return (
      <div style={{
        fontFamily: MONO, fontSize: 10.5, color: c.text, background: c.surface,
        border: `1px solid ${c.border}`, borderRadius: 4, padding: '3px 10px',
        boxShadow: active ? `2px 2px 0 ${c.divider}` : 'none',
      }}>
        <Handle type="source" position={Position.Right} isConnectable={false} style={ghost} />
        ◈ {d.label}
      </div>
    );
  }
  const st = d.status ?? 'UNDISPOSED';
  const accent = st === 'CONFIRMED' ? c.confirmed ?? c.primary : st === 'REFUTED' ? c.refuted ?? c.primary : st === 'INCONCLUSIVE' ? c.inconclusive ?? c.primary : c.primary;
  return (
    <div style={{
      fontFamily: MONO, fontSize: 11.5, fontWeight: 600, color: c.text,
      background: c.sinkBg, border: `1px solid ${c.sinkBorder}`,
      borderLeft: `3px solid ${accent}`,
      borderRadius: 4, padding: '6px 10px',
      boxShadow: active ? `2px 2px 0 ${c.divider}` : 'none',
      width: 192, boxSizing: 'border-box', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis',
    }} title={d.label}>
      <Handle type="target" position={Position.Left} isConnectable={false} style={ghost} />
      {d.label}
      {d.code && <span style={{ marginLeft: 6, fontSize: 9, fontWeight: 700, color: accent }}>{d.code}</span>}
      {d.count > 1 && <span style={{ marginLeft: 5, fontSize: 9.5, color: c.textTertiary, fontWeight: 400 }}>×{d.count}</span>}
      <Handle type="source" position={Position.Right} isConnectable={false} style={ghost} />
    </div>
  );
};
const nodeTypes = { chart: ChartNode };

const BlackboardProjectPage: React.FC = () => {
  const tokens = useThemeTokens();
  const T = tokens.color;
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const projectId = searchParams.get('projectId');

  const [data, setData] = React.useState<GraphData | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [selectedVulnId, setSelectedVulnId] = React.useState<number | null>(null);
  /* 平台同款受控姿势（Neo4jRelationGraphView）：useNodesState/useEdgesState + handlers
     ——受控 props 无 handlers 时拖动失效；edges 每渲染新引用也致边渲染异常 */
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  React.useEffect(() => {
    if (!projectId) return;
    let cancelled = false;
    setLoading(true);
    get<GraphData>(`/api/blackboard/project/${projectId}/graph`)
      .then((d) => { if (!cancelled) setData(d ?? null); })
      .catch(() => { if (!cancelled) setData(null); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [projectId]);

  const backUrl = projectId ? `/defect-audit?projectId=${projectId}` : '/defect-audit';

  const sortedVulns = React.useMemo(() => [...(data?.vulns ?? [])].sort((a, b) => {
    const sv = (SEVERITY_ORDER[a.severity ?? ''] ?? 9) - (SEVERITY_ORDER[b.severity ?? ''] ?? 9);
    if (sv !== 0) return sv;
    return (b.chainCount ?? 0) - (a.chainCount ?? 0);
  }), [data]);
  const codeById = React.useMemo(() => {
    const m = new Map<number, string>();
    sortedVulns.forEach((v, i) => m.set(v.id, `V-${String(i + 1).padStart(2, '0')}`));
    return m;
  }, [sortedVulns]);

  const vColor = React.useCallback((v?: string | null) => {
    if (v === 'CONFIRMED') return T.risk.high.fg;
    if (v === 'REFUTED') return T.status.success;
    if (v === 'INCONCLUSIVE') return T.status.warning;
    return T.primary;
  }, [T]);

  /* 节点用色包（tokens → data，模块级组件消费） */
  const nodeColors = React.useMemo(() => ({
    text: T.text.primary,
    textTertiary: T.text.tertiary,
    surface: T.bg.surface,
    muted: T.bg.muted,
    border: T.border.default,
    borderSubtle: T.border.subtle,
    divider: T.border.divider,
    primary: T.primary,
    confirmed: T.risk.high.fg,
    refuted: T.status.success,
    inconclusive: T.status.warning,
  }), [T]);
  /* 边默认色：可见灰（border.default 在白卡上过浅——v5 修复） */
  const edgeColor = tokens.mode === 'dark' ? '#4E5A6E' : '#AAB4C2';

  const { flowNodes, flowEdges } = React.useMemo(() => {
    if (!data) return { flowNodes: [] as Node[], flowEdges: [] as Edge[] };
    const indeg = new Map<string, number>();
    data.nodes.forEach((n) => indeg.set(n.key, 0));
    data.edges.forEach((e) => indeg.set(e.to, (indeg.get(e.to) ?? 0) + 1));
    const positions = layoutSmart(data.nodes, data.edges);
    const flowN: Node[] = data.nodes.map((n) => {
      const status = n.isSink ? nodeStatus(n.vulns) : undefined;
      const onPath = selectedVulnId != null
        && data.edges.some((e) => e.vulnIds?.includes(selectedVulnId) && (e.from === n.key || e.to === n.key));
      const isTarget = selectedVulnId != null && n.isSink && n.vulns?.some((v) => v.id === selectedVulnId);
      const firstCode = n.vulns?.length ? codeById.get(n.vulns[0].id) : undefined;
      const st = status ?? 'UNDISPOSED';
      const chartData: ChartNodeData = {
        label: n.label,
        role: n.isSink ? 'sink' : ((indeg.get(n.key) ?? 0) === 0 ? 'entry' : 'path'),
        status,
        glow: selectedVulnId == null ? n.isSink : (onPath || isTarget),
        count: n.vulns?.length ?? 0,
        code: firstCode,
        c: {
          ...nodeColors,
          sinkBg: st === 'CONFIRMED' ? T.risk.high.bg : st === 'INCONCLUSIVE' ? T.risk.medium.bg : T.interactive.selectedBg,
          sinkBorder: st === 'CONFIRMED' ? T.risk.high.border : st === 'INCONCLUSIVE' ? T.risk.medium.border : T.interactive.selectedBorder,
        },
      };
      return {
        id: n.key,
        type: 'chart',
        position: positions.get(n.key) ?? { x: 0, y: 0 },
        data: chartData,
        style: { opacity: selectedVulnId != null && !onPath && !isTarget ? 0.25 : 1 },
      } as Node;
    });
    const flowE: Edge[] = data.edges.map((e, i) => {
      const highlighted = selectedVulnId != null && (e.vulnIds?.includes(selectedVulnId) ?? false);
      const refuted = e.verdicts?.includes('REFUTED') ?? false;
      return {
        id: `e${i}`,
        source: e.from,
        target: e.to,
        className: highlighted ? 'bb-edge-flow' : undefined,
        style: {
          stroke: highlighted ? T.primary : refuted ? T.status.success : edgeColor,
          strokeWidth: highlighted ? 2 : Math.min(1 + Math.floor(e.chainCount / 25), 2.4),
          opacity: selectedVulnId != null && !highlighted ? 0.15 : (refuted ? 0.55 : 1),
        },
      } as Edge;
    });
    return { flowNodes: flowN, flowEdges: flowE };
  }, [data, selectedVulnId, codeById, nodeColors, T, edgeColor]);

  React.useEffect(() => {
    setNodes(flowNodes);
    setEdges(flowEdges);
  }, [flowNodes, flowEdges, setNodes, setEdges]);

  if (!projectId) {
    return <div style={{ padding: 24 }}><Empty description="缺少 projectId 参数" /></div>;
  }

  const stat = {
    confirmed: sortedVulns.filter((v) => v.verdict === 'CONFIRMED').length,
    review: sortedVulns.filter((v) => v.verdict === 'INCONCLUSIVE' || !v.verdict).length,
    refuted: sortedVulns.filter((v) => v.verdict === 'REFUTED').length,
  };

  return (
    <div style={{ padding: '14px 20px' }}>
      <style>{`
        @keyframes bb-dash { to { stroke-dashoffset: -16; } }
        .bb-edge-flow .react-flow__edge-path { stroke-dasharray: 7 4; animation: bb-dash .8s linear infinite; }
        .bb-flow .react-flow__controls button { background: ${T.bg.surface}; border: 1px solid ${T.border.subtle}; border-radius: 4px; fill: ${T.text.secondary}; margin: 2px; }
        .bb-flow .react-flow__controls button:hover { background: ${T.interactive.hoverBg}; }
        .bb-flow .react-flow__minimap { background: ${T.bg.surface}; border: 1px solid ${T.border.subtle}; border-radius: 6px; }
        .bb-scroll::-webkit-scrollbar { width: 4px; }
        .bb-scroll::-webkit-scrollbar-thumb { background: ${T.border.default}; border-radius: 2px; }
      `}</style>

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <Breadcrumb items={[
          { icon: <HomeOutlined />, title: <a onClick={() => navigate(backUrl)}>缺陷复核</a> },
          { title: '项目黑板' },
        ]} />
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: T.text.tertiary }}>
          <ApartmentOutlined style={{ color: T.primary }} />
          项目 #{projectId}
          {data && <span style={{ fontFamily: MONO }}>· {data.totalChains} 链 → {data.nodes.length} 节点{data.truncated ? '（超限截断）' : ''}</span>}
        </span>
      </div>

      {loading ? (
        <Card styles={{ body: { textAlign: 'center', padding: 80 } }}><Spin tip="组装项目黑板…" /></Card>
      ) : !data || data.nodes.length === 0 ? (
        <Card><Empty description="该项目暂无链数据（先完成一次扫描并开启链级输出）" style={{ padding: 40 }} /></Card>
      ) : (
        <div style={{ display: 'grid', gridTemplateColumns: '300px 1fr', gap: 12, height: 'calc(100vh - 150px)', minHeight: 430 }}>
          <Card
            size="small"
            title={<span style={{ fontSize: 13 }}>漏洞索引（{sortedVulns.length}）</span>}
            styles={{ body: { padding: 0, display: 'flex', flexDirection: 'column', height: 'calc(100% - 38px)' } }}
            style={{ overflow: 'hidden' }}
          >
            <div style={{ display: 'flex', gap: 8, padding: '10px 12px', borderBottom: `1px solid ${T.border.divider}` }}>
              <span style={{ fontFamily: MONO, fontSize: 20, fontWeight: 700, lineHeight: '22px', color: T.risk.high.fg }}>{stat.confirmed}</span>
              <span style={{ fontSize: 11, color: T.text.tertiary, marginTop: 7 }}>确认</span>
              <span style={{ fontFamily: MONO, fontSize: 20, fontWeight: 700, lineHeight: '22px', color: T.status.warning, marginLeft: 10 }}>{stat.review}</span>
              <span style={{ fontSize: 11, color: T.text.tertiary, marginTop: 7 }}>待审</span>
              <span style={{ fontFamily: MONO, fontSize: 20, fontWeight: 700, lineHeight: '22px', color: T.status.success, marginLeft: 10 }}>{stat.refuted}</span>
              <span style={{ fontSize: 11, color: T.text.tertiary, marginTop: 7 }}>否决</span>
            </div>
            <div className="bb-scroll" style={{ flex: 1, overflowY: 'auto', padding: 6 }}>
              {sortedVulns.map((v, i) => {
                const sel = v.id === selectedVulnId;
                const c = vColor(v.verdict);
                return (
                  <div
                    key={v.id}
                    onClick={() => setSelectedVulnId(sel ? null : v.id)}
                    title={`${v.file ?? ''} · ${v.chainCount} 条链 · 点击${sel ? '取消' : '高亮'}`}
                    style={{
                      display: 'flex', alignItems: 'center', gap: 8,
                      padding: '7px 10px', borderRadius: 6, cursor: 'pointer', marginBottom: 2,
                      background: sel ? T.interactive.selectedBg : 'transparent',
                      border: `1px solid ${sel ? T.interactive.selectedBorder : 'transparent'}`,
                      boxShadow: sel ? `inset 2.5px 0 0 ${c}` : 'none',
                      transition: 'background .15s',
                    }}
                    onMouseEnter={(e) => { if (!sel) e.currentTarget.style.background = T.interactive.hoverBg; }}
                    onMouseLeave={(e) => { if (!sel) e.currentTarget.style.background = 'transparent'; }}
                  >
                    <span style={{ fontFamily: MONO, fontSize: 9.5, fontWeight: 700, color: sel ? T.primary : T.text.tertiary, background: sel ? T.bg.surface : T.bg.muted, border: `1px solid ${T.border.subtle}`, padding: '0 4px', borderRadius: 3, flexShrink: 0 }}>
                      V-{String(i + 1).padStart(2, '0')}
                    </span>
                    <span style={{ fontFamily: MONO, fontSize: 10.5, color: T.text.primary, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: 1 }}>
                      {v.name || `#${v.id}`}
                    </span>
                    {v.severity && (v.severity === 'CRITICAL' || v.severity === 'HIGH') && (
                      <Tag color={v.severity === 'CRITICAL' ? 'red' : 'volcano'} style={{ margin: 0, fontSize: 10, lineHeight: '16px', paddingInline: 4 }}>
                        {v.severity === 'CRITICAL' ? '严重' : '高危'}
                      </Tag>
                    )}
                  </div>
                );
              })}
            </div>
          </Card>

          <div style={{
            position: 'relative',
            background: T.bg.surface,
            border: `1px solid ${T.border.subtle}`,
            borderRadius: 8,
            overflow: 'hidden',
          }}>
            <div style={{ position: 'absolute', top: 10, left: 14, zIndex: 5, display: 'flex', gap: 6, pointerEvents: 'none' }}>
              <Tag style={{ margin: 0, fontSize: 10 }}>◈ 入口</Tag>
              <Tag color="red" style={{ margin: 0, fontSize: 10 }}>确认</Tag>
              <Tag color="orange" style={{ margin: 0, fontSize: 10 }}>存疑</Tag>
              <Tag color="blue" style={{ margin: 0, fontSize: 10 }}>未处置</Tag>
              <Tag color="green" style={{ margin: 0, fontSize: 10 }}>已否决</Tag>
            </div>
            <div className="bb-flow" style={{ width: '100%', height: '100%' }}>
              <ReactFlow
                nodes={nodes} edges={edges} nodeTypes={nodeTypes}
                onNodesChange={onNodesChange}
                onEdgesChange={onEdgesChange}
                fitView fitViewOptions={{ padding: 0.18, maxZoom: 1.05 }}
                minZoom={0.12} maxZoom={2.2}
                nodesDraggable
                nodesConnectable={false}
                elementsSelectable
                proOptions={{ hideAttribution: true }}
              >
                <Background variant="dots" gap={24} size={1} color={T.border.default} />
                <Controls showInteractive={false} position="bottom-right" />
                <MiniMap pannable zoomable style={{ width: 130, height: 84 }} maskColor={tokens.mode === 'dark' ? 'rgba(0,0,0,.55)' : 'rgba(247,248,250,.7)'} nodeColor={(n) => {
                  const d = n.data as { role?: string; status?: string };
                  if (d?.role === 'sink') return vColor(d.status);
                  return '#AAB4C2';
                }} />
              </ReactFlow>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default withReactFlowProvider(BlackboardProjectPage);
