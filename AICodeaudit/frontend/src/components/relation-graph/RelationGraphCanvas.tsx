import React, { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import ReactFlow, {
  applyEdgeChanges,
  Background,
  BackgroundVariant,
  BaseEdge,
  EdgeLabelRenderer,
  Handle,
  MiniMap,
  Panel,
  Position,
  ReactFlowProvider,
  getBezierPath,
  useNodesState,
  useReactFlow,
  useViewport,
} from 'reactflow';
import type { EdgeChange, EdgeProps, NodeProps, XYPosition } from 'reactflow';
import {
  ExpandOutlined,
  MenuUnfoldOutlined,
  MinusOutlined,
  PictureOutlined,
  PlusOutlined,
  TagsOutlined,
} from '@ant-design/icons';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import {
  KIND_VISUALS,
  RELATION_EDGE_TYPE,
  RELATION_NODE_HEIGHT,
  RELATION_NODE_TYPE,
  RELATION_NODE_WIDTH,
  neighborhoodOf,
  relationGraphBounds,
  type FocusRole,
  type GraphNodeKind,
  type LayoutDirection,
  type RelationEdge,
  type RelationEdgeCategory,
  type RelationEdgeData,
  type RelationNode,
  type RelationNodeData,
} from '../../utils/relationGraphModel';
import { KindIcon } from './KindIcon';
import GraphInspector from './GraphInspector';
import 'reactflow/dist/style.css';
import './relation-graph.css';

const MIN_ZOOM = 0.05;
const MAX_ZOOM = 2.5;
/** 小图最多放大到 100%：原生字号最清晰，也和页面其它文字一致。 */
const MAX_FIT_ZOOM = 1;
/** 详情检查器宽 316 + 左右留白，检查器打开时视图给它让位。 */
const INSPECTOR_RESERVE = 358;
const EDGE_GAP = 20;
/** 超过这个规模就只渲染视口内的节点与边。 */
const VIRTUALIZE_THRESHOLD = 1200;
/** 切换布局方向时做位置补间的规模上限（再大就直接落位）。 */
const ANIMATE_POSITION_MAX_NODES = 400;
const RELAYOUT_DURATION = 560;
const LABELS_PREF_KEY = 'rgq.edgeLabels';
const MINIMAP_PREF_KEY = 'rgq.minimap';

const EDGE_VAR: Record<RelationEdgeCategory, string> = {
  calls: 'var(--rgq-edge)',
  alternate: 'var(--rgq-edge-alt)',
  structural: 'var(--rgq-edge-struct)',
};

const cc = (...parts: Array<string | false | null | undefined>): string => parts.filter(Boolean).join(' ');

/** 读布尔偏好；没存过返回 null（交给自动策略）。 */
function readPref(key: string): boolean | null {
  try {
    const raw = localStorage.getItem(key);
    return raw === null ? null : raw === '1';
  } catch {
    return null;
  }
}

function writePref(key: string, value: boolean): void {
  try {
    localStorage.setItem(key, value ? '1' : '0');
  } catch {
    /* 隐私模式下忽略 */
  }
}

/* ── 卡片节点 ─────────────────────────────────────────────────────── */
const RelationCardNode = memo(({ data, selected }: NodeProps<RelationNodeData>) => {
  const visual = KIND_VISUALS[data.kind] ?? KIND_VISUALS.node;
  const rawSignature = typeof data.properties?.signature === 'string' ? data.properties.signature : '';
  return (
    <div
      className="rgq-card"
      data-selected={selected ? 'true' : 'false'}
      data-focus={data.focus}
      style={{ '--kind': visual.color, '--rgq-i': data.index } as React.CSSProperties}
    >
      <Handle type="target" position={Position.Left} isConnectable={false} className="rgq-handle" />
      <div className="rgq-card__head">
        <span className="rgq-card__badge">
          <KindIcon kind={data.kind} size={13} />
        </span>
        <span className="rgq-card__title" title={data.fullTitle}>
          {data.title}
        </span>
      </div>
      {data.subtitle && (
        <div className="rgq-card__sub" title={data.fullSubtitle}>
          {data.subtitle}
        </div>
      )}
      {data.detail && (
        <div className="rgq-card__sig" title={rawSignature || data.detail}>
          {data.detail}
        </div>
      )}
      <Handle type="source" position={Position.Right} isConnectable={false} className="rgq-handle" />
    </div>
  );
});

/* ── 细线 + 小箭头的关系边 ────────────────────────────────────────── */
const RelationFlowEdge = memo(({ id, sourceX, sourceY, targetX, targetY, targetPosition, data, selected }: EdgeProps<RelationEdgeData>) => {
  const [path, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition: Position.Right,
    targetX,
    targetY,
    targetPosition: targetPosition ?? Position.Left,
    curvature: 0.3,
  });
  const active = !!selected || data?.focus === 'source';
  const dashed = data?.category === 'alternate';
  const color = active ? 'var(--rgq-accent)' : EDGE_VAR[data?.category ?? 'calls'];

  // 箭头方向由目标侧手柄决定（路径进入目标时的行进方向）
  const dir: [number, number] =
    targetPosition === Position.Top ? [0, 1]
    : targetPosition === Position.Bottom ? [0, -1]
    : targetPosition === Position.Right ? [-1, 0]
    : [1, 0];
  const len = 9;
  const half = 4.4;
  const bx = targetX - dir[0] * len;
  const by = targetY - dir[1] * len;
  const nx = -dir[1];
  const ny = dir[0];
  const arrow = `M ${targetX} ${targetY} L ${bx + nx * half} ${by + ny * half} L ${bx - nx * half} ${by - ny * half} Z`;

  const showLabel = active || !!data?.forceLabel;
  return (
    <>
      <BaseEdge
        id={id}
        path={path}
        interactionWidth={18}
        style={{
          stroke: color,
          strokeOpacity: 1,
          strokeWidth: active ? 2 : 1.4,
          strokeDasharray: dashed ? '5 4' : undefined,
          transition: 'stroke .18s ease, stroke-width .18s ease',
        }}
      />
      <path d={arrow} style={{ fill: color, stroke: 'none', transition: 'fill .18s ease' }} />
      {showLabel && (
        <EdgeLabelRenderer>
          <div
            className="rgq-edge-label"
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              borderColor: active ? 'var(--rgq-accent)' : undefined,
              color: active ? 'var(--rgq-accent)' : undefined,
            }}
          >
            {data?.label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
});

const nodeTypes = { [RELATION_NODE_TYPE]: RelationCardNode };
const edgeTypes = { [RELATION_EDGE_TYPE]: RelationFlowEdge };

type FocusTarget = { type: 'node' | 'edge'; id: string } | null;

const ZoomReadout: React.FC = () => {
  const { zoom } = useViewport();
  return <>{Math.round(zoom * 100)}%</>;
};

export type RelationGraphLegendType = { type: string; count: number; category: RelationEdgeCategory; label: string };

export type RelationGraphCanvasProps = {
  nodes: RelationNode[];
  edges: RelationEdge[];
  legendKinds: Array<[GraphNodeKind, number]>;
  legendTypes: RelationGraphLegendType[];
  /** 图例面板首行：结果概况（节点数 / 关系数 / 耗时）。 */
  status?: React.ReactNode;
  loading?: boolean;
  /** 右上角内容（视图切换等），按一行控件的高度为详情面板让位。 */
  header?: React.ReactNode;
  /** 没有结果时铺在画布上的内容。 */
  empty?: React.ReactNode;
  sidebarCollapsed?: boolean;
  onExpandSidebar?: () => void;
  direction: LayoutDirection;
  onDirectionChange: (next: LayoutDirection) => void;
};

const RelationGraphCanvasInner: React.FC<RelationGraphCanvasProps> = ({
  nodes,
  edges,
  legendKinds,
  legendTypes,
  status,
  loading = false,
  header,
  empty,
  sidebarCollapsed = false,
  onExpandSidebar,
  direction,
  onDirectionChange,
}) => {
  const tokens = useThemeTokens();
  const dark = tokens.mode === 'dark';
  const wrapRef = useRef<HTMLDivElement>(null);
  const reactFlow = useReactFlow();
  // 基础状态：位置 / 选中 / 拖拽都落在这里；聚焦标记与边标签开关在渲染期叠加，不写回
  const [liveNodes, setLiveNodes, onNodesChange] = useNodesState<RelationNodeData>(nodes);
  // 边自己管：reactflow 的 Edge 是联合类型，展开更新时推断会散掉
  const [liveEdges, setLiveEdges] = useState<RelationEdge[]>(edges);
  const onEdgesChange = useCallback((changes: EdgeChange[]) => setLiveEdges((current) => applyEdgeChanges(changes, current)), []);
  const [selection, setSelection] = useState<FocusTarget>(null);
  const [hover, setHover] = useState<FocusTarget>(null);
  const [entering, setEntering] = useState(false);
  const [showEdgeLabels, setShowEdgeLabels] = useState<boolean>(() => readPref(LABELS_PREF_KEY) ?? false);
  // 用户手动开关过就听用户的；否则小图不显示小地图（没多大用处，还占地方）
  const [minimapPref, setMinimapPref] = useState<boolean | null>(() => readPref(MINIMAP_PREF_KEY));
  const showMinimap = minimapPref ?? nodes.length > 40;
  // 记住上一批 props，用来识别「换了一批结果」还是「同一批换了位置」
  const [synced, setSynced] = useState<{ nodes: RelationNode[]; edges: RelationEdge[] }>({ nodes, edges });

  const animRef = useRef<number | null>(null);
  const userMovedRef = useRef(false);
  const latestNodesRef = useRef<RelationNode[]>(nodes);
  const livePositionsRef = useRef<Map<string, XYPosition>>(new Map());
  // fitTo 在 effect / 事件里调用，小地图显隐通过 ref 读当前值
  const minimapOnRef = useRef(showMinimap);
  const lastLayoutRef = useRef<{ nodes: RelationNode[] | null; edges: RelationEdge[] | null }>({ nodes: null, edges: null });

  /* 每次提交后把最新值同步进 ref；声明在最前，后面的 effect 读到的都是本轮最新值 */
  useEffect(() => {
    latestNodesRef.current = nodes;
    livePositionsRef.current = new Map(liveNodes.map((n) => [n.id, n.position]));
    minimapOnRef.current = showMinimap;
  });

  /* 结果变化（渲染期调整状态，见 react.dev「Adjusting some state when a prop changes」） */
  if (synced.nodes !== nodes || synced.edges !== edges) {
    const prevIds = synced.nodes.map((n) => n.id);
    const nextIds = nodes.map((n) => n.id);
    const sameSet = synced.nodes !== nodes && prevIds.length === nextIds.length && prevIds.every((id, i) => id === nextIds[i]);
    if (synced.edges !== edges) setLiveEdges(edges);
    if (synced.nodes !== nodes && !sameSet) {
      setSelection(null);
      setHover(null);
      setLiveNodes(nodes);
      setEntering(nodes.length > 0);
    }
    setSynced({ nodes, edges });
  }

  const hasGraph = nodes.length > 0;
  const focus: FocusTarget = hover ?? selection;

  /* 悬停 / 选中聚焦：只给相邻的少数节点与边换新对象，其余靠 CSS 整体压暗 */
  const { flowNodes, flowEdges } = useMemo(() => {
    const nodeRoles = new Map<string, FocusRole>();
    const edgeIds = new Set<string>();
    if (focus?.type === 'node') {
      const nb = neighborhoodOf(focus.id, liveEdges);
      nb.edgeIds.forEach((id) => edgeIds.add(id));
      nb.nodeIds.forEach((id) => nodeRoles.set(id, id === focus.id ? 'source' : 'related'));
    } else if (focus?.type === 'edge') {
      edgeIds.add(focus.id);
      liveEdges.forEach((edge) => {
        if (edge.id === focus.id) {
          nodeRoles.set(edge.source, 'related');
          nodeRoles.set(edge.target, 'related');
        }
      });
    }
    return {
      flowNodes: liveNodes.map((node) => {
        const role = nodeRoles.get(node.id);
        if (node.data.focus === role) return node;
        if (!role) {
          const data = { ...node.data };
          delete data.focus;
          return { ...node, data };
        }
        return { ...node, data: { ...node.data, focus: role } };
      }),
      flowEdges: liveEdges.map((edge) => {
        const marked = edgeIds.has(edge.id);
        if (edge.data) {
          const labelChanged = !!edge.data.forceLabel !== showEdgeLabels;
          if ((edge.className === 'rgq-focus') === marked && !labelChanged) return edge;
          const data: RelationEdgeData = labelChanged ? { ...edge.data } : edge.data;
          if (labelChanged) {
            if (showEdgeLabels) data.forceLabel = true;
            else delete data.forceLabel;
          }
          if (marked) return { ...edge, className: 'rgq-focus', data: { ...data, focus: 'source' } };
          if (edge.className === 'rgq-focus') {
            const cleaned = { ...data };
            delete cleaned.focus;
            return { ...edge, className: undefined, data: cleaned };
          }
          return labelChanged ? { ...edge, data } : edge;
        }
        return edge;
      }),
    };
  }, [focus, liveEdges, liveNodes, showEdgeLabels]);

  /* ── 视口 ── */
  /** 把图适配进「没被浮动面板占用的区域」：顶部避开图例，检查器打开时右侧让位。 */
  const fitTo = useCallback(
    (target: RelationNode[], duration = 650) => {
      const el = wrapRef.current;
      if (!el || target.length === 0) return;
      const bounds = relationGraphBounds(target);
      if (!bounds) return;
      const legend = el.querySelector<HTMLElement>('.rgq-float--legend');
      const top = (legend ? legend.offsetHeight + 30 : 0) + EDGE_GAP;
      const right = (selection ? INSPECTOR_RESERVE : 0) + EDGE_GAP;
      // 底部：左下是工具条，右下可能有小地图
      const bottom = Math.max(60, minimapOnRef.current ? 168 : 0);
      const availW = Math.max(120, el.clientWidth - EDGE_GAP - right);
      const availH = Math.max(120, el.clientHeight - top - bottom);
      const zoom = Math.min(Math.max(Math.min(availW / bounds.width, availH / bounds.height), MIN_ZOOM), MAX_FIT_ZOOM);
      reactFlow.setViewport(
        {
          x: EDGE_GAP + (availW - bounds.width * zoom) / 2 - bounds.x * zoom,
          y: top + (availH - bounds.height * zoom) / 2 - bounds.y * zoom,
          zoom,
        },
        { duration },
      );
    },
    [reactFlow, selection],
  );

  const clearSelection = useCallback(() => {
    setSelection(null);
    setLiveNodes((current) => (current.some((n) => n.selected) ? current.map((n) => (n.selected ? { ...n, selected: false } : n)) : current));
    setLiveEdges((current) => (current.some((e) => e.selected) ? current.map((e) => (e.selected ? { ...e, selected: false } : e)) : current));
  }, [setLiveNodes]);

  /* 位置补间：边会跟着节点实时重算，所以必须走状态而不是 CSS transform */
  const animatePositions = useCallback(
    (from: Map<string, XYPosition>, to: RelationNode[]) => {
      const start = performance.now();
      const frame = (now: number) => {
        const t = Math.min(1, (now - start) / RELAYOUT_DURATION);
        const k = 1 - Math.pow(1 - t, 4);
        setLiveNodes(
          to.map((node) => {
            const p0 = from.get(node.id);
            if (!p0) return node;
            return {
              ...node,
              position: { x: p0.x + (node.position.x - p0.x) * k, y: p0.y + (node.position.y - p0.y) * k },
            };
          }),
        );
        animRef.current = t >= 1 ? null : requestAnimationFrame(frame);
      };
      animRef.current = requestAnimationFrame(frame);
    },
    [setLiveNodes],
  );

  /* 结果变化的副作用：同一批节点只换了位置 → 补间 + 视口跟随；换了一批 → 适配 + 入场计时 */
  useEffect(() => {
    const last = lastLayoutRef.current;
    if (last.nodes === nodes && last.edges === edges) return undefined;
    lastLayoutRef.current = { nodes, edges };
    if (animRef.current != null) {
      cancelAnimationFrame(animRef.current);
      animRef.current = null;
    }
    const prevIds = (last.nodes ?? []).map((n) => n.id);
    const nextIds = nodes.map((n) => n.id);
    const sameSet = last.nodes !== null && last.nodes !== nodes && prevIds.length === nextIds.length && prevIds.every((id, i) => id === nextIds[i]);
    userMovedRef.current = false;
    if (sameSet) {
      if (nodes.length <= ANIMATE_POSITION_MAX_NODES) {
        animatePositions(livePositionsRef.current, nodes);
        fitTo(nodes, RELAYOUT_DURATION);
      } else {
        fitTo(nodes);
      }
      return undefined;
    }
    if (nodes.length === 0) return undefined;
    fitTo(nodes);
    const timer = window.setTimeout(() => setEntering(false), 1000);
    return () => window.clearTimeout(timer);
  }, [nodes, edges, animatePositions, fitTo]);

  /* 容器尺寸变化（侧栏折叠 / 窗口缩放）：用户没动过视图才重新适配 */
  useEffect(() => {
    const el = wrapRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    let timer: number | undefined;
    const ro = new ResizeObserver(() => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        if (!userMovedRef.current) fitTo(latestNodesRef.current, 420);
      }, 140);
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      window.clearTimeout(timer);
    };
  }, [fitTo]);

  /* 键盘：Esc 取消选中；F 适配视图（输入框内不触发） */
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        clearSelection();
        return;
      }
      const target = event.target as HTMLElement | null;
      const editing =
        !!target &&
        (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable || !!target.closest('.ant-select, .ant-input-number'));
      if (editing || event.metaKey || event.ctrlKey || event.altKey) return;
      if (event.key === 'f' || event.key === 'F') {
        event.preventDefault();
        userMovedRef.current = false;
        fitTo(latestNodesRef.current);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [clearSelection, fitTo]);

  useEffect(
    () => () => {
      if (animRef.current != null) cancelAnimationFrame(animRef.current);
    },
    [],
  );

  /** 只同步选中态，不动视图。 */
  const markSelected = useCallback((id: string) => {
    setSelection({ type: 'node', id });
    setLiveNodes((current) => current.map((n) => ({ ...n, selected: n.id === id })));
    setLiveEdges((current) => current.map((e) => (e.selected ? { ...e, selected: false } : e)));
  }, [setLiveNodes]);

  /** 点击选中：检查器从右侧浮入，若会盖住这个节点就把视图往左让一让。 */
  const selectNode = useCallback(
    (id: string) => {
      markSelected(id);
      const node = liveNodes.find((n) => n.id === id);
      const el = wrapRef.current;
      if (!node || !el) return;
      const { x, y, zoom } = reactFlow.getViewport();
      const right = (node.position.x + (node.width ?? RELATION_NODE_WIDTH)) * zoom + x;
      const limit = el.clientWidth - INSPECTOR_RESERVE;
      if (right <= limit) return;
      const left = node.position.x * zoom + x;
      const shift = Math.min(right - limit + 12, Math.max(0, left - EDGE_GAP));
      if (shift > 0) reactFlow.setViewport({ x: x - shift, y, zoom }, { duration: 340 });
    },
    [liveNodes, markSelected, reactFlow],
  );

  /** 定位：把节点放到「检查器之外的可见区域」正中，太远时拉近到可读缩放。 */
  const locateNode = useCallback(
    (id: string) => {
      const node = liveNodes.find((n) => n.id === id);
      const el = wrapRef.current;
      if (!node || !el) return;
      markSelected(id);
      const zoom = Math.min(1.25, Math.max(0.9, reactFlow.getViewport().zoom));
      const width = node.width ?? RELATION_NODE_WIDTH;
      const height = node.height ?? RELATION_NODE_HEIGHT.sub;
      const viewW = el.clientWidth - INSPECTOR_RESERVE;
      const centerX = Math.max(EDGE_GAP, (viewW + EDGE_GAP) / 2);
      reactFlow.setViewport(
        {
          x: centerX - (node.position.x + width / 2) * zoom,
          y: el.clientHeight / 2 - (node.position.y + height / 2) * zoom,
          zoom,
        },
        { duration: 520 },
      );
      userMovedRef.current = true;
    },
    [liveNodes, markSelected, reactFlow],
  );

  const toggleEdgeLabels = () => {
    const next = !showEdgeLabels;
    setShowEdgeLabels(next);
    writePref(LABELS_PREF_KEY, next);
  };

  const toggleMinimap = () => {
    const next = !showMinimap;
    setMinimapPref(next);
    writePref(MINIMAP_PREF_KEY, next);
  };

  const selectedNode = selection?.type === 'node' ? liveNodes.find((n) => n.id === selection.id) ?? null : null;
  const selectedEdge = selection?.type === 'edge' ? liveEdges.find((e) => e.id === selection.id) ?? null : null;
  const inspectorTop = header ? 64 : 12;

  const onWrapDoubleClick = (event: React.MouseEvent<HTMLDivElement>) => {
    const target = event.target as HTMLElement | null;
    if (target?.closest?.('.react-flow__pane')) fitTo(latestNodesRef.current);
  };

  return (
    <div
      ref={wrapRef}
      className={cc(
        'rgq-canvas',
        entering && 'is-entering',
        // 悬停重压暗（探索连接），选中轻压暗（其余内容留作上下文）
        selection && 'has-selection',
        hover && 'has-focus',
        loading && 'is-loading',
      )}
      onDoubleClick={onWrapDoubleClick}
    >
      {hasGraph && (
        <ReactFlow
          nodes={flowNodes}
          edges={flowEdges}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={(_, node) => selectNode(node.id)}
          onEdgeClick={(_, edge) => setSelection({ type: 'edge', id: edge.id })}
          onPaneClick={clearSelection}
          onNodeMouseEnter={(_, node) => setHover({ type: 'node', id: node.id })}
          onNodeMouseLeave={() => setHover(null)}
          onEdgeMouseEnter={(_, edge) => setHover({ type: 'edge', id: edge.id })}
          onEdgeMouseLeave={() => setHover(null)}
          onMoveStart={(event) => {
            if ((event as { sourceEvent?: unknown } | null)?.sourceEvent) userMovedRef.current = true;
          }}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          minZoom={MIN_ZOOM}
          maxZoom={MAX_ZOOM}
          nodesConnectable={false}
          deleteKeyCode={null}
          multiSelectionKeyCode={['Meta', 'Control']}
          zoomOnDoubleClick={false}
          onlyRenderVisibleElements={nodes.length > VIRTUALIZE_THRESHOLD}
          elevateNodesOnSelect
          attributionPosition="bottom-right"
        >
          <Background gap={22} size={1.3} color={tokens.graph.gridColor} variant={BackgroundVariant.Dots} />

          {showMinimap && (
            <MiniMap
              position="bottom-right"
              pannable
              zoomable
              ariaLabel="小地图"
              nodeColor={(n) => KIND_VISUALS[(n.data as RelationNodeData)?.kind ?? 'node'].color}
              nodeStrokeColor={() => 'transparent'}
              nodeBorderRadius={4}
              maskColor={dark ? 'rgba(20, 24, 31, 0.66)' : 'rgba(243, 245, 249, 0.64)'}
              style={{ width: 176, height: 116, marginBottom: 36 }}
            />
          )}
        </ReactFlow>
      )}

      {header && (
        <Panel position="top-right" className="rgq-float rgq-float--view">
          {header}
        </Panel>
      )}

      {(hasGraph || status) && (
        <>
          <Panel position="top-left" className="rgq-float rgq-float--legend">
            <div className="rgq-legend__head">
              {sidebarCollapsed && (
                <button
                  type="button"
                  className="rgq-icon-btn"
                  onClick={onExpandSidebar}
                  aria-label="展开查询面板"
                  title="展开查询面板"
                  style={{ width: 24, height: 24, marginLeft: -4 }}
                >
                  <MenuUnfoldOutlined />
                </button>
              )}
              <span className="rgq-legend__status">{status}</span>
            </div>
            {(legendKinds.length > 0 || legendTypes.length > 0) && (
              <div className="rgq-legend__row">
                {legendKinds.map(([kind, count]) => (
                  <span key={kind} className="rgq-legend__item">
                    <i className="rgq-legend__dot" style={{ '--kind': KIND_VISUALS[kind].color } as React.CSSProperties} />
                    {KIND_VISUALS[kind].label}
                    <b>{count}</b>
                  </span>
                ))}
                {legendTypes.map((item) => (
                  <span key={item.type} className="rgq-legend__item">
                    <i
                      className={cc('rgq-legend__line', item.category === 'alternate' && 'is-dashed')}
                      style={{ '--edge': EDGE_VAR[item.category] } as React.CSSProperties}
                    />
                    {item.label}
                    <b>{item.count}</b>
                  </span>
                ))}
              </div>
            )}
          </Panel>

          {hasGraph && (
            <>
              {(selectedNode || selectedEdge) && (
                <Panel
                  position="top-right"
                  style={{
                    top: inspectorTop,
                    marginTop: 0,
                    // 底部给小地图让位，检查器自己内部滚动
                    maxHeight: showMinimap ? `calc(100% - ${inspectorTop + 168}px)` : `calc(100% - ${inspectorTop + 12}px)`,
                    display: 'flex',
                    flexDirection: 'column',
                  }}
                >
                  <GraphInspector
                    key={(selectedNode ?? selectedEdge)!.id}
                    node={selectedNode}
                    edge={selectedEdge}
                    nodes={liveNodes}
                    edges={liveEdges}
                    onPickNode={locateNode}
                    onLocate={() => selectedNode && locateNode(selectedNode.id)}
                    onClose={clearSelection}
                  />
                </Panel>
              )}

              <Panel position="bottom-left" className="rgq-float rgq-tools">
                <button type="button" className="rgq-tool-btn" onClick={() => reactFlow.zoomOut({ duration: 260 })} aria-label="缩小" title="缩小">
                  <MinusOutlined />
                </button>
                <button
                  type="button"
                  className="rgq-tool-btn rgq-tool-btn--zoom"
                  onClick={() => {
                    userMovedRef.current = true;
                    reactFlow.zoomTo(1, { duration: 300 });
                  }}
                  aria-label="缩放到 100%"
                  title="缩放到 100%"
                >
                  <ZoomReadout />
                </button>
                <button type="button" className="rgq-tool-btn" onClick={() => reactFlow.zoomIn({ duration: 260 })} aria-label="放大" title="放大">
                  <PlusOutlined />
                </button>
                <span className="rgq-tools__sep" />
                <button
                  type="button"
                  className="rgq-tool-btn"
                  onClick={() => {
                    userMovedRef.current = false;
                    fitTo(latestNodesRef.current);
                  }}
                  aria-label="适配视图"
                  title="适配视图（F）"
                >
                  <ExpandOutlined />
                </button>
                <button
                  type="button"
                  className="rgq-tool-btn"
                  onClick={() => onDirectionChange(direction === 'LR' ? 'TB' : 'LR')}
                  aria-label="切换布局方向"
                  title={direction === 'LR' ? '当前：左 → 右，点击切为上 → 下' : '当前：上 → 下，点击切为左 → 右'}
                >
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: 13 }}>{direction === 'LR' ? '→' : '↓'}</span>
                </button>
                <span className="rgq-tools__sep" />
                <button
                  type="button"
                  className="rgq-tool-btn"
                  onClick={toggleEdgeLabels}
                  aria-pressed={showEdgeLabels}
                  aria-label="显示关系标签"
                  title="显示关系标签"
                >
                  <TagsOutlined />
                </button>
                <button
                  type="button"
                  className="rgq-tool-btn"
                  onClick={toggleMinimap}
                  aria-pressed={showMinimap}
                  aria-label="显示小地图"
                  title="显示小地图"
                >
                  <PictureOutlined />
                </button>
              </Panel>
            </>
          )}
        </>
      )}

      {!hasGraph && empty && (
        <div className="rgq-empty" style={loading ? { opacity: 0.45 } : undefined}>
          {empty}
        </div>
      )}
    </div>
  );
};

/** 关系图画布：卡片节点 + 细线关系 + 图例 / 缩放 / 小地图 / 详情检查器。 */
const RelationGraphCanvas: React.FC<RelationGraphCanvasProps> = (props) => (
  <ReactFlowProvider>
    <RelationGraphCanvasInner {...props} />
  </ReactFlowProvider>
);

export default RelationGraphCanvas;
