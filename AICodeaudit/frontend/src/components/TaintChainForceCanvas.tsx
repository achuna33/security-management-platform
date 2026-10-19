/**
 * TODO-151：污点链画布·力导向视图——移植 ARTEX 资产覆盖图（coverage-graph-tab）的实现模式。
 * v2 视觉对齐 ARTEX 原版渲染：圆形图标徽章节点（主链=角色实色+白色双环，调用者=灰蓝单环）、
 * 节点下方白底文字胶囊标签、细浅灰连线（无箭头）、虚线空心折叠圆、纯色浅蓝灰画布、
 * 左上白卡浮动信息面板（统计/图例/命运状态/提示/刷新）。
 * v4 动效对齐（ARTEX/G6 d3-force 活图口径）：主链不用 fx 硬锚定，改自定义「归位弹簧力」
 * 拉回脊柱槽位——拖拽任意节点整图弹性跟随，松手回落归位；建图/重建（刷新/折叠展开）不
 * 预跑定格，力导向实时组装入场（图从种子位置动画散开到位）。蛇形视图不变，互为替代形态。
 */
import React from 'react';
import { Button, Drawer } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import {
  forceCollide, forceLink, forceManyBody, forceSimulation,
  type Simulation, type SimulationLinkDatum, type SimulationNodeDatum,
} from 'd3-force';
import type { TaintChainModel, TaintNode } from '../utils/taintChain';
import { TAINT_ROLE_META, nodeLabelOf } from '../utils/taintChain';
import type { ChainOverlay, OverlayNeighborEdge } from './TaintChainCanvas';

const MONO = "ui-monospace, 'SF Mono', 'JetBrains Mono', Menlo, Consolas, monospace";

/** ARTEX 视觉口径：角色圆徽章半径（SOURCE/SINK 枢纽档 42px，传播小）。 */
const ROLE_R: Record<string, number> = { SOURCE: 21, SINK: 21, SANITIZER: 18, PROPAGATE: 16 };
const CALLER_R = 13;
const FOLD_R = 12;
/** 脊柱折返：与蛇形视图一致每行 5 个；行带宽预留调用者云散布空间。 */
const SPINE_STEP = 208;
const PER_ROW = 5;
const ROW_GAP = 250;
const MARGIN = 34;
const SIM_TICKS = 320;
/** 入场/回落的 alpha 衰减率与主链归位弹簧强度（v4 动效口径）。 */
const ALPHA_DECAY = 0.04;
const ANCHOR_K = 0.13;
const LABEL_GAP = 6;

/** ARTEX 折叠模式：每个主链节点默认展示的调用者数，超出折叠；「展示更多」每批拉取数。 */
const FOLD_LIMIT = 8;
const FOLD_STEP = 8;

/** ARTEX 参考配色：画布/连线/胶囊灰蓝系；贯通沿用平台橙（与蛇形视图语义一致）。 */
const CANVAS_BG = '#EEF1F8';
const CANVAS_BORDER = '#E0E5F0';
const EDGE_PALE = '#C9D2E4';
const CALLER_FILL = '#7C8AA5';
const CALLER_TRACED = '#4096ff';
const FLOW_COLOR = '#e8622d';

const FATE_TEXT: Record<string, string> = {
  FLOWING: '贯通（用户可控内容可到达 SINK）',
  CUT: '截断（净化点阻断，不可达 SINK）',
  PENDING: '待定（未处置/存疑）',
};

/** 白描边图标（ARTEX lucide 内嵌风格，24 视窗手写 path）。 */
const ROLE_ICON_PATH: Record<string, React.ReactNode> = {
  SOURCE: <path d="M12 5.5 18.5 17h-13Z" />,
  PROPAGATE: <><path d="M4.5 12h12" /><path d="m13 7.5 4.5 4.5-4.5 4.5" /></>,
  SANITIZER: <path d="M12 3.5l7 2.8v5.1c0 4.4-2.9 7.3-7 8.9-4.1-1.6-7-4.5-7-8.9V6.3z" />,
  SINK: <><circle cx="12" cy="12" r="7" /><circle cx="12" cy="12" r="2.2" fill="#fff" stroke="none" /></>,
};
const CALLER_ICON_PATH = (
  <>
    <path d="M13.5 6H6" />
    <path d="m10.5 3.5 3 2.5-3 2.5" />
    <path d="M10.5 18H18" />
    <path d="m14.5 15.5 3 2.5-3 2.5" />
  </>
);
const FOLD_ICON_PATH = (
  <>
    <circle cx="5.5" cy="12" r="1.7" fill="#9AA6BC" stroke="none" />
    <circle cx="12" cy="12" r="1.7" fill="#9AA6BC" stroke="none" />
    <circle cx="18.5" cy="12" r="1.7" fill="#9AA6BC" stroke="none" />
  </>
);

function NodeIcon({ path, size }: { path: React.ReactNode; size: number }) {
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="#fff"
      strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      {path}
    </svg>
  );
}

interface FNode extends SimulationNodeDatum {
  id: string;
  kind: 'chain' | 'caller' | 'fold';
  role?: TaintNode['role'];
  chainIndex?: number;
  neighbor?: OverlayNeighborEdge;
  hidden?: OverlayNeighborEdge[];
  groupId?: string;
  label: string;
  /** 圆徽章半径（占位/碰撞/端点裁剪口径）。 */
  r: number;
}
type FLink = SimulationLinkDatum<FNode> & { source: string | FNode; target: string | FNode; origin?: string };

interface GraphBundle {
  nodes: FNode[];
  links: FLink[];
  sim: Simulation<FNode, undefined>;
  width: number;
  height: number;
  stats: { chain: number; callerShown: number; callerTotal: number; folded: number };
}

/** 脊柱折返位（与蛇形视图同构：偶行左→右、奇行右→左，行间垂直衔接）。 */
function spinePos(i: number): { x: number; y: number } {
  const row = Math.floor(i / PER_ROW);
  const colInRow = i % PER_ROW;
  const col = row % 2 === 0 ? colInRow : PER_ROW - 1 - colInRow;
  return { x: col * SPINE_STEP, y: row * ROW_GAP };
}

/** v4 归位弹簧力：主链节点被拉离脊柱槽位后弹性拉回（替代 fx 硬锚定——拖拽整图
    弹性跟随、松手回落归位，ARTEX/G6 活图口径）。 */
function forceAnchor(homes: Map<string, { x: number; y: number }>, k: number) {
  let anchored: FNode[] = [];
  const force = () => {
    for (const n of anchored) {
      const h = homes.get(n.id);
      if (!h) continue;
      n.vx = (n.vx ?? 0) + (h.x - (n.x ?? 0)) * k;
      n.vy = (n.vy ?? 0) + (h.y - (n.y ?? 0)) * k;
    }
  };
  (force as ((alpha: number) => void) & { initialize?: (nodes: FNode[]) => void }).initialize = (ns: FNode[]) => {
    anchored = ns.filter((n) => homes.has(n.id));
  };
  return force as ((alpha: number) => void) & { initialize?: (nodes: FNode[]) => void };
}

/** 建图：主链锚定折返脊柱，调用者播种在目标节点上下扇区，预跑 SIM_TICKS 轮得出确定性布局。 */
function buildGraph(chain: TaintChainModel, overlay: ChainOverlay | undefined, expanded: Record<string, number>): GraphBundle {
  const nodes: FNode[] = [];
  const links: FLink[] = [];
  const tracedTurn = new Map<string, number>();
  for (const t of overlay?.trace ?? []) {
    if (t.fromKey) tracedTurn.set(t.fromKey, Math.min(tracedTurn.get(t.fromKey) ?? 99, t.turn ?? 9));
  }

  const homes = new Map<string, { x: number; y: number }>();
  chain.nodes.forEach((n, i) => {
    const p = spinePos(i);
    homes.set(n.key, p);
    nodes.push({
      id: n.key, kind: 'chain', role: n.role, chainIndex: i, label: n.label,
      r: ROLE_R[n.role] ?? 16, x: p.x, y: p.y,
    });
  });
  const byKey = new Map(chain.nodes.map((n) => [n.key, n]));
  const chainIndexByKey = new Map(chain.nodes.map((n, i) => [n.key, i]));

  // 邻域按目标分组；主链内部边（调用者本身在主链上）不重复入图
  const nbByNode = new Map<string, OverlayNeighborEdge[]>();
  for (const nb of overlay?.neighbors ?? []) {
    if (!byKey.has(nb.nodeKey) || byKey.has(nb.fromKey)) continue;
    const arr = nbByNode.get(nb.nodeKey) ?? [];
    if (!arr.some((e) => e.fromKey === nb.fromKey)) arr.push(nb);
    nbByNode.set(nb.nodeKey, arr);
  }

  let callerTotal = 0;
  let folded = 0;
  // 调用者全局去重：同一方法调用主链上多个节点时只建一个节点、挂多条边（forceLink 按 id 归边）
  const allCallerIds = new Set<string>();
  for (const list of nbByNode.values()) {
    for (const nb of list) allCallerIds.add(nb.fromKey);
  }
  callerTotal = allCallerIds.size;
  const createdCallers = new Set<string>();
  for (const [targetKey, list] of nbByNode) {
    // ARTEX 排序模式（tested 优先）移植：审计命中 > LLM 提案 > 名称——重要的先进画布
    const sorted = [...list].sort((a, b) => {
      const rank = (e: OverlayNeighborEdge) => (tracedTurn.has(e.fromKey) ? 0 : e.origin === 'LLM_PROPOSED' ? 1 : 2);
      return rank(a) !== rank(b) ? rank(a) - rank(b) : a.fromKey.localeCompare(b.fromKey);
    });
    const shown = expanded[targetKey] ?? FOLD_LIMIT;
    const visible = sorted.slice(0, shown);
    const hidden = sorted.slice(shown);
    const calleePos = spinePos(chainIndexByKey.get(targetKey) ?? 0);
    visible.forEach((nb, j) => {
      if (!createdCallers.has(nb.fromKey)) {
        createdCallers.add(nb.fromKey);
        const side = j % 2 === 0 ? -1 : 1;
        nodes.push({
          id: nb.fromKey, kind: 'caller', neighbor: nb, label: nodeLabelOf(nb.fromKey),
          r: CALLER_R,
          x: calleePos.x + (((j + 1) / (visible.length + 1)) - 0.5) * 220,
          y: calleePos.y + side * (78 + 22 * (j >> 1)),
        });
      }
      links.push({ source: nb.fromKey, target: targetKey, origin: nb.origin });
    });
    if (hidden.length > 0) {
      folded += 1;
      nodes.push({
        id: `fold:${targetKey}`, kind: 'fold', hidden, groupId: targetKey,
        label: `还有 ${hidden.length} 条调用边`, r: FOLD_R,
        x: calleePos.x + 60, y: calleePos.y - 140,
      });
      links.push({ source: `fold:${targetKey}`, target: targetKey });
    }
  }

  const makeSim = (ns: FNode[]) => {
    const s = forceSimulation<FNode>(ns)
      .force('link', forceLink<FNode, FLink>(links).id((d) => d.id)
        .distance((l) => ((l.source as FNode).kind === 'fold' ? 55 : 72))
        .strength((l) => ((l.source as FNode).kind === 'fold' ? 0.6 : 0.45)))
      .force('charge', forceManyBody<FNode>().strength((d) => (d.kind === 'chain' ? -220 : d.kind === 'fold' ? -70 : -110)))
      .force('collide', forceCollide<FNode>()
        .radius((d) => (d.kind === 'chain' ? d.r + 14 : d.kind === 'fold' ? 20 : 24))
        .iterations(2))
      .force('anchor', forceAnchor(homes, ANCHOR_K));
    s.stop();
    return s;
  };

  /* 投影趟：同参数预跑一份节点副本到稳定态，只为得出画布边界与归一化基准
     （入场动画期间画布尺寸不抖）。 */
  const projNodes = nodes.map((n) => ({ ...n }));
  const projSim = makeSim(projNodes);
  for (let i = 0; i < SIM_TICKS; i++) projSim.tick();
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of projNodes) {
    minX = Math.min(minX, (n.x ?? 0) - n.r - 8);
    minY = Math.min(minY, (n.y ?? 0) - n.r - 8);
    maxX = Math.max(maxX, (n.x ?? 0) + n.r + 8);
    maxY = Math.max(maxY, (n.y ?? 0) + n.r + 22 + LABEL_GAP);
  }
  const dx = MARGIN - minX;
  const dy = MARGIN - minY;
  for (const n of nodes) {
    n.x = (n.x ?? 0) + dx;
    n.y = (n.y ?? 0) + dy;
  }
  for (const h of homes.values()) {
    h.x += dx;
    h.y += dy;
  }

  /* 实况模拟：种子位起步、力导向实时组装（入场/重建动画），主链由归位弹簧保持脊柱。 */
  const sim = makeSim(nodes);
  sim.alphaDecay(ALPHA_DECAY);
  return {
    nodes, links, sim,
    width: maxX - minX + MARGIN * 2,
    height: maxY - minY + MARGIN * 2,
    stats: { chain: chain.nodes.length, callerShown: createdCallers.size, callerTotal, folded },
  };
}

/** 连线端点：从中心沿方向向量裁掉两端半径（白环+外圈约占 r+4）。 */
function trimEdge(ax: number, ay: number, ar: number, bx: number, by: number, br: number) {
  const vx = bx - ax;
  const vy = by - ay;
  const len = Math.hypot(vx, vy) || 1;
  const ux = vx / len;
  const uy = vy / len;
  return {
    x1: ax + ux * (ar + 5),
    y1: ay + uy * (ar + 5),
    x2: bx - ux * (br + 5),
    y2: by - uy * (br + 5),
    mx: (ax + bx) / 2,
    my: (ay + by) / 2,
  };
}

/** 白底文字胶囊标签（ARTEX labelPlacement:bottom 风格：纯白无边框 + 柔和投影）——
    锚点为零尺寸容器，须以显式 top（圆半径 + 间距）定位在圆下方。 */
const pillStyle = (r: number, max: number): React.CSSProperties => ({
  position: 'absolute', top: r + LABEL_GAP, left: '50%', transform: 'translateX(-50%)',
  maxWidth: max, boxSizing: 'border-box',
  background: '#fff', borderRadius: 999,
  padding: '1.5px 8px', fontSize: 10, lineHeight: '15px',
  fontFamily: MONO, color: '#475569',
  whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis',
  boxShadow: '0 1px 3px rgba(15,23,42,.10)',
});

const TaintChainForceCanvas: React.FC<{
  chain: TaintChainModel;
  overlay?: ChainOverlay;
  onSelectNode?: (key: string, source: 'chain' | 'neighbor') => void;
  selectedKey?: string | null;
  /** TODO-151：浮动面板刷新（重拉 chain-context 实时图）。 */
  onRefresh?: () => void;
  refreshing?: boolean;
}> = ({ chain, overlay, onSelectNode, selectedKey, onRefresh, refreshing }) => {
  const { nodes, fate, cutIndex, verdict } = chain;
  const wrapRef = React.useRef<HTMLDivElement>(null);

  const [expanded, setExpanded] = React.useState<Record<string, number>>({});
  const [relayoutTick, setRelayoutTick] = React.useState(0);
  /** 折叠清单抽屉（ARTEX FoldSheet 对齐）：按 groupId 追踪，展开重建后随余量刷新。 */
  const [foldGroupId, setFoldGroupId] = React.useState<string | null>(null);
  const graph = React.useMemo(
    () => (nodes.length ? buildGraph(chain, overlay, expanded) : null),
    // eslint-disable-next-line react-hooks/exhaustive-deps -- relayoutTick 是刻意的重排触发器（重排视图按钮强制重建 sim）
    [chain, overlay, expanded, relayoutTick, nodes.length],
  );
  const graphRef = React.useRef<GraphBundle | null>(null);
  React.useEffect(() => { graphRef.current = graph; }, [graph]);
  const foldNode = React.useMemo(
    () => (foldGroupId ? (graph?.nodes.find((n) => n.kind === 'fold' && n.groupId === foldGroupId) ?? null) : null),
    [graph, foldGroupId],
  );
  React.useEffect(() => {
    if (foldGroupId && !foldNode) setFoldGroupId(null);
  }, [foldGroupId, foldNode]);

  // 力导向位置由 sim 原地变更，bump 触发重渲染读取最新坐标
  const [, bump] = React.useReducer((x: number) => x + 1, 0);

  // 轨迹索引（蓝环标记/zeroHit 徽标）
  const tracedSet = React.useMemo(() => {
    const s = new Set<string>();
    for (const t of overlay?.trace ?? []) if (t.fromKey) s.add(t.fromKey);
    return s;
  }, [overlay]);
  const zeroHitSet = React.useMemo(() => {
    const s = new Set<string>();
    for (const t of overlay?.trace ?? []) if (t.zeroHit) s.add(t.nodeKey);
    return s;
  }, [overlay]);

  // ---- 视图（缩放/平移）：滚轮以指针为锚缩放，空白拖拽平移，双击复位 ----
  const [view, setView] = React.useState({ k: 1, x: 0, y: 0 });
  /* 用户手动缩放/平移后不再随容器尺寸变化自动复位（ARTEX autoFit 口径的克制版）。 */
  const userTouchedRef = React.useRef(false);
  const refit = React.useCallback(() => {
    const el = wrapRef.current;
    const g = graphRef.current;
    if (!el || !g) return;
    userTouchedRef.current = false;
    /* 左上浮动面板占位（ARTEX autoFit + overlay 面板同理）：内容在面板右侧区域
       适配居中，避免首行徽章被面板盖住。预留恒覆盖面板宽；仅当画布
       剩余不足 300px 时才退让（此时 k 已到下限，靠用户平移查看）。 */
    const reserveL = Math.min(340, Math.max(0, el.clientWidth - 300));
    const availW = el.clientWidth - reserveL - 10;
    const availH = el.clientHeight - 10;
    const k = Math.max(0.25, Math.min(1, availW / g.width, availH / g.height));
    /* 内容过宽时居中项可能为负（内容起点侵入面板区）——x 下限 4px 保证贴左而非回卷。 */
    setView({ k, x: Math.max(4, reserveL + (availW - g.width * k) / 2 + 4), y: (el.clientHeight - g.height * k) / 2 });
  }, []);
  React.useEffect(() => { refit(); }, [graph, refit]);

  /* 容器尺寸变化自适应（ARTEX autoResize 口径）：用户未动过视图时保持适配。 */
  React.useEffect(() => {
    const el = wrapRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => { if (!userTouchedRef.current) refit(); });
    ro.observe(el);
    return () => ro.disconnect();
  }, [refit]);

  React.useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      userTouchedRef.current = true;
      const rect = el.getBoundingClientRect();
      const px = e.clientX - rect.left;
      const py = e.clientY - rect.top;
      setView((v) => {
        const k2 = Math.max(0.25, Math.min(2.2, v.k * Math.exp(-e.deltaY * 0.0016)));
        return { k: k2, x: px - (px - v.x) * (k2 / v.k), y: py - (py - v.y) * (k2 / v.k) };
      });
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  // ---- 平移（背景拖拽） ----
  const [panning, setPanning] = React.useState(false);
  const panRef = React.useRef<{ sx: number; sy: number; ox: number; oy: number } | null>(null);
  const onPanDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    try { e.currentTarget.setPointerCapture(e.pointerId); } catch { /* 忽略 */ }
    panRef.current = { sx: e.clientX, sy: e.clientY, ox: view.x, oy: view.y };
    setPanning(true);
  };
  const onPanMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const p = panRef.current;
    if (!p) return;
    userTouchedRef.current = true;
    setView((v) => ({ ...v, x: p.ox + e.clientX - p.sx, y: p.oy + e.clientY - p.sy }));
  };
  const onPanUp = () => { panRef.current = null; setPanning(false); };

  // ---- 节点拖拽：拖拽中固定 fx/fy 且 sim 保持活力（邻居实时跟随），释放后调用者解除固定回落平衡 ----
  const [draggingId, setDraggingId] = React.useState<string | null>(null);
  const dragRef = React.useRef<{ node: FNode; moved: boolean } | null>(null);
  const rafRef = React.useRef<number | null>(null);
  const ensureLoop = React.useCallback(() => {
    const tick = () => {
      const g = graphRef.current;
      if (!g) { rafRef.current = null; return; }
      if (dragRef.current) g.sim.alpha(0.28);
      g.sim.tick();
      bump();
      if (!dragRef.current && g.sim.alpha() <= 0.021) { rafRef.current = null; return; }
      rafRef.current = requestAnimationFrame(tick);
    };
    if (rafRef.current == null) rafRef.current = requestAnimationFrame(tick);
  }, [bump]);
  React.useEffect(() => () => {
    /* StrictMode 挂载→清理→重挂载：清理必须把 rafRef 置回 null，否则
       ensureLoop 见到已取消帧的过期 id 而永不再调度（循环全死）。 */
    if (rafRef.current != null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
  }, []);

  /* v4：建图/重建即入场组装——alpha 重置起跑实况模拟，图从种子位置动画散开到位。 */
  React.useEffect(() => {
    if (!graph) return;
    graph.sim.alpha(1);
    ensureLoop();
  }, [graph, ensureLoop]);

  const pointerToContent = (clientX: number, clientY: number) => {
    const el = wrapRef.current;
    if (!el) return { x: 0, y: 0 };
    const rect = el.getBoundingClientRect();
    return { x: (clientX - rect.left - view.x) / view.k, y: (clientY - rect.top - view.y) / view.k };
  };

  /** 以画布中心为锚缩放（右下角控件用）。 */
  const zoomBy = React.useCallback((factor: number) => {
    const el = wrapRef.current;
    if (!el) return;
    userTouchedRef.current = true;
    const cx = el.clientWidth / 2;
    const cy = el.clientHeight / 2;
    setView((v) => {
      const k2 = Math.max(0.25, Math.min(2.2, v.k * factor));
      return { k: k2, x: cx - (cx - v.x) * (k2 / v.k), y: cy - (cy - v.y) * (k2 / v.k) };
    });
  }, []);
  const onNodeDown = (e: React.PointerEvent<HTMLElement>, node: FNode) => {
    e.stopPropagation();
    try { e.currentTarget.setPointerCapture(e.pointerId); } catch { /* 忽略 */ }
    if (node.fx == null) { node.fx = node.x; node.fy = node.y; }
    dragRef.current = { node, moved: false };
    setDraggingId(node.id);
    ensureLoop();
  };
  const onNodeMove = (e: React.PointerEvent<HTMLElement>) => {
    const d = dragRef.current;
    if (!d) return;
    const p = pointerToContent(e.clientX, e.clientY);
    if (Math.abs((p.x - (d.node.x ?? 0))) > 2 || Math.abs((p.y - (d.node.y ?? 0))) > 2) d.moved = true;
    d.node.fx = p.x;
    d.node.fy = p.y;
    bump();
  };
  const onNodeUp = (e: React.PointerEvent<HTMLElement>, node: FNode, clickAction?: () => void) => {
    const d = dragRef.current;
    dragRef.current = null;
    setDraggingId(null);
    try {
      if (e.currentTarget.hasPointerCapture?.(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId);
    } catch { /* 忽略 */ }
    // v4：所有节点松手即解除固定——主链由归位弹簧弹性回落脊柱槽位，调用者回流力平衡（ARTEX 活图口径）
    node.fx = undefined;
    node.fy = undefined;
    bump();
    if (d && !d.moved && clickAction) clickAction();
  };

  if (nodes.length === 0) return null;

  const chainNodes = graph ? graph.nodes.filter((n) => n.kind === 'chain').sort((a, b) => (a.chainIndex ?? 0) - (b.chainIndex ?? 0)) : [];

  /** 主链边样式：贯通=橙实线（无箭头，ARTEX 细线口径）/截断=灰虚线+剪刀/待定=浅灰虚线。 */
  const edgeStyle = (i: number): { color: string; dashed: boolean; width: number } => {
    if (fate === 'CUT' && cutIndex != null && i >= cutIndex) return { color: '#B9C4D6', dashed: true, width: 1.2 };
    if (fate === 'FLOWING') return { color: FLOW_COLOR, dashed: false, width: 1.8 };
    return { color: EDGE_PALE, dashed: true, width: 1.3 };
  };

  const stats = graph?.stats ?? { chain: nodes.length, callerShown: 0, callerTotal: 0, folded: 0 };

  /** 节点指针事件集（圆徽章与胶囊共用，命中即拖拽/点击）。 */
  const nodeHandlers = (fn: FNode, clickAction?: () => void) => ({
    onPointerDown: (e: React.PointerEvent<HTMLElement>) => onNodeDown(e, fn),
    onPointerMove: onNodeMove,
    onPointerUp: (e: React.PointerEvent<HTMLElement>) => onNodeUp(e, fn, clickAction),
  });

  return (
    <div
      ref={wrapRef}
      style={{
        position: 'relative',
        width: '100%',
        height: 'min(76vh, 800px)',
        minHeight: 440,
        borderRadius: 16,
        border: `1px solid ${CANVAS_BORDER}`,
        overflow: 'hidden',
        background: CANVAS_BG,
        touchAction: 'none',
      }}
    >
      {/* 平移/复位命中面（纯色浅蓝灰，ARTEX 画布口径） */}
      <div
        onPointerDown={onPanDown}
        onPointerMove={onPanMove}
        onPointerUp={onPanUp}
        onDoubleClick={refit}
        style={{
          position: 'absolute', inset: 0, zIndex: 0,
          cursor: panning ? 'grabbing' : 'grab',
        }}
      />

      {graph && (
        <div style={{
          position: 'absolute', left: 0, top: 0, zIndex: 1,
          width: graph.width, height: graph.height,
          transform: `translate(${view.x}px, ${view.y}px) scale(${view.k})`,
          transformOrigin: '0 0',
          /* 容器整体穿透：空白区域事件落到平移面，交互节点单独恢复 */
          pointerEvents: 'none',
        }}>
          <svg width={graph.width} height={graph.height} style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 1 }}>
            {/* 主链边：同行水平线（方向随蛇形），跨行垂直贝塞尔（行末↔次行首同列衔接） */}
            {chainNodes.slice(0, -1).map((a, i) => {
              const b = chainNodes[i + 1];
              const st = edgeStyle(i);
              const sameRow = Math.floor(i / PER_ROW) === Math.floor((i + 1) / PER_ROW);
              let d: string;
              let midX: number;
              let midY: number;
              if (sameRow) {
                const e = trimEdge(a.x ?? 0, a.y ?? 0, a.r, b.x ?? 0, b.y ?? 0, b.r);
                d = `M ${e.x1} ${e.y1} L ${e.x2} ${e.y2}`;
                midX = (e.x1 + e.x2) / 2;
                midY = (e.y1 + e.y2) / 2;
              } else {
                const x1 = a.x ?? 0;
                const y1 = (a.y ?? 0) + a.r + 5;
                const x2 = b.x ?? 0;
                const y2 = (b.y ?? 0) - b.r - 5;
                const my = (y1 + y2) / 2;
                d = `M ${x1} ${y1} C ${x1} ${my}, ${x2} ${my}, ${x2} ${y2}`;
                midX = (x1 + x2) / 2;
                midY = my;
              }
              return (
                <g key={`ce-${a.id}-${i}`}>
                  <path
                    d={d}
                    fill="none"
                    stroke={st.color}
                    strokeWidth={st.width}
                    strokeDasharray={st.dashed ? '5 4' : undefined}
                    style={fate === 'FLOWING' ? { animation: 'tcf-dash 0.9s linear infinite' } : undefined}
                  />
                  {fate === 'CUT' && cutIndex === i && (
                    <g>
                      <circle cx={midX} cy={midY} r={8} fill="#fff" stroke="#fa8c16" strokeWidth={1.4} />
                      <text x={midX} y={midY + 3.5} textAnchor="middle" fontSize={10} fill="#fa8c16">✂</text>
                    </g>
                  )}
                </g>
              );
            })}

            {/* 邻域边：调用者 → 主链节点，ARTEX 细浅灰线（LLM 提案橙虚线），从 links 渲染
                （同一调用者可调主链多个节点，多边各带 origin） */}
            {graph.links.filter((l) => (l.source as FNode).kind === 'caller').map((l, li) => {
              const s = l.source as FNode;
              const t = l.target as FNode;
              if (t.kind !== 'chain') return null;
              const llm = l.origin === 'LLM_PROPOSED';
              const e = trimEdge(s.x ?? 0, s.y ?? 0, s.r, t.x ?? 0, t.y ?? 0, t.r);
              return (
                <path
                  key={`ne-${s.id}-${t.id}-${li}`}
                  d={`M ${e.x1} ${e.y1} L ${e.x2} ${e.y2}`}
                  fill="none"
                  stroke={llm ? '#F5A623' : EDGE_PALE}
                  strokeWidth={llm ? 1.3 : 1}
                  strokeDasharray={llm ? '4 3' : undefined}
                />
              );
            })}

            {/* 折叠节点 → 主链节点 */}
            {graph.links.filter((l) => (l.source as FNode).kind === 'fold').map((l, li) => {
              const s = l.source as FNode;
              const t = l.target as FNode;
              if (t.kind !== 'chain') return null;
              const e = trimEdge(s.x ?? 0, s.y ?? 0, s.r, t.x ?? 0, t.y ?? 0, t.r);
              return (
                <path
                  key={`fe-${s.id}-${li}`}
                  d={`M ${e.x1} ${e.y1} L ${e.x2} ${e.y2}`}
                  fill="none"
                  stroke={EDGE_PALE}
                  strokeWidth={1}
                  strokeDasharray="2 3"
                />
              );
            })}
          </svg>

          {/* 主链节点：角色实色圆徽章 + 白色双环（ARTEX 已测高亮口径）+ 图标 + 下方胶囊 */}
          {graph.nodes.filter((n) => n.kind === 'chain').map((fn) => {
            const n = nodes[fn.chainIndex ?? 0];
            const meta = TAINT_ROLE_META[n.role];
            const selected = selectedKey === n.key;
            const dragging = draggingId === fn.id;
            return (
              <div
                key={fn.id}
                title={`${fn.id}（拖动调整 · 点击查看详情）`}
                style={{
                  position: 'absolute',
                  left: fn.x ?? 0,
                  top: fn.y ?? 0,
                  width: 0, height: 0,
                  pointerEvents: 'none',
                  zIndex: 3,
                }}
              >
                <div
                  {...nodeHandlers(fn, onSelectNode ? () => onSelectNode(n.key, 'chain') : undefined)}
                  style={{
                    position: 'absolute', left: -fn.r, top: -fn.r,
                    width: fn.r * 2, height: fn.r * 2, borderRadius: 999,
                    background: meta.color,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    boxShadow: selected
                      ? `0 0 0 2px #fff, 0 0 0 4px #1677ff`
                      : `0 0 0 2px #fff, 0 0 0 3.5px ${meta.color}, 0 2px 6px rgba(15,23,42,.14)`,
                    touchAction: 'none', userSelect: 'none',
                    cursor: dragging ? 'grabbing' : 'grab',
                    pointerEvents: 'auto',
                    transition: dragging ? undefined : 'box-shadow .15s',
                  }}
                >
                  <NodeIcon path={ROLE_ICON_PATH[n.role]} size={Math.round(fn.r * 1.05)} />
                </div>
                <div
                  {...nodeHandlers(fn, onSelectNode ? () => onSelectNode(n.key, 'chain') : undefined)}
                  style={{
                    ...pillStyle(fn.r, 148),
                    fontWeight: n.role === 'SOURCE' || n.role === 'SINK' ? 600 : 400,
                    touchAction: 'none', userSelect: 'none',
                    cursor: dragging ? 'grabbing' : 'grab',
                  }}
                  title={fn.id}
                >
                  {n.label}
                </div>
                {n.role === 'SOURCE' && n.entryType && n.entryType !== 'UNKNOWN' && (
                  <div style={{
                    position: 'absolute', top: -(fn.r + 20), left: '50%', transform: 'translateX(-50%)',
                    fontSize: 9, lineHeight: '15px', color: '#475569', background: '#fff',
                    borderRadius: 999, padding: '0 7px', whiteSpace: 'nowrap',
                    boxShadow: '0 1px 3px rgba(15,23,42,.10)',
                  }}>{n.entryType}</div>
                )}
                {zeroHitSet.has(n.key) && (
                  <div style={{
                    position: 'absolute', top: -(fn.r + 20), right: -(fn.r + 10),
                    fontSize: 8.5, color: '#16A34A', fontWeight: 700, background: '#F0FDF4',
                    border: '1px solid #BBF7D0', borderRadius: 999, padding: '0 6px', whiteSpace: 'nowrap',
                  }}>零调用者·已证</div>
                )}
              </div>
            );
          })}

          {/* 邻域调用者节点：灰蓝圆徽章白单环（ARTEX 未测口径）；审计命中加蓝外环 */}
          {graph.nodes.filter((n) => n.kind === 'caller').map((fn) => {
            const llm = fn.neighbor!.origin === 'LLM_PROPOSED';
            const traced = tracedSet.has(fn.id);
            const selected = selectedKey === fn.id;
            const dragging = draggingId === fn.id;
            return (
              <div
                key={fn.id}
                title={`${fn.id}${llm ? '（LLM 提案边，机械复验后入图）' : ''}${traced ? '（审计中查询过）' : ''}（拖动调整 · 点击查看详情）`}
                style={{
                  position: 'absolute', left: fn.x ?? 0, top: fn.y ?? 0, width: 0, height: 0,
                  pointerEvents: 'none', zIndex: 2,
                }}
              >
                <div
                  {...nodeHandlers(fn, onSelectNode ? () => onSelectNode(fn.id, 'neighbor') : undefined)}
                  style={{
                    position: 'absolute', left: -fn.r, top: -fn.r,
                    width: fn.r * 2, height: fn.r * 2, borderRadius: 999,
                    background: CALLER_FILL,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    boxShadow: selected
                      ? '0 0 0 2px #fff, 0 0 0 4px #1677ff'
                      : `0 0 0 2px #fff${traced ? `, 0 0 0 3.5px ${CALLER_TRACED}` : ''}, 0 1px 3px rgba(15,23,42,.10)`,
                    touchAction: 'none', userSelect: 'none',
                    cursor: dragging ? 'grabbing' : 'grab',
                    pointerEvents: 'auto',
                  }}
                >
                  <NodeIcon path={CALLER_ICON_PATH} size={Math.round(fn.r * 1.15)} />
                </div>
                <div
                  {...nodeHandlers(fn, onSelectNode ? () => onSelectNode(fn.id, 'neighbor') : undefined)}
                  style={{
                    ...pillStyle(fn.r, 148),
                    display: 'flex', alignItems: 'center', gap: 4, overflow: 'hidden',
                    fontSize: 9.5, padding: '1px 8px',
                    touchAction: 'none', userSelect: 'none',
                    cursor: dragging ? 'grabbing' : 'grab',
                  }}
                >
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', flex: 1 }} title={fn.id}>{fn.label}</span>
                  {llm && <span style={{ fontSize: 8, fontWeight: 700, color: '#D46B08', flexShrink: 0 }}>LLM</span>}
                  {traced && <span title="审计中查询过" style={{ width: 6, height: 6, borderRadius: 999, background: '#1677ff', flexShrink: 0 }} />}
                </div>
              </div>
            );
          })}
          {/* 折叠节点（ARTEX 模式）：虚线空心圆 + ⋯ + 「还有 N 条」胶囊，点击开右侧清单抽屉 */}
          {graph.nodes.filter((n) => n.kind === 'fold').map((fn) => (
            <div
              key={fn.id}
              title={`折叠节点：${(fn.hidden ?? []).length} 条调用边未展示，点击展开清单`}
              onClick={(e) => { e.stopPropagation(); setFoldGroupId(fn.groupId ?? null); }}
              style={{
                position: 'absolute', left: (fn.x ?? 0) - fn.r, top: (fn.y ?? 0) - fn.r,
                width: fn.r * 2, height: fn.r * 2, borderRadius: 999,
                background: '#F4F6FB',
                border: '1.5px dashed #9AA6BC',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                cursor: 'pointer',
                zIndex: 2,
                pointerEvents: 'auto',
              }}
            >
              <NodeIcon path={FOLD_ICON_PATH} size={Math.round(fn.r * 1.3)} />
              <div style={{ ...pillStyle(fn.r, 120), fontSize: 9.5 }}>{`还有 ${(fn.hidden ?? []).length} 条`}</div>
            </div>
          ))}
        </div>
      )}

      {/* 折叠清单抽屉（ARTEX FoldSheet 对齐）：滚动清单 + 展示更多；展开后随重建刷新余量 */}
      <Drawer
        title={<span style={{ fontSize: 14 }}>未展示的调用者（{(foldNode?.hidden ?? []).length}）</span>}
        placement="right"
        width={Math.min(420, typeof window !== 'undefined' ? window.innerWidth * 0.9 : 420)}
        open={!!foldNode}
        onClose={() => setFoldGroupId(null)}
        styles={{ body: { padding: '10px 14px' } }}
      >
        {foldNode && (
          <>
            <div style={{ fontSize: 11, color: '#8a93a3', marginBottom: 8 }}>
              审计命中 / LLM 提案优先展示。点行查看节点详情，「展示更多」把下一批拉进画布。
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              {(foldNode.hidden ?? []).map((nb) => {
                const llm = nb.origin === 'LLM_PROPOSED';
                const traced = tracedSet.has(nb.fromKey);
                return (
                  <div
                    key={nb.fromKey}
                    onClick={() => {
                      setFoldGroupId(null);
                      onSelectNode?.(nb.fromKey, 'neighbor');
                    }}
                    style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '4px 8px', borderRadius: 6,
                      cursor: onSelectNode ? 'pointer' : 'default' }}
                    onMouseEnter={(e) => { e.currentTarget.style.background = '#f5f7fa'; }}
                    onMouseLeave={(e) => { e.currentTarget.style.background = 'transparent'; }}
                  >
                    {traced && <span style={{ width: 6, height: 6, borderRadius: 999, background: '#1677ff', flexShrink: 0 }} />}
                    <span style={{ fontFamily: MONO, fontSize: 10.5, color: '#272c35', flex: 1,
                      whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }} title={nb.fromKey}>
                      {nodeLabelOf(nb.fromKey)}
                    </span>
                    {llm && <span style={{ fontSize: 9, color: '#d46b08', fontWeight: 700 }}>LLM</span>}
                  </div>
                );
              })}
            </div>
            <Button
              size="small" block style={{ marginTop: 10 }}
              onClick={() => setExpanded((m) => ({ ...m, [foldNode.groupId!]: (m[foldNode.groupId!] ?? FOLD_LIMIT) + FOLD_STEP }))}
            >
              展示更多（+{FOLD_STEP}）
            </Button>
          </>
        )}
      </Drawer>

      {/* 浮动信息面板（ARTEX 模式）：统计 + 图例 + 命运状态 + 提示 + 刷新。
          面板整体指针穿透（只保留刷新按钮可点）——窄画布下面板与左列节点重叠时，
          真实按下必须落到节点上可拖拽，而不是被面板挡住。 */}
      <div style={{
        position: 'absolute', top: 10, left: 10, zIndex: 10,
        maxWidth: 320, padding: '9px 12px',
        background: '#fff', border: '1px solid #E9EDF4', borderRadius: 12,
        boxShadow: '0 4px 14px rgba(15,23,42,.08)',
        fontSize: 11, color: '#5B6472', userSelect: 'none',
        display: 'flex', flexDirection: 'column', gap: 6,
        pointerEvents: 'none',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
          <span>
            主链 <b style={{ color: '#272C35', fontVariantNumeric: 'tabular-nums' }}>{stats.chain}</b>
            {' '}· 调用者 <b style={{ color: '#272C35', fontVariantNumeric: 'tabular-nums' }}>{stats.callerShown}</b>
            {stats.callerTotal > stats.callerShown && <span style={{ color: '#98a1ae' }}>/{stats.callerTotal}</span>}
            {stats.folded > 0 && <> · 折叠 <b style={{ color: '#272C35', fontVariantNumeric: 'tabular-nums' }}>{stats.folded}</b></>}
          </span>
          {onRefresh && (
            <button
              onClick={onRefresh}
              title="重拉实时图（chain-context）"
              style={{
                display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
                width: 22, height: 22, borderRadius: 999, cursor: 'pointer',
                color: '#5B6472', background: '#fff',
                border: '1px solid #DDE2EC',
                pointerEvents: 'auto',
              }}
            >
              <ReloadOutlined spin={!!refreshing} style={{ fontSize: 11 }} />
            </button>
          )}
        </div>
        {/* 图例·节点行（ARTEX：类型图例一行） */}
        <div style={{ display: 'flex', flexWrap: 'wrap', columnGap: 9, rowGap: 4 }}>
          {(['SOURCE', 'PROPAGATE', 'SANITIZER', 'SINK'] as const).map((role) => {
            const m = TAINT_ROLE_META[role];
            return (
              <span key={role} style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <i style={{ width: 14, height: 14, borderRadius: 5, background: m.color, display: 'inline-flex',
                  alignItems: 'center', justifyContent: 'center', boxShadow: '0 0 0 1.5px #fff inset' }}>
                  <svg viewBox="0 0 24 24" width="9" height="9" fill="none" stroke="#fff" strokeWidth={2.6} strokeLinecap="round" strokeLinejoin="round">{ROLE_ICON_PATH[role]}</svg>
                </i>
                {role === 'PROPAGATE' ? '传播' : role === 'SANITIZER' ? '净化' : m.label.split(' ')[0]}
              </span>
            );
          })}
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <i style={{ width: 14, height: 14, borderRadius: 5, background: CALLER_FILL }} />
            调用者
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <i style={{ width: 14, height: 14, borderRadius: 999, background: '#F4F6FB', border: '1.2px dashed #9AA6BC', boxSizing: 'border-box' }} />
            折叠
          </span>
        </div>
        {/* 图例·连线行（ARTEX：状态图例一行） */}
        <div style={{ display: 'flex', flexWrap: 'wrap', columnGap: 9, rowGap: 4, borderTop: '1px solid #EEF1F6', paddingTop: 5 }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <i style={{ width: 16, height: 0, borderTop: `2px solid ${FLOW_COLOR}` }} />贯通
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <i style={{ width: 16, height: 0, borderTop: '2px dashed #B9C4D6' }} />截断
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <i style={{ width: 16, height: 0, borderTop: `2px dashed ${EDGE_PALE}` }} />待定
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <i style={{ width: 16, height: 0, borderTop: '2px dashed #F5A623' }} />LLM 提案
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
            <i style={{ width: 7, height: 7, borderRadius: 999, background: '#1677ff' }} />审计命中
          </span>
        </div>
        <div style={{ borderTop: '1px solid #EEF1F6', paddingTop: 5, color: '#8A93A3' }}>
          {verdict === 'REFUTED' ? '已否决（判定依据见下方卡片，非净化截断）' : FATE_TEXT[fate]}
        </div>
        <div style={{ borderTop: '1px solid #EEF1F6', paddingTop: 5, color: '#98A1AE', lineHeight: 1.6 }}>
          力导向布局，可拖拽节点、滚轮缩放；灰色「⋯」是折叠节点，点开可展开更多。
        </div>
      </div>

      {/* 复位视图 + 重排布局 */}
      <button
        onClick={() => { setExpanded({}); setRelayoutTick((t) => t + 1); }}
        style={{
          position: 'absolute', right: 10, top: 8, zIndex: 10, fontSize: 11,
          padding: '2px 10px', borderRadius: 999, cursor: 'pointer',
          color: '#4b5563', background: 'rgba(255,255,255,.92)', border: '1px solid #dde2ec',
        }}
      >
        重排视图
      </button>

      {/* 右下角缩放控件组（ARTEX 画布控件位）：放大/缩小/适配 */}
      <div style={{
        position: 'absolute', right: 10, bottom: 10, zIndex: 10,
        display: 'flex', flexDirection: 'column', gap: 6,
      }}>
        {([
          { t: '＋', title: '放大', act: () => zoomBy(1.25) },
          { t: '－', title: '缩小', act: () => zoomBy(0.8) },
          { t: '⤢', title: '适配视图', act: refit },
        ] as const).map((c) => (
          <button
            key={c.t}
            onClick={c.act}
            title={c.title}
            style={{
              width: 26, height: 26, borderRadius: 8, cursor: 'pointer',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: 13, lineHeight: 1, color: '#5B6472', background: 'rgba(255,255,255,.95)',
              border: '1px solid #DDE2EC', boxShadow: '0 1px 3px rgba(15,23,42,.08)',
            }}
          >
            {c.t}
          </button>
        ))}
      </div>

      <style>{`@keyframes tcf-dash { to { stroke-dashoffset: -9; } }`}</style>
    </div>
  );
};

export default TaintChainForceCanvas;
