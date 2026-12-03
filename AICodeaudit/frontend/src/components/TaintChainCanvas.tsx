/**
 * 污点链画布——单条链的可利用性可视化（13-污点链画布）。
 * source(蓝) → 传播(灰) → [净化(橙)+断开] → sink(红)；贯通=暖实线、截断=虚灰断开、待定=灰虚线。
 * 布局：≤5 节点横向；>5 蛇形折返；容器宽度自动缩放。纯渲染层。
 * TODO-130：可选叠加图层（overlay）——邻域邻居（实时图一跳 CALLERS，灰；origin=LLM_PROPOSED
 * 橙虚线溯源）与审计轨迹标记（模型查询过的边蓝框），主链快照语义不变。
 */
import React from 'react';
import { Tag } from 'antd';
import type { TaintChainModel, TaintNode } from '../utils/taintChain';
import { TAINT_ROLE_META, nodeLabelOf, taintNodeTag } from '../utils/taintChain';

const NODE_W = 168;
const NODE_H = 62;
const H_GAP = 56;
const V_GAP = 66;
const MARGIN = 20;
const PER_ROW = 5;

/** TODO-130：邻域边（实时图一跳 CALLERS）。 */
export interface OverlayNeighborEdge {
  nodeKey: string;
  fromKey: string;
  kind?: string;
  origin?: string;
  heuristic?: boolean;
}

/** TODO-130：审计轨迹条目（模型图查询记录，指向被查节点）。 */
export interface OverlayTraceEdge {
  nodeKey: string;
  fromKey?: string;
  tool: string;
  turn?: number;
  total?: number;
  zeroHit?: boolean;
}

export interface ChainOverlay {
  neighbors?: OverlayNeighborEdge[];
  trace?: OverlayTraceEdge[];
}

/** 每节点最多展示的邻居 chip 数（超出以「+N」提示）。 */
const MAX_NEIGHBOR_CHIPS = 3;
const CHIP_H = 26;
const CHIP_GAP = 4;

/** 链命运图例：文字与节点角色叫法一致（来源 / 跟踪 / 净化点 / 污点源）。 */
const FATE_TEXT: Record<string, string> = {
  FLOWING: '贯通（用户可控内容可到达污点源）',
  CUT: '截断（净化点阻断，到不了污点源）',
  PENDING: '待定（待处理/存疑）',
};

function chainLayout(nodes: TaintNode[], topOffset = 0) {
  const pos: { x: number; y: number }[] = [];
  for (let i = 0; i < nodes.length; i++) {
    const row = Math.floor(i / PER_ROW);
    const colInRow = i % PER_ROW;
    // 蛇形：偶数行左→右，奇数行右→左
    const col = row % 2 === 0 ? colInRow : Math.min(nodes.length - 1 - row * PER_ROW, PER_ROW - 1 - colInRow >= 0 ? PER_ROW - 1 - colInRow : colInRow);
    pos.push({ x: MARGIN + col * (NODE_W + H_GAP), y: topOffset + MARGIN + row * (NODE_H + V_GAP) });
  }
  const maxX = pos.reduce((m, p) => Math.max(m, p.x + NODE_W), 0);
  const maxY = pos.reduce((m, p) => Math.max(m, p.y + NODE_H), 0);
  return { pos, width: maxX + MARGIN, height: maxY + MARGIN + 24 };
}

/** 短名：org.jeecg.Foo.method(...) → Foo.method（悬停 title 保留全名）。 */
function shortKey(key: string): string {
  const paren = key.indexOf('(');
  let head = paren > 0 ? key.slice(0, paren) : key;
  const slash = Math.max(head.lastIndexOf('/'), head.lastIndexOf('\\'));
  if (slash >= 0) head = head.slice(slash + 1);
  const parts = head.split('.');
  return parts.length > 2 ? parts.slice(-2).join('.') : head;
}

const TaintChainCanvas: React.FC<{
  chain: TaintChainModel;
  overlay?: ChainOverlay;
  /** TODO-132：节点点击（右侧详情展开）；source 区分主链节点/邻域调用者。 */
  onSelectNode?: (key: string, source: 'chain' | 'neighbor') => void;
  selectedKey?: string | null;
  /** TODO-133：布局持久化键（defectId:chainId/视图）；提供时拖拽布局存 localStorage。 */
  layoutKey?: string;
  /**
   * 最小缩放（0–1）：窄容器里不再无限缩小（缩到 0.4 节点文字就没法看了），
   * 画布根节点保持 `布局宽度 × minScale` 的宽度，由外层容器横向滚动。
   */
  minScale?: number;
}> = ({ chain, overlay, onSelectNode, selectedKey, layoutKey, minScale }) => {
  const { nodes, fate, cutIndex, verdict } = chain;
  const outerRef = React.useRef<HTMLDivElement>(null);
  const [scale, setScale] = React.useState(1);

  // TODO-130：邻居按目标节点分组（只挂主链节点；非主链目标的邻域边忽略）
  const neighborsByNode = React.useMemo(() => {
    const map = new Map<string, OverlayNeighborEdge[]>();
    for (const nb of overlay?.neighbors ?? []) {
      const list = map.get(nb.nodeKey) ?? [];
      if (!list.some((e) => e.fromKey === nb.fromKey)) {
        list.push(nb);
      }
      map.set(nb.nodeKey, list);
    }
    return map;
  }, [overlay]);

  // 轨迹索引：fromKey→查询记录（用于邻居 chip 蓝框标记）；nodeKey→zeroHit 记录
  const traceByFrom = React.useMemo(() => {
    const map = new Map<string, OverlayTraceEdge>();
    for (const t of overlay?.trace ?? []) {
      if (t.fromKey) map.set(t.fromKey, t);
    }
    return map;
  }, [overlay]);
  const zeroHitByNode = React.useMemo(() => {
    const set = new Set<string>();
    for (const t of overlay?.trace ?? []) {
      if (t.zeroHit) set.add(t.nodeKey);
    }
    return set;
  }, [overlay]);

  const maxChips = React.useMemo(() => {
    let m = 0;
    nodes.forEach((n) => {
      m = Math.max(m, Math.min(neighborsByNode.get(n.key)?.length ?? 0, MAX_NEIGHBOR_CHIPS));
    });
    return m;
  }, [nodes, neighborsByNode]);

  const topOffset = maxChips > 0 ? maxChips * (CHIP_H + CHIP_GAP) + 8 : 0;
  const { pos } = React.useMemo(() => chainLayout(nodes, topOffset), [nodes, topOffset]);

  // ---- TODO-133：节点可拖动——布局算法不动，位移以 offset 叠加；拖拽与点击以 4px 阈值区分 ----
  const LAYOUT_STORE_PREFIX = 'bbchain-layout-v1:';
  const [offsets, setOffsets] = React.useState<Record<string, { x: number; y: number }>>({});
  const [draggingKey, setDraggingKey] = React.useState<string | null>(null);
  const dragRef = React.useRef<{ key: string; startX: number; startY: number; orig: { x: number; y: number }; moved: boolean } | null>(null);
  // ref 镜像：pointerup 持久化时取最新位移（同步连发事件下闭包 state 可能滞后一批）
  const offsetsRef = React.useRef<Record<string, { x: number; y: number }>>({});
  const applyOffsets = React.useCallback((next: Record<string, { x: number; y: number }>) => {
    offsetsRef.current = next;
    setOffsets(next);
  }, []);

  React.useEffect(() => {
    if (!layoutKey) return;
    try {
      const raw = window.localStorage.getItem(LAYOUT_STORE_PREFIX + layoutKey);
      if (raw) {
        const parsed = JSON.parse(raw) as Record<string, { x: number; y: number }>;
        const clean: Record<string, { x: number; y: number }> = {};
        Object.entries(parsed).forEach(([k, v]) => {
          if (v && Number.isFinite(v.x) && Number.isFinite(v.y)) clean[k] = { x: v.x, y: v.y };
        });
        applyOffsets(clean);
        return;
      }
    } catch { /* 忽略坏数据 */ }
    applyOffsets({});
  }, [layoutKey, applyOffsets]);

  const persistOffsets = React.useCallback((next: Record<string, { x: number; y: number }>) => {
    if (!layoutKey) return;
    try {
      window.localStorage.setItem(LAYOUT_STORE_PREFIX + layoutKey, JSON.stringify(next));
    } catch { /* 存储满等场景静默 */ }
  }, [layoutKey]);

  /** 布局基础位 + 拖拽位移（节点与 chip 通用）。 */
  const off = (key: string) => offsets[key] ?? { x: 0, y: 0 };
  const eff = (i: number) => {
    const p = pos[i];
    const o = off(nodes[i].key);
    return { x: p.x + o.x, y: p.y + o.y };
  };

  const onPointerDown = (e: React.PointerEvent<HTMLElement>, key: string) => {
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch { /* 合成/非活跃 pointer 下忽略，拖拽逻辑不依赖 capture */ }
    dragRef.current = { key, startX: e.clientX, startY: e.clientY, orig: off(key), moved: false };
    setDraggingKey(key);
  };
  const onPointerMove = (e: React.PointerEvent<HTMLElement>) => {
    const d = dragRef.current;
    if (!d) return;
    const dx = (e.clientX - d.startX) / scale;
    const dy = (e.clientY - d.startY) / scale;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) d.moved = true;
    applyOffsets({ ...offsetsRef.current, [d.key]: { x: d.orig.x + dx, y: d.orig.y + dy } });
  };
  const onPointerUp = (e: React.PointerEvent<HTMLElement>, key: string, clickAction?: () => void) => {
    const d = dragRef.current;
    dragRef.current = null;
    setDraggingKey(null);
    try {
      if (e.currentTarget.hasPointerCapture?.(e.pointerId)) {
        e.currentTarget.releasePointerCapture(e.pointerId);
      }
    } catch { /* 忽略 */ }
    if (d && !d.moved && clickAction) {
      clickAction();
      return;
    }
    persistOffsets(offsetsRef.current);
  };

  /** 画布边界按拖拽后的实际占位扩展。 */
  const bounds = (() => {
    let maxX = 0;
    let maxY = 0;
    nodes.forEach((_, i) => {
      const p = eff(i);
      maxX = Math.max(maxX, p.x + NODE_W);
      maxY = Math.max(maxY, p.y + NODE_H);
      (neighborsByNode.get(nodes[i].key) ?? []).slice(0, MAX_NEIGHBOR_CHIPS).forEach((nb) => {
        const o = off(nb.fromKey);
        maxX = Math.max(maxX, p.x + o.x + NODE_W);
        maxY = Math.max(maxY, p.y + o.y - CHIP_H);
      });
    });
    return { width: maxX + MARGIN, height: maxY + MARGIN + 24 };
  })();
  const width = bounds.width;
  const height = bounds.height;

  React.useEffect(() => {
    const el = outerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => setScale(Math.min(1, el.clientWidth / width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, [width]);

  if (nodes.length === 0) return null;

  const edgeStyle = (i: number): { color: string; dashed: boolean; flow: boolean } => {
    // 第 i 条边连接 nodes[i] → nodes[i+1]
    if (fate === 'CUT' && cutIndex != null && i >= cutIndex) {
      return { color: '#c3c9d4', dashed: true, flow: false };
    }
    if (fate === 'FLOWING') return { color: '#e8622d', dashed: false, flow: true };
    return { color: '#b9c0cc', dashed: true, flow: false };
  };

  return (
    <div
      ref={outerRef}
      style={{
        // 带 minScale：根节点至少占「布局宽度 × minScale」，窄容器里由外层横向滚动，而不是把节点缩到看不清
        width: minScale ? `${Math.ceil(width * minScale)}px` : '100%',
        minWidth: minScale ? '100%' : undefined,
        height: height * scale,
        background: 'linear-gradient(180deg, #fbfcfe 0%, #f7f9fb 100%)',
        backgroundImage: 'radial-gradient(#dde2e9 1px, transparent 1px)',
        backgroundSize: '17px 17px',
        borderRadius: 12,
        border: '1px solid #e9edf2',
        overflow: 'hidden',
      }}
    >
      <div style={{ width, height, position: 'relative', transform: `scale(${scale})`, transformOrigin: '0 0' }}>
        <svg width={width} height={height} style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 1 }}>
          {nodes.slice(0, -1).map((_, i) => {
            const a = eff(i);
            const b = eff(i + 1);
            const st = edgeStyle(i);
            const ltr = b.x >= a.x;
            const x1 = ltr ? a.x + NODE_W : a.x;
            const x2 = ltr ? b.x : b.x + NODE_W;
            const y1 = a.y + NODE_H / 2;
            const y2 = b.y + NODE_H / 2;
            const mx = (x1 + x2) / 2;
            const sameRow = a.y === b.y;
            const d = sameRow
              ? `M ${x1} ${y1} L ${x2 - 3} ${y2}`
              : `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2 + (ltr ? -3 : 3)} ${y2}`;
            return (
              <g key={i}>
                <path
                  d={d}
                  fill="none"
                  stroke={st.color}
                  strokeWidth={st.flow ? 2 : 1.4}
                  strokeDasharray={st.dashed ? '5 5' : undefined}
                  markerEnd={st.flow ? 'url(#tc-arrow-hot)' : 'url(#tc-arrow)'}
                  style={st.flow ? { animation: 'tc-dash 0.9s linear infinite' } : undefined}
                  strokeDashoffset={st.flow ? undefined : 0}
                />
                {fate === 'CUT' && cutIndex === i && (
                  <g>
                    <circle cx={mx} cy={(y1 + y2) / 2} r={9} fill="#fff" stroke="#fa8c16" strokeWidth={1.5} />
                    <text x={mx} y={(y1 + y2) / 2 + 4} textAnchor="middle" fontSize={11} fill="#fa8c16">✂</text>
                  </g>
                )}
              </g>
            );
          })}
          <defs>
            <marker id="tc-arrow-hot" viewBox="0 0 10 10" refX={8.5} refY={5} markerWidth={5.5} markerHeight={5.5} orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#e8622d" />
            </marker>
            <marker id="tc-arrow" viewBox="0 0 10 10" refX={8.5} refY={5} markerWidth={5.5} markerHeight={5.5} orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#b9c0cc" />
            </marker>
            <marker id="tc-arrow-llm" viewBox="0 0 10 10" refX={8.5} refY={5} markerWidth={5} markerHeight={5} orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#fa8c16" />
            </marker>
          </defs>
        </svg>

        {nodes.map((n, i) => {
          const meta = TAINT_ROLE_META[n.role];
          const p = eff(i);
          return (
            <div
              key={n.key + i}
              onPointerDown={(e) => onPointerDown(e, n.key)}
              onPointerMove={onPointerMove}
              onPointerUp={(e) => onPointerUp(e, n.key, onSelectNode ? () => onSelectNode(n.key, 'chain') : undefined)}
              title={onSelectNode ? '拖动调整布局 · 点击查看节点详情' : '拖动调整布局'}
              style={{
                position: 'absolute',
                left: p.x,
                top: p.y,
                touchAction: 'none',
                userSelect: 'none',
                cursor: draggingKey === n.key ? 'grabbing' : 'grab',
                outline: selectedKey === n.key ? '2px solid #1677ff' : undefined,
                outlineOffset: 1,
                width: NODE_W,
                height: NODE_H,
                background: n.role === 'SINK' ? 'linear-gradient(180deg,#ffffff,#fff1f0)'
                  : n.role === 'SOURCE' ? 'linear-gradient(180deg,#ffffff,#eef6ff)'
                  : n.role === 'SANITIZER' ? 'linear-gradient(180deg,#ffffff,#fff7e6)'
                  : '#fff',
                borderRadius: 10,
                border: `1px solid ${n.role === 'SINK' ? '#ffa39e' : n.role === 'SOURCE' ? '#91caff' : n.role === 'SANITIZER' ? '#ffd591' : '#e7ebf1'}`,
                boxShadow: n.role === 'SINK' || n.role === 'SOURCE'
                  ? '0 2px 8px rgba(15,23,42,.08)' : '0 1px 4px rgba(15,23,42,.05)',
                overflow: 'hidden',
                zIndex: 2,
              }}
            >
              <div style={{ height: 3.5, background: meta.color }} />
              <div style={{ padding: '5px 9px 0 9px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: 8.5, fontWeight: 700, letterSpacing: 1, color: meta.color }}>{taintNodeTag(n, nodes.length === 1)}</span>
                {n.role === 'SOURCE' && n.entryType && n.entryType !== 'UNKNOWN' && (
                  <span style={{ fontSize: 8, color: '#8c96a4' }}>{n.entryType}</span>
                )}
              </div>
              <div style={{ padding: '2px 9px 0 9px', fontSize: 11.5, fontWeight: 600, color: '#272c35',
                whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }} title={n.key}>
                {n.label}
              </div>
              {n.evidence && (
                <div style={{ padding: '1px 9px 0 9px', fontSize: 9, color: '#d46b08', fontFamily: 'monospace',
                  whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {n.evidence}
                </div>
              )}
            </div>
          );
        })}

        {/* TODO-130：邻域叠加层——邻居 chip 挂主链节点上方，灰线；LLM_PROPOSED 橙虚线溯源；
            轨迹命中（模型查询过该调用者）蓝框；zeroHit 目标节点标「零调用者」 */}
        {nodes.map((n, i) => {
          const neighbors = neighborsByNode.get(n.key) ?? [];
          if (neighbors.length === 0) return null;
          const p = eff(i);
          const shown = neighbors.slice(0, MAX_NEIGHBOR_CHIPS);
          const more = neighbors.length - shown.length;
          return (
            <React.Fragment key={`nb-${n.key}-${i}`}>
              {shown.map((nb, j) => {
                const o = off(nb.fromKey);
                const cx = p.x + 4 + o.x;
                const cy = p.y - (shown.length - j) * (CHIP_H + CHIP_GAP) + CHIP_GAP + o.y;
                const llm = nb.origin === 'LLM_PROPOSED';
                const traced = traceByFrom.has(nb.fromKey);
                return (
                  <React.Fragment key={nb.fromKey}>
                    <svg width={width} height={height} style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 1 }}>
                      <path
                        d={`M ${p.x + NODE_W / 2} ${p.y - 2} L ${cx + (NODE_W - 8) / 2} ${cy + CHIP_H}`}
                        fill="none"
                        stroke={llm ? '#fa8c16' : '#c6ccd6'}
                        strokeWidth={llm ? 1.6 : 1}
                        strokeDasharray={llm ? '4 3' : undefined}
                        markerEnd={llm ? 'url(#tc-arrow-llm)' : undefined}
                      />
                    </svg>
                    <div
                      onPointerDown={(e) => onPointerDown(e, nb.fromKey)}
                      onPointerMove={onPointerMove}
                      onPointerUp={(e) => onPointerUp(e, nb.fromKey, onSelectNode ? () => onSelectNode(nb.fromKey, 'neighbor') : undefined)}
                      title={`${nb.fromKey}${llm ? '（LLM 提案边，机械复验后入图）' : ''}${traced ? `（审计中查询过·第 ${traceByFrom.get(nb.fromKey)?.turn ?? '?'} 轮）` : ''}（拖动调整 · 点击查看详情）`}
                      style={{
                        position: 'absolute',
                        left: cx,
                        top: cy,
                        touchAction: 'none',
                        userSelect: 'none',
                        cursor: draggingKey === nb.fromKey ? 'grabbing' : 'grab',
                        outline: selectedKey === nb.fromKey ? '2px solid #1677ff' : undefined,
                        width: NODE_W - 8,
                        height: CHIP_H,
                        display: 'flex',
                        alignItems: 'center',
                        gap: 5,
                        padding: '0 7px',
                        background: llm ? 'linear-gradient(180deg,#fff,#fff7e6)' : '#fff',
                        border: `1px solid ${llm ? '#ffd591' : traced ? '#4096ff' : '#e2e7ee'}`,
                        borderRadius: 7,
                        boxSizing: 'border-box',
                        zIndex: 2,
                      }}
                    >
                      <span style={{ fontSize: 9, color: '#5b6472', fontFamily: 'monospace',
                        whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', flex: 1 }}>
                        {nodeLabelOf(nb.fromKey)}
                      </span>
                      {llm && <span style={{ fontSize: 8, color: '#d46b08', fontWeight: 700, flexShrink: 0 }}>LLM</span>}
                      {traced && (
                        <span title={`审计中查询过·第 ${traceByFrom.get(nb.fromKey)?.turn ?? '?'} 轮`}
                          style={{ width: 7, height: 7, borderRadius: 999, background: '#1677ff',
                            border: '1.5px solid #91caff', flexShrink: 0 }} />
                      )}
                    </div>
                  </React.Fragment>
                );
              })}
              {more > 0 && (
                <div style={{ position: 'absolute', left: p.x + 8 + off(n.key).x, top: p.y - (shown.length + 1) * (CHIP_H + CHIP_GAP) + CHIP_GAP + off(n.key).y,
                  fontSize: 8.5, color: '#98a1ae', zIndex: 2 }}>
                  +{more} 个调用者
                </div>
              )}
              {zeroHitByNode.has(n.key) && (
                <div style={{ position: 'absolute', left: p.x + NODE_W - 74, top: p.y - 14,
                  fontSize: 8.5, color: '#1dad6e', fontWeight: 700, background: '#f6ffed',
                  border: '1px solid #b7eb8f', borderRadius: 6, padding: '0 5px', zIndex: 3 }}>
                  零调用者·已证
                </div>
              )}
            </React.Fragment>
          );
        })}

        {/* TODO-133：重置布局（存在拖拽位移时显示） */}
        {Object.keys(offsets).length > 0 && (
          <button
            onClick={() => {
              applyOffsets({});
              persistOffsets({});
            }}
            style={{
              position: 'absolute', right: 10, top: 8, zIndex: 4, fontSize: 11,
              padding: '2px 10px', borderRadius: 999, cursor: 'pointer',
              color: '#4b5563', background: 'rgba(255,255,255,.9)', border: '1px solid #dde2e9',
            }}
          >
            重置布局
          </button>
        )}

        {/* 命运图例 */}
        <div style={{
          position: 'absolute', right: 10, bottom: 6, display: 'flex', gap: 10,
          fontSize: 9.5, color: '#8a93a3', zIndex: 3,
          background: 'rgba(255,255,255,.82)', padding: '2px 8px', borderRadius: 999, border: '1px solid #eef1f5',
        }}>
          <span>{verdict === 'REFUTED' ? '已否决（判定依据见下方卡片，非净化截断）' : FATE_TEXT[fate]}</span>
        </div>

        <style>{`@keyframes tc-dash { to { stroke-dashoffset: -10; } }`}</style>
      </div>
    </div>
  );
};

export default TaintChainCanvas;
