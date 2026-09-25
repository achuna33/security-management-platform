/**
 * 污点链画布——单条链的可利用性可视化（13-污点链画布）。
 * source(蓝) → 传播(灰) → [净化(橙)+断开] → sink(红)；贯通=暖实线、截断=虚灰断开、待定=灰虚线。
 * 布局：≤5 节点横向；>5 蛇形折返；容器宽度自动缩放。纯渲染层。
 */
import React from 'react';
import { Tag } from 'antd';
import type { TaintChainModel, TaintNode } from '../utils/taintChain';
import { TAINT_ROLE_META } from '../utils/taintChain';

const NODE_W = 168;
const NODE_H = 62;
const H_GAP = 56;
const V_GAP = 66;
const MARGIN = 20;
const PER_ROW = 5;

const FATE_TEXT: Record<string, string> = {
  FLOWING: '贯通（用户可控内容可到达 SINK）',
  CUT: '截断（净化点阻断，不可达 SINK）',
  PENDING: '待定（未处置/存疑）',
};

function chainLayout(nodes: TaintNode[]) {
  const pos: { x: number; y: number }[] = [];
  for (let i = 0; i < nodes.length; i++) {
    const row = Math.floor(i / PER_ROW);
    const colInRow = i % PER_ROW;
    // 蛇形：偶数行左→右，奇数行右→左
    const col = row % 2 === 0 ? colInRow : Math.min(nodes.length - 1 - row * PER_ROW, PER_ROW - 1 - colInRow >= 0 ? PER_ROW - 1 - colInRow : colInRow);
    pos.push({ x: MARGIN + col * (NODE_W + H_GAP), y: MARGIN + row * (NODE_H + V_GAP) });
  }
  const maxX = pos.reduce((m, p) => Math.max(m, p.x + NODE_W), 0);
  const maxY = pos.reduce((m, p) => Math.max(m, p.y + NODE_H), 0);
  return { pos, width: maxX + MARGIN, height: maxY + MARGIN + 24 };
}

const TaintChainCanvas: React.FC<{ chain: TaintChainModel }> = ({ chain }) => {
  const { nodes, fate, cutIndex } = chain;
  const outerRef = React.useRef<HTMLDivElement>(null);
  const [scale, setScale] = React.useState(1);
  const { pos, width, height } = React.useMemo(() => chainLayout(nodes), [nodes]);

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
        width: '100%',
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
            const a = pos[i];
            const b = pos[i + 1];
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
            <marker id="tc-arrow-hot" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#e8622d" />
            </marker>
            <marker id="tc-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#b9c0cc" />
            </marker>
          </defs>
        </svg>

        {nodes.map((n, i) => {
          const meta = TAINT_ROLE_META[n.role];
          const p = pos[i];
          return (
            <div
              key={n.key + i}
              style={{
                position: 'absolute',
                left: p.x,
                top: p.y,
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
                <span style={{ fontSize: 8.5, fontWeight: 700, letterSpacing: 1, color: meta.color }}>{meta.tag}</span>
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

        {/* 命运图例 */}
        <div style={{
          position: 'absolute', right: 10, bottom: 6, display: 'flex', gap: 10,
          fontSize: 9.5, color: '#8a93a3', zIndex: 3,
          background: 'rgba(255,255,255,.82)', padding: '2px 8px', borderRadius: 999, border: '1px solid #eef1f5',
        }}>
          <span>{FATE_TEXT[fate]}</span>
        </div>

        <style>{`@keyframes tc-dash { to { stroke-dashoffset: -10; } }`}</style>
      </div>
    </div>
  );
};

export default TaintChainCanvas;
