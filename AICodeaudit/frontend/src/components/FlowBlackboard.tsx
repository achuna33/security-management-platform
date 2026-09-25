/**
 * 画布式执行黑板（类 Dify/n8n 节点编排视图）。
 * 点阵网格画布 + 卡片节点（状态色顶条 + 分类标签 + 标题 + 等宽变量）+ 贝塞尔虚线连接。
 * 活跃节点脉冲光晕、出边蓝色流动虚线；工具节点挂在模型推理右侧、契约修复走回路边。
 */
import React from 'react';
import type { ExecutionStep } from '../utils/executionSteps';
import { stepColor, formatStepMs } from '../utils/executionSteps';

export interface FlowNode {
  id: string;
  category: string;
  title: string;
  icon: string;
  status: ExecutionStep['status'];
  detail?: string | null;
  description?: string | null;
  durationMs?: number | null;
}

export interface FlowEdge {
  from: string;
  to: string;
  label?: string;
  /** 路由形态：down 主干垂直 / side 右侧分支 / loop 右侧大回环 */
  route: 'down' | 'side' | 'loop';
  /** 双向箭头（调用-返回合一，避免右侧多回环交叉） */
  double?: boolean;
}

/** 主干相位顺序（垂直脊柱）；不在其中的 key 视为挂载节点 */
const SPINE_ORDER = [
  'prepare', 'workflow_sync', 'llm', 'chain_contract',
  'edge_intake', 'saving', 'plan_gate', 'publish', 'complete',
];

const CATEGORY: Record<string, string> = {
  prepare: 'CONTEXT',
  workflow_sync: 'RUNTIME',
  llm: 'LLM',
  chain_contract: 'CONDITION',
  edge_intake: 'GUARD',
  saving: 'PERSIST',
  plan_gate: 'GATE',
  publish: 'PUBLISH',
  complete: 'END',
  repair: 'REPAIR',
  supplement: 'TOOL',
};

/** ExecutionStep[] → 画布节点/边拓扑（工具挂 llm 右侧；chain_contract 分支 通过/漏链） */
export function pipelineToFlow(steps: ExecutionStep[]): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const nodes: FlowNode[] = steps.map((s) => ({
    id: s.key,
    category: CATEGORY[s.key] ?? (s.key.startsWith('tool:') ? 'TOOL' : 'STEP'),
    title: s.label,
    icon: s.icon ?? '⚙️',
    status: s.status,
    detail: s.detail,
    description: s.description,
    durationMs: s.durationMs,
  }));

  const spine = steps.filter((s) => SPINE_ORDER.includes(s.key)).map((s) => s.key);
  const sideTools = steps
    .filter((s) => !SPINE_ORDER.includes(s.key) && s.key !== 'repair')
    .map((s) => s.key);
  const repairKey = steps.some((s) => s.key === 'repair') ? 'repair' : null;

  const edges: FlowEdge[] = [];
  // 主干顺序连线（repair 不在主干上，跳过其占位）
  const spineSeq = spine.filter((k) => k !== 'repair');
  for (let i = 0; i + 1 < spineSeq.length; i++) {
    const from = spineSeq[i];
    const to = spineSeq[i + 1];
    if (from === 'chain_contract' && repairKey) {
      edges.push({ from, to, label: '通过', route: 'down' });
    } else {
      edges.push({ from, to, route: 'down' });
    }
  }
  // 工具挂在 llm 右侧（调用-返回合一的双向边）
  for (const tool of sideTools) {
    edges.push({ from: 'llm', to: tool, label: '调用', route: 'side', double: true });
  }
  // 契约失败 → 修复 → 回到 llm 重审
  if (repairKey) {
    edges.push({ from: 'chain_contract', to: repairKey, label: '漏链', route: 'side' });
    edges.push({ from: repairKey, to: 'llm', label: '重审', route: 'loop' });
  }
  return { nodes, edges };
}

const NODE_W = 208;
const NODE_H = 96;
const V_STEP = 150;
const SPINE_X = 48;
const SIDE_X = 330;
const TOP_Y = 28;

/** 拓扑布局：主干垂直脊柱，工具挂 llm 右侧纵向排布，repair 对齐 chain_contract */
function layout(nodes: FlowNode[]): Map<string, { x: number; y: number }> {
  const pos = new Map<string, { x: number; y: number }>();
  const spineNodes = nodes.filter((n) => SPINE_ORDER.includes(n.id));
  const toolNodes = nodes.filter((n) => !SPINE_ORDER.includes(n.id) && n.id !== 'repair');
  const llmIdx = spineNodes.findIndex((n) => n.id === 'llm');
  const chainIdx = spineNodes.findIndex((n) => n.id === 'chain_contract');

  spineNodes.forEach((n, i) => {
    pos.set(n.id, { x: SPINE_X, y: TOP_Y + i * V_STEP });
  });

  const llmY = llmIdx >= 0 ? TOP_Y + llmIdx * V_STEP : TOP_Y;
  // 工具围绕 llm 纵向排布
  const t0 = llmY - ((toolNodes.length - 1) * 130) / 2;
  toolNodes.forEach((n, i) => {
    pos.set(n.id, { x: SIDE_X, y: Math.max(TOP_Y, t0 + i * 130) });
  });

  const chainY = chainIdx >= 0 ? TOP_Y + chainIdx * V_STEP : llmY + V_STEP;
  const lastToolY = toolNodes.length > 0
    ? Math.max(TOP_Y, t0 + (toolNodes.length - 1) * 130)
    : -Infinity;
  const repair = nodes.find((n) => n.id === 'repair');
  if (repair) {
    pos.set(repair.id, { x: SIDE_X, y: Math.max(chainY, lastToolY + 130) });
  }
  return pos;
}

function canvasHeight(pos: Map<string, { x: number; y: number }>): number {
  let max = 0;
  pos.forEach((p) => {
    max = Math.max(max, p.y + NODE_H);
  });
  return max + 40;
}

const StatusDot: React.FC<{ status: ExecutionStep['status'] }> = ({ status }) => {
  if (status === 'active') {
    return <span style={{ width: 8, height: 8, borderRadius: '50%', background: '#1677ff', animation: 'bb-blink 1s infinite' }} />;
  }
  if (status === 'done') return <span style={{ color: '#52c41a', fontSize: 13, lineHeight: 1 }}>✓</span>;
  if (status === 'error') return <span style={{ color: '#ff4d4f', fontSize: 13, lineHeight: 1 }}>✕</span>;
  if (status === 'skipped') return <span style={{ color: '#faad14', fontSize: 11, lineHeight: 1 }}>—</span>;
  return null;
};

const FlowCanvas: React.FC<{
  nodes: FlowNode[];
  edges: FlowEdge[];
}> = ({ nodes, edges }) => {
  const pos = React.useMemo(() => layout(nodes), [nodes]);
  const height = canvasHeight(pos);
  const nodeById = new Map(nodes.map((n) => [n.id, n]));

  return (
    <div
      style={{
        position: 'relative',
        height,
        background: '#fafbfc',
        backgroundImage: 'radial-gradient(#d5d8dd 1px, transparent 1px)',
        backgroundSize: '18px 18px',
        borderRadius: 10,
        border: '1px solid #eef0f3',
        overflow: 'hidden',
      }}
    >
      {/* 连接线层 */}
      <svg
        width="100%"
        height={height}
        style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 1 }}
      >
        <defs>
          <marker id="bb-arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#b9bec7" />
          </marker>
          <marker id="bb-arrow-blue" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#1677ff" />
          </marker>
          <marker id="bb-arrow-green" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5.5" markerHeight="5.5" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#52c41a" />
          </marker>
        </defs>
        {edges.map((e, i) => {
          const a = pos.get(e.from);
          const b = pos.get(e.to);
          if (!a || !b) return null;
          const fromNode = nodeById.get(e.from);
          const toNode = nodeById.get(e.to);
          // 边状态：from 完成→绿；任一端活跃→蓝且流动；否则灰
          const flowing = fromNode?.status === 'active' || toNode?.status === 'active';
          const finished = fromNode?.status === 'done' && toNode?.status !== 'pending';
          const stroke = flowing ? '#1677ff' : finished ? '#7fce87' : '#c3c8d0';
          const marker = flowing ? 'url(#bb-arrow-blue)' : finished ? 'url(#bb-arrow-green)' : 'url(#bb-arrow)';

          let d = '';
          let lx = 0;
          let ly = 0;
          if (e.route === 'down') {
            const x1 = a.x + NODE_W / 2;
            const y1 = a.y + NODE_H;
            const x2 = b.x + NODE_W / 2;
            const y2 = b.y;
            const my = (y1 + y2) / 2;
            d = `M ${x1} ${y1} C ${x1} ${my}, ${x2} ${my}, ${x2} ${y2 - 3}`;
            lx = (x1 + x2) / 2;
            ly = my;
          } else if (e.route === 'side') {
            const x1 = a.x + NODE_W;
            const y1 = a.y + NODE_H / 2;
            const x2 = b.x;
            const y2 = b.y + NODE_H / 2;
            const mx = (x1 + x2) / 2;
            d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2 - 3} ${y2}`;
            lx = mx;
            ly = (y1 + y2) / 2;
          } else {
            // loop：从 from 右缘绕外侧回 to 右缘
            const x1 = a.x + NODE_W;
            const y1 = a.y + NODE_H * 0.7;
            const x2 = b.x + NODE_W;
            const y2 = b.y + NODE_H * 0.35;
            const bulge = SIDE_X + NODE_W + 74;
            d = `M ${x1} ${y1} C ${bulge} ${y1}, ${bulge} ${y2}, ${x2 + 2} ${y2}`;
            lx = bulge - 6;
            ly = (y1 + y2) / 2;
          }
          return (
            <g key={i}>
              <path
                d={d}
                fill="none"
                stroke={stroke}
                strokeWidth={flowing ? 2 : 1.4}
                strokeDasharray="7 4"
                markerEnd={marker}
                markerStart={e.double ? marker : undefined}
                style={flowing ? { animation: 'bb-dash 0.9s linear infinite' } : undefined}
                opacity={finished || flowing ? 1 : 0.65}
              />
              {e.label && (
                <g>
                  <rect
                    x={lx - e.label.length * 5.5 - 5}
                    y={ly - 9}
                    width={e.label.length * 11 + 10}
                    height={18}
                    rx={9}
                    fill="#fff"
                    stroke={stroke}
                    strokeWidth={1}
                  />
                  <text x={lx} y={ly + 3.5} textAnchor="middle" fontSize={10} fill={flowing ? '#1677ff' : '#6b7280'} fontWeight={600}>
                    {e.label}
                  </text>
                </g>
              )}
            </g>
          );
        })}
      </svg>

      {/* 节点层 */}
      {nodes.map((n) => {
        const p = pos.get(n.id);
        if (!p) return null;
        const accent = stepColor(n.status);
        const active = n.status === 'active';
        return (
          <div
            key={n.id}
            data-flow-node={n.id}
            data-flow-active={active ? 'true' : undefined}
            title={n.description ?? undefined}
            style={{
              position: 'absolute',
              left: p.x,
              top: p.y,
              width: NODE_W,
              height: NODE_H,
              background: '#fff',
              borderRadius: 10,
              border: active ? '1.5px solid #1677ff' : '1px solid #e8eaee',
              boxShadow: active
                ? '0 0 0 4px rgba(22,119,255,0.12), 0 6px 16px rgba(22,119,255,0.15)'
                : n.status === 'error'
                  ? '0 0 0 3px rgba(255,77,79,0.12), 0 2px 8px rgba(0,0,0,0.05)'
                  : '0 2px 6px rgba(15,23,42,0.05)',
              overflow: 'hidden',
              zIndex: 2,
              transition: 'box-shadow .3s, border-color .3s',
              animation: active ? 'bb-pulse 2s infinite' : undefined,
            }}
          >
            <div style={{ height: 4, background: accent }} />
            <div style={{ padding: '7px 12px 0 12px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
              <span style={{ fontSize: 9, fontWeight: 700, letterSpacing: 1.2, color: '#9ca3af' }}>{n.category}</span>
              <StatusDot status={n.status} />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, padding: '3px 12px 0 12px' }}>
              <span style={{ fontSize: 15 }}>{n.icon}</span>
              <span style={{ fontSize: 13, fontWeight: 600, color: active ? '#1677ff' : n.status === 'error' ? '#ff4d4f' : '#1f2329' }}>
                {n.title}
              </span>
            </div>
            <div style={{ padding: '4px 12px 0 12px', display: 'flex', alignItems: 'center', gap: 8 }}>
              {n.detail && (
                <span
                  style={{
                    fontSize: 10,
                    fontFamily: "'SF Mono', 'JetBrains Mono', Consolas, monospace",
                    color: '#d64545',
                    maxWidth: 118,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {n.detail}
                </span>
              )}
              {n.durationMs != null && n.durationMs > 0 && (
                <span style={{ fontSize: 10, color: '#9ca3af', marginLeft: 'auto' }}>{formatStepMs(n.durationMs)}</span>
              )}
            </div>
          </div>
        );
      })}

      <style>{`
        @keyframes bb-pulse {
          0% { box-shadow: 0 0 0 0 rgba(22,119,255,.22), 0 6px 16px rgba(22,119,255,.15); }
          70% { box-shadow: 0 0 0 12px rgba(22,119,255,0), 0 6px 16px rgba(22,119,255,.15); }
          100% { box-shadow: 0 0 0 0 rgba(22,119,255,0), 0 6px 16px rgba(22,119,255,.15); }
        }
        @keyframes bb-blink { 0%,100% { opacity: 1; } 50% { opacity: .25; } }
        @keyframes bb-dash { to { stroke-dashoffset: -11; } }
      `}</style>
    </div>
  );
};

export default FlowCanvas;
