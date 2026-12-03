/**
 * 画布式执行过程视图（类 Dify/n8n 节点编排视图）——蛇形布局版。
 * 主干 3 列蛇形推进（左→右、右→左交替），工具/补齐处置节点挂最右附件列；
 * 点阵网格画布 + 卡片节点（状态色顶条 + 分类标签 + 等宽变量）+ 贝塞尔虚线连线。
 * 活跃节点脉冲光晕、出边蓝色流动虚线；画布按容器宽度自动缩放，无需滚动即可看全流程。
 */
import React from 'react';
import type { ExecutionStep } from '../utils/executionSteps';
import { stepColor, formatStepMs } from '../utils/executionSteps';
import { executionStepIcon } from '../utils/executionStepIcon';
import { humanizeTechnicalText } from '../utils/humanizeTechnicalText';

export interface FlowNode {
  id: string;
  category: string;
  title: string;
  /** 图标 key，渲染时经 executionStepIcon 换成 antd 图标 */
  icon: string;
  /** true = 标题是没有中文映射的内部名，降为次要颜色 */
  unmappedTitle?: boolean;
  status: ExecutionStep['status'];
  detail?: string | null;
  description?: string | null;
  durationMs?: number | null;
}

export interface FlowEdge {
  from: string;
  to: string;
  label?: string;
  /** 路由形态：h 水平 / v 垂直 / side 右侧斜接 / loop 右缘回环 */
  route: 'h' | 'v' | 'side' | 'loop';
  /** 双向箭头（调用-返回合一） */
  double?: boolean;
  /** 分支标签语义色 */
  tone?: 'pass' | 'fail' | 'redo' | 'call';
}

/** 主干相位顺序（蛇形脊柱）；不在其中的 key 视为附件列节点 */
const SPINE_ORDER = [
  'prepare', 'workflow_sync', 'llm', 'chain_contract',
  'edge_intake', 'saving', 'plan_gate', 'publish', 'complete',
];

/** 节点分类标签（节点左上角的小字）：用户可读中文 */
const CATEGORY: Record<string, string> = {
  prepare: '上下文',
  workflow_sync: '运行环境',
  llm: '模型',
  chain_contract: '校验',
  edge_intake: '复核',
  saving: '存储',
  plan_gate: '核对',
  publish: '同步',
  complete: '结束',
  repair: '补齐',
  supplement: '工具',
};

const TONE_COLOR: Record<string, string> = {
  pass: '#52c41a',
  fail: '#f5222d',
  redo: '#fa8c16',
  call: '#1677ff',
};

/** ExecutionStep[] → 画布节点/边拓扑（工具挂 llm 右侧；chain_contract 分支 通过/漏链） */
export function pipelineToFlow(steps: ExecutionStep[]): { nodes: FlowNode[]; edges: FlowEdge[] } {
  const nodes: FlowNode[] = steps.map((s) => ({
    id: s.key,
    category: CATEGORY[s.key] ?? (s.key.startsWith('tool:') ? '工具' : '步骤'),
    title: s.label,
    unmappedTitle: s.unmappedLabel,
    icon: s.icon ?? 'step',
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
  // 主干蛇形连线
  for (let i = 0; i + 1 < spine.length; i++) {
    const from = spine[i];
    const to = spine[i + 1];
    const sameRow = Math.floor(i / SPINE_COLS) === Math.floor((i + 1) / SPINE_COLS);
    if (sameRow) {
      edges.push({ from, to, route: 'h' });
    } else {
      edges.push({ from, to, route: 'v' });
    }
  }
  // 调用链完整性校验是条件节点：有补齐处置支线时给主干边打「通过」
  if (repairKey) {
    const idx = edges.findIndex((e) => e.from === 'chain_contract' && e.to !== repairKey);
    if (idx >= 0) edges[idx].label = '通过';
    if (edges[idx]) edges[idx].tone = 'pass';
  }
  // 工具挂 llm 右侧（调用-返回合一的双向边）
  for (const tool of sideTools) {
    edges.push({ from: 'llm', to: tool, label: '调用', route: 'side', double: true, tone: 'call' });
  }
  // 校验未通过 → 补齐处置 → 回到 llm 重审
  if (repairKey) {
    edges.push({ from: 'chain_contract', to: repairKey, label: '漏链', route: 'side', tone: 'fail' });
    edges.push({ from: repairKey, to: 'llm', label: '重审', route: 'loop', tone: 'redo' });
  }
  return { nodes, edges };
}

const SPINE_COLS = 3;
const NODE_W = 172;
const NODE_H = 64;
const H_GAP = 64;
const V_GAP = 74;
const ATT_STEP = 100;
const MARGIN = 24;
const LOOP_BULGE = 54;

interface Pos { x: number; y: number }

/** 蛇形拓扑布局：主干 3 列 S 型推进，工具+修复挂第 4 附件列 */
function layout(nodes: FlowNode[]): { pos: Map<string, Pos>; hasAttach: boolean; height: number } {
  const pos = new Map<string, Pos>();
  const spineNodes = nodes.filter((n) => SPINE_ORDER.includes(n.id));
  const attachNodes = nodes.filter((n) => !SPINE_ORDER.includes(n.id));

  spineNodes.forEach((n, i) => {
    const row = Math.floor(i / SPINE_COLS);
    const colInRow = i % SPINE_COLS;
    // 蛇形：偶数行左→右，奇数行右→左
    const col = row % 2 === 0 ? colInRow : SPINE_COLS - 1 - colInRow;
    pos.set(n.id, { x: MARGIN + col * (NODE_W + H_GAP), y: MARGIN + row * (NODE_H + V_GAP) });
  });

  // 附件列：工具优先、修复殿后，围绕 llm 所在行展开
  const llmIdx = spineNodes.findIndex((n) => n.id === 'llm');
  const llmY = llmIdx >= 0 ? MARGIN + Math.floor(llmIdx / SPINE_COLS) * (NODE_H + V_GAP) : MARGIN;
  const tools = attachNodes.filter((n) => n.id !== 'repair');
  const repair = attachNodes.find((n) => n.id === 'repair');
  const list = [...tools, ...(repair ? [repair] : [])];
  const attachX = MARGIN + SPINE_COLS * (NODE_W + H_GAP);
  const startY = Math.max(MARGIN, llmY - ((list.length - 1) * ATT_STEP) / 2);
  list.forEach((n, i) => {
    pos.set(n.id, { x: attachX, y: startY + i * ATT_STEP });
  });

  let height = MARGIN * 2 + NODE_H;
  spineNodes.forEach((n, i) => {
    const y = MARGIN + Math.floor(i / SPINE_COLS) * (NODE_H + V_GAP) + NODE_H;
    height = Math.max(height, y + MARGIN);
  });
  list.forEach((n) => {
    height = Math.max(height, n.id ? (pos.get(n.id)!.y + NODE_H + MARGIN) : height);
  });
  return { pos, hasAttach: list.length > 0, height };
}

const StatusDot: React.FC<{ status: ExecutionStep['status'] }> = ({ status }) => {
  if (status === 'active') {
    return <span style={{ width: 7, height: 7, borderRadius: '50%', background: '#1677ff', boxShadow: '0 0 0 3px rgba(22,119,255,.15)', animation: 'bb-blink 1s infinite' }} />;
  }
  if (status === 'done') return <span style={{ color: '#52c41a', fontSize: 12, lineHeight: 1, fontWeight: 700 }}>✓</span>;
  if (status === 'error') return <span style={{ color: '#ff4d4f', fontSize: 11, lineHeight: 1, fontWeight: 700 }}>✕</span>;
  if (status === 'skipped') return <span style={{ color: '#faad14', fontSize: 10, lineHeight: 1 }}>—</span>;
  return <span style={{ color: '#c6ccd6', fontSize: 10, lineHeight: 1 }}>○</span>;
};

const FlowCanvas: React.FC<{
  nodes: FlowNode[];
  edges: FlowEdge[];
}> = ({ nodes, edges }) => {
  const { pos, hasAttach, height } = React.useMemo(() => layout(nodes), [nodes]);
  const width = MARGIN * 2 + SPINE_COLS * NODE_W + (SPINE_COLS - 1) * H_GAP
    + (hasAttach ? H_GAP + NODE_W + LOOP_BULGE : 0);
  const nodeById = new Map(nodes.map((n) => [n.id, n]));

  // 按容器宽度自动缩放：无需滚动即可看全流程
  const outerRef = React.useRef<HTMLDivElement>(null);
  const innerRef = React.useRef<HTMLDivElement>(null);
  const [scale, setScale] = React.useState(1);
  React.useEffect(() => {
    const el = outerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => {
      setScale(Math.min(1, el.clientWidth / width));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [width]);

  // llm 右缘锚点分配（工具按序取，修复回环取最低锚点）
  const toolCount = nodes.filter((n) => !SPINE_ORDER.includes(n.id) && n.id !== 'repair').length;
  const anchors = [0.3, 0.48, 0.66, 0.84];
  let toolSeq = 0;

  return (
    <div
      ref={outerRef}
      style={{
        width: '100%',
        height: height * scale,
        background: 'linear-gradient(180deg, #fbfcfe 0%, #f7f9fb 100%)',
        backgroundImage: 'radial-gradient(#dde2e9 1px, transparent 1px)',
        backgroundSize: '17px 17px',
        borderRadius: 14,
        border: '1px solid #e9edf2',
        overflow: 'hidden',
      }}
    >
      <div
        ref={innerRef}
        style={{ width, height, position: 'relative', transform: `scale(${scale})`, transformOrigin: '0 0' }}
      >
        {/* 连接线层 */}
        <svg width={width} height={height} style={{ position: 'absolute', inset: 0, pointerEvents: 'none', zIndex: 1 }}>
          <defs>
            {[
              ['bb-ar', '#b9c0cc'],
              ['bb-ar-blue', '#1677ff'],
              ['bb-ar-green', '#6bc26b'],
            ].map(([id, fill]) => (
              <marker key={id} id={id} viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill={fill} />
              </marker>
            ))}
          </defs>
          {edges.map((e, i) => {
            const a = pos.get(e.from);
            const b = pos.get(e.to);
            if (!a || !b) return null;
            const fromNode = nodeById.get(e.from);
            const toNode = nodeById.get(e.to);
            const flowing = fromNode?.status === 'active' || toNode?.status === 'active';
            const finished = fromNode?.status === 'done' && toNode?.status !== 'pending';
            const tone = e.tone ? TONE_COLOR[e.tone] : null;
            const stroke = flowing ? '#1677ff' : tone && finished ? tone : finished ? '#8fc79a' : '#c2c9d4';
            const marker = flowing ? 'url(#bb-ar-blue)' : finished ? 'url(#bb-ar-green)' : 'url(#bb-ar)';

            let d = '';
            let lx = 0;
            let ly = 0;
            if (e.route === 'h') {
              const ltr = b.x > a.x;
              const x1 = ltr ? a.x + NODE_W : a.x;
              const x2 = ltr ? b.x : b.x + NODE_W;
              const y1 = a.y + NODE_H / 2;
              const y2 = b.y + NODE_H / 2;
              const mx = (x1 + x2) / 2;
              d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${ltr ? x2 - 3 : x2 + 3} ${y2}`;
              lx = mx; ly = (y1 + y2) / 2;
            } else if (e.route === 'v') {
              const x1 = a.x + NODE_W / 2;
              const y1 = a.y + NODE_H;
              const x2 = b.x + NODE_W / 2;
              const my = (y1 + b.y) / 2;
              d = `M ${x1} ${y1} C ${x1} ${my}, ${x2} ${my}, ${x2} ${b.y - 3}`;
              lx = x1; ly = my;
            } else if (e.route === 'side') {
              // llm→工具（右侧锚点分配）或 chain_contract→repair
              let x1: number, y1: number;
              if (e.from === 'llm' && e.tone === 'call') {
                y1 = a.y + NODE_H * (anchors[Math.min(toolSeq, anchors.length - 1)] ?? 0.5);
                toolSeq++;
              } else {
                y1 = a.y + NODE_H * 0.5;
              }
              x1 = a.x + NODE_W;
              const x2 = b.x;
              const y2 = b.y + NODE_H * 0.5;
              const mx = (x1 + x2) / 2;
              d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2 - 3} ${y2}`;
              // 调用标签偏向工具端、漏链标签偏向契约端，避免两组胶囊叠在一起
              const t = e.tone === 'call' ? 0.68 : 0.32;
              lx = x1 + (x2 - x1) * t;
              ly = y1 + (y2 - y1) * t;
            } else {
              // loop：修复回环，从附件列右缘绕最右空隙回到 llm 右缘
              const x1 = a.x + NODE_W;
              const y1 = a.y + NODE_H * 0.5;
              const x2 = b.x + NODE_W;
              const y2 = b.y + NODE_H * 0.86;
              const bulge = x1 + LOOP_BULGE;
              d = `M ${x1} ${y1} C ${bulge} ${y1}, ${bulge} ${y2}, ${x2 + 2} ${y2}`;
              lx = bulge - 4; ly = (y1 + y2) / 2;
            }
            return (
              <g key={i}>
                <path
                  d={d}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={flowing ? 2 : 1.4}
                  strokeDasharray="6 4"
                  strokeLinecap="round"
                  markerEnd={marker}
                  markerStart={e.double ? marker : undefined}
                  style={flowing ? { animation: 'bb-dash 0.8s linear infinite' } : undefined}
                  opacity={finished || flowing || tone ? 1 : 0.7}
                />
                {e.label && (
                  <g>
                    <rect
                      x={lx - e.label.length * 5.5 - 5}
                      y={ly - 8.5}
                      width={e.label.length * 11 + 10}
                      height={17}
                      rx={8.5}
                      fill="#fff"
                      stroke={tone ?? stroke}
                      strokeWidth={1}
                    />
                    <text x={lx} y={ly + 3.5} textAnchor="middle" fontSize={9.5} fill={tone ?? (flowing ? '#1677ff' : '#6b7280')} fontWeight={600}>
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
          const errored = n.status === 'error';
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
                background: active
                  ? 'linear-gradient(180deg, #ffffff 0%, #eef6ff 100%)'
                  : errored
                    ? 'linear-gradient(180deg, #ffffff 0%, #fff3f2 100%)'
                    : '#fff',
                borderRadius: 11,
                border: active ? '1.5px solid #4096ff' : '1px solid #e7ebf1',
                boxShadow: active
                  ? '0 0 0 4px rgba(22,119,255,.10), 0 6px 16px rgba(22,119,255,.16)'
                  : '0 1px 3px rgba(15,23,42,.05), 0 4px 10px rgba(15,23,42,.04)',
                overflow: 'hidden',
                zIndex: 2,
                transition: 'box-shadow .3s, border-color .3s',
                animation: active ? 'bb-pulse 2s infinite' : undefined,
              }}
            >
              <div style={{ height: 3.5, background: `linear-gradient(90deg, ${accent}, ${accent}99)` }} />
              <div style={{ padding: '5px 11px 0 11px', display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <span style={{ fontSize: 8.5, fontWeight: 700, letterSpacing: 0.5, color: '#9aa3b2' }}>{n.category}</span>
                <StatusDot status={n.status} />
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '2px 11px 0 11px' }}>
                <span style={{ fontSize: 13, display: 'inline-flex' }}>{executionStepIcon(n.icon)}</span>
                <span
                  style={{
                    fontSize: 12.5,
                    fontWeight: 600,
                    // 没有中文映射的步骤名（内部名原样）降为次要颜色
                    color: n.unmappedTitle
                      ? '#9aa3b2'
                      : active ? '#1677ff' : errored ? '#ff4d4f' : '#272c35',
                  }}
                >
                  {n.title}
                </span>
              </div>
              <div style={{ padding: '2px 11px 0 11px', display: 'flex', alignItems: 'center', gap: 8 }}>
                {n.detail && (
                  <span
                    style={{
                      fontSize: 9.5,
                      fontFamily: "'SF Mono', 'JetBrains Mono', Consolas, monospace",
                      color: '#d64545',
                      maxWidth: 108,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {/* 节点明细是后端内部词原文，过一遍替换表再显示 */}
                    {humanizeTechnicalText(n.detail)}
                  </span>
                )}
                {n.durationMs != null && n.durationMs > 0 && (
                  <span style={{ fontSize: 9.5, color: '#9aa3b2', marginLeft: 'auto' }}>{formatStepMs(n.durationMs)}</span>
                )}
              </div>
            </div>
          );
        })}

        {/* 图例 */}
        <div
          style={{
            position: 'absolute',
            right: 10,
            bottom: 8,
            display: 'flex',
            gap: 12,
            fontSize: 9.5,
            color: '#8a93a3',
            background: 'rgba(255,255,255,.82)',
            padding: '3px 10px',
            borderRadius: 999,
            border: '1px solid #eef1f5',
            zIndex: 3,
          }}
        >
          <span><span style={{ color: '#c6ccd6' }}>○</span> 待执行</span>
          <span><span style={{ color: '#1677ff' }}>●</span> 执行中</span>
          <span><span style={{ color: '#52c41a' }}>✓</span> 完成</span>
          <span><span style={{ color: '#ff4d4f' }}>✕</span> 失败</span>
        </div>

        <style>{`
          @keyframes bb-pulse {
            0% { box-shadow: 0 0 0 0 rgba(22,119,255,.22), 0 6px 16px rgba(22,119,255,.16); }
            70% { box-shadow: 0 0 0 11px rgba(22,119,255,0), 0 6px 16px rgba(22,119,255,.16); }
            100% { box-shadow: 0 0 0 0 rgba(22,119,255,0), 0 6px 16px rgba(22,119,255,.16); }
          }
          @keyframes bb-blink { 0%,100% { opacity: 1; } 50% { opacity: .25; } }
          @keyframes bb-dash { to { stroke-dashoffset: -10; } }
        `}</style>
      </div>
    </div>
  );
};

export default FlowCanvas;
