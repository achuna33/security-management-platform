import React from 'react';
import { KIND_VISUALS, type GraphNodeKind } from '../../utils/relationGraphModel';

/** 节点类别的线性图标（lucide 风格，24 视窗手写 path）。 */
const PATHS: Record<GraphNodeKind, React.ReactNode> = {
  method: (
    <>
      <path d="M8 3H7a2 2 0 0 0-2 2v5a2 2 0 0 1-2 2 2 2 0 0 1 2 2v5c0 1.1.9 2 2 2h1" />
      <path d="M16 21h1a2 2 0 0 0 2-2v-5c0-1.1.9-2 2-2a2 2 0 0 1-2-2V5a2 2 0 0 0-2-2h-1" />
    </>
  ),
  class: (
    <>
      <path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z" />
      <path d="m3.3 7 8.7 5 8.7-5" />
      <path d="M12 22V12" />
    </>
  ),
  route: (
    <>
      <circle cx="6" cy="19" r="3" />
      <path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15" />
      <circle cx="18" cy="5" r="3" />
    </>
  ),
  file: (
    <>
      <path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z" />
      <path d="M14 2v4a2 2 0 0 0 2 2h4" />
    </>
  ),
  package: (
    <>
      <path d="M11 21.73a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73z" />
      <path d="M12 22V12" />
      <path d="m3.3 7 7.703 4.734a2 2 0 0 0 1.994 0L20.7 7" />
      <path d="m7.5 4.27 9 5.15" />
    </>
  ),
  project: (
    <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z" />
  ),
  cpg: (
    <>
      <circle cx="12" cy="12" r="3" />
      <circle cx="19" cy="5" r="2.5" />
      <circle cx="5" cy="19" r="2.5" />
      <path d="m14.2 10.2 3.3-3.4" />
      <path d="m9.8 13.8-3.3 3.4" />
    </>
  ),
  node: (
    <>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="1.2" fill="currentColor" />
    </>
  ),
};

export const KindIcon: React.FC<{ kind: GraphNodeKind; size?: number }> = ({ kind, size = 13 }) => (
  <svg
    viewBox="0 0 24 24"
    width={size}
    height={size}
    fill="none"
    stroke="currentColor"
    strokeWidth={2.1}
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden
  >
    {PATHS[kind] ?? PATHS.node}
  </svg>
);

/** 关系图标：起点 → 终点的有向流。 */
export const FlowIcon: React.FC<{ size?: number }> = ({ size = 13 }) => (
  <svg
    viewBox="0 0 24 24"
    width={size}
    height={size}
    fill="none"
    stroke="currentColor"
    strokeWidth={2.1}
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden
  >
    <circle cx="5" cy="12" r="2.2" fill="currentColor" stroke="none" />
    <path d="M7.6 12h11.6" />
    <path d="m15.8 8.6 3.8 3.4-3.8 3.4" />
  </svg>
);

/** 关系徽章：按关系类别着色的圆角方块 + 有向流图标。 */
export const FlowBadge: React.FC<{ size?: number; iconSize?: number; color?: string }> = ({
  size = 22,
  iconSize = 13,
  color = 'var(--rgq-accent)',
}) => (
  <span
    className="rgq-flow-badge"
    style={{ width: size, height: size, borderRadius: Math.round(size * 0.32), background: color }}
  >
    <FlowIcon size={iconSize} />
  </span>
);

/** 类别徽章：系统色圆角方块 + 白色线性图标。 */
export const KindBadge: React.FC<{ kind: GraphNodeKind; size?: number; iconSize?: number; className?: string }> = ({
  kind,
  size = 22,
  iconSize = 13,
  className,
}) => (
  <span
    className={className}
    style={{
      display: 'grid',
      placeItems: 'center',
      flex: 'none',
      width: size,
      height: size,
      borderRadius: Math.round(size * 0.32),
      color: '#fff',
      background: (KIND_VISUALS[kind] ?? KIND_VISUALS.node).color,
      boxShadow: 'inset 0 1px 0 rgba(255,255,255,.24), inset 0 -1px 0 rgba(0,0,0,.1)',
    }}
  >
    <KindIcon kind={kind} size={iconSize} />
  </span>
);
