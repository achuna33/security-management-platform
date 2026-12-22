import React, { useEffect, useState } from 'react';
import { AimOutlined, ArrowDownOutlined, ArrowRightOutlined, CheckOutlined, CloseOutlined, CopyOutlined } from '@ant-design/icons';
import {
  KIND_VISUALS,
  prettifyJvmSignature,
  type RelationEdge,
  type RelationEdgeCategory,
  type RelationNode,
} from '../../utils/relationGraphModel';
import { FlowBadge, KindBadge } from './KindIcon';

const NEIGHBOR_PREVIEW = 8;

function useCopy() {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return undefined;
    const timer = window.setTimeout(() => setCopied(false), 1400);
    return () => window.clearTimeout(timer);
  }, [copied]);
  const copy = (text: string) => {
    const done = () => setCopied(true);
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(text).then(done, () => undefined);
      return;
    }
    const area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
      done();
    } catch {
      /* 剪贴板不可用时静默 */
    }
    document.body.removeChild(area);
  };
  return { copied, copy };
}

const stringifyValue = (value: unknown): string => {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
};

const PropertyList: React.FC<{ properties: Record<string, unknown> }> = ({ properties }) => {
  const entries = Object.entries(properties ?? {});
  if (entries.length === 0) return <div style={{ color: 'var(--color-text-tertiary)', fontSize: 12 }}>无属性</div>;
  return (
    <dl className="rgq-kv">
      {entries.map(([key, value]) => {
        const text = stringifyValue(value);
        return (
          <React.Fragment key={key}>
            <dt title={key}>{key}</dt>
            <dd title={text}>{text}</dd>
          </React.Fragment>
        );
      })}
    </dl>
  );
};

type NeighborGroupProps = {
  title: string;
  icon: React.ReactNode;
  items: RelationNode[];
  onPick: (id: string) => void;
};

const NeighborGroup: React.FC<NeighborGroupProps> = ({ title, icon, items, onPick }) => {
  const [expanded, setExpanded] = useState(false);
  // 换了选中节点后由父级用 key 重挂载，自然收起
  if (items.length === 0) return null;
  const shown = expanded ? items : items.slice(0, NEIGHBOR_PREVIEW);
  return (
    <>
      <div className="rgq-inspector__section-title">
        <span>
          {icon} {title}
        </span>
        <span style={{ fontWeight: 500, color: 'var(--color-text-tertiary)' }}>{items.length}</span>
      </div>
      <div className="rgq-nb">
        {shown.map((node, index) => (
          <button key={`${node.id}-${index}`} type="button" className="rgq-nb-row" onClick={() => onPick(node.id)} title={node.data.fullTitle}>
            <KindBadge kind={node.data.kind} size={16} iconSize={10} />
            <span className="rgq-nb-row__main">
              <span className="rgq-nb-row__title">{node.data.title}</span>
              {node.data.subtitle && <span className="rgq-nb-row__sub">{node.data.subtitle}</span>}
            </span>
          </button>
        ))}
        {items.length > NEIGHBOR_PREVIEW && (
          <button type="button" className="rgq-nb-more" onClick={() => setExpanded((v) => !v)}>
            {expanded ? '收起' : `显示全部 ${items.length} 个`}
          </button>
        )}
      </div>
    </>
  );
};

const EDGE_VAR: Record<RelationEdgeCategory, string> = {
  calls: 'var(--rgq-edge)',
  alternate: 'var(--rgq-edge-alt)',
  structural: 'var(--rgq-edge-struct)',
};

type EndpointProps = { node: RelationNode | undefined; fallbackId: string; tag: string; onPick: (id: string) => void };

/** 关系的一端：完整方法名 + 类名，点击在画布中定位到该节点。 */
const EndpointRow: React.FC<EndpointProps> = ({ node, fallbackId, tag, onPick }) => {
  const data = node?.data;
  const title = data?.fullTitle ?? fallbackId;
  const sub = data?.fullSubtitle;
  return (
    <button
      type="button"
      className="rgq-endpoint"
      onClick={() => onPick(fallbackId)}
      title={sub ? `${sub}.${title}` : title}
      aria-label={`在画布中定位${tag}`}
    >
      <KindBadge kind={data?.kind ?? 'node'} size={24} iconSize={13} />
      <span className="rgq-endpoint__main">
        <span className="rgq-endpoint__title">{title}</span>
        {sub && <span className="rgq-endpoint__sub">{sub}</span>}
      </span>
      <span className="rgq-endpoint__tag">{tag}</span>
    </button>
  );
};

export type GraphInspectorProps = {
  node: RelationNode | null;
  edge: RelationEdge | null;
  nodes: RelationNode[];
  edges: RelationEdge[];
  onPickNode: (id: string) => void;
  onLocate: () => void;
  onClose: () => void;
};

/** 右侧浮入的详情检查器：只在选中节点/关系时出现。 */
const GraphInspector: React.FC<GraphInspectorProps> = ({ node, edge, nodes, edges, onPickNode, onLocate, onClose }) => {
  const { copied, copy } = useCopy();
  const nodeById = React.useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  if (!node && !edge) return null;

  if (edge && edge.data) {
    const d = edge.data;
    const source = nodeById.get(edge.source);
    const target = nodeById.get(edge.target);
    return (
      <div className="rgq-float rgq-inspector" role="dialog" aria-label="关系详情">
        <div className="rgq-inspector__head">
          <FlowBadge size={30} iconSize={16} color={EDGE_VAR[d.category] ?? EDGE_VAR.calls} />
          <div className="rgq-inspector__title-wrap">
            <div className="rgq-inspector__title">{d.label}</div>
            <div className="rgq-inspector__sub">{d.type}</div>
          </div>
          <button type="button" className="rgq-icon-btn" onClick={onClose} aria-label="关闭详情">
            <CloseOutlined />
          </button>
        </div>

        {/* 起终点本身就是节点：按节点呈现，点一下在画布中定位过去 */}
        <div className="rgq-path">
          <EndpointRow node={source} fallbackId={edge.source} tag="起点" onPick={onPickNode} />
          <div className="rgq-path__link" aria-hidden>
            <ArrowDownOutlined />
          </div>
          <EndpointRow node={target} fallbackId={edge.target} tag="终点" onPick={onPickNode} />
        </div>

        {d.flags.length > 0 && (
          <div className="rgq-inspector__section">
            <div className="rgq-inspector__section-title">标记</div>
            <div className="rgq-pills">
              {d.flags.map((flag) => (
                <span key={flag} className="rgq-pill">
                  {flag}
                </span>
              ))}
            </div>
          </div>
        )}

        <div className="rgq-inspector__section">
          <div className="rgq-inspector__section-title">属性</div>
          <PropertyList properties={d.properties} />
        </div>
      </div>
    );
  }

  if (!node) return null;
  const data = node.data;
  const props = data.properties ?? {};
  const rawSignature = typeof props.signature === 'string' ? props.signature : '';
  const prettySignature = rawSignature ? prettifyJvmSignature(rawSignature) : '';
  const copyId = String(props.logicalId ?? props.id ?? data.neo4jId);
  const outgoing = edges.filter((e) => e.source === node.id).map((e) => nodeById.get(e.target)).filter((n): n is RelationNode => !!n);
  const incoming = edges.filter((e) => e.target === node.id).map((e) => nodeById.get(e.source)).filter((n): n is RelationNode => !!n);
  const shownProps = { ...props };
  // 已在上方单独展示的字段不再重复（有的数据集 ID 字段就叫 id）：属性区只放头部没有的信息
  delete shownProps.logicalId;
  delete shownProps.signature;
  if (shownProps.id !== undefined && String(shownProps.id) === copyId) delete shownProps.id;
  if (props.projectId != null) delete shownProps.projectId;
  if (shownProps.name === data.fullTitle) delete shownProps.name;
  if (shownProps.className === data.fullSubtitle) delete shownProps.className;

  return (
    <div className="rgq-float rgq-inspector" role="dialog" aria-label="节点详情">
      <div className="rgq-inspector__head">
        <KindBadge kind={data.kind} size={30} iconSize={16} />
        <div className="rgq-inspector__title-wrap">
          <div className="rgq-inspector__title">{data.fullTitle}</div>
          {data.fullSubtitle && <div className="rgq-inspector__sub">{data.fullSubtitle}</div>}
          <span className="rgq-inspector__kind">{data.labels[0] || KIND_VISUALS[data.kind].label}</span>
        </div>
        <div style={{ display: 'flex', gap: 2, flex: 'none' }}>
          <button type="button" className="rgq-icon-btn" onClick={onLocate} aria-label="在画布中定位" title="在画布中定位">
            <AimOutlined />
          </button>
          <button type="button" className="rgq-icon-btn" onClick={onClose} aria-label="关闭详情" title="关闭（Esc）">
            <CloseOutlined />
          </button>
        </div>
      </div>

      <div className="rgq-inspector__stats">
        <div className="rgq-inspector__stat">
          <div className="rgq-inspector__stat-label">被调用（入度）</div>
          <div className="rgq-inspector__stat-value">{data.fanIn}</div>
        </div>
        <div className="rgq-inspector__stat">
          <div className="rgq-inspector__stat-label">调用（出度）</div>
          <div className="rgq-inspector__stat-value">{data.fanOut}</div>
        </div>
      </div>

      {(prettySignature || copyId || props.projectId != null) && (
        <div className="rgq-inspector__section">
          <dl className="rgq-kv">
            {prettySignature && (
              <>
                <dt>签名</dt>
                <dd title={rawSignature}>{prettySignature}</dd>
              </>
            )}
            {props.projectId != null && (
              <>
                <dt>项目</dt>
                <dd>{String(props.projectId)}</dd>
              </>
            )}
          </dl>
          <div className="rgq-copy-row">
            <code title={copyId}>{copyId}</code>
            <button type="button" className="rgq-icon-btn" onClick={() => copy(copyId)} aria-label="复制 ID" title="复制 ID">
              {copied ? <CheckOutlined style={{ color: 'var(--color-status-success)' }} /> : <CopyOutlined />}
            </button>
          </div>
        </div>
      )}

      {(outgoing.length > 0 || incoming.length > 0) && (
        <div className="rgq-inspector__section">
          <NeighborGroup key={`${node.id}-out`} title="调用" icon={<ArrowRightOutlined />} items={outgoing} onPick={onPickNode} />
          <NeighborGroup key={`${node.id}-in`} title="被调用" icon={<ArrowDownOutlined />} items={incoming} onPick={onPickNode} />
        </div>
      )}

      <div className="rgq-inspector__section">
        <div className="rgq-inspector__section-title">属性</div>
        <PropertyList properties={shownProps} />
      </div>
    </div>
  );
};

export default GraphInspector;
