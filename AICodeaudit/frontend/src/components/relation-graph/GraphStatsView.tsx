import React from 'react';
import { KindBadge } from './KindIcon';

export type GraphStats = {
  totalNodes?: number;
  totalEdges?: number;
  hotspotLimit?: number;
  nodesByLabel?: Array<Record<string, unknown>>;
  edgesByType?: Array<Record<string, unknown>>;
  hotspots?: Array<Record<string, unknown>>;
};

type Distribution = { label: string; count: number };

const LABEL_KEYS = ['label', 'type', 'name', 'relationshipType', 'nodeLabel', 'kind'];
const COUNT_KEYS = ['count', 'total', 'n', 'cnt', 'value'];
const FAN_IN_KEYS = ['fanIn', 'fan_in', 'inDegree'];
const FAN_OUT_KEYS = ['fanOut', 'fan_out', 'outDegree'];
const TOTAL_KEYS = ['total', 'score', 'heat'];

function pickString(entry: Record<string, unknown>, keys: string[]): string {
  for (const key of keys) {
    const value = entry[key];
    if (typeof value === 'string' && value) return value;
    if (typeof value === 'number') return String(value);
  }
  return '';
}

function pickNumber(entry: Record<string, unknown>, keys: string[]): number {
  for (const key of keys) {
    const value = entry[key];
    if (typeof value === 'number' && Number.isFinite(value)) return value;
  }
  return NaN;
}

function distribution(entries: unknown): Distribution[] {
  if (!Array.isArray(entries)) return [];
  return entries
    .map((entry) => ({ label: pickString(entry, LABEL_KEYS), count: pickNumber(entry, COUNT_KEYS) }))
    .filter((item) => item.label && Number.isFinite(item.count));
}

const formatNumber = (value: number): string => value.toLocaleString('zh-CN');
const formatOrDash = (value: number): string => (Number.isFinite(value) ? formatNumber(value) : '—');

const DistributionList: React.FC<{ title: string; items: Distribution[] }> = ({ title, items }) => {
  const max = Math.max(1, ...items.map((item) => item.count));
  return (
    <div className="rgq-dist">
      <div className="rgq-view__title">{title}</div>
      {items.slice(0, 12).map((item) => (
        <div key={item.label} className="rgq-dist__row" title={item.label}>
          <span className="rgq-dist__label">{item.label}</span>
          <span className="rgq-bar">
            <i style={{ width: `${Math.max(2, (item.count / max) * 100)}%` }} />
          </span>
          <span className="rgq-dist__count">{formatNumber(item.count)}</span>
        </div>
      ))}
    </div>
  );
};

const Meter: React.FC<{ value: number; max: number; label: string }> = ({ value, max, label }) => (
  <span className="rgq-meter" aria-label={`${label} ${formatOrDash(value)}`}>
    <span className="rgq-bar">
      <i style={{ width: `${Number.isFinite(value) ? Math.max(3, (value / max) * 100) : 0}%` }} />
    </span>
    <b>{formatOrDash(value)}</b>
  </span>
);

type HotspotRow = Record<string, unknown>;

const fanInOf = (row: HotspotRow): number => pickNumber(row, FAN_IN_KEYS) || 0;
const fanOutOf = (row: HotspotRow): number => pickNumber(row, FAN_OUT_KEYS) || 0;

/** 热点方法排行：接口返回「被调用最多」与「调用最多」两组，按组分段、各自排名。 */
const HotspotList: React.FC<{ rows: HotspotRow[] }> = ({ rows }) => {
  const maxFanIn = Math.max(1, ...rows.map(fanInOf));
  const maxFanOut = Math.max(1, ...rows.map(fanOutOf));
  // 先算好每行属于哪一组、组内名次、是否另起一组，渲染时只读
  const grouped = React.useMemo(() => {
    const out: Array<{ row: HotspotRow; group: 'in' | 'out'; rank: number; startsGroup: boolean }> = [];
    for (const row of rows) {
      const group = fanInOf(row) >= fanOutOf(row) ? 'in' : 'out';
      const prev = out[out.length - 1];
      const sameGroup = !!prev && prev.group === group;
      out.push({ row, group, rank: sameGroup ? prev.rank + 1 : 1, startsGroup: !sameGroup });
    }
    return out;
  }, [rows]);

  return (
    <div className="rgq-hot">
      {grouped.map(({ row, group, rank, startsGroup }) => {
        const logicalId = String(row.logicalId ?? row.name ?? '');
        const sub = String(row.file ?? row.className ?? '');
        return (
          <React.Fragment key={`${logicalId}-${rank}-${group}`}>
            {startsGroup && (
              <div className="rgq-hot__head">
                <span />
                <span>{group === 'in' ? '被调用最多' : '调用最多'}</span>
                <span>Fan-in</span>
                <span>Fan-out</span>
                <span>总热度</span>
              </div>
            )}
            <div className="rgq-hot__row" title={logicalId}>
              <span className="rgq-hot__rank">{rank}</span>
              <span className="rgq-hot__main">
                <KindBadge kind="method" size={18} iconSize={11} />
                <span className="rgq-hot__text">
                  <span className="rgq-hot__name">{logicalId}</span>
                  {sub && <span className="rgq-hot__sub">{sub}</span>}
                </span>
              </span>
              <Meter label="Fan-in" value={pickNumber(row, FAN_IN_KEYS)} max={maxFanIn} />
              <Meter label="Fan-out" value={pickNumber(row, FAN_OUT_KEYS)} max={maxFanOut} />
              <span className="rgq-hot__total">{formatOrDash(pickNumber(row, TOTAL_KEYS))}</span>
            </div>
          </React.Fragment>
        );
      })}
    </div>
  );
};

export type GraphStatsViewProps = {
  stats: GraphStats;
};

/** 图统计视图：规模卡片 + 分布条 + 热点方法排行。 */
const GraphStatsView: React.FC<GraphStatsViewProps> = ({ stats }) => {
  const hotspots = Array.isArray(stats.hotspots) ? stats.hotspots : [];
  const byLabel = distribution(stats.nodesByLabel);
  const byType = distribution(stats.edgesByType);
  const hasDistribution = byLabel.length > 0 || byType.length > 0;

  return (
    <div className="rgq-stats-root">
      <div className="rgq-stats">
        <div className="rgq-stat-card">
          <div className="rgq-stat-card__label">节点总数</div>
          <div className="rgq-stat-card__value">{formatNumber(stats.totalNodes ?? 0)}</div>
        </div>
        <div className="rgq-stat-card">
          <div className="rgq-stat-card__label">关系总数</div>
          <div className="rgq-stat-card__value">{formatNumber(stats.totalEdges ?? 0)}</div>
        </div>
        {hasDistribution && (
          <div className="rgq-stat-card rgq-stat-card--wide">
            {byLabel.length > 0 && <DistributionList title="节点分布" items={byLabel} />}
            {byType.length > 0 && <DistributionList title="关系分布" items={byType} />}
          </div>
        )}
      </div>

      <div className="rgq-view__title rgq-view__title--row">
        <span>热点方法</span>
        <span className="rgq-view__hint">按被调用、调用两个维度各取前 {stats.hotspotLimit ?? hotspots.length}</span>
      </div>
      {hotspots.length > 0 ? (
        <HotspotList rows={hotspots} />
      ) : (
        <div className="rgq-empty-mini" style={{ padding: 40 }}>
          暂无热点数据
        </div>
      )}
    </div>
  );
};

export default GraphStatsView;
