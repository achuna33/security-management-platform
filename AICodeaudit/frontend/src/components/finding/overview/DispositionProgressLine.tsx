import React from 'react';
import { Button, Tooltip, Typography } from 'antd';
import type { FindingProgress } from '../../../types/finding';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { aiConclusionStale } from '../queue/queueModel';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import { buildDispositionProgress, fmtCount } from './overviewModel';
import { useOverviewStyles } from './overviewStyles';

export type DispositionProgressLineProps = {
  /** ops-metrics 的 progress；加载中或取不到为 null。 */
  progress: FindingProgress | null | undefined;
  loading: boolean;
  /** 本次扫描的分组计数（待通报 / 待复测的快捷入口 N 从这里取）。 */
  counts: Record<string, number> | null;
  /** 范围行；客户端模式下用于精确统计「结论可能过期」。 */
  rows: ReadonlyArray<ScopeRow>;
  serverMode: boolean;
  onOpenGroup?: (group: string) => void;
  /** 「重审」：切到工作队列并带上「结论可能过期」筛选。 */
  onOpenStaleReview?: () => void;
};

const PROGRESS_SCOPE_TOOLTIP =
  '「从这里开始」的待你处理只统计本次扫描检出；这里的待处理是项目全部台账（含以前扫描报出的）。两个数不相等是口径不同，不是数据错误。';

/**
 * 处置进度（台账口径）：回答"当天处理不完，还要多久"。
 * 任一项取不到写"—"不补 0；日均或剩余天数取不到时如实说无法估算。
 * 快捷入口：待通报 / 待复测切对应分组；「结论可能过期」只在客户端模式下精确统计，
 * 服务端模式只加载了部分行，算不出来就如实不显示并说明原因。
 */
export default function DispositionProgressLine(props: DispositionProgressLineProps): React.JSX.Element {
  const { progress, loading, counts, rows, serverMode, onOpenGroup, onOpenStaleReview } = props;
  const styles = useOverviewStyles();
  const tokens = useThemeTokens();

  if (loading && progress == null) return <></>;
  // 指标整体取不到：如实说明，不画一条空进度
  if (progress == null) return <></>;

  const model = buildDispositionProgress(progress);
  const pendingNotifyCount = counts?.pending_notify ?? 0;
  const pendingRetestCount = counts?.pending_retest ?? 0;
  // 客户端模式行覆盖了全部范围：可以精确数；服务端模式只有部分行，不冒充精确值
  const staleCount = serverMode ? null : rows.filter((row) => aiConclusionStale(row)).length;

  return (
    <section style={styles.section} data-testid="disposition-progress">
      <div style={styles.sectionHead}>
        <h3 style={styles.sectionTitle}>处置进度</h3>
        <Tooltip title={PROGRESS_SCOPE_TOOLTIP}>
          <Typography.Text type="secondary" style={styles.tertiary}>口径：项目全部台账（含历史）</Typography.Text>
        </Tooltip>
      </div>
      <Typography.Text style={styles.muted} data-testid="progress-line">
        {model.line}
      </Typography.Text>
      <div style={{ ...styles.inline, marginTop: 6 }}>
        {onOpenGroup && pendingNotifyCount > 0 && (
          <Button size="small" style={styles.link} onClick={() => onOpenGroup('pending_notify')}>
            待通报 {pendingNotifyCount} →
          </Button>
        )}
        {onOpenGroup && pendingRetestCount > 0 && (
          <Button size="small" style={styles.link} onClick={() => onOpenGroup('pending_retest')}>
            待复测 {pendingRetestCount} →
          </Button>
        )}
        {staleCount != null && staleCount > 0 && onOpenStaleReview && (
          <Tooltip title={`这 ${staleCount} 条的 AI 结论基于更早的扫描，代码可能已变化；重审走已有的批量 AI 审计。`}>
            <Button size="small" style={{ ...styles.link, color: tokens.color.status.warning }} onClick={onOpenStaleReview}>
              结论可能过期 {staleCount} · 重审 →
            </Button>
          </Tooltip>
        )}
        {staleCount === null && (
          <Tooltip title="服务端分页模式下只加载了部分行，无法精确统计结论可能过期的条数；请到工作队列用「结论可能过期」筛选查看。">
            <Typography.Text type="secondary" style={styles.tertiary}>结论可能过期：范围较大，暂不统计</Typography.Text>
          </Tooltip>
        )}
        {/* 两个数取自本次扫描的分组计数，为 0 是真 0：与服务端模式、是否有过期结论无关，照常回显 */}
        {pendingNotifyCount === 0 && pendingRetestCount === 0 && (
          <Typography.Text type="secondary" style={styles.tertiary}>
            待通报 {fmtCount(pendingNotifyCount)} · 待复测 {fmtCount(pendingRetestCount)}
          </Typography.Text>
        )}
      </div>
    </section>
  );
}
