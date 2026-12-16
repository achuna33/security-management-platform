import React from 'react';
import { Button, Skeleton, Tag, Tooltip, Typography } from 'antd';
import type { OpsMetrics } from '../../../types/finding';
import { SeverityTag } from '../primitives';
import { useOverviewStyles } from './overviewStyles';
import { severitySplitOf, type ScanChange } from './overviewModel';

export type ScanScaleBlockProps = {
  /** 本次扫描检出的轻量行；服务端模式下只是已加载的一部分。 */
  detectedRows: ReadonlyArray<{ severity?: string | null }>;
  /** 本次扫描检出的总数：客户端模式 = 行数；服务端模式 = 接口总数。取不到为 null。 */
  detectedTotal: number | null;
  serverMode: boolean;
  scopeLoading: boolean;
  scopeError: string | null;
  progress: { loaded: number; total: number } | null;
  onRetryScope: () => void;
  change: ScanChange | null;
  metrics: OpsMetrics | null;
  metricsLoading: boolean;
  metricsError: string | null;
  onRetryMetrics: () => void;
  /** 「版本对比」；带上 section 时直接展开对应段落（「+N 新增」点进来就看新增清单）。 */
  onCompare: (section?: 'added') => void;
  componentSummary: { totalComponents?: number | null; totalComponentVulns?: number | null } | null;
  /** 打开组件清单面板；不传时组件数字只是文字。 */
  onOpenComponents?: () => void;
  /** 最近一批入口巡检的确认数及其说明。 */
  patrolConfirmed: { count: number | null; note: string } | null;
  /** 入口巡检覆盖情况一句话（零漏洞时与"未发现不代表不存在"并列显示）。 */
  patrolCoverageText: string | null;
  /** 打开巡检覆盖面板；不传时巡检数字只是文字。 */
  onOpenPatrol?: () => void;
};

const DASH = '—';

/** 取不到的数写"—"并把原因放在悬停说明里，不显示无说明的 0。 */
const UnknownCount = ({ reason }: { reason: string }): React.JSX.Element => (
  <Tooltip title={reason}>
    <span style={{ cursor: 'help' }}>{DASH}</span>
  </Tooltip>
);

/** 概览里的次级入口：一段文字加一个数字，点得开时整段是链接按钮。 */
const EntryLink = ({
  label,
  count,
  tip,
  onClick,
  testId,
}: {
  label: string;
  count: React.ReactNode;
  tip?: string;
  onClick?: () => void;
  testId: string;
}): React.JSX.Element => {
  const styles = useOverviewStyles();
  const body = (
    <span style={styles.inline}>
      <span style={styles.muted}>{label}</span>
      {count}
    </span>
  );
  const content = tip ? <Tooltip title={tip}>{body}</Tooltip> : body;
  if (!onClick) return <span data-testid={testId}>{content}</span>;
  return (
    <Button size="small" type="link" style={{ ...styles.link, padding: 0, height: 'auto' }} onClick={onClick} data-testid={testId}>
      {content}
    </Button>
  );
};

/**
 * ② 规模与变化：本次扫描检出多少、四档分布、较上次的变化。
 * "本次扫描检出"只数在本次任务里报出的台账条目；组件漏洞与入口巡检发现单列，不计入，各自可以点开清单。
 */
export default function ScanScaleBlock(props: ScanScaleBlockProps): React.JSX.Element {
  const styles = useOverviewStyles();
  const {
    detectedRows,
    detectedTotal,
    serverMode,
    scopeLoading,
    scopeError,
    progress,
    onRetryScope,
    change,
    metrics,
    metricsLoading,
    metricsError,
    onRetryMetrics,
    onCompare,
    componentSummary,
    onOpenComponents,
    patrolConfirmed,
    patrolCoverageText,
    onOpenPatrol,
  } = props;

  const hasScope = detectedTotal != null && !scopeError;
  const zeroFindings = hasScope && detectedTotal === 0;

  let countNode: React.ReactNode;
  if (scopeLoading && detectedTotal == null) {
    countNode = <Skeleton.Input active size="small" style={{ width: 72 }} />;
  } else if (scopeError) {
    countNode = <UnknownCount reason={scopeError} />;
  } else {
    countNode = <span style={{ ...styles.num, ...styles.numLarge }}>{detectedTotal == null ? DASH : detectedTotal}</span>;
  }

  let changeNode: React.ReactNode = null;
  if (change) {
    if (change.kind === 'none') {
      changeNode = <Typography.Text style={styles.muted}>较上次：没有可对比的上一次扫描</Typography.Text>;
    } else if (change.kind === 'unavailable') {
      changeNode = (
        <Tooltip title={change.reason}>
          <Typography.Text style={styles.muted}>
            较上次：<span style={styles.warn}>已修复数无法计算</span>
          </Typography.Text>
        </Tooltip>
      );
    } else {
      changeNode = (
        <span style={styles.muted}>
          较上次{change.previousTaskId != null ? `（#${change.previousTaskId}）` : ''}
          {change.added > 0 ? (
            // 新扫描后用户第一个问题是「多了什么」：新增数直接点开新增清单
            <Button
              size="small"
              type="link"
              style={{ ...styles.link, padding: '0 0 0 6px', height: 'auto' }}
              onClick={() => onCompare('added')}
              data-testid="change-added"
            >
              <span style={{ ...styles.num, ...styles.numSmall }}>+{change.added} 新增</span>
            </Button>
          ) : (
            <span style={{ ...styles.num, ...styles.numSmall, marginLeft: 6 }}>+{change.added} 新增</span>
          )}
          <span style={{ ...styles.num, ...styles.numSmall, marginLeft: 6 }}>{change.fixed} 已修复</span>
          <span style={{ ...styles.num, ...styles.numSmall, marginLeft: 6, ...(change.regressed > 0 ? styles.warn : {}) }}>
            {change.regressed} 重开
          </span>
        </span>
      );
    }
  } else if (metricsLoading && !metrics) {
    changeNode = <Skeleton.Input active size="small" style={{ width: 200 }} />;
  } else if (metricsError) {
    changeNode = (
      <span style={styles.inline}>
        <Typography.Text style={styles.muted}>较上次的变化取不到</Typography.Text>
        <Button size="small" type="link" style={styles.link} onClick={onRetryMetrics}>
          重试
        </Button>
      </span>
    );
  }

  const split = hasScope ? severitySplitOf(detectedRows) : [];
  const loaded = detectedRows.length;
  const componentVulns = componentSummary?.totalComponentVulns;
  const patrolCount = patrolConfirmed?.count;

  return (
    <section style={styles.section}>
      <div style={styles.sectionHead}>
        <span style={styles.index}>②</span>
        <h3 style={styles.sectionTitle}>本次扫描检出</h3>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
        <span>本次扫描检出 {countNode} 个漏洞</span>
        {serverMode && hasScope && (
          <Tooltip title="当前范围较大，已切换为分页模式：总数来自服务端，明细只统计已加载的部分">
            <Tag style={styles.tag}>分页模式</Tag>
          </Tooltip>
        )}
        {scopeLoading && progress && (
          <Typography.Text type="secondary" style={styles.tertiary}>
            已加载 {progress.loaded} / {progress.total}
          </Typography.Text>
        )}
        {changeNode}
        {hasScope && (
          <Button size="small" style={styles.link} onClick={() => onCompare()}>
            版本对比
          </Button>
        )}
        {scopeError && (
          <Button size="small" type="link" style={styles.link} onClick={onRetryScope}>
            重试
          </Button>
        )}
      </div>

      {zeroFindings ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginTop: 8 }}>
          <Typography.Text strong>本次扫描未报出漏洞。</Typography.Text>
          <Typography.Text type="secondary" style={styles.muted}>
            未发现不代表不存在，请核对扫描完整性与入口巡检覆盖。
          </Typography.Text>
          {patrolCoverageText && <Typography.Text style={styles.muted}>{patrolCoverageText}</Typography.Text>}
        </div>
      ) : (
        hasScope && (
          <div style={{ ...styles.inline, marginTop: 8 }}>
            {serverMode && (
              <Typography.Text type="secondary" style={styles.tertiary}>
                已加载部分 {loaded} / {detectedTotal} 条：
              </Typography.Text>
            )}
            {split.map((item) =>
              item.key === 'UNGRADED' ? (
                <Tag key={item.key} style={styles.tag}>
                  {item.label} <span style={styles.mono}>{item.count}</span>
                </Tag>
              ) : (
                <span key={item.key} style={styles.inline}>
                  <SeverityTag severity={item.key} />
                  <span style={{ ...styles.num, ...styles.numSmall }}>{item.count}</span>
                </span>
              )
            )}
            <span style={styles.bar} />
            <EntryLink
              testId="entry-components"
              label="组件漏洞"
              onClick={onOpenComponents}
              tip={
                componentSummary?.totalComponents != null
                  ? `扫描到组件 ${componentSummary.totalComponents} 个`
                  : undefined
              }
              count={
                typeof componentVulns === 'number' ? (
                  <span style={{ ...styles.num, ...styles.numSmall }}>{componentVulns}</span>
                ) : (
                  <UnknownCount reason="本次扫描没有可用的组件漏洞数据（未开启组件扫描，或任务摘要未提供）" />
                )
              }
            />
            <span style={styles.bar} />
            <EntryLink
              testId="entry-patrol"
              label="入口巡检发现"
              onClick={onOpenPatrol}
              tip={patrolConfirmed?.note}
              count={
                typeof patrolCount === 'number' ? (
                  <span style={{ ...styles.num, ...styles.numSmall }}>{patrolCount}</span>
                ) : (
                  <UnknownCount reason={patrolConfirmed?.note ?? '入口巡检批次取不到'} />
                )
              }
            />
          </div>
        )
      )}
    </section>
  );
}
