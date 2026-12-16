import React from 'react';
import { Alert, Button, Skeleton, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { useOverviewStyles } from './overviewStyles';
import { buildDecisionView, fmtCount, type DecisionCard, type GroupCardModel } from './overviewModel';

export type StartHereBlockProps = {
  /** 范围还在加载、且尚无计数。 */
  loading: boolean;
  progress: { loaded: number; total: number } | null;
  error: string | null;
  onRetry: () => void;
  /** 八个分组的卡片；计数还没有时为 null。这里把它们并成三张决定卡 + 一行状态。 */
  cards: GroupCardModel[] | null;
  /** 项目台账里过了截止日期还没处理的条数；取不到为 null。 */
  overdue: number | null;
  /** 本次范围里"通报后待跟进"的条数（已确认、不在决定卡里）；没有为 0。 */
  followUpCount: number | null;
  /** 本次范围里"已结案"的条数；没有为 0。 */
  disposedCount: number | null;
  onOpenGroup?: (group: string) => void;
  /** 动作的独立回调通道（如「去发起扫描」不切分组）；不传回落到 onOpenGroup。 */
  onAction?: (actionKey: string, step: string) => void;
  /** 「结论可能过期」：客户端模式给精确条数；服务端模式只加载了部分行，算不出来如实说。 */
  stale?: { count: number | null; serverMode: boolean; onReview?: () => void };
};

const num = (styles: ReturnType<typeof useOverviewStyles>, value: number): React.ReactNode => (
  <span style={{ ...styles.num, ...styles.numSmall }}>{fmtCount(value)}</span>
);

/**
 * ③ 从这里开始：回答"先看哪"。人要做的决定只有三种——待确认、需判断、疑似误报——各一张卡；
 * 其余分组（等修复后复测、复测后待确认、待同步、等 AI 审计）不是人在判断，收成一行状态并带动作。
 * 计数与工作队列读同一份数据。
 */
export default function StartHereBlock(props: StartHereBlockProps): React.JSX.Element {
  const styles = useOverviewStyles();
  const tokens = useThemeTokens();
  const { loading, progress, error, onRetry, cards, overdue, followUpCount, disposedCount, onOpenGroup, onAction, stale } = props;

  const run = (actionKey: string, step: string): void => {
    if (onAction) onAction(actionKey, step);
    else onOpenGroup?.(step);
  };
  const canAct = Boolean(onOpenGroup || onAction);

  const view = cards ? buildDecisionView(cards) : null;
  const visibleCards = view?.cards.filter((card) => card.count > 0) ?? [];

  const renderCard = (card: DecisionCard): React.JSX.Element => (
    <div key={card.key} data-decision={card.key} data-next-step={card.openStep ?? undefined} style={styles.card}>
      <div style={{ ...styles.inline, justifyContent: 'space-between' }}>
        <span style={{ fontSize: 13, fontWeight: 600 }}>{card.title}</span>
        {num(styles, card.count)}
      </div>
      <Typography.Text type="secondary" style={styles.muted}>
        {card.description}
      </Typography.Text>
      {card.facts.length > 0 && (
        <Typography.Text style={{ ...styles.muted, ...styles.mono }}>{card.facts.join(' · ')}</Typography.Text>
      )}
      {card.actions.length > 0 && (
        <div style={{ ...styles.inline, marginTop: 2 }}>
          {card.actions.map((action, index) =>
            canAct ? (
              <Button
                key={action.key}
                size="small"
                type={index === 0 && card.key === 'confirm' ? 'primary' : 'default'}
                onClick={() => run(action.key, card.openStep ?? '')}
              >
                {action.label}
              </Button>
            ) : (
              <Button key={action.key} size="small" disabled>
                {action.label}
              </Button>
            )
          )}
        </div>
      )}
    </div>
  );

  return (
    <section style={styles.section}>
      <div style={styles.sectionHead}>
        <span style={styles.index}>③</span>
        <h3 style={styles.sectionTitle}>从这里开始</h3>
        <Typography.Text type="secondary" style={styles.muted}>
          待处理 <span style={{ ...styles.num, ...styles.numSmall }}>{view == null ? '—' : view.actionable}</span>
        </Typography.Text>
        <Typography.Text type="secondary" style={styles.muted}>
          逾期{' '}
          <span
            data-testid="overdue-count"
            style={{ ...styles.num, ...styles.numSmall, ...(overdue != null && overdue > 0 ? styles.warn : {}) }}
          >
            {overdue == null ? '—' : overdue}
          </span>
        </Typography.Text>
        {overdue != null && overdue > 0 && (
          <Typography.Text type="secondary" style={styles.tertiary}>
            逾期 = 过了截止日期还没处理
          </Typography.Text>
        )}
        {loading && progress && (
          <Typography.Text type="secondary" style={styles.tertiary}>
            已加载 {progress.loaded} / {progress.total}
          </Typography.Text>
        )}
      </div>

      {error && (
        <Alert
          type="error"
          showIcon
          title="分组取不到"
          description={error}
          action={
            <Button size="small" onClick={onRetry}>
              重试
            </Button>
          }
          style={{ marginBottom: 12 }}
        />
      )}

      {!cards && loading && (
        <div style={styles.cardGrid}>
          {[0, 1, 2].map((item) => (
            <div key={item} style={styles.card}>
              <Skeleton active paragraph={{ rows: 2 }} />
            </div>
          ))}
        </div>
      )}

      {view && (
        <>
          {visibleCards.length === 0 ? (
            <Typography.Text type="secondary" style={styles.muted}>
              这次没有需要你处理的漏洞。
            </Typography.Text>
          ) : (
            <div style={styles.cardGrid}>{visibleCards.map(renderCard)}</div>
          )}

          {(view.status.length > 0 || (stale && (stale.serverMode || (stale.count ?? 0) > 0))) && (
            <div style={{ ...styles.inline, marginTop: 10, flexWrap: 'wrap', rowGap: 4 }} data-testid="status-line">
              {view.status.map((item) => (
                <span key={item.step} style={styles.inline} data-status-step={item.step}>
                  <Typography.Text type="secondary" style={styles.muted}>
                    {item.label} {num(styles, item.count)}
                  </Typography.Text>
                  {canAct && (
                    <Button size="small" type="link" style={styles.link} onClick={() => run(item.action.key, item.step)}>
                      {item.action.label}
                    </Button>
                  )}
                </span>
              ))}
              {stale && stale.count != null && stale.count > 0 && (
                <span style={styles.inline} data-testid="stale-line">
                  <Typography.Text type="secondary" style={styles.muted}>
                    结论可能过期 {stale.count}：这些 AI 结论基于更早的扫描，代码可能已变化
                  </Typography.Text>
                  {stale.onReview && (
                    <Button
                      size="small"
                      type="link"
                      style={{ ...styles.link, color: tokens.color.status.warning }}
                      onClick={stale.onReview}
                    >
                      重审 →
                    </Button>
                  )}
                </span>
              )}
              {stale?.serverMode && (
                <Typography.Text type="secondary" style={styles.tertiary} data-testid="stale-server">
                  结论可能过期：范围较大，暂不统计
                </Typography.Text>
              )}
            </div>
          )}

          {(followUpCount ?? 0) > 0 || (disposedCount ?? 0) > 0 ? (
            <Typography.Text type="secondary" style={{ ...styles.tertiary, display: 'block', marginTop: 8 }}>
              已有处理状态：
              {(followUpCount ?? 0) > 0 && (
                <>
                  通报后待跟进 <span style={styles.mono}>{followUpCount}</span>
                </>
              )}
              {(followUpCount ?? 0) > 0 && (disposedCount ?? 0) > 0 ? ' · ' : ''}
              {(disposedCount ?? 0) > 0 && (
                <>
                  已结案 <span style={styles.mono}>{disposedCount}</span>
                </>
              )}
            </Typography.Text>
          ) : null}
        </>
      )}
    </section>
  );
}
