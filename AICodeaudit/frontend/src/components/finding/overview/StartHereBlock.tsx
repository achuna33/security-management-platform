import React from 'react';
import { Alert, Button, Collapse, Skeleton, Tooltip, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { NextStepTag } from '../primitives';
import { useOverviewStyles } from './overviewStyles';
import { fmtCount, OVERVIEW_GROUPS, type GroupCardModel } from './overviewModel';

export type StartHereBlockProps = {
  /** 范围还在加载、且尚无计数。 */
  loading: boolean;
  progress: { loaded: number; total: number } | null;
  error: string | null;
  onRetry: () => void;
  serverMode: boolean;
  /** 八个分组的卡片；计数还没有时为 null。计数为 0 的组不占位。 */
  cards: GroupCardModel[] | null;
  /** 待你处理 = 八组之和；计数还没有时为 null。 */
  actionable: number | null;
  /** 本次范围里"通报后待跟进"的条数（已确认、不在上面的分组里）；没有为 0。 */
  followUpCount: number | null;
  /** 本次范围里"已结案"的条数；没有为 0。 */
  disposedCount: number | null;
  onOpenGroup?: (group: string) => void;
  /** 卡片动作的独立回调通道（如「去发起扫描」不切分组）；不传回落到 onOpenGroup。 */
  onAction?: (actionKey: string, step: string) => void;
};

const NO_QUEUE_TEXT = '当前页面没有接入工作队列';

const GroupCard = ({
  card,
  onOpenGroup,
  onAction,
}: {
  card: GroupCardModel;
  onOpenGroup?: (group: string) => void;
  onAction?: (actionKey: string, step: string) => void;
}): React.JSX.Element => {
  const styles = useOverviewStyles();
  const runAction = (actionKey: string): void => {
    if (onAction) onAction(actionKey, card.step);
    else onOpenGroup?.(card.step);
  };
  return (
    <div data-next-step={card.step} style={styles.card}>
      <div style={{ ...styles.inline, justifyContent: 'space-between' }}>
        <span style={styles.inline}>
          <NextStepTag step={card.step} />
        </span>
        <span style={{ ...styles.num, fontSize: 20, lineHeight: 1.2 }}>{fmtCount(card.count)}</span>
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
            onOpenGroup || onAction ? (
              <Button
                key={action.key}
                size="small"
                type={index === 0 && card.step === 'priority_confirm' ? 'primary' : 'default'}
                onClick={() => runAction(action.key)}
              >
                {action.label}
              </Button>
            ) : (
              <Tooltip key={action.key} title={NO_QUEUE_TEXT}>
                <Button size="small" disabled>
                  {action.label}
                </Button>
              </Tooltip>
            )
          )}
        </div>
      )}
    </div>
  );
};

/**
 * ③ 从这里开始：按"下一步"分成八组，回答"先看哪组"。计数与工作队列读同一份数据；
 * 只显示非零的组（0 的组不占位，口径明细里说明全部八个组）；
 * 「待 AI 审计」是并行动作，置顶一条细横幅先发起让机器跑；
 * 已有处理状态的条目（通报后待跟进 / 已结案）不在分组里，单独给计数。
 */
export default function StartHereBlock(props: StartHereBlockProps): React.JSX.Element {
  const styles = useOverviewStyles();
  const tokens = useThemeTokens();
  const { loading, progress, error, onRetry, serverMode, cards, actionable, followUpCount, disposedCount, onOpenGroup, onAction } = props;

  const visibleCards = cards ? cards.filter((card) => card.count > 0) : null;
  const parallelAiCount = cards?.find((card) => card.step === 'pending_ai')?.count ?? 0;

  return (
    <section style={styles.section}>
      <div style={styles.sectionHead}>
        <span style={styles.index}>③</span>
        <h3 style={styles.sectionTitle}>从这里开始</h3>
        <Typography.Text type="secondary" style={styles.muted}>
          待你处理 <span style={{ ...styles.num, ...styles.numSmall }}>{actionable == null ? '—' : actionable}</span>
        </Typography.Text>
        {loading && progress && (
          <Typography.Text type="secondary" style={styles.tertiary}>
            已加载 {progress.loaded} / {progress.total}
          </Typography.Text>
        )}
      </div>

      {serverMode && cards && (
        <Alert
          type="info"
          showIcon
          title="当前范围较大，已切换为分页模式"
          description="分组计数来自服务端统计；严重程度、修复点这类明细不在此计算。"
          style={{ marginBottom: 12 }}
        />
      )}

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

      {/* 「待 AI 审计」是异步动作：先发起让机器跑，人同时处理优先确认。计数为 0 不显示。 */}
      {!error && parallelAiCount > 0 && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            flexWrap: 'wrap',
            padding: '6px 10px',
            marginBottom: 12,
            border: `1px solid ${tokens.color.border.default}`,
            borderRadius: 6,
          }}
        >
          <Typography.Text type="secondary" style={styles.muted}>
            可并行：先为本批 <span style={{ ...styles.num, ...styles.numSmall }}>{parallelAiCount}</span> 条发起 AI 审计，机器跑的时候你先处理优先确认
          </Typography.Text>
          {(onOpenGroup || onAction) && (
            <Button size="small" style={styles.link} onClick={() => (onAction ? onAction('start', 'pending_ai') : onOpenGroup?.('pending_ai'))}>
              去发起 →
            </Button>
          )}
        </div>
      )}

      {!cards && loading && (
        <div style={styles.cardGrid}>
          {OVERVIEW_GROUPS.map((key) => (
            <div key={key} style={styles.card}>
              <Skeleton active paragraph={{ rows: 2 }} />
            </div>
          ))}
        </div>
      )}

      {cards && (
        <>
          {visibleCards.length === 0 ? (
            <Typography.Text type="secondary" style={styles.muted}>
              本次没有待你处理的分组。
            </Typography.Text>
          ) : (
            <div style={styles.cardGrid}>
              {visibleCards.map((card) => (
                <GroupCard key={card.step} card={card} onOpenGroup={onOpenGroup} onAction={onAction} />
              ))}
            </div>
          )}
          {(followUpCount ?? 0) > 0 || (disposedCount ?? 0) > 0 ? (
            <Typography.Text type="secondary" style={{ ...styles.tertiary, display: 'block', marginTop: 8 }}>
              本次范围里已有处理状态：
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
              （不在上面的分组里）
            </Typography.Text>
          ) : null}
        </>
      )}

      {cards && visibleCards.length > 0 && (
        <Collapse
          ghost
          size="small"
          style={{ marginTop: 4 }}
          items={[
            {
              key: 'groups',
              label: <Typography.Text type="secondary" style={{ fontSize: 12 }}>「待你处理」的八个分组，逐组说明</Typography.Text>,
              children: (
                <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 2 }}>
                  {cards.map((card) => (
                    <li key={card.step}>
                      <Typography.Text type="secondary" style={styles.muted}>
                        {card.label}：{card.description}
                        {card.count === 0 ? '（本次 0 条）' : ''}
                      </Typography.Text>
                    </li>
                  ))}
                </ul>
              ),
            },
          ]}
        />
      )}
    </section>
  );
}
