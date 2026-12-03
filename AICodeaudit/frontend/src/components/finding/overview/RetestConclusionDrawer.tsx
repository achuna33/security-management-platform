import React, { useMemo, useState } from 'react';
import { Alert, Button, Drawer, Tag, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { RetestSummary, RetestSummaryItem } from '../../../types/finding';
import { EVIDENCE_LEVEL_LABELS } from '../queue/queueVocabulary';
import { SeverityTag } from '../primitives';
import {
  RETEST_FIXED_SENTENCE,
  RETEST_NOT_DETECTED_SENTENCE,
  RETEST_UNDETERMINED_SENTENCE,
  buildRetestCsv,
  downloadTextFile,
  retestEvidenceSplit,
  retestItemLocation,
  retestItemTitle,
  retestOverdueDays,
} from './overviewModel';
import { useOverviewStyles } from './overviewStyles';

/**
 * 复测结论抽屉：一次扫描作为复测的结论单。三态固定为「未再检出 / 再次检出 / 无法判定」，
 * 只回答"这次有没有再检出"，不替人下"已修复"的结论；未再检出的仍要走待复核修复由人确认。
 */

const SECTION_CAP = 50;

const DetectedRow = ({
  item,
  onOpenAudit,
  onUrge,
}: {
  item: RetestSummaryItem;
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
  onUrge?: (item: RetestSummaryItem) => void;
}): React.JSX.Element => {
  const styles = useOverviewStyles();
  const overdue = retestOverdueDays(item.dueDate, item.status);
  const location = retestItemLocation(item);
  const canAudit = Boolean(onOpenAudit) && item.snapshotId != null;
  return (
    <div data-retest-row={item.findingId} style={styles.row}>
      <div style={styles.rowHead}>
        <SeverityTag severity={item.severity} />
        <span style={{ minWidth: 0, wordBreak: 'break-word' }}>{retestItemTitle(item)}</span>
        <span style={{ ...styles.mono, fontSize: 12 }}>{item.vulnNo || `#${item.findingId}`}</span>
      </div>
      <div style={styles.rowHead}>
        <Typography.Text type="secondary" style={{ fontSize: 12, wordBreak: 'break-all' }}>
          落点 <span style={styles.mono}>{location.text}</span>
          {item.assigneeName ? ` · 负责人 ${item.assigneeName}` : ' · 未指派'}
          {overdue != null ? ` · 逾期 ${overdue} 天` : ''}
        </Typography.Text>
        {onUrge && (
          <Button size="small" style={styles.link} onClick={() => onUrge(item)}>
            催办…
          </Button>
        )}
        {canAudit && onOpenAudit && (
          <Button size="small" style={styles.link} onClick={() => onOpenAudit({ findingId: item.findingId, snapshotId: item.snapshotId ?? null })}>
            看证据 →
          </Button>
        )}
      </div>
    </div>
  );
};

export type RetestConclusionDrawerProps = {
  open: boolean;
  onClose: () => void;
  projectId: number;
  summary: RetestSummary | null;
  /** 导出 CSV 用的严重程度词表（severityLabel），由调用方注入避免反向依赖。 */
  severityLabelOf?: (severity?: string | null) => string;
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
  /** 「催办…」：复测检出的条目要提醒负责人；概览没有指派弹窗，跳到工作队列的跟进分组。 */
  onUrge?: (item: RetestSummaryItem) => void;
  /** 「去确认」：切到工作队列的待复核修复分组。 */
  onOpenReverify?: () => void;
};

/**
 * 复测结论抽屉：按三态分三段。再次检出逐条一行并可催办、看证据；
 * 未再检出按证据等级给计数并强调"逐条确认后才记为已修复"；无法判定显示原因。
 * 名单大时分段限量展示，给"另有 N 条"计数，不一次渲染上千行。
 */
export default function RetestConclusionDrawer(props: RetestConclusionDrawerProps): React.JSX.Element {
  const { open, onClose, summary, severityLabelOf, onOpenAudit, onUrge, onOpenReverify } = props;
  const styles = useOverviewStyles();
  const tokens = useThemeTokens();
  const [expanded, setExpanded] = useState(false);

  // 证据等级只统计"未再检出"的条目：它们才靠缺席证据支撑；再次检出与无法判定没有这个概念
  const split = useMemo(
    () => retestEvidenceSplit((summary?.items ?? []).filter((item) => item.conclusion === 'not_detected')),
    [summary]
  );
  if (!summary) {
    return (
      <Drawer open={open} onClose={onClose} title="复测结论" width={720} destroyOnHidden>
        <Alert type="info" showIcon title="复测结论取不到" description="没有取到复测结论单，请关闭后重试。" />
      </Drawer>
    );
  }

  const comparable = summary.comparable !== false;
  const detected = summary.items.filter((item) => item.conclusion === 'detected');
  const undetermined = summary.items.filter((item) => item.conclusion === 'undetermined');

  const shownDetected = expanded ? detected : detected.slice(0, SECTION_CAP);
  const hiddenDetected = detected.length - shownDetected.length;

  const evidenceParts = [
    split.strong > 0 ? `证据强 ${split.strong}` : '',
    split.medium > 0 ? `证据中 ${split.medium}` : '',
    split.weak > 0 ? `证据弱 ${split.weak}` : '',
    split.unknown > 0 ? `${EVIDENCE_LEVEL_LABELS.unknown} ${split.unknown}` : '',
  ].filter(Boolean);

  const exportCsv = (): void => {
    if (!severityLabelOf) return;
    downloadTextFile(`复测结论-任务${summary.taskId ?? ''}.csv`, buildRetestCsv(summary, severityLabelOf));
  };

  return (
    <Drawer open={open} onClose={onClose} title="复测结论" width={720} destroyOnHidden>
      <div style={{ marginBottom: 12 }}>
        <Typography.Text strong>
          复测结论 · 任务 #{summary.taskId ?? '—'} · 基线 {summary.baselineTaskId != null ? `#${summary.baselineTaskId}` : '—'}
        </Typography.Text>
        <Tag color={comparable ? 'success' : 'error'} style={{ ...styles.tag, marginLeft: 8 }}>
          {comparable ? '可比' : '不可比'}
        </Tag>
      </div>

      {/* 不可比：未再检出一律降级为无法判定（后端已降级），这里如实展示两段 */}
      <section data-testid="retest-detected" style={{ marginBottom: 4 }}>
        <div style={styles.sectionHead}>
          <Typography.Text strong>⚠ 再次检出 {summary.detected}</Typography.Text>
        </div>
        {detected.length === 0 ? (
          <Typography.Text type="secondary" style={styles.muted}>本次没有再次检出的条目。</Typography.Text>
        ) : (
          <>
            {shownDetected.map((item) => (
              <DetectedRow key={item.findingId} item={item} onOpenAudit={onOpenAudit} onUrge={onUrge} />
            ))}
            {hiddenDetected > 0 && (
              <div style={{ padding: '8px 0' }}>
                <Typography.Text type="secondary" style={{ ...styles.tertiary, marginRight: 8 }}>
                  另有 {hiddenDetected} 条未展示
                </Typography.Text>
                <Button size="small" onClick={() => setExpanded(true)}>
                  显示全部
                </Button>
              </div>
            )}
          </>
        )}
      </section>

      <section data-testid="retest-not-detected" style={{ marginTop: 12 }}>
        <div style={styles.sectionHead}>
          <Typography.Text strong>未再检出 {summary.notDetected}</Typography.Text>
          <Typography.Text type="secondary" style={styles.muted}>
            → 已进入待复核修复{evidenceParts.length > 0 ? `（${evidenceParts.join(' · ')}）` : ''}
          </Typography.Text>
        </div>
        <Typography.Text type="secondary" style={styles.muted}>{RETEST_NOT_DETECTED_SENTENCE}</Typography.Text>
        {onOpenReverify && summary.notDetected > 0 && (
          <div style={{ marginTop: 4 }}>
            <Button size="small" onClick={onOpenReverify}>
              去确认
            </Button>
          </div>
        )}
      </section>

      <section data-testid="retest-undetermined" style={{ marginTop: 12 }}>
        <div style={styles.sectionHead}>
          <Typography.Text strong>无法判定 {summary.undetermined}</Typography.Text>
        </div>
        {undetermined.length === 0 ? (
          <Typography.Text type="secondary" style={styles.muted}>本次没有无法判定的条目。</Typography.Text>
        ) : (
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {undetermined.slice(0, SECTION_CAP).map((item) => (
              <li key={item.findingId}>
                <Typography.Text type="secondary" style={styles.muted}>
                  {item.vulnNo || `#${item.findingId}`} {retestItemTitle(item)}
                  {item.reason ? `：${item.reason}` : ''}
                </Typography.Text>
              </li>
            ))}
            {undetermined.length > SECTION_CAP && (
              <Typography.Text type="secondary" style={styles.tertiary}>
                另有 {undetermined.length - SECTION_CAP} 条未展示
              </Typography.Text>
            )}
          </ul>
        )}
        <Typography.Text type="secondary" style={{ ...styles.muted, display: 'block', marginTop: 2 }}>
          {RETEST_UNDETERMINED_SENTENCE}
        </Typography.Text>
      </section>

      <div style={{ marginTop: 16, paddingTop: 10, borderTop: `1px solid ${tokens.color.border.divider}`, display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <Typography.Text type="secondary" style={styles.muted}>{RETEST_FIXED_SENTENCE}</Typography.Text>
        {severityLabelOf && (
          <Button size="small" style={{ marginLeft: 'auto' }} onClick={exportCsv}>
            导出复测结论（CSV）
          </Button>
        )}
      </div>
    </Drawer>
  );
}
