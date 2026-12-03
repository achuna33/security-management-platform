import React, { useCallback, useMemo, useState } from 'react';
import { Alert, Button, Checkbox, Empty, Input, Modal, Skeleton, Tag, Tooltip, Typography, message } from 'antd';
import { confirmAutoClose, rejectAutoClose } from '../../../api/findings';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { hasPermission } from '../../../utils/authz';
import { REJECT_REASON_MAX_LENGTH } from '../../../utils/findingLifecycle';
import { SeverityTag } from '../primitives';
import {
  ABSENCE_LEVEL_LABELS,
  REVERIFY_MANUAL_CONFIRM_TEXT,
  absenceEvidenceExplanation,
  absenceEvidenceLabel,
  absenceEvidenceLevel,
  absenceLine,
  describeDisposeError,
  formatFullDateTime,
  pendingLocation,
  sortPendingRows,
  vulnerabilityHeadlineText,
} from './overviewModel';
import { usePendingAutoClose } from './overviewData';
import { useOverviewStyles } from './overviewStyles';

import type { ProjectFindingRow } from '../../../types/finding';
export type PendingReverifyPanelProps = {
  projectId: number;
  /** 可选：给了就用这些行；不给则组件自己调 listPendingAutoClose 拉取 */
  rows?: ProjectFindingRow[];
  /** 确认 / 驳回后回调受影响的台账 id */
  onChanged?: (ids: number[]) => void;
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
  /** 紧凑模式（嵌在队列分组里）：去掉外层卡片标题与内边距 */
  compact?: boolean;
};

/** 头部固定的一句：不随数据变化，紧凑模式也保留。 */
const HEADER_SENTENCE = '上次报出、本次未报出，系统不能确认已修复，需要你确认。';
const NO_PERMISSION_TEXT = '没有处置权限';
const PAGE_SIZE = 50;
const NO_ROWS: ProjectFindingRow[] = [];

const EVIDENCE_TAG_COLOR: Record<string, string> = { strong: 'cyan', medium: 'blue', weak: 'gold', unknown: 'default' };

const isBatchable = (row: ProjectFindingRow): boolean => {
  const level = absenceEvidenceLevel(row.absenceEvidenceCode);
  return level === 'strong' || level === 'medium';
};

/**
 * 待复核修复面板：上次报出、本次未报出的漏洞，由人确认"已修复"或"仍在"。
 * 系统只给证据等级和一句解释，不替人下结论；证据弱或无法判断时明确要求人工核对。
 */
export default function PendingReverifyPanel(props: PendingReverifyPanelProps): React.JSX.Element {
  const { projectId, rows: providedRows, onChanged, onOpenAudit, compact = false } = props;
  const styles = useOverviewStyles();
  const tokens = useThemeTokens();
  const canDispose = hasPermission('vulnerability:update_status');

  // 给了 rows 就用调用方的（队列分组、版本对比抽屉）；否则自己拉项目内全部疑似已修复
  const selfFetch = usePendingAutoClose({ projectId, active: providedRows === undefined });

  const [hiddenIds, setHiddenIds] = useState<number[]>([]);
  const [limit, setLimit] = useState(PAGE_SIZE);
  const [submitting, setSubmitting] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [confirmTarget, setConfirmTarget] = useState<ProjectFindingRow | null>(null);
  const [confirmRest, setConfirmRest] = useState(false);
  const [rejectTarget, setRejectTarget] = useState<ProjectFindingRow | null>(null);
  const [reason, setReason] = useState('');

  const selfRows = selfFetch.data;
  const visible = useMemo(
    () => sortPendingRows(providedRows ?? selfRows ?? NO_ROWS).filter((row) => row?.id != null && !hiddenIds.includes(row.id)),
    [providedRows, selfRows, hiddenIds]
  );
  const shown = visible.slice(0, limit);
  const restCount = Math.max(0, visible.length - shown.length);
  /** 还没有任何列表数据（首次加载中、或加载失败）时，计数写"—"而不是 0。 */
  const hasList = providedRows !== undefined || selfRows != null;

  const batchCandidates = useMemo(
    () => (confirmTarget ? visible.filter((row) => row.id !== confirmTarget.id && isBatchable(row)) : []),
    [confirmTarget, visible]
  );

  const afterChange = useCallback(
    (ids: number[]) => {
      setHiddenIds((prev) => [...prev, ...ids]);
      onChanged?.(ids);
    },
    [onChanged]
  );

  const submitConfirm = async (): Promise<void> => {
    if (!confirmTarget) return;
    const targets = confirmRest ? [confirmTarget, ...batchCandidates] : [confirmTarget];
    setSubmitting(true);
    setActionError(null);
    try {
      const results = await Promise.allSettled(targets.map((row) => confirmAutoClose(projectId, row.id)));
      const done: number[] = [];
      const failed: unknown[] = [];
      results.forEach((result, index) => {
        if (result.status === 'fulfilled') done.push(targets[index].id);
        else failed.push(result.reason);
      });
      if (done.length > 0) {
        afterChange(done);
        message.success(done.length === 1 ? '已确认为已修复' : `已确认 ${done.length} 条为已修复`);
      }
      if (failed.length > 0) {
        setActionError(`${describeDisposeError(failed[0])}${failed.length > 1 ? `（另有 ${failed.length - 1} 条同样没有成功）` : ''}`);
      }
      setConfirmTarget(null);
      setConfirmRest(false);
    } finally {
      setSubmitting(false);
    }
  };

  const submitReject = async (): Promise<void> => {
    const trimmed = reason.trim();
    if (!rejectTarget || !trimmed) return;
    setSubmitting(true);
    setActionError(null);
    try {
      await rejectAutoClose(projectId, rejectTarget.id, trimmed);
      afterChange([rejectTarget.id]);
      message.success('已记录：漏洞仍在，回到待处理');
      setRejectTarget(null);
      setReason('');
    } catch (err) {
      setActionError(describeDisposeError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const closeConfirm = (): void => {
    if (submitting) return;
    setConfirmTarget(null);
    setConfirmRest(false);
  };

  const openReject = (row: ProjectFindingRow): void => {
    setActionError(null);
    setReason('');
    setRejectTarget(row);
  };

  const closeReject = (): void => {
    if (submitting) return;
    setRejectTarget(null);
    setReason('');
  };

  const confirmLevel = confirmTarget ? absenceEvidenceLevel(confirmTarget.absenceEvidenceCode) : 'unknown';

  let body: React.ReactNode;
  if (providedRows === undefined && selfFetch.loading && !selfFetch.data) {
    body = (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <Skeleton active paragraph={{ rows: 1 }} />
        <Skeleton active paragraph={{ rows: 1 }} />
        <Skeleton active paragraph={{ rows: 1 }} />
      </div>
    );
  } else if (providedRows === undefined && selfFetch.error != null && !selfRows) {
    body = (
      <Alert
        type="error"
        showIcon
        title="待复核修复列表取不到"
        description={selfFetch.errorReason ?? undefined}
        action={
          <Button size="small" onClick={selfFetch.reload}>
            重试
          </Button>
        }
      />
    );
  } else if (visible.length === 0) {
    body = <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="没有待复核修复的条目" style={{ margin: '8px 0' }} />;
  } else {
    body = (
      <>
        {shown.map((row: ProjectFindingRow) => {
          const level = absenceEvidenceLevel(row.absenceEvidenceCode);
          const location = pendingLocation(row);
          const absence = absenceLine(row);
          const firstSeen = formatFullDateTime(row.firstSeenAt);
          const lastSeen = formatFullDateTime(row.lastSeenAt);
          const reopened = Number(row.regressionCount ?? 0) > 0 ? Number(row.regressionCount) : 0;
          const canAudit = Boolean(onOpenAudit) && row.snapshotId != null;
          const locationNode = (
            <span data-location style={{ ...styles.mono, fontSize: 12, color: tokens.color.text.secondary, wordBreak: 'break-all' }}>{location.text}</span>
          );
          return (
            <div key={row.id} data-finding-id={row.id} style={styles.row}>
              <div style={styles.rowHead}>
                <SeverityTag severity={row.severity} />
                <span style={{ ...styles.mono, fontSize: 12 }}>{row.vulnNo || `#${row.id}`}</span>
                <span style={{ minWidth: 0, wordBreak: 'break-word' }}>{vulnerabilityHeadlineText(row.title) || '未命名漏洞'}</span>
              </div>
              <div style={styles.rowHead}>
                <Typography.Text type="secondary" style={{ fontSize: 12, flex: 'none' }}>
                  落点
                </Typography.Text>
                {location.tooltip ? <Tooltip title={location.tooltip}>{locationNode}</Tooltip> : locationNode}
                {absence && (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {absence}
                  </Typography.Text>
                )}
              </div>
              <div style={styles.rowHead}>
                <Tag color={EVIDENCE_TAG_COLOR[level]} style={styles.tag}>
                  {absenceEvidenceLabel(row.absenceEvidenceCode, row.absenceEvidenceLabel)}
                  {/* 证据等级与结论不同时才并列（"落点文件已删除 · 证据强"）；"无法判断 · 无法判断"是同一句话，不重复 */}
                  {ABSENCE_LEVEL_LABELS[level] !== absenceEvidenceLabel(row.absenceEvidenceCode, row.absenceEvidenceLabel)
                    ? ` · ${ABSENCE_LEVEL_LABELS[level]}`
                    : ''}
                </Tag>
                <Typography.Text style={{ fontSize: 12 }}>{absenceEvidenceExplanation(row.absenceEvidenceCode)}</Typography.Text>
              </div>
              {(firstSeen || lastSeen || reopened > 0) && (
                <Typography.Text type="secondary" style={{ ...styles.tertiary, ...styles.mono }}>
                  {firstSeen ? `首次出现 ${firstSeen}` : ''}
                  {firstSeen && lastSeen ? ' · ' : ''}
                  {lastSeen ? `最近出现 ${lastSeen}` : ''}
                  {reopened > 0 ? `${firstSeen || lastSeen ? ' · ' : ''}已重开 ${reopened} 次` : ''}
                </Typography.Text>
              )}
              <div style={{ ...styles.rowHead, marginTop: 2 }}>
                <Tooltip title={canDispose ? undefined : NO_PERMISSION_TEXT}>
                  <Button size="small" type="primary" disabled={!canDispose} onClick={() => setConfirmTarget(row)}>
                    已修复
                  </Button>
                </Tooltip>
                <Tooltip title={canDispose ? undefined : NO_PERMISSION_TEXT}>
                  <Button size="small" disabled={!canDispose} onClick={() => openReject(row)}>
                    仍在…
                  </Button>
                </Tooltip>
                {canAudit && onOpenAudit && (
                  <Button size="small" type="link" style={styles.link} onClick={() => onOpenAudit({ findingId: row.id, snapshotId: row.snapshotId ?? null })}>
                    看证据
                  </Button>
                )}
              </div>
            </div>
          );
        })}
        {restCount > 0 && (
          <div style={{ padding: '10px 0 2px', display: 'flex', alignItems: 'center', gap: 12 }}>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              另有 {restCount} 条未展示
            </Typography.Text>
            <Button size="small" onClick={() => setLimit((value) => value + PAGE_SIZE)}>
              显示更多
            </Button>
          </div>
        )}
      </>
    );
  }

  return (
    <div style={compact ? undefined : styles.box}>
      {!compact && (
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginBottom: 2 }}>
          <h4 style={{ margin: 0, fontSize: 13, fontWeight: 600 }}>待复核修复</h4>
          <span style={{ ...styles.num, fontSize: 16 }}>{hasList ? visible.length : '—'}</span>
        </div>
      )}
      <Typography.Paragraph style={{ ...styles.muted, marginBottom: actionError ? 8 : 12 }}>{HEADER_SENTENCE}</Typography.Paragraph>
      {!canDispose && visible.length > 0 && (
        <Typography.Paragraph type="secondary" style={{ ...styles.tertiary, marginBottom: 8 }}>
          当前账号没有处置权限，只能查看。
        </Typography.Paragraph>
      )}
      {actionError && (
        <Alert
          type="error"
          showIcon
          title="处置没有成功"
          description={actionError}
          style={{ marginBottom: 12 }}
          action={
            <Button size="small" type="link" onClick={() => setActionError(null)}>
              关闭
            </Button>
          }
        />
      )}
      {body}

      <Modal
        open={confirmTarget != null}
        title="确认已修复"
        okText="确认已修复"
        cancelText="取消"
        width={560}
        confirmLoading={submitting}
        onCancel={closeConfirm}
        onOk={() => void submitConfirm()}
      >
        {confirmTarget && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={styles.rowHead}>
              <SeverityTag severity={confirmTarget.severity} />
              <span style={styles.mono}>{confirmTarget.vulnNo || `#${confirmTarget.id}`}</span>
              <span>{vulnerabilityHeadlineText(confirmTarget.title) || '未命名漏洞'}</span>
            </div>
            <Typography.Text type="secondary" style={{ fontSize: 12, wordBreak: 'break-all' }}>
              落点 {pendingLocation(confirmTarget).text}
            </Typography.Text>
            <Typography.Text style={{ fontSize: 12 }}>
              证据等级：{absenceEvidenceLabel(confirmTarget.absenceEvidenceCode, confirmTarget.absenceEvidenceLabel)} ·{' '}
              {ABSENCE_LEVEL_LABELS[confirmLevel]}
            </Typography.Text>
            <Typography.Text style={{ fontSize: 12 }}>{absenceEvidenceExplanation(confirmTarget.absenceEvidenceCode)}</Typography.Text>
            {(confirmLevel === 'weak' || confirmLevel === 'unknown') && (
              <Alert type="warning" showIcon title="需要人工确认" description={REVERIFY_MANUAL_CONFIRM_TEXT} />
            )}
            {isBatchable(confirmTarget) && batchCandidates.length > 0 && (
              <Checkbox checked={confirmRest} disabled={submitting} onChange={(event) => setConfirmRest(event.target.checked)}>
                同时确认本页其余证据强或中的 {batchCandidates.length} 条
              </Checkbox>
            )}
          </div>
        )}
      </Modal>

      <Modal
        open={rejectTarget != null}
        title="仍在：这条漏洞还没有修复"
        okText="提交"
        cancelText="取消"
        width={520}
        confirmLoading={submitting}
        okButtonProps={{ disabled: !reason.trim() }}
        onCancel={closeReject}
        onOk={() => void submitReject()}
      >
        {rejectTarget && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={styles.rowHead}>
              <SeverityTag severity={rejectTarget.severity} />
              <span style={styles.mono}>{rejectTarget.vulnNo || `#${rejectTarget.id}`}</span>
              <span>{vulnerabilityHeadlineText(rejectTarget.title) || '未命名漏洞'}</span>
            </div>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              证据等级：{absenceEvidenceLabel(rejectTarget.absenceEvidenceCode, rejectTarget.absenceEvidenceLabel)}
            </Typography.Text>
            <Input.TextArea
              rows={3}
              maxLength={REJECT_REASON_MAX_LENGTH}
              showCount
              value={reason}
              disabled={submitting}
              onChange={(event) => setReason(event.target.value)}
              placeholder={`请说明为什么判断它仍在（必填，${REJECT_REASON_MAX_LENGTH} 字以内）`}
            />
            <Alert type="info" showIcon title="提交后这条漏洞回到待处理。证据不升级时不会再次提醒。" />
          </div>
        )}
      </Modal>
    </div>
  );
}
