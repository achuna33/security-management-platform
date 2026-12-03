import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Descriptions, Drawer, Input, Space, Spin, Tag, Tooltip, Typography, message } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { listActivity, listComments, listFindings } from '../../../api/findings';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import type { FindingActivity, FindingComment } from '../../../types/finding';
import { formatDateTime } from '../../../utils/dateTime';
import { explainRank, notifyStatusShown } from '../../../utils/nextStep';
import { formatReviewReason } from '../../../utils/reviewReason';
import { vulnerabilityStatusLabel } from '../../../utils/vulnerabilityStatus';
import {
  AiConclusionTag,
  NextStepTag,
  SeverityTag,
  StatusTag,
  SyncStatusTag,
  VerdictTag,
} from '../primitives';
import { findingLocation, pathSummary, reachLabel } from '../primitives/labels';
import RowActions from './RowActions';
import { useQueueActionContext } from './queueActionContext';
import { aiConclusionStale, findingNumber, overdueDays, rowHeadline, stepGroup, toScopeRow } from './queueModel';
import { monoStyle, numericStyle } from './queueStyles';
import {
  activityActionLabel,
  describeActionError,
  EVIDENCE_LEVEL_LABELS,
  explainAbsenceEvidence,
  NO_SNAPSHOT_AI_TOOLTIP,
  NO_SNAPSHOT_TOOLTIP,
} from './queueVocabulary';

export type DrawerPager = { index: number; total: number; onPrev: () => void; onNext: () => void };

type FindingDrawerProps = {
  projectId: number;
  findingId: number | null;
  /** 已在范围内时直接给行，省一次请求；不在范围内（如看板卡片）时由抽屉自己取 */
  row: ScopeRow | null | undefined;
  aiAuditEnabled: boolean;
  today: Date;
  /** 处置后递增，用来重新拉取流水与评论 */
  version: number;
  zIndex?: number;
  onClose: () => void;
  /** 抽样核对：逐条翻看 */
  pager?: DrawerPager | null;
};

const AI_FINAL_REVIEW_TEXT = 'AI 结论辅助判断，高危漏洞需人工终审。';

const statusOf = (json?: string | null): string | null => {
  if (!json) return null;
  try {
    const parsed = JSON.parse(json) as { status?: string } | null;
    return typeof parsed?.status === 'string' ? parsed.status : null;
  } catch {
    return null;
  }
};

const describeActivity = (item: FindingActivity): string => {
  const action = activityActionLabel(item.action);
  const before = statusOf(item.beforeJson);
  const after = statusOf(item.afterJson);
  if (before && after && before !== after) {
    return `${action}：${vulnerabilityStatusLabel(before)} → ${vulnerabilityStatusLabel(after)}`;
  }
  if (!before && after) return `${action}：→ ${vulnerabilityStatusLabel(after)}`;
  return action;
};

const sectionTitle = (tokens: ReturnType<typeof useThemeTokens>): React.CSSProperties => ({
  fontSize: 12,
  fontWeight: 600,
  color: tokens.color.text.secondary,
  marginBottom: 6,
  letterSpacing: 0.2,
});

/**
 * 轻详情抽屉：不离开队列就能看到一条台账的完整判断信息并就地处置。
 * 行数据、流水、评论各自独立加载、独立出错；证据弱时明说「无法区分真修复与检测丢失」。
 */
const FindingDrawer: React.FC<FindingDrawerProps> = (props) => (
  <Drawer
    open={props.findingId != null}
    onClose={props.onClose}
    width={640}
    zIndex={props.zIndex}
    destroyOnHidden
    title={props.findingId != null ? <DrawerTitle {...props} /> : null}
    extra={props.pager && props.findingId != null ? <Pager {...props.pager} /> : null}
  >
    {props.findingId != null && <DrawerBody key={props.findingId} {...props} />}
  </Drawer>
);

const Pager: React.FC<DrawerPager> = ({ index, total, onPrev, onNext }) => (
  <Space size={4}>
    <Typography.Text type="secondary" style={{ ...numericStyle, fontSize: 12 }}>
      抽样核对 {index + 1}/{total}
    </Typography.Text>
    <Button size="small" disabled={index <= 0} onClick={onPrev}>
      上一条
    </Button>
    <Button size="small" disabled={index >= total - 1} onClick={onNext}>
      下一条
    </Button>
  </Space>
);

const DrawerTitle: React.FC<FindingDrawerProps> = ({ row, findingId }) => (
  <Space size={8} wrap>
    <SeverityTag severity={row?.severity} />
    <span>{row ? rowHeadline(row) : '漏洞详情'}</span>
    {row && (
      <Typography.Text style={{ ...monoStyle, fontSize: 12 }} type="secondary">
        {findingNumber(row)}
      </Typography.Text>
    )}
    {!row && (
      <Typography.Text style={{ ...monoStyle, fontSize: 12 }} type="secondary">
        #{findingId}
      </Typography.Text>
    )}
  </Space>
);

const DrawerBody: React.FC<FindingDrawerProps> = ({ projectId, findingId, row: providedRow, aiAuditEnabled, today, version, pager, onClose }) => {
  const tokens = useThemeTokens();
  const actions = useQueueActionContext();
  const [fetched, setFetched] = useState<ScopeRow | null>(null);
  const [rowError, setRowError] = useState<string | null>(null);
  const [activity, setActivity] = useState<FindingActivity[]>([]);
  const [activityLoading, setActivityLoading] = useState(false);
  const [activityError, setActivityError] = useState<string | null>(null);
  const [comments, setComments] = useState<FindingComment[]>([]);
  const [commentsLoading, setCommentsLoading] = useState(false);
  const [commentsError, setCommentsError] = useState<string | null>(null);
  const [draft, setDraft] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const id = findingId as number;

  const row = providedRow && providedRow.id === id ? providedRow : fetched;

  const loadRow = useCallback(async () => {
    setRowError(null);
    try {
      const res = await listFindings(projectId, { ids: [id], size: 1 });
      const item = res?.items?.find((candidate) => candidate.id === id);
      setFetched(
        item
          ? toScopeRow(item, {
              aiAuditEnabled: item.aiAuditEnabled ?? aiAuditEnabled,
              notifyApplicable: res?.notifyApplicable === true,
            })
          : null
      );
      if (!item) setRowError('台账里没有找到这条漏洞');
    } catch (err) {
      setRowError(describeActionError(err, '加载详情失败'));
    }
  }, [projectId, id, aiAuditEnabled]);

  const loadActivity = useCallback(async () => {
    setActivityLoading(true);
    setActivityError(null);
    try {
      setActivity((await listActivity(projectId, id)) ?? []);
    } catch (err) {
      setActivityError(describeActionError(err, '加载处置流水失败'));
    } finally {
      setActivityLoading(false);
    }
  }, [projectId, id]);

  const loadComments = useCallback(async () => {
    setCommentsLoading(true);
    setCommentsError(null);
    try {
      setComments((await listComments(projectId, id)) ?? []);
    } catch (err) {
      setCommentsError(describeActionError(err, '加载评论失败'));
    } finally {
      setCommentsLoading(false);
    }
  }, [projectId, id]);

  useEffect(() => {
    if (!(providedRow && providedRow.id === id)) void loadRow();
  }, [providedRow, id, loadRow]);

  useEffect(() => {
    void loadActivity();
    void loadComments();
  }, [loadActivity, loadComments, version]);

  const submitComment = async (): Promise<void> => {
    const content = draft.trim();
    if (!content) return;
    setSubmitting(true);
    try {
      const result = await actions.addComment(projectId, id, content);
      if (result.ok) {
        setDraft('');
        void loadComments();
        void loadActivity();
      } else {
        message.error(result.error ?? '评论失败');
      }
    } finally {
      setSubmitting(false);
    }
  };

  if (!row) {
    return (
      <Spin spinning={!rowError}>
        {rowError ? (
          <Alert type="error" showIcon title={rowError} action={<Button size="small" onClick={() => void loadRow()}>重试</Button>} />
        ) : (
          <div style={{ height: 160 }} />
        )}
      </Spin>
    );
  }

  const status = row.status || 'open';
  const location = findingLocation(row);
  const paths = pathSummary(row.pathTotal, row.pathCompleted);
  const stale = aiConclusionStale(row);
  const reviewReason = formatReviewReason(row.reviewReasonCode);
  const evidence = explainAbsenceEvidence(row);
  const audit = actions.canOpenAudit(row);
  const isPending = status === 'fixed_candidate';
  const canReaudit = row.snapshotId != null;
  const levelColor = evidence.level === 'strong' ? 'green' : evidence.level === 'medium' ? 'blue' : evidence.level === 'weak' ? 'warning' : 'default';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <Space size={4} wrap>
        <StatusTag status={status} resolutionType={row.resolutionType} regressionCount={row.regressionCount} />
        <NextStepTag step={row.step.step} note={row.step.note} bucket={row.step.reasonBucket} />
        {status === 'confirmed' && notifyStatusShown(row) && (
          <SyncStatusTag status={row.vulnOpsSyncStatus} error={row.vulnOpsLastSyncError} />
        )}
      </Space>

      <div
        style={{
          padding: '10px 12px',
          border: `1px solid ${tokens.color.border.subtle}`,
          borderRadius: tokens.radius.md,
          background: tokens.color.bg.surface,
        }}
      >
        {/* 主按钮跟这条漏洞自己的下一步走（去发起扫描 / 通报… / 发起复测…），与它从哪个分组、哪张表点进来无关 */}
        <RowActions row={row} group={stepGroup(row.step.step)} layout="inline" />
        {isPending && (
          <Typography.Text type="secondary" style={{ display: 'block', marginTop: 6, fontSize: 12 }}>
            这条漏洞待复核修复：请在「待复核修复」分组里确认已修复或仍在。
          </Typography.Text>
        )}
        {!actions.canDispose && (
          <Typography.Text type="secondary" style={{ display: 'block', marginTop: 6, fontSize: 12 }}>
            没有处置权限，当前为只读。
          </Typography.Text>
        )}
        {!audit.ok && (
          <Typography.Text type="secondary" style={{ display: 'block', marginTop: 6, fontSize: 12 }}>
            看证据不可用：{audit.reason === NO_SNAPSHOT_TOOLTIP ? NO_SNAPSHOT_TOOLTIP : audit.reason}
          </Typography.Text>
        )}
      </div>

      <section>
        <div style={sectionTitle(tokens)}>位置与路径</div>
        <Descriptions
          size="small"
          column={1}
          items={[
            {
              key: 'location',
              label: '位置',
              children: (
                <Tooltip title={location.exact ? location.text : location.text === '位置未记录' ? '位置未记录' : '位置来自标题解析，没有文件路径'}>
                  <span style={{ ...monoStyle, fontSize: 12 }}>{location.text}</span>
                </Tooltip>
              ),
            },
            {
              key: 'path',
              label: '污点路径',
              children: (
                <span style={numericStyle}>
                  {paths ?? (row.pathTotal ? `${row.pathTotal} 条污点路径` : '没有路径信息')}
                  {row.chainCount ? ` · 链路行 ${row.chainCount}` : ''}
                </span>
              ),
            },
            { key: 'reach', label: '可达性', children: reachLabel(row.inputSourceMark) },
          ]}
        />
      </section>

      <section>
        <div style={sectionTitle(tokens)}>AI 结论</div>
        <Space size={4} wrap style={{ marginBottom: 6 }}>
          <AiConclusionTag verdict={row.step.ai} />
          {row.step.ai !== 'unaudited' && row.aiAuditConclusion && (
            <Typography.Text style={{ fontSize: 12 }}>{row.aiAuditConclusion}</Typography.Text>
          )}
        </Space>
        {reviewReason && (
          <Typography.Paragraph style={{ fontSize: 12, marginBottom: 6 }}>
            复核原因：{reviewReason}
          </Typography.Paragraph>
        )}
        <Typography.Text type="secondary" style={{ display: 'block', fontSize: 12, ...numericStyle }}>
          {row.step.ai === 'unaudited'
            ? aiAuditEnabled
              ? '未审计'
              : '未审计（项目未开启 AI 审计）'
            : row.aiAuditedTaskId != null
              ? `审计于任务 #${row.aiAuditedTaskId}`
              : '没有记录这条结论所基于的扫描任务'}
        </Typography.Text>
        {stale && (
          <Alert
            type="warning"
            showIcon
            style={{ marginTop: 8 }}
            title={`结论可能过期：此结论基于任务 #${row.aiAuditedTaskId} 的代码，该漏洞在任务 #${row.lastSeenTaskId} 再次报出`}
            action={
              <Tooltip title={canReaudit ? undefined : NO_SNAPSHOT_AI_TOOLTIP}>
                <span>
                  <Button size="small" disabled={!canReaudit || actions.auditingIds.has(row.snapshotId ?? -1)} onClick={() => actions.startAiAudit([row])}>
                    重新审计
                  </Button>
                </span>
              </Tooltip>
            }
          />
        )}
        <Typography.Text type="secondary" style={{ display: 'block', marginTop: 6, fontSize: 12 }}>
          {AI_FINAL_REVIEW_TEXT}
        </Typography.Text>
      </section>

      <section>
        <div style={sectionTitle(tokens)}>引擎判定</div>
        <Space size={6} wrap>
          <VerdictTag verdict={row.step.engine} confidence={row.confidenceScore} />
          {row.step.ai === 'unaudited' && row.step.note && (
            <Tooltip title={row.step.note}>
              <Tag style={{ margin: 0, fontSize: 11 }}>{row.step.note}</Tag>
            </Tooltip>
          )}
        </Space>
        <Typography.Text type="secondary" style={{ display: 'block', marginTop: 6, fontSize: 12 }}>
          排序依据：{explainRank(row, row.step).join(' · ')}
        </Typography.Text>
      </section>

      <section>
        <div style={sectionTitle(tokens)}>出现记录</div>
        <Descriptions
          size="small"
          column={2}
          items={[
            { key: 'first', label: '首次出现', children: <span style={monoStyle}>{formatDateTime(row.firstSeenAt)}</span> },
            { key: 'last', label: '最近出现', children: <span style={monoStyle}>{formatDateTime(row.lastSeenAt)}</span> },
            { key: 'count', label: '出现次数', children: <span style={numericStyle}>{row.occurrenceCount ?? '—'}</span> },
            { key: 'regress', label: '已重开次数', children: <span style={numericStyle}>{row.regressionCount ?? 0}</span> },
            { key: 'assignee', label: '负责人', children: row.assigneeName || '未指派' },
            {
              key: 'due',
              label: '截止日期',
              children: row.dueDate ? (
                <span style={{ ...monoStyle, ...numericStyle, color: row.overdue ? tokens.color.status.error : undefined }}>
                  {row.dueDate.slice(0, 10)}
                  {row.overdue ? ` · 逾期 ${overdueDays(row, today)} 天` : ''}
                </span>
              ) : (
                '无'
              ),
            },
          ]}
        />
      </section>

      {(isPending || row.absenceEvidenceLabel) && (
        <section>
          <div style={sectionTitle(tokens)}>证据等级</div>
          <Space size={6} wrap>
            <Tag color={levelColor} style={{ margin: 0 }}>
              {EVIDENCE_LEVEL_LABELS[evidence.level]}
            </Tag>
            <Typography.Text style={{ fontSize: 12 }}>{evidence.label}</Typography.Text>
            {isPending && (
              <Typography.Text type="secondary" style={{ ...numericStyle, fontSize: 12 }}>
                连续未报出 {row.absentCount ?? 0} 次
              </Typography.Text>
            )}
          </Space>
          <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginTop: 6, marginBottom: 0 }}>
            {evidence.text}。
          </Typography.Paragraph>
        </section>
      )}

      <section>
        <div style={sectionTitle(tokens)}>处置流水</div>
        {activityError ? (
          <Alert type="error" showIcon title={activityError} action={<Button size="small" icon={<ReloadOutlined />} onClick={() => void loadActivity()} />} />
        ) : activityLoading && activity.length === 0 ? (
          <Spin />
        ) : activity.length === 0 ? (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            还没有处置记录
          </Typography.Text>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {activity.map((item) => (
              <div key={item.id} style={{ display: 'flex', gap: 8, alignItems: 'baseline', fontSize: 12 }}>
                <span style={{ ...monoStyle, ...numericStyle, color: tokens.color.text.tertiary, flex: 'none' }}>{formatDateTime(item.createdAt)}</span>
                <span style={{ flex: '1 1 auto', minWidth: 0 }}>{describeActivity(item)}</span>
                <span style={{ color: tokens.color.text.secondary, flex: 'none' }}>{item.operatorUsername || '系统'}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      <section>
        <div style={sectionTitle(tokens)}>评论</div>
        {commentsError ? (
          <Alert type="error" showIcon title={commentsError} action={<Button size="small" icon={<ReloadOutlined />} onClick={() => void loadComments()} />} />
        ) : commentsLoading && comments.length === 0 ? (
          <Spin />
        ) : comments.length === 0 ? (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            还没有评论
          </Typography.Text>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {comments.map((item) => (
              <div key={item.id} style={{ padding: '6px 10px', border: `1px solid ${tokens.color.border.subtle}`, borderRadius: tokens.radius.sm }}>
                <div style={{ display: 'flex', gap: 8, fontSize: 12, color: tokens.color.text.secondary }}>
                  <span>{item.authorUsername || '匿名'}</span>
                  <span style={{ ...monoStyle, ...numericStyle }}>{formatDateTime(item.createdAt)}</span>
                </div>
                <div style={{ fontSize: 12, marginTop: 2, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{item.content}</div>
              </div>
            ))}
          </div>
        )}
        {actions.canDispose ? (
          <div style={{ marginTop: 8 }}>
            <Input.TextArea
              rows={2}
              maxLength={500}
              showCount
              value={draft}
              placeholder="添加评论（记录判断依据、沟通结论）"
              onChange={(event) => setDraft(event.target.value)}
            />
            <div style={{ marginTop: 6, textAlign: 'right' }}>
              <Button size="small" type="primary" disabled={!draft.trim()} loading={submitting} onClick={() => void submitComment()}>
                添加评论
              </Button>
            </div>
          </div>
        ) : (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            没有处置权限，不能添加评论。
          </Typography.Text>
        )}
      </section>

      {pager && (
        <div style={{ textAlign: 'center' }}>
          <Button type="link" onClick={onClose}>
            完成核对，回到批量误报
          </Button>
        </div>
      )}
    </div>
  );
};

export default FindingDrawer;
