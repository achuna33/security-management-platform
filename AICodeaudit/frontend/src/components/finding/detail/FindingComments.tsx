import React, { useEffect, useState } from 'react';
import { Button, Input, Space, Typography } from 'antd';
import { addComment, listComments } from '../../../api/findings';
import type { FindingComment } from '../../../types/finding';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { formatDateTime } from '../../../utils/dateTime';
import { COMMENT_MAX_LENGTH } from './dispositionModel';
import { describeSubmitError } from './submitError';
import type { LedgerStatus } from './useFindingLedger';

const { Text } = Typography;

type CommentsState = {
  key: string;
  status: LedgerStatus;
  list: FindingComment[];
  error: string | null;
};

/**
 * 评论：listComments + addComment（Enter 提交，Shift + Enter 换行，≤2000 字）。
 * 未关联台账时显示「未关联台账，没有处置记录」。
 */
const FindingComments: React.FC<{
  projectId?: string | null;
  findingId?: number | null;
  canUpdate: boolean;
  /** 变化即重新取评论（流水刷新时一并刷新） */
  revision?: number;
  onChanged?: () => void;
}> = ({ projectId, findingId, canUpdate, revision = 0, onChanged }) => {
  const tokens = useThemeTokens();
  const linked = typeof findingId === 'number' && findingId > 0 && !!projectId;
  const key = linked ? `${projectId}|${findingId}|${revision}` : '';
  const [state, setState] = useState<CommentsState>({ key: '', status: 'idle', list: [], error: null });
  const [draft, setDraft] = useState('');
  const [sending, setSending] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    if (!key) return;
    let cancelled = false;
    void listComments(projectId as string, findingId as number)
      .then((list) => {
        if (!cancelled) setState({ key, status: 'ready', list: Array.isArray(list) ? list : [], error: null });
      })
      .catch((err: unknown) => {
        if (!cancelled) setState({ key, status: 'error', list: [], error: describeSubmitError(err, '评论加载失败') });
      });
    return () => {
      cancelled = true;
    };
  }, [key, projectId, findingId]);

  const submit = async () => {
    const content = draft.trim();
    if (!content || sending) return;
    if (content.length > COMMENT_MAX_LENGTH) {
      setSubmitError(`评论不超过 ${COMMENT_MAX_LENGTH} 字`);
      return;
    }
    setSending(true);
    setSubmitError(null);
    try {
      await addComment(projectId as string, findingId as number, content);
      setDraft('');
      onChanged?.();
    } catch (err) {
      setSubmitError(err instanceof Error && err.message ? err.message : describeSubmitError(err, '评论提交失败'));
    } finally {
      setSending(false);
    }
  };

  const current = state.key === key ? state : { ...state, status: 'loading' as LedgerStatus, list: [] };

  if (!linked) {
    return <Text type="secondary" style={{ fontSize: 12 }}>未关联台账，没有处置记录</Text>;
  }

  return (
    <div>
      {current.status === 'loading' && <Text type="secondary" style={{ fontSize: 12 }}>评论加载中…</Text>}
      {current.status === 'error' && (
        <Text type="danger" style={{ fontSize: 12 }}>{current.error ?? '评论加载失败'}</Text>
      )}
      {current.status === 'ready' && current.list.length === 0 && (
        <Text type="secondary" style={{ fontSize: 12 }}>暂无评论</Text>
      )}
      {current.list.map((comment) => (
        <div
          key={comment.id}
          style={{ padding: '5px 0', borderTop: `1px solid ${tokens.color.border.divider}`, fontSize: 12, lineHeight: '20px' }}
        >
          <span style={{ color: tokens.color.text.tertiary, fontVariantNumeric: 'tabular-nums', fontSize: 11, fontFamily: 'var(--font-mono, ui-monospace, monospace)' }}>
            {formatDateTime(comment.createdAt)}
          </span>
          <span style={{ color: tokens.color.text.secondary, marginLeft: 8 }}>{comment.authorUsername || '未知用户'}</span>
          <div style={{ color: tokens.color.text.primary, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{comment.content}</div>
        </div>
      ))}

      {canUpdate ? (
        <div style={{ marginTop: 8 }}>
          <Input.TextArea
            value={draft}
            autoSize={{ minRows: 2, maxRows: 5 }}
            maxLength={COMMENT_MAX_LENGTH}
            placeholder="写下复核意见或处置说明（Enter 提交，Shift + Enter 换行）"
            disabled={sending}
            onChange={(event) => setDraft(event.target.value)}
            onPressEnter={(event) => {
              if (event.shiftKey) return;
              event.preventDefault();
              void submit();
            }}
          />
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 4 }}>
            <Space size={4}>
              <Button size="small" type="primary" loading={sending} disabled={!draft.trim()} onClick={() => void submit()}>
                提交
              </Button>
              {submitError && <Text type="danger" style={{ fontSize: 12 }}>{submitError}</Text>}
            </Space>
            <span style={{ marginLeft: 'auto', fontSize: 11, color: tokens.color.text.tertiary, fontVariantNumeric: 'tabular-nums' }}>
              {draft.length}/{COMMENT_MAX_LENGTH}
            </span>
          </div>
        </div>
      ) : (
        <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 6 }}>没有处置权限，不能发表评论</Text>
      )}
    </div>
  );
};

export default FindingComments;
