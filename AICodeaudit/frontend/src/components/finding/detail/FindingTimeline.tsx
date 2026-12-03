import React, { useMemo, useState } from 'react';
import { Button, Tag, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { formatDateTime } from '../../../utils/dateTime';
import { vulnerabilityStatusLabel } from '../../../utils/vulnerabilityStatus';
import type { FindingActivity } from '../../../types/finding';
import {
  activityActionLabel,
  activityStatusChange,
  parseActivitySnapshot,
  sortActivityDesc,
} from './dispositionModel';
import type { ActivityState } from './useFindingLedger';

const { Text } = Typography;

const MONO = 'var(--font-mono, ui-monospace, monospace)';
const PAGE_SIZE = 8;

/** 流水条目的备注：快照里的 remark / reason / content / note，取与变更前不同的那段。 */
const remarkOf = (activity: FindingActivity): string | null => {
  const before = parseActivitySnapshot(activity.beforeJson);
  const after = parseActivitySnapshot(activity.afterJson);
  const pick = (snapshot: Record<string, unknown> | null): string | null => {
    if (!snapshot) return null;
    for (const key of ['remark', 'reason', 'content', 'note']) {
      const value = snapshot[key];
      if (typeof value === 'string' && value.trim()) return value.trim();
    }
    return null;
  };
  const afterText = pick(after);
  if (!afterText) return pick(before);
  if (afterText === pick(before)) return null;
  return afterText;
};

/**
 * 处置流水：读 listActivity，倒序；每行时间、操作人、动作中文化、前后状态、备注。
 * 词表外的动作显示原值并加灰色样式。未关联台账时显示「未关联台账，没有处置记录」。
 */
const FindingTimeline: React.FC<{ state: ActivityState }> = ({ state }) => {
  const tokens = useThemeTokens();
  const [expanded, setExpanded] = useState(false);
  const sorted = useMemo(() => sortActivityDesc(state.activities), [state.activities]);

  const muted = { fontSize: 12, color: tokens.color.text.tertiary };

  if (state.status === 'idle') {
    return <Text type="secondary" style={{ fontSize: 12 }}>未关联台账，没有处置记录</Text>;
  }
  if (state.status === 'loading') {
    return <Text type="secondary" style={{ fontSize: 12 }}>处置流水加载中…</Text>;
  }
  if (state.status === 'error') {
    return <Text type="danger" style={{ fontSize: 12 }}>{state.error ?? '处置流水加载失败'}</Text>;
  }
  if (sorted.length === 0) {
    return <Text type="secondary" style={{ fontSize: 12 }}>暂无处置流水</Text>;
  }

  const rows = expanded ? sorted : sorted.slice(0, PAGE_SIZE);

  return (
    <div>
      {rows.map((activity) => {
        const label = activityActionLabel(activity.action);
        const change = activityStatusChange(activity);
        const remark = remarkOf(activity);
        return (
          <div
            key={activity.id}
            style={{ display: 'flex', gap: 8, alignItems: 'flex-start', padding: '5px 0', borderTop: `1px solid ${tokens.color.border.divider}` }}
          >
            <span style={{ ...muted, width: 122, flex: 'none', fontFamily: MONO, fontVariantNumeric: 'tabular-nums', fontSize: 11, lineHeight: '20px' }}>
              {formatDateTime(activity.createdAt)}
            </span>
            <div style={{ flex: 1, minWidth: 0, fontSize: 12, lineHeight: '20px', color: tokens.color.text.primary, wordBreak: 'break-word' }}>
              {label ? (
                <span>{label}</span>
              ) : (
                <Tag style={{ margin: 0, fontSize: 11, lineHeight: '18px', color: tokens.color.text.tertiary }}>
                  {activity.action || '未知动作'}
                </Tag>
              )}
              {change && (change.before || change.after) && (
                <span style={{ color: tokens.color.text.secondary, fontVariantNumeric: 'tabular-nums' }}>
                  {' '}· {change.before ? vulnerabilityStatusLabel(change.before) : '—'} → {change.after ? vulnerabilityStatusLabel(change.after) : '—'}
                </span>
              )}
              {activity.operatorUsername && (
                <span style={{ color: tokens.color.text.tertiary }}> · {activity.operatorUsername}</span>
              )}
              {activity.auditTaskId != null && (
                <span style={{ color: tokens.color.text.tertiary }}> · 任务 #{activity.auditTaskId}</span>
              )}
              {remark && <div style={{ color: tokens.color.text.secondary, whiteSpace: 'pre-wrap' }}>备注：{remark}</div>}
            </div>
          </div>
        );
      })}
      {sorted.length > PAGE_SIZE && (
        <Button type="link" size="small" style={{ padding: 0, marginTop: 4 }} onClick={() => setExpanded((value) => !value)}>
          {expanded ? '收起' : `展开全部（${sorted.length}）`}
        </Button>
      )}
    </div>
  );
};

export default FindingTimeline;
