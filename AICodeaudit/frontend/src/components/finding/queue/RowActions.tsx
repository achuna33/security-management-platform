import React, { useMemo } from 'react';
import { Button, Dropdown, Tooltip } from 'antd';
import type { MenuProps } from 'antd';
import { DownOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import { useQueueActionContext, type ActionKind } from './queueActionContext';
import { DIVERGENT_HINT, NEEDS_HUMAN_HINT, NO_SNAPSHOT_AI_TOOLTIP } from './queueVocabulary';
import { vulnerabilityStatusLabel } from '../../../utils/vulnerabilityStatus';
import { UPDATE_STATUS_PERMISSION_NAME } from '../../../utils/permissionDisplay';
import { lineStyle } from './queueStyles';
import type { QueueGroup } from './queueTypes';

type RowActionsProps = {
  row: ScopeRow;
  group: QueueGroup | null;
  /** table：两行（主按钮与看证据在上，其余在下）；inline：抽屉里的一行 */
  layout?: 'table' | 'inline';
};

const DISPOSED_STATUSES = new Set(['confirmed', 'false_positive', 'ignored', 'risk_accepted']);
const FALSE_POSITIVE_STATUSES = new Set(['open', 'confirmed', 'fixed_candidate']);

/**
 * 行内动作：主按钮随分组变化（优先确认→确认并指派；待通报→通报…；待复测→去发起扫描；
 * 通报后待跟进→发起复测…；疑似误报→标为误报；待 AI 审计→发起 AI 审计），
 * 有分歧与需人工判断没有主按钮，已结案只有详情与看证据。确认是 1 击；误报、指派、更多各 1 击打开弹窗。
 * 没有处置权限时全部处置入口不出现，只留「详情」与「看证据」。
 */
const RowActions: React.FC<RowActionsProps> = ({ row, group, layout = 'table' }) => {
  const tokens = useThemeTokens();
  const {
    canDispose,
    requestAction,
    openDrawer,
    canOpenAudit,
    openAudit,
    startAiAudit,
    auditingIds,
    confirmRow,
    confirmingIds,
    acceptSuggestion,
    requestScan,
  } = useQueueActionContext();
  const status = row.status || 'open';
  const step = group?.kind === 'step' ? group.step : null;
  const audit = canOpenAudit(row);
  const auditing = row.snapshotId != null && auditingIds.has(row.snapshotId);
  const confirming = confirmingIds.has(row.id);
  const isOpen = status === 'open';
  const hint = step === 'divergent' ? DIVERGENT_HINT : step === 'needs_human' ? NEEDS_HUMAN_HINT : null;

  const small = { size: 'small' as const };

  const primary: React.ReactNode = (() => {
    if (!canDispose) return null;
    if (step === 'priority_confirm' && isOpen) {
      return (
        <Button {...small} type="primary" onClick={() => requestAction('confirm_assign', [row])}>
          确认并指派
        </Button>
      );
    }
    if (step === 'pending_notify' && status === 'confirmed') {
      return (
        <Button {...small} type="primary" onClick={() => requestAction('notify', [row])}>
          通报…
        </Button>
      );
    }
    if (step === 'pending_retest' && status === 'confirmed') {
      return (
        <Tooltip title={requestScan ? '复测名单等着复测扫描：去发起一次扫描来验证这次修复' : '当前页面没有「发起扫描」的去处'}>
          <span>
            <Button {...small} type="primary" disabled={!requestScan} onClick={() => requestScan?.()}>
              去发起扫描
            </Button>
          </span>
        </Tooltip>
      );
    }
    if (step === 'follow_up' && status === 'confirmed') {
      return (
        <Tooltip title="等整改；修好后发起复测验证">
          <Button {...small} type="primary" onClick={() => requestAction('retest', [row])}>
            发起复测…
          </Button>
        </Tooltip>
      );
    }
    if (step === 'suspected_fp' && FALSE_POSITIVE_STATUSES.has(status)) {
      return (
        <Button {...small} type="primary" danger onClick={() => requestAction('false_positive', [row])}>
          标为误报
        </Button>
      );
    }
    if (step === 'pending_ai') {
      return (
        <Tooltip title={row.snapshotId == null ? NO_SNAPSHOT_AI_TOOLTIP : auditing ? 'AI 审计进行中' : undefined}>
          <span>
            <Button
              {...small}
              type="primary"
              disabled={row.snapshotId == null || auditing}
              loading={auditing}
              onClick={() => startAiAudit([row])}
            >
              发起 AI 审计
            </Button>
          </span>
        </Tooltip>
      );
    }
    return null;
  })();

  // 主按钮已经覆盖的动作不再在第二行重复出现（确认并指派 ⊇ 确认 / 指派；标为误报 ⊇ 误报…），
  // 否则两行按钮在 236px 的操作列里放不下会被截断
  const primaryIsConfirm = canDispose && step === 'priority_confirm' && isOpen;
  const primaryIsFalsePositive = canDispose && step === 'suspected_fp' && FALSE_POSITIVE_STATUSES.has(status);

  const confirmButton =
    canDispose && isOpen && !primaryIsConfirm ? (
      <Button {...small} disabled={confirming} loading={confirming} onClick={() => confirmRow(row)}>
        确认
      </Button>
    ) : null;

  const falsePositiveButton =
    canDispose && FALSE_POSITIVE_STATUSES.has(status) && !primaryIsFalsePositive ? (
      <Button {...small} danger onClick={() => requestAction('false_positive', [row])}>
        误报…
      </Button>
    ) : null;

  const assignButton = canDispose ? (
    <Button {...small} onClick={() => requestAction('assign', [row])}>
      指派…
    </Button>
  ) : null;

  const hasAiConclusion = row.step.ai !== 'unaudited';
  const canAccept = canDispose && Boolean(row.aiSuggestedStatus) && row.aiSuggestedStatus !== status;
  const moreItems = useMemo<MenuProps['items']>(() => {
    if (!canDispose) return [];
    const tip = (label: string, enabled: boolean, reason: string): React.ReactNode =>
      enabled ? label : <Tooltip title={reason}><span style={{ color: tokens.color.text.tertiary }}>{label}</span></Tooltip>;
    const items: MenuProps['items'] = [];
    if (canAccept) {
      items.push({
        key: 'accept',
        label: (
          <Tooltip title={`AI 建议标记为「${vulnerabilityStatusLabel(row.aiSuggestedStatus)}」，点击即采纳`}>
            <span>采纳 AI 建议（{vulnerabilityStatusLabel(row.aiSuggestedStatus)}）</span>
          </Tooltip>
        ),
      });
    }
    items.push(
      {
        key: 'assign',
        label: '指派 / 改截止日期…',
      },
      {
        key: 'ignore',
        label: tip('已忽略…', isOpen || status === 'confirmed', '只有待处理或已确认的漏洞可以标为已忽略'),
        disabled: !(isOpen || status === 'confirmed'),
      },
      {
        key: 'risk_accept',
        label: tip('风险接受…', isOpen || status === 'confirmed', '只有待处理或已确认的漏洞可以风险接受'),
        disabled: !(isOpen || status === 'confirmed'),
      },
      {
        key: 'retest',
        label: tip('发起复测…', status === 'confirmed', '先确认漏洞，再发起复测'),
        disabled: status !== 'confirmed',
      },
      {
        key: 'dissent',
        label: tip('不认同 AI…', hasAiConclusion, '没有 AI 结论，无从谈起不认同'),
        disabled: !hasAiConclusion,
      },
      {
        key: 'mark_fixed',
        label: tip('标记已修复（未经复测）…', isOpen || status === 'confirmed', '只有待处理或已确认的漏洞可以标记已修复'),
        disabled: !(isOpen || status === 'confirmed'),
      },
      {
        key: 'reopen',
        label: tip('重开…', status === 'fixed', '只有已修复的漏洞可以重开'),
        disabled: status !== 'fixed',
      },
      {
        key: 'revert',
        label: tip('撤销处置…', DISPOSED_STATUSES.has(status), '只有已处置且未修复的漏洞可以撤销处置'),
        disabled: !DISPOSED_STATUSES.has(status),
      },
      { type: 'divider' },
      { key: 'detail', label: '评论 / 流水' }
    );
    return items;
  }, [canDispose, canAccept, hasAiConclusion, isOpen, row.aiSuggestedStatus, status, tokens.color.text.tertiary]);

  const onMenuClick: MenuProps['onClick'] = ({ key }) => {
    if (key === 'accept') {
      acceptSuggestion(row);
      return;
    }
    if (key === 'detail') {
      openDrawer(row.id);
      return;
    }
    const kinds: Record<string, ActionKind> = {
      assign: 'assign',
      ignore: 'ignore',
      risk_accept: 'risk_accept',
      retest: 'retest',
      dissent: 'dissent_ai',
      mark_fixed: 'mark_fixed',
      reopen: 'reopen',
      revert: 'revert',
    };
    const kind = kinds[key];
    if (kind) requestAction(kind, [row]);
  };
  // 表格里「指派」收进更多菜单；抽屉里单独列出
  const tableAssignButton = layout === 'inline' ? assignButton : null;

  const moreButton =
    moreItems && moreItems.length > 0 ? (
      <Dropdown menu={{ items: moreItems, onClick: onMenuClick }} trigger={['click']}>
        <Button {...small}>
          更多 <DownOutlined style={{ fontSize: 10 }} />
        </Button>
      </Dropdown>
    ) : null;

  const auditButton = (
    <Tooltip title={audit.ok ? '打开这条漏洞的证据（代码、调用链、AI 结论），可就地处置' : audit.reason}>
      <span>
        <Button {...small} type="link" style={{ padding: '0 6px' }} disabled={!audit.ok} onClick={() => openAudit(row)}>
          看证据 →
        </Button>
      </span>
    </Tooltip>
  );

  const detailButton = (
    <Button {...small} type="link" style={{ padding: '0 6px' }} onClick={() => openDrawer(row.id)}>
      详情
    </Button>
  );

  // 「详情」与「看证据」合并：有证据的直接看证据（点行也是同一落点）；没有证据可看的（组件漏洞、
  // 入口巡检发现、快照已清理）才给「详情」。表格里不再并排两个通向同一处的按钮。
  const openButton = audit.ok ? auditButton : detailButton;

  if (layout === 'inline') {
    return (
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
        {primary}
        {confirmButton}
        {falsePositiveButton}
        {assignButton}
        {moreButton}
        {auditButton}
        {!canDispose && (
          <span title={`需要「${UPDATE_STATUS_PERMISSION_NAME}」权限`} style={{ fontSize: 12, color: tokens.color.text.tertiary }}>
            没有处置权限，当前为只读
          </span>
        )}
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4, height: 52, justifyContent: 'center' }}>
      <div style={lineStyle}>
        {primary}
        {openButton}
        {hint && !primary && (
          <Tooltip title={hint}>
            <span style={{ fontSize: 12, color: tokens.color.text.tertiary, ...ellipsis, cursor: 'default' }}>需核对证据</span>
          </Tooltip>
        )}
      </div>
      <div style={lineStyle}>
        {confirmButton}
        {falsePositiveButton}
        {tableAssignButton}
        {moreButton}
      </div>
    </div>
  );
};

const ellipsis: React.CSSProperties = { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' };

export default RowActions;
