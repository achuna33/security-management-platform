import React from 'react';
import { Button, Dropdown, Space, Tag, Tooltip, Typography } from 'antd';
import { DownOutlined } from '@ant-design/icons';
import type { FindingStatus } from '../../../types/finding';
import { vulnerabilityStatusLabel } from '../../../utils/vulnerabilityStatus';
import { UPDATE_STATUS_PERMISSION_NAME } from '../../../utils/permissionDisplay';
import type { NextStepResult } from '../../../utils/nextStep';
import {
  DISPOSITION_LABELS,
  NOTIFY_ACTION_HINT,
  REQUEST_SCAN_HINT,
  hasLinkedFinding,
  isDispositionAvailable,
  listAvailableActions,
  listSnapshotTargets,
  normalizeStatus,
  pickPrimaryAction,
  secondaryActionsOf,
  statusOrDefault,
  type DispositionKind,
} from './dispositionModel';

const { Text } = Typography;

type FindingActionBarProps = {
  step: NextStepResult;
  status?: string | null;
  findingId?: number | null;
  aiSuggestedStatus?: string | null;
  canUpdate: boolean;
  aiAuditEnabled: boolean;
  /** 提交中：禁用全部动作 */
  busy?: boolean;
  onStartAiAudit?: () => void;
  onOpenDisposition: (kind: DispositionKind) => void;
  onAcceptSuggestion: () => void;
  /** 待通报：通报到漏洞运营（调用方负责二次确认与结果提示）；不传则按钮禁用并说明 */
  onNotify?: () => void;
  /** 待复测：去发起扫描；不传则按钮禁用并说明 */
  onRequestScan?: () => void;
  /** 未关联台账：改快照行状态 */
  onSnapshotStatusChange: (target: FindingStatus) => void;
  /** 已处置：状态、操作人、时间 */
  disposedMeta?: React.ReactNode;
  /** 不传 = 没有可撤销的上一状态 */
  onUndo?: () => void;
  undoDisabledReason?: string;
};

/**
 * 动作栏：主按钮随「下一步」变化，其余动作收进「更多」。
 * 矩阵只约束界面入口：这里只渲染当前状态可用的动作（见 dispositionModel.listAvailableActions）。
 */
const FindingActionBar: React.FC<FindingActionBarProps> = ({
  step,
  status,
  findingId,
  aiSuggestedStatus,
  canUpdate,
  aiAuditEnabled,
  busy = false,
  onStartAiAudit,
  onOpenDisposition,
  onAcceptSuggestion,
  onNotify,
  onRequestScan,
  onSnapshotStatusChange,
  disposedMeta,
  onUndo,
  undoDisabledReason,
}) => {
  const linked = hasLinkedFinding(findingId);
  const currentStatus = statusOrDefault(status);
  const suggestionActive =
    normalizeStatus(aiSuggestedStatus) != null && normalizeStatus(aiSuggestedStatus) !== currentStatus;
  const primary = pickPrimaryAction(step);
  const secondary = secondaryActionsOf(step);
  const primaryKind = primary.type === 'disposition' ? primary.kind : null;

  const context = {
    status,
    findingId,
    hasAiSuggestion: suggestionActive,
    hasAiConclusion: step.ai !== 'unaudited',
  };
  const available = linked ? Object.fromEntries(listAvailableActions(context).actions.map((k) => [k, true])) as Partial<Record<DispositionKind, boolean>> : {};
  const moreKinds = (Object.keys(available) as DispositionKind[]).filter(
    (kind) => kind !== primaryKind && !secondary.includes(kind) && kind !== 'ai_dissent' && kind !== 'accept_suggestion'
  );

  const disabled = busy || !canUpdate;

  /** 未关联台账：只提供快照行处置（改状态）。与「下一步」无关，始终可见。 */
  const renderSnapshot = (): React.ReactNode => (
    <Dropdown
      trigger={['click']}
      menu={{
        items: listSnapshotTargets(status).map((target) => ({
          key: target,
          label: `标记为「${vulnerabilityStatusLabel(target)}」`,
        })),
        onClick: ({ key }) => onSnapshotStatusChange(key as FindingStatus),
      }}
    >
      <Button disabled={disabled}>
        改状态 <DownOutlined />
      </Button>
    </Dropdown>
  );

  const renderPrimary = (): React.ReactNode => {
    if (primary.type === 'none') {
      return (
        <Text type="secondary" style={{ fontSize: 12 }}>
          {primary.hint}
        </Text>
      );
    }
    if (primary.type === 'disposed') {
      return (
        <Space size={8} wrap>
          {disposedMeta}
          <Tooltip title={undoDisabledReason}>
            <Button size="small" disabled={disabled || !onUndo} onClick={onUndo}>
              撤销
            </Button>
          </Tooltip>
        </Space>
      );
    }
    if (primary.type === 'notify') {
      const reason = !onNotify ? '当前入口不能通报' : undefined;
      return (
        <Tooltip title={reason ?? NOTIFY_ACTION_HINT}>
          <Button type="primary" disabled={disabled || !!reason} onClick={onNotify}>
            通报到漏洞运营…
          </Button>
        </Tooltip>
      );
    }
    if (primary.type === 'request_scan') {
      const reason = !onRequestScan ? '当前页面没有发起扫描的入口' : undefined;
      return (
        <Tooltip title={reason ?? REQUEST_SCAN_HINT}>
          <Button type="primary" disabled={!!reason} onClick={onRequestScan}>
            去发起扫描
          </Button>
        </Tooltip>
      );
    }
    if (primary.type === 'start_ai_audit') {
      const reason = !aiAuditEnabled
        ? '项目未开启 AI 审计，无法发起'
        : !onStartAiAudit
          ? '当前入口不可发起 AI 审计'
          : undefined;
      return (
        <Tooltip title={reason}>
          <Button type="primary" disabled={disabled || !!reason} onClick={onStartAiAudit}>
            发起 AI 审计
          </Button>
        </Tooltip>
      );
    }
    // 处置类主按钮：未关联台账时没有台账动作，换成快照行处置
    if (!linked) {
      return renderSnapshot();
    }
    const kind = primary.kind;
    const usable = isDispositionAvailable(kind, context);
    return (
      <Tooltip title={usable ? undefined : `当前状态「${vulnerabilityStatusLabel(currentStatus)}」不支持此动作`}>
        <Button type="primary" disabled={disabled || !usable} onClick={() => onOpenDisposition(kind)}>
          {DISPOSITION_LABELS[kind]}
        </Button>
      </Tooltip>
    );
  };

  const suggestionAdoptable =
    linked && canUpdate && !busy && isDispositionAvailable('accept_suggestion', context);

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minHeight: 32 }}>
      {canUpdate ? (
        <>
          {renderPrimary()}
          {!linked && primary.type !== 'disposition' && renderSnapshot()}
          {secondary.map((kind) => (
            <Button key={kind} disabled={disabled} onClick={() => onOpenDisposition(kind)}>
              {DISPOSITION_LABELS[kind]}…
            </Button>
          ))}
          {linked && moreKinds.length > 0 && (
            <Dropdown
              trigger={['click']}
              menu={{
                items: moreKinds.map((kind) => ({ key: kind, label: DISPOSITION_LABELS[kind] })),
                onClick: ({ key }) => onOpenDisposition(key as DispositionKind),
              }}
            >
              <Button disabled={disabled}>
                更多 <DownOutlined />
              </Button>
            </Dropdown>
          )}
        </>
      ) : (
        <Tooltip title={`处置动作需要「${UPDATE_STATUS_PERMISSION_NAME}」权限`}>
          <Text type="secondary" style={{ fontSize: 12 }}>
            没有处置权限
          </Text>
        </Tooltip>
      )}

      {suggestionActive && (
        <span style={{ marginLeft: 'auto', display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <Tag color="purple" style={{ margin: 0, fontSize: 11, lineHeight: '18px' }}>
            AI 建议处置为{vulnerabilityStatusLabel(normalizeStatus(aiSuggestedStatus) ?? undefined)}
          </Tag>
          <Tooltip
            title={
              !linked
                ? '该行未关联台账，无法采纳'
                : currentStatus !== 'open'
                  ? '只有待处理状态可以采纳 AI 建议'
                  : undefined
            }
          >
            <Button size="small" disabled={!suggestionAdoptable} onClick={onAcceptSuggestion}>
              采纳
            </Button>
          </Tooltip>
        </span>
      )}
    </div>
  );
};

export default FindingActionBar;
