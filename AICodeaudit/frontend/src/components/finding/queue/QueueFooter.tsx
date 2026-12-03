import React from 'react';
import { Button, Progress, Tooltip, Typography } from 'antd';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { GroupOption } from './queueModel';
import { useQueueActionContext } from './queueActionContext';
import { DIVERGENT_HINT, NEEDS_HUMAN_HINT, NEEDS_REVIEW_ONE_BY_ONE } from './queueVocabulary';
import { monoStyle, numericStyle } from './queueStyles';
import type { QueueGroup } from './queueTypes';

export type AiRunState = {
  running: boolean;
  total: number;
  done: number;
  failed: number;
  skipped: number;
};

export type BatchActionKind = 'batch_confirm' | 'batch_false_positive' | 'batch_ignore' | 'batch_retest' | 'assign' | 'notify';

type QueueFooterProps = {
  selectedIds: ReadonlySet<number>;
  canDispose: boolean;
  group: QueueGroup | null;
  onBatch: (kind: BatchActionKind) => void;
  aiRun: AiRunState | null;
  /** 已选行里可以发起 AI 审计的条数（有快照行） */
  aiEligible: number;
  /** 已选行里因为没有快照行而不发起的条数 */
  aiSkippedNoSnapshot: number;
  onStartAiAudit: () => void;
  onStopAiAudit: () => void;
  onExport: () => void;
  onSelectAll: () => void;
  onClear: () => void;
  allSelected: boolean;
  /** 当前分组在范围里的总条数（服务端模式下按处理状态分组可能未知） */
  groupTotal: number | null;
  /** 筛选后的条数 */
  filteredCount: number | null;
  nextGroup: GroupOption | null;
  onGotoGroup: (option: GroupOption) => void;
  /** 台账里另有 N 条待处理不在本次检出中 */
  hiddenOpen: number | null;
  onShowAllLedger: () => void;
};

/**
 * 底栏：选中不为空时出现批量条（随分组变化：待通报→通报；待复测→发起扫描；通报后待跟进→发起复测…；
 * 通用组→确认 / 误报… / 已忽略… / 指派…）与 AI 审计进度；平时常驻「共 N 条 · 下一组」，
 * 以及未展示条目的计数——未展示不等于不存在。
 */
const QueueFooter: React.FC<QueueFooterProps> = ({
  selectedIds,
  canDispose,
  group,
  onBatch,
  aiRun,
  aiEligible,
  aiSkippedNoSnapshot,
  onStartAiAudit,
  onStopAiAudit,
  onExport,
  onSelectAll,
  onClear,
  allSelected,
  groupTotal,
  filteredCount,
  nextGroup,
  onGotoGroup,
  hiddenOpen,
  onShowAllLedger,
}) => {
  const tokens = useThemeTokens();
  const { requestScan } = useQueueActionContext();
  const selected = selectedIds.size;
  const step = group?.kind === 'step' ? group.step : null;
  const noBatch = step === 'divergent' || step === 'needs_human' || step === 'disposed';
  const aiRunningNow = Boolean(aiRun?.running);
  const small = { size: 'small' as const };
  const muted = { color: tokens.color.text.secondary, fontSize: 12 };

  const aiDisabled = aiRunningNow || aiEligible === 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      {selected > 0 && (
        <div
          role="toolbar"
          aria-label="批量操作"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 8,
            flexWrap: 'wrap',
            padding: '6px 10px',
            border: `1px solid ${tokens.color.border.default}`,
            borderRadius: tokens.radius.md,
            background: tokens.color.bg.elevated,
          }}
        >
          <Typography.Text strong style={numericStyle}>
            已选 {selected} 条
          </Typography.Text>
          {noBatch && (
            <Tooltip title={NEEDS_REVIEW_ONE_BY_ONE}>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                这一组不允许批量处置
              </Typography.Text>
            </Tooltip>
          )}
          <Button {...small} type="link" style={{ height: 24, padding: '0 6px' }} onClick={onSelectAll} disabled={allSelected}>
            全选本组
          </Button>
          <Button {...small} type="link" style={{ height: 24, padding: '0 6px' }} onClick={onClear}>
            清空
          </Button>
          <span style={{ width: 1, height: 18, background: tokens.color.border.default, display: 'inline-block' }} />
          {canDispose && !noBatch && (
            <>
              {step === 'pending_notify' ? (
                <Tooltip title="通报是项目级动作：把该项目全部已确认的漏洞推送到漏洞运营">
                  <Button {...small} type="primary" onClick={() => onBatch('notify')}>
                    通报
                  </Button>
                </Tooltip>
              ) : step === 'pending_retest' ? (
                <Tooltip title={requestScan ? '复测名单等着复测扫描：去发起一次扫描' : '当前页面没有「发起扫描」的去处'}>
                  <span>
                    <Button {...small} type="primary" disabled={!requestScan} onClick={() => requestScan?.()}>
                      发起扫描
                    </Button>
                  </span>
                </Tooltip>
              ) : step === 'follow_up' ? (
                <Tooltip title="对所选条目批量发起复测：记入复测名单，备注可选">
                  <Button {...small} type="primary" onClick={() => onBatch('batch_retest')}>
                    发起复测…
                  </Button>
                </Tooltip>
              ) : (
                <>
                  <Button {...small} type="primary" onClick={() => onBatch('batch_confirm')}>
                    确认
                  </Button>
                  <Tooltip title="理由必填，需二次确认，可先抽 5 条核对">
                    <Button {...small} danger onClick={() => onBatch('batch_false_positive')}>
                      误报…
                    </Button>
                  </Tooltip>
                  <Tooltip title="理由必填，需二次确认">
                    <Button {...small} onClick={() => onBatch('batch_ignore')}>
                      已忽略…
                    </Button>
                  </Tooltip>
                  <Button {...small} onClick={() => onBatch('assign')}>
                    指派…
                  </Button>
                </>
              )}
            </>
          )}
          {canDispose && (
            <Tooltip
              title={
                aiRunningNow
                  ? 'AI 审计进行中'
                  : aiEligible === 0
                    ? '所选条目在本次扫描中都没有快照行，无法发起 AI 审计'
                    : aiSkippedNoSnapshot > 0
                      ? `其中 ${aiSkippedNoSnapshot} 条没有快照行，不会发起`
                      : '对有快照行的条目发起 AI 审计'
              }
            >
              <span>
                <Button {...small} disabled={aiDisabled} onClick={onStartAiAudit}>
                  发起 AI 审计
                </Button>
              </span>
            </Tooltip>
          )}
          <Button {...small} onClick={onExport}>
            导出所选
          </Button>
          {aiRun && aiRunningNow && (
            <>
              <span style={{ width: 1, height: 18, background: tokens.color.border.default, display: 'inline-block' }} />
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, ...monoStyle, fontSize: 12 }}>
                <Progress
                  percent={aiRun.total > 0 ? Math.round(((aiRun.done + aiRun.failed + aiRun.skipped) / aiRun.total) * 100) : 0}
                  showInfo={false}
                  size={{ width: 120, height: 6 }}
                  style={{ margin: 0, width: 120 }}
                />
                <span style={numericStyle}>
                  AI 审计 {aiRun.done + aiRun.failed + aiRun.skipped}/{aiRun.total}
                </span>
                <span style={{ ...numericStyle, ...muted }}>完成 {aiRun.done}</span>
                {aiRun.failed > 0 && <span style={{ ...numericStyle, color: tokens.color.status.error }}>失败 {aiRun.failed}</span>}
                {aiRun.skipped > 0 && <span style={{ ...numericStyle, ...muted }}>跳过 {aiRun.skipped}</span>}
                <Button {...small} danger onClick={onStopAiAudit}>
                  停止
                </Button>
              </div>
            </>
          )}
        </div>
      )}
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', ...muted }}>
        <span style={numericStyle}>
          共 {groupTotal == null ? '—' : groupTotal} 条
          {filteredCount != null && groupTotal != null && filteredCount !== groupTotal && <span> · 筛选后 {filteredCount} 条</span>}
        </span>
        {noBatch && (
          <Tooltip title={step === 'divergent' ? DIVERGENT_HINT : NEEDS_HUMAN_HINT}>
            <span>{NEEDS_REVIEW_ONE_BY_ONE}</span>
          </Tooltip>
        )}
        {nextGroup && (
          <>
            <span>·</span>
            <span>
              下一组：
              <Button
                type="link"
                size="small"
                style={{ height: 20, padding: '0 2px', fontSize: 12 }}
                onClick={() => onGotoGroup(nextGroup)}
              >
                {nextGroup.label} <span style={numericStyle}>{nextGroup.count}</span>
              </Button>
            </span>
          </>
        )}
        {hiddenOpen != null && hiddenOpen > 0 && (
          <>
            <span>·</span>
            <span style={{ color: tokens.color.status.warning }}>
              台账里另有 <span style={numericStyle}>{hiddenOpen}</span> 条待处理不在本次检出中（以前报过、这次没报）
            </span>
            <Button type="link" size="small" style={{ height: 20, padding: '0 2px', fontSize: 12 }} onClick={onShowAllLedger}>
              查看全部台账
            </Button>
          </>
        )}
      </div>
    </div>
  );
};

export default QueueFooter;
