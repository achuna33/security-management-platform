import React from 'react';
import { Button, Tag, Tooltip, Typography } from 'antd';
import { MenuFoldOutlined, MenuUnfoldOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { DefectAuditRecord } from '../../../types/defectAudit';
import { getVulnerabilityTypeLabel } from '../../../utils/vulnerabilityTypeDisplay';
import { resolveDefectDisplayLocation } from '../../../utils/defectLocation';
import type { DefectLineNote } from '../../../utils/methodLocation';
import { notifyStatusShown, type NextStepResult } from '../../../utils/nextStep';
import { reachLabel } from '../primitives/labels';
import {
  AiConclusionTag,
  NextStepTag,
  SeverityTag,
  StatusTag,
  SyncStatusTag,
  VerdictTag,
} from '../primitives';
import { hasLinkedFinding, statusOrDefault } from './dispositionModel';

const MONO = 'var(--font-mono, ui-monospace, monospace)';

const Label: React.FC<{ text: string; children: React.ReactNode }> = ({ text, children }) => {
  const tokens = useThemeTokens();
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
      <span style={{ fontSize: 12, color: tokens.color.text.tertiary }}>{text}</span>
      {children}
    </span>
  );
};

const Divider: React.FC = () => {
  const tokens = useThemeTokens();
  return <span aria-hidden style={{ width: 1, height: 12, background: tokens.color.border.divider, display: 'inline-block' }} />;
};

/** 详情摘要的标题：漏洞类型名，其次规则名 / 漏洞名。 */
const summaryTitle = (record: DefectAuditRecord): string => {
  const typeLabel = getVulnerabilityTypeLabel(String(record.ruleType || record.type || '').trim() || null);
  return typeLabel || (record.ruleName || '').trim() || (record.name || '').trim() || '漏洞';
};

/**
 * 吸顶摘要条：严重程度、标题、位置（等宽）、编号（等宽可复制）；
 * 下一步 / 处理状态 / AI 结论 / 引擎判定 / 可达性 / 通报状态（仅已确认时）；
 * 独立徽标：已重开、逾期、结论可能过期、未经复测。第三行是动作栏。
 */
const FindingSummary: React.FC<{
  record: DefectAuditRecord;
  step: NextStepResult;
  resolutionType: string | null;
  regressionCount: number | null;
  overdue: number | null;
  stale: boolean;
  /** 台账的通报状态与最近一次通报错误（仅已确认时显示；项目不能通报且没有真实同步结果时不显示） */
  syncStatus?: string | null;
  syncError?: string | null;
  notifyApplicable?: boolean;
  wide: boolean;
  leftCollapsed: boolean;
  onToggleLeft: () => void;
  hopNavigation?: React.ReactNode;
  actionBar: React.ReactNode;
  /** 行号口径说明：反编译项目里扫描记录行号与代码面板的文本不逐行对应（有锚定行时展示锚定行） */
  lineNote?: DefectLineNote | null;
  /** 单击页头「AI 结论」标签：打开 AI 审计内容抽屉（只打开，不发起审计） */
  onOpenAiAudit?: () => void;
}> = ({
  record,
  step,
  resolutionType,
  regressionCount,
  overdue,
  stale,
  syncStatus,
  syncError,
  notifyApplicable = false,
  wide,
  leftCollapsed,
  onToggleLeft,
  hopNavigation,
  actionBar,
  lineNote = null,
  onOpenAiAudit,
}) => {
  const tokens = useThemeTokens();
  const linked = hasLinkedFinding(record.findingId);
  const location = resolveDefectDisplayLocation(record);
  const shownLine = lineNote && lineNote.displayLine > 0 ? lineNote.displayLine : location.line;
  const locationText = `${location.displayTitle}${shownLine > 0 ? ` L${shownLine}` : ''}`;
  const locationTitle = [location.displayLocation, lineNote?.note].filter(Boolean).join('\n');
  const vulnNo = record.vulnNo
    || (record.findingId != null ? `#${record.findingId}` : `#${record.id}`);
  const confirmed = statusOrDefault(record.status) === 'confirmed';

  return (
    <div style={{ padding: '10px 20px 8px', minWidth: 0 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
        <SeverityTag severity={record.severity} />
        <span
          style={{
            fontSize: 15,
            fontWeight: 600,
            color: tokens.color.text.primary,
            whiteSpace: 'nowrap',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            maxWidth: 340,
          }}
          title={summaryTitle(record)}
        >
          {summaryTitle(record)}
        </span>
        <span
          style={{
            fontFamily: MONO,
            fontSize: 12,
            color: tokens.color.text.secondary,
            whiteSpace: 'nowrap',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            minWidth: 0,
          }}
          title={locationTitle}
        >
          {locationText}
          {lineNote ? (
            <span style={{ marginLeft: 4, fontFamily: 'inherit', color: tokens.color.text.tertiary }}>
              · {lineNote.label}
            </span>
          ) : null}
        </span>
        <Typography.Text
          copyable={{ text: vulnNo, tooltips: false }}
          style={{ fontFamily: MONO, fontSize: 12, color: tokens.color.text.secondary, flex: 'none' }}
        >
          {vulnNo}
        </Typography.Text>
        <span style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 8, flex: 'none' }}>
          {hopNavigation}
          {wide && (
            <Button
              size="small"
              type="text"
              icon={leftCollapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
              onClick={onToggleLeft}
            >
              {leftCollapsed ? '展开左栏' : '收起左栏'}
            </Button>
          )}
        </span>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginTop: 6 }}>
        <Label text="下一步">
          <NextStepTag step={step.step} note={step.note} bucket={step.reasonBucket} />
        </Label>
        <Divider />
        <StatusTag status={record.status} resolutionType={resolutionType} regressionCount={regressionCount} />
        <Divider />
        <Label text="AI">
          {onOpenAiAudit ? (
            // 标签可点：打开 AI 审计内容抽屉（与「详情」按钮同一入口）
            <Tooltip title="打开 AI 审计内容">
              <span
                role="button"
                tabIndex={0}
                data-testid="ai-conclusion-link"
                style={{ cursor: 'pointer', display: 'inline-flex' }}
                onClick={onOpenAiAudit}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    onOpenAiAudit();
                  }
                }}
              >
                <AiConclusionTag verdict={step.ai} />
              </span>
            </Tooltip>
          ) : (
            <AiConclusionTag verdict={step.ai} />
          )}
        </Label>
        <Divider />
        <Label text="引擎">
          <VerdictTag verdict={step.engine} confidence={record.confidenceScore} />
        </Label>
        <Divider />
        <span style={{ fontSize: 12, color: tokens.color.text.primary }}>{reachLabel(record.inputSourceMark)}</span>
        {confirmed && notifyStatusShown({ notifyApplicable, vulnOpsSyncStatus: syncStatus }) && (
          <>
            <Divider />
            <Label text="通报">
              <SyncStatusTag status={syncStatus} error={syncError} />
            </Label>
          </>
        )}
        {!linked && (
          <Tooltip title="该行未关联台账：只能改快照行状态，没有处置流水、评论、指派与到期">
            <Tag style={{ margin: 0, fontSize: 11, lineHeight: '18px', color: tokens.color.text.tertiary }}>
              未关联台账
            </Tag>
          </Tooltip>
        )}
        {overdue != null && (
          <Tag color="warning" style={{ margin: 0, fontSize: 11, lineHeight: '18px', fontVariantNumeric: 'tabular-nums' }}>
            逾期 {overdue} 天
          </Tag>
        )}
        {stale && (
          <Tag color="warning" style={{ margin: 0, fontSize: 11, lineHeight: '18px' }}>
            结论可能过期
          </Tag>
        )}
      </div>

      <div style={{ marginTop: 6 }}>{actionBar}</div>
    </div>
  );
};

export default FindingSummary;
