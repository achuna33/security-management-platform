import React, { useCallback, useMemo, useRef, useState } from 'react';
import { Alert, Button, message, Modal, Tag, Tooltip, Typography } from 'antd';
import { useDefectAuditStyles, useThemeStyles } from '../../../hooks/useDefectAuditStyles';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import type { DefectAuditRecord } from '../../../types/defectAudit';
import type { FindingStatus } from '../../../types/finding';
import { formatDateTime } from '../../../utils/dateTime';
import { notifyStatusShown, resolveNextStep, type NextStepResult } from '../../../utils/nextStep';
import { summarizeChainDispositions, type ChainDispositionView } from '../../../utils/chainDispositions';
import { describeCallGraphPathCoverage } from '../../../utils/callGraphPaths';
import { displayVulnerabilityMethod } from '../../../utils/defectLocation';
import type { DefectLineNote } from '../../../utils/methodLocation';
import { formatVulnerabilityType, getVulnerabilityTypeLabel } from '../../../utils/vulnerabilityTypeDisplay';
import { severityLabel } from '../../../utils/severityDisplay';
import { normalizeDiscoverySource } from '../../../utils/defectFilters';
import { vulnerabilityStatusLabel } from '../../../utils/vulnerabilityStatus';
import type { PickedRepairAdvice } from '../../../utils/repairAdvice';
import { resolutionLabel, syncStatusLabel } from '../primitives/labels';
import FindingActionBar from './FindingActionBar';
import AiConclusionCard from './AiConclusionCard';
import FindingComments from './FindingComments';
import FindingSummary from './FindingSummary';
import FindingTimeline from './FindingTimeline';
import PathList from './PathList';
import PatrolArgumentSection from './PatrolArgumentSection';
import {
  buildAiCardModel,
  calibrationLine,
  chainEvidenceRefs,
  type AiEvidenceRef,
} from './aiConclusionModel';
import {
  hasLinkedFinding,
  overdueDays,
  previousStatusFromActivity,
  statusOrDefault,
  type DispositionKind,
} from './dispositionModel';
import {
  buildPathList,
  engineOverallText,
  parseAiPathUnits,
  summarizePathList,
  type PathListSummary,
} from './pathListModel';
import { useAiCalibration } from './useAiCalibration';
import { useFindingLedger } from './useFindingLedger';
import { recordResolutionType } from './useFindingDisposition';
import { useMediaQuery } from './useMediaQuery';
import { describeSubmitError } from './submitError';

const { Text } = Typography;

const MONO = 'var(--font-mono, ui-monospace, monospace)';

/** 发现来源：三态 SAST / LLM / HYBRID（HYBRID = 双源同 sink 合并）。 */
const DISCOVERY_SOURCE_META: Record<string, { color: string; label: string; tip: string }> = {
  HYBRID: { color: 'gold', label: '双源合并', tip: '扫描引擎与入口巡检在同一处代码都有结论，证据合并展示' },
  LLM: { color: 'purple', label: '入口巡检', tip: '入口巡检（AI）发现' },
  SAST: { color: 'blue', label: 'SAST 规则', tip: '扫描引擎规则发现' },
};

const InfoRow: React.FC<{
  label: string;
  value: React.ReactNode;
  isLast?: boolean;
  highlight?: boolean;
  extra?: React.ReactNode;
}> = ({ label, value, isLast, highlight, extra }) => {
  const tokens = useThemeTokens();
  return (
    <div
      style={{
        display: 'flex',
        padding: '8px 14px',
        borderBottom: isLast ? 'none' : `1px solid ${tokens.color.border.divider}`,
        alignItems: 'flex-start',
        gap: 8,
      }}
    >
      <span style={{ width: 76, flex: 'none', fontSize: 12, color: tokens.color.text.tertiary, paddingTop: 1 }}>{label}</span>
      <span
        style={{
          fontSize: 12,
          color: highlight ? tokens.color.risk.high.fg : tokens.color.text.primary,
          flex: 1,
          minWidth: 0,
          wordBreak: 'break-word',
          lineHeight: 1.6,
          fontVariantNumeric: 'tabular-nums',
        }}
      >
        {value}
      </span>
      {extra}
    </div>
  );
};

const BlockTitle: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const tokens = useThemeTokens();
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
      <span style={{ width: 3, height: 14, background: tokens.color.accent.warning, borderRadius: 2, display: 'inline-block', flex: 'none' }} />
      <span style={{ fontSize: 13, fontWeight: 600, color: tokens.color.text.primary }}>{children}</span>
    </div>
  );
};

type FindingDetailPanelProps = {
  record: DefectAuditRecord;
  projectId: string | null;
  taskId?: number;
  aiAuditEnabled: boolean;
  canUpdate: boolean;
  /** 代码查看器（现有实现，保持不变） */
  codeViewer: React.ReactNode;
  /** 请求示例面板（现有实现，保持不变） */
  requestPanel: React.ReactNode;
  /** 调用栈上一跳 / 下一跳（现有实现，保持不变） */
  hopNavigation?: React.ReactNode;
  /** 行号口径说明（反编译文本行 / 扫描记录行号），透传给吸顶摘要 */
  lineNote?: DefectLineNote | null;
  chainDispositions: ChainDispositionView[] | null;
  selectedPathKey: string | null;
  /** 「修复建议」一行：规则建议优先，其次回填 AI 的；都没有为 null */
  repairAdvice: PickedRepairAdvice | null;
  /** 每次台账写入成功后递增：重取台账与流水 */
  ledgerRevision: number;
  /** 发表评论后刷新流水 */
  onLedgerChanged: () => void;
  onStartAiAudit?: () => void;
  onOpenDisposition: (kind: DispositionKind) => void;
  onAcceptSuggestion: () => Promise<void>;
  onUndo: (previousStatus: FindingStatus) => Promise<void>;
  onSnapshotStatusChange: (target: FindingStatus) => void;
  onSelectPath: (pathKey: string) => void;
  onLocateEvidence: (ref: AiEvidenceRef) => void;
  /**
   * 本项目能否通报到漏洞运营（接口随列表下发）。只有能通报时「已确认且未通报」才归「待通报」；
   * 缺省按不能，不冒充。
   */
  notifyApplicable?: boolean;
  /** 待通报的主按钮：通报到漏洞运营（面板负责二次确认，调用方负责请求与结果提示）。 */
  onNotify?: () => Promise<void>;
  /** 待复测的主按钮：去发起扫描。 */
  onRequestScan?: () => void;
};

/**
 * 漏洞详情面板：吸顶摘要 + 动作栏，下方左证据右结论。
 * 宽度 ≥ 1440px 两栏（左约 58%，右约 42%），可收起左栏；更窄时单栏，
 * AI 结论卡折叠成三行放在源码上方。
 */
const FindingDetailPanel: React.FC<FindingDetailPanelProps> = ({
  record,
  projectId,
  taskId,
  aiAuditEnabled,
  canUpdate,
  codeViewer,
  requestPanel,
  hopNavigation,
  lineNote,
  chainDispositions,
  selectedPathKey,
  repairAdvice,
  ledgerRevision,
  onLedgerChanged,
  onStartAiAudit,
  onOpenDisposition,
  onAcceptSuggestion,
  onUndo,
  onSnapshotStatusChange,
  onSelectPath,
  onLocateEvidence,
  notifyApplicable = false,
  onNotify,
  onRequestScan,
}) => {
  const s = useDefectAuditStyles();
  const tokens = useThemeStyles();
  const wide = useMediaQuery('(min-width: 1440px)');
  const [leftCollapsed, setLeftCollapsed] = useState(false);
  const [aiExpanded, setAiExpanded] = useState(false);
  const [acceptBusy, setAcceptBusy] = useState(false);
  const [undoBusy, setUndoBusy] = useState(false);
  const [notifyBusy, setNotifyBusy] = useState(false);
  const panelRef = useRef<HTMLDivElement>(null);

  const findingId = hasLinkedFinding(record.findingId) ? (record.findingId as number) : null;
  const { ledger, activity } = useFindingLedger(projectId, findingId, { revision: ledgerRevision });

  // 修复方式：处置后行上带的值优先，其次台账
  const resolutionType = recordResolutionType(record) ?? ledger.detail?.resolutionType ?? null;

  const step: NextStepResult = useMemo(
    () =>
      resolveNextStep({
        status: record.status,
        resolutionType,
        aiAuditConclusion: record.aiAuditConclusion,
        aiAuditResult: record.aiAuditResult,
        reviewReasonCode: record.reviewReasonCode ?? ledger.detail?.reviewReasonCode ?? null,
        proofStatus: record.proofStatus,
        hit: record.hit,
        requiresLlmScreening: record.requiresLlmScreening,
        aiAuditEnabled,
        // 通报与复测两个派生分组的事实只在台账上：通报状态、能否通报、是否等着复测扫描
        vulnOpsSyncStatus: ledger.detail?.vulnOpsSyncStatus ?? null,
        notifyApplicable,
        retestPending: ledger.detail?.retestPending === true,
      }),
    [
      record.status,
      resolutionType,
      record.aiAuditConclusion,
      record.aiAuditResult,
      record.reviewReasonCode,
      ledger.detail?.reviewReasonCode,
      record.proofStatus,
      record.hit,
      record.requiresLlmScreening,
      aiAuditEnabled,
      ledger.detail?.vulnOpsSyncStatus,
      ledger.detail?.retestPending,
      notifyApplicable,
    ]
  );

  const aiModel = useMemo(
    () =>
      buildAiCardModel({
        record,
        step,
        currentTaskId: taskId ?? null,
        ledgerAuditedTaskId: ledger.detail?.aiAuditedTaskId ?? null,
        ledgerConclusionStale: ledger.detail?.conclusionStale ?? null,
      }),
    [record, step, taskId, ledger.detail?.aiAuditedTaskId, ledger.detail?.conclusionStale]
  );

  // 一致率：只有终局结论（存在漏洞 / 不是漏洞）才有可比的样本；按项目缓存，不逐条请求
  const hasCalibratableVerdict =
    aiModel.phase === 'concluded' && (aiModel.ai === 'vulnerable' || aiModel.ai === 'not_vulnerable');
  const calibration = useAiCalibration(projectId, hasCalibratableVerdict);
  const calibrationText = useMemo(
    () => calibrationLine(calibration, { vulnType: record.ruleType || record.type, ai: aiModel.ai }),
    [calibration, record.ruleType, record.type, aiModel.ai]
  );

  const pathItems = useMemo(
    () =>
      buildPathList(
        record.callGraph,
        record.pathChains,
        chainDispositions,
        // AI 通道回退：链处置没有判定时取 AI 审计单元（pathResults）的逐路径结论
        parseAiPathUnits(record.aiAuditResult)
      ),
    [record.callGraph, record.pathChains, chainDispositions, record.aiAuditResult]
  );
  // 路径清单是否被截断：只认接口的 truncated 标志（同级链超过上限）
  const pathCoverage = useMemo(
    () => describeCallGraphPathCoverage(record.callGraph, pathItems.length),
    [record.callGraph, pathItems.length]
  );
  // 引擎通道：有逐链证据才写走通数；没有时如实写引擎对整条链路的判定（与页头引擎标签同口径），并注明未分解到单条路径
  const pathSummary = useMemo<PathListSummary>(
    () =>
      summarizePathList(pathItems, {
        pathTotal: record.pathTotal,
        truncated: Boolean(pathCoverage?.truncated),
        totalAvailable: pathCoverage?.total ?? null,
        engineOverall: engineOverallText(step.engine, record.confidenceScore),
      }),
    [pathItems, record.pathTotal, record.confidenceScore, step.engine, pathCoverage]
  );
  // 链处置汇总（按后端保存的调用链计数）：与「逐路径审计结论」（来自 AI 审计单元）是两个来源，分开写
  const chainSummary = useMemo(
    () =>
      chainDispositions && chainDispositions.length > 0
        ? summarizeChainDispositions(chainDispositions, pathItems)
        : null,
    [chainDispositions, pathItems]
  );
  const chainEvidence = useMemo(() => chainEvidenceRefs(chainDispositions), [chainDispositions]);
  const previousStatus = useMemo(
    () => previousStatusFromActivity(activity.activities),
    [activity.activities]
  );
  const overdue = overdueDays(ledger.detail?.dueDate ?? null, record.status);

  const jumpToActionBar = useCallback(() => {
    panelRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }, []);

  const reportError = useCallback((error: unknown, fallback: string) => {
    // 403 一律是「没有处置权限」；其余显示后端 message
    message.error(describeSubmitError(error, fallback));
  }, []);

  const handleAccept = async () => {
    setAcceptBusy(true);
    try {
      await onAcceptSuggestion();
    } catch (error) {
      reportError(error, '采纳 AI 建议失败');
    } finally {
      setAcceptBusy(false);
    }
  };

  const handleUndo = async () => {
    if (!previousStatus) return;
    setUndoBusy(true);
    try {
      await onUndo(previousStatus);
    } catch (error) {
      reportError(error, '撤销失败');
    } finally {
      setUndoBusy(false);
    }
  };

  // 通报是项目级动作：一次推送本项目全部已确认的漏洞，所以必须二次确认说清范围
  const handleNotify = (): void => {
    if (!onNotify) return;
    Modal.confirm({
      title: '通报到漏洞运营',
      content: '会把本项目里已确认的漏洞通报到漏洞运营（含这一条）。通报只推送台账，不改处理状态；通报结果以返回的条数为准。',
      okText: '通报',
      cancelText: '取消',
      onOk: async () => {
        setNotifyBusy(true);
        try {
          await onNotify();
        } finally {
          setNotifyBusy(false);
        }
      },
    });
  };

  const linked = findingId != null;
  const currentStatus = statusOrDefault(record.status);
  // 通报状态只在项目能通报（或真的同步过）时显示：不能通报的项目里台账列缺省的 pending 不是一个待办
  const notifyShown = notifyStatusShown({ notifyApplicable, vulnOpsSyncStatus: ledger.detail?.vulnOpsSyncStatus });
  const disposedAt = ledger.detail?.lastStatusChangedAt;
  const disposedBy = ledger.detail?.lastStatusChangedBy;
  // 风险接受有期限：录入后要回显到期日，到期由系统自动重开为待处理（不是永久关闭）
  const statusExpiresAt = ledger.detail?.statusExpiresAt ?? null;
  const riskAcceptanceNote =
    currentStatus === 'risk_accepted' && statusExpiresAt
      ? Date.parse(statusExpiresAt) < Date.now()
        ? ` · 已于 ${statusExpiresAt.slice(0, 10)} 到期，等待自动重开为待处理`
        : ` · 风险接受至 ${statusExpiresAt.slice(0, 10)}（到期后自动重开为待处理）`
      : '';
  const isHighRisk = ['CRITICAL', 'HIGH'].includes(String(record.severity || '').toUpperCase());
  const sourceMeta = DISCOVERY_SOURCE_META[normalizeDiscoverySource(record.discoverySource)];

  const actionBar = (
    <FindingActionBar
      step={step}
      status={record.status}
      findingId={record.findingId}
      aiSuggestedStatus={record.aiSuggestedStatus}
      canUpdate={canUpdate}
      aiAuditEnabled={aiAuditEnabled}
      busy={acceptBusy || undoBusy || notifyBusy}
      onStartAiAudit={onStartAiAudit}
      onOpenDisposition={onOpenDisposition}
      onAcceptSuggestion={() => void handleAccept()}
      onNotify={onNotify ? handleNotify : undefined}
      onRequestScan={onRequestScan}
      onSnapshotStatusChange={onSnapshotStatusChange}
      onUndo={previousStatus ? () => void handleUndo() : undefined}
      undoDisabledReason={
        previousStatus ? undefined : activity.status === 'loading' ? '处置流水加载中' : '流水里没有可撤销的上一状态'
      }
      disposedMeta={
        <span style={{ fontSize: 12, color: tokens.color.text.secondary, fontVariantNumeric: 'tabular-nums' }} data-testid="disposed-meta">
          已结案 · {vulnerabilityStatusLabel(currentStatus)}
          {disposedBy ? ` · ${disposedBy}` : ''}
          {disposedAt ? ` · ${formatDateTime(disposedAt)}` : ''}
          {riskAcceptanceNote}
        </span>
      }
    />
  );

  const evidenceCard = (onCollapse?: () => void) => (
    <div style={{ border: `1px solid ${tokens.color.border.default}`, borderRadius: 8, padding: 12, background: tokens.color.bg.elevated }}>
      <AiConclusionCard
        model={aiModel}
        aiAuditResult={record.aiAuditResult}
        aiAuditEnabled={aiAuditEnabled}
        findingId={findingId}
        canUpdate={canUpdate}
        chainEvidence={chainEvidence}
        chainSummary={chainSummary}
        chainPathTotal={pathItems.length}
        onStartAiAudit={onStartAiAudit}
        onJumpToActionBar={jumpToActionBar}
        onLocateEvidence={onLocateEvidence}
        onDissent={linked && aiModel.phase !== 'unaudited' && canUpdate ? () => onOpenDisposition('ai_dissent') : undefined}
        calibration={calibrationText}
      />
      {onCollapse && (
        <div style={{ textAlign: 'right', marginTop: 6 }}>
          <Button size="small" type="link" style={{ padding: 0 }} onClick={onCollapse}>
            收起
          </Button>
        </div>
      )}
    </div>
  );

  // 来源切换（既定呈现原则）：入口巡检来源的行渲染论证卡，不渲染污点卡；双源合并的行两者并排
  const discoverySource = normalizeDiscoverySource(record.discoverySource);

  const leftColumn = (
    <>
      {discoverySource === 'LLM' && <PatrolArgumentSection record={record} projectId={projectId} />}
      {discoverySource === 'HYBRID' && (
        <PatrolArgumentSection record={record} projectId={projectId} hybrid />
      )}
      {discoverySource !== 'LLM' && (
        <PathList items={pathItems} summary={pathSummary} selectedPathKey={selectedPathKey} onSelect={onSelectPath} />
      )}
      {codeViewer}
      {requestPanel}
      <div style={{ marginBottom: 4 }}>
        <BlockTitle>信息</BlockTitle>
        <div style={{ borderRadius: 8, border: `1px solid ${tokens.color.border.default}`, overflow: 'hidden' }}>
          <InfoRow
            label="漏洞编号"
            value={
              <Text copyable={{ text: record.vulnNo || `#${record.findingId ?? record.id}`, tooltips: false }} style={{ fontFamily: MONO }}>
                {record.vulnNo || `#${record.findingId ?? record.id}`}
              </Text>
            }
          />
          <InfoRow label="文件路径" value={record.file || '未知'} />
          <InfoRow label="漏洞方法" value={displayVulnerabilityMethod(record.methodName, record.file) || '未知'} />
          <InfoRow label="漏洞类型" value={formatVulnerabilityType(record.type, { includeCategory: true }) || getVulnerabilityTypeLabel(record.ruleType)} />
          <InfoRow
            label="发现来源"
            value={
              <Tooltip title={sourceMeta.tip}>
                <Tag color={sourceMeta.color} style={{ margin: 0 }}>
                  {sourceMeta.label}
                </Tag>
              </Tooltip>
            }
          />
          <InfoRow label="严重程度" value={severityLabel(record.severity)} highlight={isHighRisk} />
          {repairAdvice && (
            <InfoRow
              label={repairAdvice.source === 'ai' ? '修复建议（AI）' : '修复建议'}
              value={
                <>
                  {repairAdvice.text}
                  {repairAdvice.source === 'ai' && (
                    <span style={{ marginLeft: 6, fontSize: 11, color: tokens.color.text.tertiary }}>AI 生成，未经人工确认</span>
                  )}
                </>
              }
            />
          )}
          <InfoRow
            label="处理状态"
            value={`${vulnerabilityStatusLabel(record.status)}${resolutionType && currentStatus === 'fixed' ? `（${resolutionLabel(resolutionType)}）` : ''}`}
          />
          <InfoRow label="检测时间" value={record.createTime || '未知'} />
          <InfoRow
            label="台账"
            value={
              !linked ? (
                '未关联台账'
              ) : ledger.status === 'loading' ? (
                '台账字段加载中…'
              ) : ledger.status === 'error' ? (
                <Text type="danger" style={{ fontSize: 12 }}>{ledger.error}</Text>
              ) : (
                <>
                  首次出现 {formatDateTime(ledger.detail?.firstSeenAt)}
                  {ledger.detail?.firstSeenTaskId != null ? `（任务 #${ledger.detail.firstSeenTaskId}）` : ''}
                  ；最近出现 {formatDateTime(ledger.detail?.lastSeenAt)}
                  {ledger.detail?.lastSeenTaskId != null ? `（任务 #${ledger.detail.lastSeenTaskId}）` : ''}
                </>
              )
            }
          />
          {linked && ledger.status === 'ready' && (
            <>
              <InfoRow
                label="负责人"
                value={
                  <>
                    {ledger.detail?.assigneeName || ledger.detail?.assigneeUserId != null
                      ? (ledger.detail?.assigneeName || `用户 #${ledger.detail?.assigneeUserId}`)
                      : '未指派'}
                    {ledger.detail?.dueDate ? ` · 截止 ${ledger.detail.dueDate}${overdue != null ? `（逾期 ${overdue} 天）` : ''}` : ''}
                  </>
                }
              />
              <InfoRow label="修复方式" value={ledger.detail?.resolutionType ? resolutionLabel(ledger.detail.resolutionType) : '—'} />
              <InfoRow
                label="最近处置"
                value={
                  disposedBy || disposedAt
                    ? `${disposedBy || '未知操作人'}${disposedAt ? ` · ${formatDateTime(disposedAt)}` : ''}`
                    : '—'
                }
                isLast={currentStatus !== 'confirmed' || !notifyShown}
              />
              {currentStatus === 'confirmed' && notifyShown && (
                <InfoRow label="通报状态" value={syncStatusLabel(ledger.detail?.vulnOpsSyncStatus)} isLast />
              )}
            </>
          )}
        </div>
      </div>
    </>
  );

  const rightColumn = (
    <>
      {leftCollapsed && wide && (
        <div style={{ marginBottom: 8 }}>
          <Button size="small" onClick={() => setLeftCollapsed(false)}>
            展开左栏（源码与请求示例）
          </Button>
        </div>
      )}
      <div style={{ marginBottom: 12 }}>{evidenceCard()}</div>
      <div style={{ marginBottom: 12 }}>
        <BlockTitle>处置流水</BlockTitle>
        <FindingTimeline state={activity} />
      </div>
      <div>
        <BlockTitle>评论</BlockTitle>
        <FindingComments
          projectId={projectId}
          findingId={findingId}
          canUpdate={canUpdate}
          revision={ledgerRevision}
          onChanged={() => onLedgerChanged()}
        />
      </div>
    </>
  );

  const singleColumn = (
    <>
      <div style={{ marginBottom: 12 }}>
        {aiExpanded ? (
          evidenceCard(() => setAiExpanded(false))
        ) : (
          <AiConclusionCard
            model={aiModel}
            compact
            onExpand={() => setAiExpanded(true)}
          />
        )}
      </div>
      {leftColumn}
      <div style={{ marginTop: 16, marginBottom: 12 }}>
        <BlockTitle>处置流水</BlockTitle>
        <FindingTimeline state={activity} />
      </div>
      <div>
        <BlockTitle>评论</BlockTitle>
        <FindingComments projectId={projectId} findingId={findingId} canUpdate={canUpdate} revision={ledgerRevision} onChanged={() => onLedgerChanged()} />
      </div>
    </>
  );

  return (
    <div ref={panelRef} style={{ ...s.card, scrollMarginTop: 80, background: tokens.color.bg.surface }}>
      <div
        style={{
          position: 'sticky',
          top: 68,
          zIndex: 20,
          background: tokens.color.bg.surface,
          borderBottom: `1px solid ${tokens.color.border.divider}`,
        }}
      >
        <FindingSummary
          record={record}
          step={step}
          resolutionType={resolutionType}
          regressionCount={ledger.detail?.regressionCount ?? null}
          overdue={overdue}
          stale={aiModel.stale != null}
          syncStatus={ledger.detail?.vulnOpsSyncStatus}
          syncError={ledger.detail?.vulnOpsLastSyncError}
          notifyApplicable={notifyApplicable}
          wide={wide}
          leftCollapsed={leftCollapsed}
          onToggleLeft={() => setLeftCollapsed((value) => !value)}
          hopNavigation={hopNavigation}
          actionBar={actionBar}
          lineNote={lineNote}
          onOpenAiAudit={onStartAiAudit}
        />
      </div>

      {ledger.status === 'error' && (
        <Alert
          type="warning"
          showIcon
          title="台账字段暂不可用"
          description={ledger.error ?? undefined}
          style={{ margin: '12px 20px 0' }}
        />
      )}

      <div style={{ padding: 20 }}>
        {wide ? (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: leftCollapsed ? 'minmax(0, 1fr)' : 'minmax(0, 58fr) minmax(0, 42fr)',
              gap: 20,
              alignItems: 'start',
            }}
          >
            {!leftCollapsed && <div style={{ minWidth: 0 }}>{leftColumn}</div>}
            <div style={{ minWidth: 0 }}>{rightColumn}</div>
          </div>
        ) : (
          singleColumn
        )}
      </div>
    </div>
  );
};

export default FindingDetailPanel;
