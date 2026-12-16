import React, { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Typography } from 'antd';
import { useFindingScope } from '../hooks/useFindingScope';
import { trackUsageEvent } from '../api/findings';
import { severityLabel } from '../utils/severityDisplay';
import { aiConclusionStale } from '../components/finding/queue/queueModel';
import VersionCompareDrawer from '../components/finding/overview/VersionCompareDrawer';
import ScanIntegrityBlock from '../components/finding/overview/ScanIntegrityBlock';
import ScanScaleBlock from '../components/finding/overview/ScanScaleBlock';
import ScanStartPanel from '../components/finding/overview/ScanStartPanel';
import StartHereBlock from '../components/finding/overview/StartHereBlock';
import RetestBlock from '../components/finding/overview/RetestBlock';
import RetestConclusionDrawer from '../components/finding/overview/RetestConclusionDrawer';
import type { RetestSummary } from '../types/finding';
import { useOpsMetrics, usePatrolJobs, useScanTasks } from '../components/finding/overview/overviewData';
import {
  buildGroupCards,
  buildIntegrity,
  computeLedgerOverflow,
  describeErrorReason,
  describeLoadError,
  describeScanChange,
  ledgerOverflowText,
  parseScanSummary,
  patrolCoverageOf,
  patrolExcludedOf,
  pickBaselineTasks,
  pickPatrolJob,
  SCAN_STALE_DAYS,
  scanAgeDays,
  scanFreshnessText,
  scanTaskState,
} from '../components/finding/overview/overviewModel';
import { useOverviewStyles } from '../components/finding/overview/overviewStyles';

export type ScanOverviewProps = {
  projectId: number;
  taskId?: number | null;
  engine?: string | null;
  projectName?: string;
  systemName?: string;
  /** 最近一次成功扫描的完成时间；任务记录里没有时用它算「距上次扫描」。 */
  scanFinishedAt?: string | null;
  componentSummary?: { totalComponents?: number; totalComponentVulns?: number };
  /** 项目是否开启 AI 审计：首扫空状态据此决定是去工作台发起，还是在这里上传。缺省按开启。 */
  aiAuditEnabled?: boolean;
  /** 页签是否激活；false 时不加载。 */
  active?: boolean;
  /** 切到「漏洞」页并定位到该"下一步"分组。 */
  onOpenGroup?: (group: string) => void;
  /** 打开全部台账（「漏洞」页 all 范围）。 */
  onOpenLedger?: () => void;
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
  /** 重新扫描 / 开始第一次扫描：开了 AI 审计的项目去工作台，否则打开扫描面板。 */
  onStartScan?: () => void;
  /** 首扫空状态上传成功后：把制品交给扫描面板。 */
  onArtifactUploaded?: (filename: string) => void;
  /** 「结论可能过期 · 重审」切到「漏洞」页的过期筛选。 */
  onOpenStaleReview?: () => void;
  /** 打开组件清单面板。 */
  onOpenComponents?: () => void;
  /** 打开巡检覆盖面板。 */
  onOpenPatrol?: () => void;
};

const SCAN_TYPE_LABELS: Record<string, string> = { full: '全量', incremental: '增量' };

type PatrolText = {
  /** 最近一批的确认数及其说明；还在加载或取不到时为 null。 */
  confirmed: { count: number | null; note: string } | null;
  /** 入口巡检覆盖情况一句话。 */
  coverageText: string | null;
};

/**
 * 扫描概览：扫描完成后的结果首屏。四个区块回答四个问题——
 * ① 扫全了吗（没有扫描时这里是起点）② 多少、比上次多了什么 ③ 先处理哪一组 ④ 复测结果。
 * 每个数取不到就写"取不到及原因"，不显示无说明的 0。
 */
export default function ScanOverview(props: ScanOverviewProps): React.JSX.Element {
  const {
    projectId,
    taskId = null,
    engine = null,
    scanFinishedAt = null,
    componentSummary,
    aiAuditEnabled = true,
    active = true,
    onOpenGroup,
    onOpenLedger,
    onOpenAudit,
    onStartScan,
    onArtifactUploaded,
    onOpenStaleReview,
    onOpenComponents,
    onOpenPatrol,
  } = props;
  const styles = useOverviewStyles();
  const [compareOpen, setCompareOpen] = useState(false);
  const [compareSection, setCompareSection] = useState<'added' | null>(null);
  const [retestOpen, setRetestOpen] = useState(false);
  const [retestSummary, setRetestSummary] = useState<RetestSummary | null>(null);

  // 埋点：每次挂载（页签激活进入）记一次 overview_open，只记类型与 id，不带漏洞内容
  useEffect(() => {
    if (!active) return;
    trackUsageEvent({ type: 'overview_open', projectId, taskId });
    // 只在挂载 / 激活时上报一次；taskId 变化会重挂区块但埋点按挂载计
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active]);

  // ① 任务：给了 taskId 就取它；否则取最近一次成功完成的正式扫描
  const tasks = useScanTasks({ projectId, taskId, engine, active });
  const task = tasks.data?.task ?? null;
  const hasResult = scanTaskState(task) === 'success';
  const resolvedTaskId = hasResult && task ? task.id : null;
  const scopeActive = active && resolvedTaskId != null;

  // ② ③ 与工作队列读同一份范围数据：本次扫描检出 + 待复核修复
  const scope = useFindingScope({ projectId, taskId: resolvedTaskId, scope: 'task', active: scopeActive });
  const metrics = useOpsMetrics({ projectId, taskId: resolvedTaskId, active: scopeActive });
  const patrol = usePatrolJobs({ projectId, active });

  // 范围 hook 初次渲染时 loading 还是 false。只有"这个任务的范围确实进入过加载、并且已经结束"才算就绪，
  // 否则会把"尚未开始"闪成一帧"0 条"。加载要经过一次网络往返，定时器一定先于它结束。
  // 不拿"已有行"当就绪：换了任务后旧任务的行会留到新任务加载完，那一帧不能当成新任务的结果。
  const scopeKey = resolvedTaskId ?? 0;
  const [loadingKey, setLoadingKey] = useState<number | null>(null);
  useEffect(() => {
    if (!scope.loading) return;
    const timer = window.setTimeout(() => setLoadingKey(scopeKey), 0);
    return () => window.clearTimeout(timer);
  }, [scope.loading, scopeKey]);
  const scopeReady = scope.error != null || (loadingKey === scopeKey && !scope.loading);

  const serverMode = scope.mode === 'server';
  const scopeError = scope.error ? describeLoadError(scope.error, '台账范围') : null;
  const countsReady = scopeReady && !scope.loading && scopeError == null && (!serverMode || scope.serverCounts != null);

  const detectedRows = useMemo(() => scope.rows.filter((row) => row.source === 'task'), [scope.rows]);
  const detectedTotal = countsReady ? (serverMode ? scope.total : detectedRows.length) : null;

  // ① 完整性：任务摘要里的告警 + 守卫原因 + 入口巡检的未纳入数
  const summary = useMemo(() => parseScanSummary(task?.resultSummary), [task?.resultSummary]);
  const patrolJob = patrol.data ? pickPatrolJob(patrol.data) : null;
  const patrolExcluded = patrolJob ? patrolExcludedOf(patrolJob.job) : null;
  const integrity = useMemo(
    () =>
      hasResult
        ? buildIntegrity({ summary, guardReasons: summary?.findingLifecycle?.guardReasons, patrolExcluded })
        : null,
    [hasResult, summary, patrolExcluded]
  );

  // ② 较上次：有没有上一次扫描由任务列表判断，指标缺失或无法确认时写"已修复数无法计算"
  const previousTaskId = useMemo(() => {
    if (!tasks.data || !task || tasks.data.listError != null) return undefined;
    return pickBaselineTasks(tasks.data.tasks, { id: task.id, engine: task.engine ?? engine })[0]?.id ?? null;
  }, [tasks.data, task, engine]);
  const change = useMemo(
    () => (hasResult ? describeScanChange({ diffFromPrevious: metrics.data?.scan?.diffFromPrevious, previousTaskId }) : null),
    [hasResult, metrics.data, previousTaskId]
  );

  // ③ 八组计数：客户端模式来自行派生，服务端模式来自服务端统计（同一份计数，与工作队列一致）
  const groupCounts = serverMode ? scope.serverCounts?.groups ?? null : scope.counts;
  const reasonCounts = serverMode ? scope.serverCounts?.reasonBuckets ?? null : scope.reasonCounts;
  const cards = useMemo(
    () => (countsReady && groupCounts ? buildGroupCards({ counts: groupCounts, reasonCounts, rows: scope.rows, exact: !serverMode }) : null),
    [countsReady, groupCounts, reasonCounts, scope.rows, serverMode]
  );
  const followUpCount = countsReady && groupCounts ? groupCounts.follow_up ?? 0 : null;
  const disposedCount = countsReady && groupCounts ? groupCounts.disposed ?? 0 : null;

  // 逾期：项目台账里过了截止日期还没处理的条数
  const overdue = hasResult && metrics.data?.triage ? metrics.data.sla?.overdue ?? null : null;

  const overflow = useMemo(
    () => (hasResult && countsReady ? computeLedgerOverflow({ triageOpen: metrics.data?.triage?.open, counts: groupCounts }) : null),
    [hasResult, countsReady, metrics.data, groupCounts]
  );

  // 结论可能过期：客户端模式行覆盖了全部范围，可以精确数；服务端模式只有部分行，不冒充精确值
  const staleCount = serverMode ? null : scope.rows.filter((row) => aiConclusionStale(row)).length;

  const patrolText = useMemo<PatrolText>(() => {
    if (patrol.loading && !patrol.data) {
      return { confirmed: { count: null, note: '入口巡检批次还在加载' }, coverageText: null };
    }
    if (patrol.error != null && !patrol.data) {
      return { confirmed: null, coverageText: `入口巡检覆盖情况取不到：${describeErrorReason(patrol.error)}` };
    }
    const job = patrol.data ? pickPatrolJob(patrol.data) : null;
    if (!job) return { confirmed: null, coverageText: null };
    const coverage = patrolCoverageOf(job.job);
    const batch = `入口巡检（批次 #${job.job.jobId}）`;
    let coverageText: string;
    if (coverage?.coverage) {
      const c = coverage.coverage;
      coverageText = `${batch}：清单 ${c.inventoryTotal} 个入口 · 已审 ${c.selected}${c.excluded > 0 ? ` · 未纳入 ${c.excluded}（${c.excludedParts}）` : ''}`;
    } else {
      coverageText = `${batch}：已审 ${job.job.totalCount ?? 0} 个入口（该批次没有清单覆盖口径，无法判断是否有未纳入的入口）`;
    }
    const notes = ['最近一批入口巡检里 Agent 判定成立的入口数，尚未经人工确认'];
    if (coverage?.running) notes.push('批次进行中，为截至目前的数');
    if (job.latestAttempt) notes.push(`最新一次尝试 #${job.latestAttempt.jobId} 没有结果，这里显示最近一次有结果的批次`);
    return { confirmed: { count: coverage?.confirmed ?? null, note: notes.join('；') }, coverageText };
  }, [patrol.data, patrol.error, patrol.loading]);

  const patrolError = patrol.error != null && !patrol.data ? patrol.errorReason : null;
  const metricsPending = metrics.loading || (metrics.data == null && metrics.error == null);

  const taskLoadError = tasks.data
    ? tasks.data.taskError != null
      ? describeLoadError(tasks.data.taskError, '扫描任务')
      : task == null && tasks.data.listError != null
        ? describeLoadError(tasks.data.listError, '任务列表')
        : null
    : null;

  // 首扫空状态：任务列表取到了、确实没有任务、也不是取不到——这里是起点，不是"未找到 + 重试"
  const noTask = tasks.data != null && !tasks.loading && task == null && taskLoadError == null;

  // 扫描类型（全量 / 增量）与新鲜度：页头有扫描时间，这里说清"离今天多久"
  const scanTypeLabel = task?.scanType ? SCAN_TYPE_LABELS[String(task.scanType).toLowerCase()] ?? null : null;
  const scanAge = hasResult ? scanAgeDays(task?.endTime ?? scanFinishedAt) : null;
  const scanStale = scanAge != null && scanAge > SCAN_STALE_DAYS;

  const retryScope = (): void => {
    void scope.reload();
  };
  const refreshAfterPendingChange = (): void => {
    void scope.reload();
    metrics.reload();
  };
  const openCompare = (section?: 'added'): void => {
    setCompareSection(section ?? null);
    setCompareOpen(true);
  };

  return (
    <div style={styles.page}>
      <div style={{ ...styles.inline, justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
        <span>
          {scanTypeLabel ? `本次为${scanTypeLabel}扫描` : ''}
          {scanTypeLabel && scanAge != null ? ' · ' : ''}
          {hasResult && (
            <Typography.Text type="secondary" style={styles.muted} data-testid="scan-freshness">
              {scanFreshnessText(scanAge)}
            </Typography.Text>
          )}
        </span>
      </div>

      {/* 结果太旧：对着两个月前的代码做判断而不自知，比没有结果更糟 */}
      {scanStale && (
        <div data-testid="scan-stale" style={{ marginBottom: 12 }}>
          <Alert
            type="warning"
            showIcon
            title={`这份结果扫于 ${scanAge} 天前，代码可能已经变了`}
            action={
              onStartScan && (
                <Button size="small" onClick={onStartScan}>
                  重新扫描
                </Button>
              )
            }
          />
        </div>
      )}

      {noTask ? (
        <ScanStartPanel aiAuditEnabled={aiAuditEnabled} onStartScan={onStartScan} onArtifactUploaded={onArtifactUploaded} />
      ) : (
        <ScanIntegrityBlock
          loading={active && tasks.loading && !tasks.data}
          loadError={taskLoadError}
          task={task}
          integrity={integrity}
          patrolError={patrolError}
          onRetry={tasks.reload}
          onRetryPatrol={patrol.reload}
        />
      )}

      {hasResult && (
        <>
          <ScanScaleBlock
            detectedRows={detectedRows}
            detectedTotal={detectedTotal}
            serverMode={serverMode}
            scopeLoading={scope.loading || !scopeReady}
            scopeError={scopeError}
            progress={scope.progress}
            onRetryScope={retryScope}
            change={change}
            metrics={metrics.data}
            metricsLoading={metricsPending}
            metricsError={metrics.errorReason}
            onRetryMetrics={metrics.reload}
            onCompare={openCompare}
            componentSummary={componentSummary ?? summary?.componentScan ?? null}
            onOpenComponents={onOpenComponents}
            patrolConfirmed={patrolText.confirmed}
            patrolCoverageText={patrolText.coverageText}
            onOpenPatrol={onOpenPatrol}
          />

          <StartHereBlock
            loading={(scope.loading || !countsReady) && scopeError == null}
            progress={scope.progress}
            error={scopeError}
            onRetry={retryScope}
            cards={cards}
            overdue={overdue}
            followUpCount={followUpCount}
            disposedCount={disposedCount}
            onOpenGroup={onOpenGroup}
            onAction={
              onStartScan
                ? (actionKey, step) => {
                    // 「去发起扫描」不是切分组：直接进入发起扫描；其余动作仍切到对应分组
                    if (step === 'pending_retest' && actionKey === 'start') {
                      onStartScan();
                      return;
                    }
                    onOpenGroup?.(step);
                  }
                : undefined
            }
            stale={{ count: staleCount, serverMode, onReview: onOpenStaleReview }}
          />

          <RetestBlock
            projectId={projectId}
            taskId={resolvedTaskId}
            active={active && hasResult}
            onOpenGroup={onOpenGroup}
            onOpenAudit={onOpenAudit}
            severityLabelOf={severityLabel}
            onSummary={setRetestSummary}
          />
        </>
      )}

      {overflow != null && overflow.otherOpen > 0 && (
        <div style={{ ...styles.inline, marginBottom: 8 }} data-testid="ledger-overflow">
          <Typography.Text style={styles.muted}>{ledgerOverflowText(overflow.otherOpen)}</Typography.Text>
          {onOpenLedger && (
            <Button size="small" style={styles.link} onClick={onOpenLedger}>
              查看全部
            </Button>
          )}
        </div>
      )}

      <VersionCompareDrawer
        open={compareOpen}
        onClose={() => {
          setCompareOpen(false);
          setCompareSection(null);
        }}
        projectId={projectId}
        targetTask={hasResult && task ? { id: task.id, endTime: task.endTime ?? null, engine: task.engine ?? engine } : null}
        onOpenAudit={onOpenAudit}
        onPendingChanged={refreshAfterPendingChange}
        retestSummary={retestSummary}
        onOpenRetest={() => setRetestOpen(true)}
        focusSection={compareSection}
      />

      <RetestConclusionDrawer
        open={retestOpen}
        onClose={() => setRetestOpen(false)}
        projectId={projectId}
        summary={retestSummary}
        severityLabelOf={severityLabel}
        onOpenAudit={onOpenAudit}
        onUrge={onOpenGroup ? () => onOpenGroup('follow_up') : undefined}
        onOpenReverify={onOpenGroup ? () => onOpenGroup('pending_reverify') : undefined}
      />
    </div>
  );
}
