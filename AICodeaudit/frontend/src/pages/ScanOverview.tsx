import React, { useEffect, useMemo, useState } from 'react';
import { Button, Collapse, Dropdown, Typography } from 'antd';
import { DownOutlined } from '@ant-design/icons';
import { useFindingScope } from '../hooks/useFindingScope';
import { trackUsageEvent } from '../api/findings';
import { severityLabel } from '../utils/severityDisplay';
import { NEXT_STEP_DESCRIPTIONS, NEXT_STEP_LABELS } from '../utils/nextStep';
import VersionCompareDrawer from '../components/finding/overview/VersionCompareDrawer';
import ScanIntegrityBlock from '../components/finding/overview/ScanIntegrityBlock';
import ScanScaleBlock from '../components/finding/overview/ScanScaleBlock';
import StartHereBlock from '../components/finding/overview/StartHereBlock';
import RetestBlock from '../components/finding/overview/RetestBlock';
import RetestConclusionDrawer from '../components/finding/overview/RetestConclusionDrawer';
import DispositionProgressLine from '../components/finding/overview/DispositionProgressLine';
import type { RetestSummary } from '../types/finding';
import {
  callStartScan,
  useOpsMetrics,
  usePatrolJobs,
  useScanTasks,
  type StartScanMode,
} from '../components/finding/overview/overviewData';
import {
  buildGroupCards,
  buildIntegrity,
  computeLedgerOverflow,
  describeErrorReason,
  describeLoadError,
  describeScanChange,
  ledgerOverflowText,
  OVERVIEW_GROUPS,
  parseScanSummary,
  patrolCoverageOf,
  patrolExcludedOf,
  pickBaselineTasks,
  pickPatrolJob,
  scanTaskState,
  sumActionable,
} from '../components/finding/overview/overviewModel';
import { useOverviewStyles } from '../components/finding/overview/overviewStyles';

export type ScanOverviewProps = {
  projectId: number;
  taskId?: number | null;
  engine?: string | null;
  projectName?: string;
  systemName?: string;
  scanFinishedAt?: string | null;
  componentSummary?: { totalComponents?: number; totalComponentVulns?: number };
  active?: boolean;               // 页签是否激活；false 时不加载
  onOpenGroup?: (group: string) => void;    // 切到工作队列并定位到该"下一步"分组（'priority_confirm' 等）
  onOpenLedger?: () => void;                // 打开全部台账（工作队列 all 范围）
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
  onStartScan?: () => void;                  // 可选：页头"发起扫描"
  onExportReport?: () => void;               // 可选：页头"导出报告"
  onOpenStaleReview?: () => void;            // 可选：「结论可能过期 · 重审」切到工作队列的过期筛选
};

const SCAN_TYPE_LABELS: Record<string, string> = { full: '全量', incremental: '增量' };

type HeaderProps = {
  /** 扫描类型（全量 / 增量）；页头已有项目、引擎、时间与任务号，这里不重复 */
  scanType?: string | null;
  onStartScan?: () => void;
  onExportReport?: () => void;
};

function OverviewHeader({ scanType, onStartScan, onExportReport }: HeaderProps): React.JSX.Element {
  const styles = useOverviewStyles();
  if (!scanType && !onStartScan && !onExportReport) return <></>;
  return (
    <header
      style={{
        ...styles.section,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        flexWrap: 'wrap',
        gap: 12,
        paddingTop: 0,
        borderBottom: 'none',
        marginBottom: 0,
      }}
    >
      <div style={styles.inline}>
        {scanType && <Typography.Text type="secondary" style={styles.muted}>本次为{scanType}</Typography.Text>}
      </div>
      {(onStartScan || onExportReport) && (
        <div style={styles.inline}>
          {onStartScan && (
            <Dropdown
              menu={{
                items: [
                  { key: 'full', label: '发起扫描（全量）' },
                  { key: 'incremental', label: '发起扫描（增量）' },
                ],
                onClick: ({ key }) => callStartScan(onStartScan, key as StartScanMode),
              }}
            >
              <Button>
                发起扫描 <DownOutlined />
              </Button>
            </Dropdown>
          )}
          {onExportReport && <Button onClick={onExportReport}>导出报告</Button>}
        </div>
      )}
    </header>
  );
}

type PatrolText = {
  /** 最近一批的确认数及其说明；还在加载或取不到时为 null。 */
  confirmed: { count: number | null; note: string } | null;
  /** 入口巡检覆盖情况一句话。 */
  coverageText: string | null;
  /** 本批未纳入巡检的入口数；取不到为 null。 */
  excluded: number | null;
};

/**
 * 扫描概览：扫描完成后的结果首屏。5 秒知道"扫全了吗、多少、先看哪组"，30 秒内进入第一组。
 * 四个区块各自加载、各自出错；每个数都带口径；取不到的写"取不到及原因"，不显示无说明的 0。
 */
export default function ScanOverview(props: ScanOverviewProps): React.JSX.Element {
  const {
    projectId,
    taskId = null,
    engine = null,
    // projectName / systemName / scanFinishedAt 属于对外契约：页头已展示这些信息，这里不再使用
    componentSummary,
    active = true,
    onOpenGroup,
    onOpenLedger,
    onOpenAudit,
    onStartScan,
    onExportReport,
    onOpenStaleReview,
  } = props;
  const styles = useOverviewStyles();
  const [compareOpen, setCompareOpen] = useState(false);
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

  const anyDueDate = scope.rows.some((row) => row.dueDate) ? true : serverMode ? null : false;

  // ③ 八组计数：客户端模式来自行派生，服务端模式来自服务端统计（同一份计数，与工作队列一致）
  const groupCounts = serverMode ? scope.serverCounts?.groups ?? null : scope.counts;
  const reasonCounts = serverMode ? scope.serverCounts?.reasonBuckets ?? null : scope.reasonCounts;
  const cards = useMemo(
    () => (countsReady && groupCounts ? buildGroupCards({ counts: groupCounts, reasonCounts, rows: scope.rows, exact: !serverMode }) : null),
    [countsReady, groupCounts, reasonCounts, scope.rows, serverMode]
  );
  const actionable = countsReady ? sumActionable(groupCounts) : null;
  const followUpCount = countsReady && groupCounts ? groupCounts.follow_up ?? 0 : null;
  const disposedCount = countsReady && groupCounts ? groupCounts.disposed ?? 0 : null;

  const overflow = useMemo(
    () => (hasResult && countsReady ? computeLedgerOverflow({ triageOpen: metrics.data?.triage?.open, counts: groupCounts }) : null),
    [hasResult, countsReady, metrics.data, groupCounts]
  );

  const patrolText = useMemo<PatrolText>(() => {
    if (patrol.loading && !patrol.data) {
      return { confirmed: { count: null, note: '入口巡检批次还在加载' }, coverageText: null, excluded: null };
    }
    if (patrol.error != null && !patrol.data) {
      return { confirmed: null, coverageText: `入口巡检覆盖情况取不到：${describeErrorReason(patrol.error)}`, excluded: null };
    }
    const job = patrol.data ? pickPatrolJob(patrol.data) : null;
    if (!job) return { confirmed: null, coverageText: null, excluded: null };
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
    return { confirmed: { count: coverage?.confirmed ?? null, note: notes.join('；') }, coverageText, excluded: coverage?.coverage?.excluded ?? null };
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

  // 扫描类型（全量 / 增量）：页头没有这一项，在概览的动作行里补上
  const scanTypeLabel = task?.scanType ? SCAN_TYPE_LABELS[String(task.scanType).toLowerCase()] ?? null : null;

  const bullets = [
    '本次扫描检出：按漏洞计数，一个漏洞可有多条路径；只统计在本次任务里报出的台账条目（含已有处理状态的）。',
    `待你处理：优先确认、有分歧、需人工判断、待通报、待复测、待 AI 审计、待复核修复、疑似误报八组之和（各分组逐组说明见"从这里开始"的折叠区）。`,
    '处置进度的"台账里待处理"是项目全部台账口径（含以前扫描报出的），与"待你处理"不是同一个数。',
    '组件风险与入口巡检发现单列，不计入"本次扫描检出"。',
  ];
  if (patrolText.coverageText) bullets.push(patrolText.coverageText);
  if (scope.aiAuditEnabled === false) {
    bullets.push('项目未开启 AI 审计：未审计的条目不会进入"待 AI 审计"，而是按引擎判定归入优先确认或需人工判断。');
  }
  if (serverMode) {
    bullets.push('当前范围较大，已切换为分页模式：分组计数来自服务端统计；严重程度分布、修复点等明细只统计已加载的部分。');
  }

  const retryScope = (): void => {
    void scope.reload();
  };
  const refreshAfterPendingChange = (): void => {
    void scope.reload();
    metrics.reload();
  };

  return (
    <div style={styles.page}>
      <OverviewHeader
        scanType={scanTypeLabel ? `${scanTypeLabel}扫描` : null}
        onStartScan={onStartScan}
        onExportReport={onExportReport}
      />

      <ScanIntegrityBlock
        loading={active && tasks.loading && !tasks.data}
        loadError={taskLoadError}
        task={task}
        integrity={integrity}
        patrolError={patrolError}
        onRetry={tasks.reload}
        onRetryPatrol={patrol.reload}
      />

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
            onCompare={() => setCompareOpen(true)}
            componentSummary={componentSummary ?? summary?.componentScan ?? null}
            patrolConfirmed={patrolText.confirmed}
            patrolCoverageText={patrolText.coverageText}
            anyDueDate={anyDueDate}
          />

          <StartHereBlock
            loading={(scope.loading || !countsReady) && scopeError == null}
            progress={scope.progress}
            error={scopeError}
            onRetry={retryScope}
            serverMode={serverMode}
            cards={cards}
            actionable={actionable}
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

          <DispositionProgressLine
            progress={metrics.data?.progress ?? null}
            loading={metricsPending}
            counts={countsReady ? groupCounts : null}
            rows={scope.rows}
            serverMode={serverMode}
            onOpenGroup={onOpenGroup}
            onOpenStaleReview={onOpenStaleReview}
          />
        </>
      )}

      <section style={{ ...styles.section, borderBottom: 'none' }}>
        {overflow != null && overflow.otherOpen > 0 && (
          <div style={{ ...styles.inline, marginBottom: 8 }}>
            <Typography.Text style={styles.muted}>{ledgerOverflowText(overflow.otherOpen)}</Typography.Text>
            {onOpenLedger && (
              <Button size="small" style={styles.link} onClick={onOpenLedger}>
                查看全部台账
              </Button>
            )}
          </div>
        )}
        <Collapse
          ghost
          size="small"
          items={[
            {
              key: 'notes',
              label: <Typography.Text type="secondary" style={{ fontSize: 12 }}>未展示与口径明细</Typography.Text>,
              children: (
                <ul style={{ margin: 0, paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 4 }}>
                  {bullets.map((item) => (
                    <li key={item}>
                      <Typography.Text type="secondary" style={{ ...styles.muted, ...styles.mono }}>{item}</Typography.Text>
                    </li>
                  ))}
                  <li>
                    <Typography.Text type="secondary" style={{ ...styles.muted, ...styles.mono }}>
                      八组口径：{OVERVIEW_GROUPS.map((step) => `${NEXT_STEP_LABELS[step]}（${NEXT_STEP_DESCRIPTIONS[step]}）`).join('；')}
                    </Typography.Text>
                  </li>
                </ul>
              ),
            },
          ]}
        />
      </section>

      <VersionCompareDrawer
        open={compareOpen}
        onClose={() => setCompareOpen(false)}
        projectId={projectId}
        targetTask={hasResult && task ? { id: task.id, endTime: task.endTime ?? null, engine: task.engine ?? engine } : null}
        onOpenAudit={onOpenAudit}
        onPendingChanged={refreshAfterPendingChange}
        retestSummary={retestSummary}
        onOpenRetest={() => setRetestOpen(true)}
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
