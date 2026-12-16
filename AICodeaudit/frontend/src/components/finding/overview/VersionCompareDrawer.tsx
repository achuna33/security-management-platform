import React, { useMemo, useState } from 'react';
import { Alert, Button, Collapse, Drawer, Select, Skeleton, Tag, Tooltip, Typography } from 'antd';
import type { ProjectFindingRow, RetestSummary } from '../../../types/finding';
import { normalizeSeverity } from '../../../utils/severityDisplay';
import { SeverityTag } from '../primitives';
import {
  DIFF_BASELINE_UNAVAILABLE_TEXT,
  DIFF_REGRESSED_TEXT,
  aggregateDiffByType,
  asDiffRows,
  buildComparabilityTags,
  describeDiffError,
  describeErrorReason,
  describePreviousStatus,
  diffRowLocation,
  diffRowTitle,
  diffRowVulnNo,
  formatShortDate,
  isSystemAutoConfirmed,
  pickBaselineTasks,
  type DiffRow,
  type ScanTaskRecord,
} from './overviewModel';
import { useFindingDiff, useLedgerRows, usePendingAutoClose, useScanTasks } from './overviewData';
import { useOverviewStyles } from './overviewStyles';
import PendingReverifyPanel from './PendingReverifyPanel';

export type VersionCompareDrawerProps = {
  open: boolean;
  onClose: () => void;
  projectId: number;
  targetTask: { id: number; endTime?: string | null; engine?: string | null } | null;
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
  /** 抽屉里确认 / 驳回过待复核修复后通知调用方（概览据此刷新自己的范围与指标）。 */
  onPendingChanged?: () => void;
  /** 本次扫描作为复测的结论单（total > 0 时在抽屉顶部挂「本次为复测」标签）；没有为 null。 */
  retestSummary?: RetestSummary | null;
  /** 点击复测标签时打开复测结论抽屉。 */
  onOpenRetest?: () => void;
  /** 打开时直接展开的段落：概览的「+N 新增」点进来就展开新增清单，不必再找。 */
  focusSection?: 'added' | null;
};

const ROW_CAP = 100;
const TYPE_CAP = 12;
const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const severityRank = (severity?: string | null): number => {
  const rank = SEVERITY_ORDER.indexOf(normalizeSeverity(severity));
  return rank === -1 ? 9 : rank;
};

const bySeverity = (rows: DiffRow[]): DiffRow[] => [...rows].sort((left, right) => severityRank(left.severity) - severityRank(right.severity));

const count = (value: unknown, fallback: number): number =>
  typeof value === 'number' && Number.isFinite(value) ? value : fallback;

type DiffRowsProps = {
  rows: DiffRow[];
  ledger: Map<number, ProjectFindingRow> | null;
  /** 重开列表里显示"上次已修复"。 */
  showPrevious?: boolean;
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
};

/** 对比行：严重程度、中文名、统一编号、落点；行上有"看证据"。 */
function DiffRows({ rows, ledger, showPrevious, onOpenAudit }: DiffRowsProps): React.JSX.Element | null {
  const styles = useOverviewStyles();
  if (rows.length === 0) return null;
  return (
    <div>
      {rows.map((row, index) => {
        const findingId = row.findingId ?? null;
        const ledgerRow = findingId != null ? ledger?.get(findingId) ?? null : null;
        const location = diffRowLocation(row);
        const previous = showPrevious ? describePreviousStatus(row.previousStatus) : null;
        // 代码漏洞的对比行自带快照行 id；其余来源（出现记录补齐的行）用台账的代表快照行
        const snapshotId = row.kind === 'sast' && row.id != null ? row.id : (ledgerRow?.snapshotId ?? null);
        const key = `${findingId ?? 'x'}-${row.id ?? ''}-${index}`;
        return (
          <div key={key} style={styles.row}>
            <div style={styles.rowHead}>
              <SeverityTag severity={row.severity} />
              <span style={{ minWidth: 0, wordBreak: 'break-word' }}>{diffRowTitle(row, ledgerRow?.title)}</span>
              <span style={{ ...styles.mono, fontSize: 12 }}>{diffRowVulnNo(row, ledgerRow?.vulnNo)}</span>
              {previous && <Tag style={styles.tag}>{previous}</Tag>}
            </div>
            <Typography.Text type="secondary" style={{ fontSize: 12, wordBreak: 'break-all' }}>
              落点 <span style={styles.mono}>{location.text}</span>
            </Typography.Text>
            {onOpenAudit && findingId != null && (
              <div>
                <Button size="small" type="link" style={styles.link} onClick={() => onOpenAudit({ findingId, snapshotId })}>
                  看证据
                </Button>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

/**
 * 版本对比：两次扫描之间发生了什么，并在这里关闭"疑似已修复"。
 * 基线 = 同引擎、更早、已成功完成的正式扫描，默认最近的一次；对比接口出错时只给用户语言的原因。
 */
export default function VersionCompareDrawer(props: VersionCompareDrawerProps): React.JSX.Element {
  const { open, onClose, projectId, targetTask, onOpenAudit, onPendingChanged, retestSummary, onOpenRetest, focusSection = null } = props;
  const styles = useOverviewStyles();

  const active = open && targetTask != null;
  const tasks = useScanTasks({ projectId, taskId: targetTask?.id ?? null, active });
  const targetRecord: ScanTaskRecord | null = tasks.data?.task ?? null;

  const candidates = useMemo(() => {
    if (!tasks.data || !targetTask) return [];
    return pickBaselineTasks(tasks.data.tasks, { id: targetTask.id, engine: targetRecord?.engine ?? targetTask.engine });
  }, [tasks.data, targetTask, targetRecord]);

  const [baselineId, setBaselineId] = useState<number | null>(null);
  // 所选基线不在候选里（换了目标任务）时回到最近的一次——渲染期派生，不在 effect 里同步
  const effectiveBaselineId = candidates.some((task) => task.id === baselineId) ? baselineId : (candidates[0]?.id ?? null);
  const baseline = candidates.find((task) => task.id === effectiveBaselineId) ?? null;

  const diff = useFindingDiff({ projectId, baseTaskId: effectiveBaselineId, targetTaskId: targetTask?.id ?? null, active });
  const pending = usePendingAutoClose({ projectId, active });

  const [activeKeys, setActiveKeys] = useState<string[]>(['pending', 'regressed']);
  const [showAddedRows, setShowAddedRows] = useState(false);
  const [onlyAutoConfirmed, setOnlyAutoConfirmed] = useState(false);

  // 打开时带着 focusSection：展开那一段并直接列出逐条（只认本次打开，之后的开合由用户自己控制）。
  // 渲染期按「上次见到的属性」比较后更新，不在 effect 里同步状态
  const [seenFocus, setSeenFocus] = useState<{ open: boolean; focus: 'added' | null | undefined }>({ open: false, focus: undefined });
  if (seenFocus.open !== open || seenFocus.focus !== focusSection) {
    setSeenFocus({ open, focus: focusSection });
    if (open && focusSection === 'added') {
      setActiveKeys((prev) => (prev.includes('added') ? prev : [...prev, 'added']));
      setShowAddedRows(true);
    }
  }

  const added = useMemo(() => asDiffRows(diff.data?.added).slice(0, ROW_CAP), [diff.data]);
  const regressed = useMemo(() => bySeverity(asDiffRows(diff.data?.regressed)).slice(0, ROW_CAP), [diff.data]);
  const fixed = useMemo(() => bySeverity(asDiffRows(diff.data?.fixed)).slice(0, ROW_CAP), [diff.data]);
  const addedTypes = useMemo(() => aggregateDiffByType(asDiffRows(diff.data?.added)), [diff.data]);

  const summary = diff.data?.summary;
  const summaryCounts = {
    added: count(summary?.added, added.length),
    fixed: count(summary?.fixed, fixed.length),
    regressed: count(summary?.regressed, regressed.length),
    unchanged: count(summary?.unchanged, 0),
  };

  // 给对比行补统一编号、标题、代表快照行，以及"是否由系统自动确认"：按 id 批量取台账轻量行
  const ledgerIds = useMemo(() => {
    const ids = new Set<number>();
    const collect = (rows: DiffRow[]) => {
      for (const row of rows) {
        if (row.findingId != null) ids.add(row.findingId);
      }
    };
    collect(regressed);
    collect(fixed);
    if (showAddedRows) collect(added);
    return [...ids].sort((left, right) => left - right).join(',');
  }, [regressed, fixed, added, showAddedRows]);
  const ledger = useLedgerRows({ projectId, idsKey: ledgerIds, active: active && ledgerIds.length > 0 });

  const autoConfirmedRows = useMemo(
    () => fixed.filter((row) => isSystemAutoConfirmed(ledger.data?.get(row.findingId ?? -1) ?? {})),
    [fixed, ledger.data]
  );
  const fixedShown = onlyAutoConfirmed ? autoConfirmedRows : fixed;
  // 台账行取到之前，不显示"由系统自动确认"的个数（那会是半截数字）
  const ledgerReady = ledger.data != null;

  let content: React.ReactNode;
  if (!active) {
    content = null;
  } else if (tasks.loading && !tasks.data) {
    content = <Skeleton active paragraph={{ rows: 4 }} />;
  } else if (!tasks.data || tasks.data.listError != null) {
    content = (
      <Alert
        type="error"
        showIcon
        title="任务列表取不到"
        description={`${tasks.data ? describeErrorReason(tasks.data.listError) : '没有取到任务列表'}；没有任务列表，就无法确定可对比的上一次扫描。`}
        action={
          <Button size="small" onClick={tasks.reload}>
            重试
          </Button>
        }
      />
    );
  } else if (!baseline) {
    content = (
      <Alert
        type="info"
        showIcon
        title="没有可对比的上一次扫描"
        description="需要同引擎、更早、且已成功完成的正式扫描作为基线；对话快照只有组件数据，不能作基线。"
      />
    );
  } else if (diff.loading && !diff.data) {
    content = <Skeleton active paragraph={{ rows: 6 }} />;
  } else if (diff.error != null) {
    const described = describeDiffError(diff.error);
    content = (
      <Alert
        type="error"
        showIcon
        title={described.title}
        description={described.detail}
        action={
          <Button size="small" onClick={diff.reload}>
            重试
          </Button>
        }
      />
    );
  } else {
    const targetTime = formatShortDate(targetRecord?.endTime ?? targetTask?.endTime);
    const tags = buildComparabilityTags(baseline, targetRecord ?? { engine: targetTask?.engine ?? null });
    const retestBadge =
      retestSummary != null && retestSummary.total > 0 && retestSummary.taskId === targetTask?.id ? (
        onOpenRetest ? (
          <Tooltip title="本次扫描验证了一批已确认并已发起复测的漏洞；点击查看复测结论单。">
            <Tag
              color={retestSummary.comparable === false ? 'error' : 'processing'}
              style={{ ...styles.tag, cursor: 'pointer' }}
              onClick={onOpenRetest}
            >
              本次为复测（名单 {retestSummary.total} 条）{retestSummary.comparable === false ? ' · 与基线不可比' : ''}
            </Tag>
          </Tooltip>
        ) : (
          <Tag color={retestSummary.comparable === false ? 'error' : 'processing'} style={styles.tag}>
            本次为复测（名单 {retestSummary.total} 条）{retestSummary.comparable === false ? ' · 与基线不可比' : ''}
          </Tag>
        )
      ) : null;
    content = (
      <>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
          <Typography.Text strong>
            从 #{baseline.id}（{formatShortDate(baseline.endTime)}）到 #{targetTask?.id}
            {targetTime ? `（${targetTime}）` : ''}
          </Typography.Text>
          {retestBadge}
          <Select<number>
            value={effectiveBaselineId}
            onChange={(value) => {
              setBaselineId(value);
              setOnlyAutoConfirmed(false);
            }}
            options={candidates.map((task) => ({
              value: task.id,
              label: `任务 #${task.id}${task.endTime ? ` · ${formatShortDate(task.endTime)}` : ''}`,
            }))}
            style={{ width: 220 }}
            aria-label="对比基线"
          />
        </div>
        <div style={{ ...styles.inline, marginTop: 8, marginBottom: 4 }}>
          <span>
            新增 <span style={{ ...styles.num, ...styles.numSmall }}>{summaryCounts.added}</span>
          </span>
          <span style={styles.bar} />
          <span>
            已修复 <span style={{ ...styles.num, ...styles.numSmall }}>{summaryCounts.fixed}</span>
          </span>
          {diff.data?.baselineAvailable === false && (
            <Tooltip title="基线任务的发现行已被后续扫描清理，也没有出现记录：无法比对哪些已修复">
              <Tag color="warning" style={styles.tag}>
                {DIFF_BASELINE_UNAVAILABLE_TEXT}
              </Tag>
            </Tooltip>
          )}
          <span style={styles.bar} />
          <span style={summaryCounts.regressed > 0 ? styles.warn : undefined}>
            重开 <span style={{ ...styles.num, ...styles.numSmall }}>{summaryCounts.regressed}</span>
          </span>
          <span style={styles.bar} />
          <span>
            未变 <span style={{ ...styles.num, ...styles.numSmall }}>{summaryCounts.unchanged}</span>
          </span>
        </div>
        {tags.length > 0 && (
          <div style={{ ...styles.inline, marginBottom: 12 }}>
            {tags.map((tag) => (
              <Tag key={tag.key} color={tag.tone === 'warn' ? 'warning' : tag.tone === 'diff' ? 'error' : tag.tone === 'same' ? 'success' : 'default'} style={styles.tag}>
                {tag.label}
              </Tag>
            ))}
          </div>
        )}

        <Collapse
          activeKey={activeKeys}
          onChange={(keys) => setActiveKeys(Array.isArray(keys) ? keys.map(String) : [String(keys)])}
          items={[
            {
              key: 'pending',
              label: (
                <span>
                  待复核修复 <span style={{ ...styles.num, ...styles.numSmall }}>{pending.data ? pending.data.length : '—'}</span>
                </span>
              ),
              children: pending.loading && !pending.data ? (
                <Skeleton active paragraph={{ rows: 3 }} />
              ) : pending.error != null && !pending.data ? (
                <Alert
                  type="error"
                  showIcon
                  title="待复核修复列表取不到"
                  description={pending.errorReason ?? undefined}
                  action={
                    <Button size="small" onClick={pending.reload}>
                      重试
                    </Button>
                  }
                />
              ) : (
                <PendingReverifyPanel
                  compact
                  projectId={projectId}
                  rows={pending.data ?? []}
                  onChanged={() => {
                    pending.reload();
                    onPendingChanged?.();
                  }}
                  onOpenAudit={onOpenAudit}
                />
              ),
            },
            {
              key: 'added',
              label: (
                <span>
                  新增 <span style={{ ...styles.num, ...styles.numSmall }}>{summaryCounts.added}</span>
                </span>
              ),
              children: (
                <>
                  {addedTypes.length === 0 ? (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      两次扫描之间没有新增。
                    </Typography.Text>
                  ) : (
                    <div style={{ ...styles.inline, marginBottom: 8 }}>
                      {addedTypes.slice(0, TYPE_CAP).map((item) => (
                        <Tag key={item.type} style={styles.tag}>
                          {item.label} <span style={styles.mono}>×{item.count}</span>
                        </Tag>
                      ))}
                      {addedTypes.length > TYPE_CAP && (
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          另有 {addedTypes.length - TYPE_CAP} 类未展示
                        </Typography.Text>
                      )}
                    </div>
                  )}
                  <Button size="small" style={styles.link} onClick={() => setShowAddedRows((value) => !value)}>
                    {showAddedRows ? '收起逐条' : '查看逐条'}
                  </Button>
                  {showAddedRows && (
                    <>
                      <DiffRows rows={added} ledger={ledger.data} onOpenAudit={onOpenAudit} />
                      {summaryCounts.added > added.length && (
                        <Typography.Text type="secondary" style={{ ...styles.tertiary, display: 'block', padding: '8px 0' }}>
                          另有 {summaryCounts.added - added.length} 条未在此列出
                        </Typography.Text>
                      )}
                    </>
                  )}
                </>
              ),
            },
            {
              key: 'regressed',
              label: (
                <span>
                  重开 <span style={{ ...styles.num, ...styles.numSmall }}>{summaryCounts.regressed}</span>
                  <Tag color="warning" style={{ ...styles.tag, marginLeft: 8 }}>
                    {DIFF_REGRESSED_TEXT}
                  </Tag>
                </span>
              ),
              children: (
                <>
                  <DiffRows rows={regressed} ledger={ledger.data} showPrevious onOpenAudit={onOpenAudit} />
                  {summaryCounts.regressed > regressed.length && (
                    <Typography.Text type="secondary" style={{ ...styles.tertiary, display: 'block', padding: '8px 0' }}>
                      另有 {summaryCounts.regressed - regressed.length} 条未在此列出
                    </Typography.Text>
                  )}
                </>
              ),
            },
            {
              key: 'fixed',
              label: (
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  已修复 <span style={{ ...styles.num, ...styles.numSmall }}>{summaryCounts.fixed}</span>
                  {ledgerReady && autoConfirmedRows.length > 0 && (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      其中 {autoConfirmedRows.length} 个由系统凭强证据自动确认
                      <Button
                        size="small"
                        type="link"
                        style={styles.link}
                        onClick={(event) => {
                          event.stopPropagation();
                          setOnlyAutoConfirmed((value) => !value);
                        }}
                      >
                        {onlyAutoConfirmed ? '查看全部' : '查看'}
                      </Button>
                    </Typography.Text>
                  )}
                </span>
              ),
              children: (
                <>
                  {fixed.length < summaryCounts.fixed && (
                    <Typography.Text type="secondary" style={{ ...styles.tertiary, display: 'block', paddingBottom: 8 }}>
                      以下只列出前 {fixed.length} 条；"由系统自动确认"的个数也只统计这些行。
                    </Typography.Text>
                  )}
                  <DiffRows rows={fixedShown} ledger={ledger.data} onOpenAudit={onOpenAudit} />
                  {fixedShown.length === 0 && (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {onlyAutoConfirmed ? '已列出的行里没有由系统自动确认的条目。' : '两次扫描之间没有已修复的漏洞。'}
                    </Typography.Text>
                  )}
                  {summaryCounts.fixed > fixed.length && (
                    <Typography.Text type="secondary" style={{ ...styles.tertiary, display: 'block', padding: '8px 0' }}>
                      另有 {summaryCounts.fixed - fixed.length} 条未在此列出
                    </Typography.Text>
                  )}
                </>
              ),
            },
          ]}
        />
      </>
    );
  }

  return (
    <Drawer open={open} onClose={onClose} title="版本对比" width={760} destroyOnHidden>
      {!targetTask && open ? (
        <Alert type="info" showIcon title="没有可对比的扫描任务" description="当前没有可用的扫描任务，无法做版本对比。" />
      ) : (
        content
      )}
    </Drawer>
  );
}
