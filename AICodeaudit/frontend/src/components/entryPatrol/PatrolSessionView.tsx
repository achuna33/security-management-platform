import React, { useEffect, useRef, useState } from 'react';
import { Alert, Button, Descriptions, Progress, Space, Spin, Tag, Tooltip, Typography, message as antdMessage, Modal } from 'antd';
import {
  ArrowRightOutlined, CaretDownOutlined, CaretRightOutlined, RadarChartOutlined, ReloadOutlined, StopOutlined,
} from '@ant-design/icons';
import { cancelPatrolJob, getPatrolJobResults, getPatrolJobStatus, getPatrolJobs } from './api';
import {
  auxiliaryRowLabel, auxiliaryTallyFromSummary, describeAuxiliary, entryPathHints, estimatePatrolTiming,
  humanizePatrolDetail, isAuxiliaryPatrolRow, patrolEntryKey, summarizePatrolDetail, tallyPatrolRows,
} from './patrolLiveProgress';
import { formatBatchDuration } from '../batchAudit/batchSummary';
import { entryLabel } from './ControlArgumentCard';
import { patrolJobStatusLabel } from './patrolJobStatus';
import { normalizeSeverity, severityLabel } from '../../utils/severityDisplay';
import { CATEGORY_ZH, parsePatrolSummary } from './types';
import type { PatrolJobBrief, PatrolResultsResponse, PatrolResultRow, PatrolVerdict } from './types';
import BatchReportModal from '../BatchReportModal';
import BlackboardModal from '../BlackboardModal';

/**
 * 巡检会话视图（呈现设计 §8.2b）——AI 审计页选中 entry_patrol:{jobId} 会话时
 * 替代聊天流：批次状态轮询 + 三态分桶卡 + 逐入口结论分组折叠 + 覆盖视图入口。
 *
 * 结论区加载语义（2026-12-11 产品评审 P0-4 整改）：
 * - 加载中（status / results 未返回）→ Spin 占位，不再留白；
 * - 接口失败 → 错误 Alert + 重试，不再伪装成「无结果行」；
 * - 仅当接口明确返回空结果集才提示「旧版本批次」。
 * 批次终态时 status 与 results 并行请求（结果响应自带批次 status，
 * 终态即完整可信，直接提交）消除串行空窗；结论按状态分组，默认只展开
 * 「需人工复核」，确认/控制完备折叠为分组头（评审快赢1）。
 *
 * 进行中呈现（2026-12-17 工作台整改 A1–A4 / F1–F4）：作业摘要的三态计数终态才汇总，
 * 运行期间恒为 0——改为轮询结果行实时分桶、列出最近结论、按已审速度估剩余时间，
 * 并提供取消；完成态逐行可展开理由、证据与修复建议。
 *
 * @param onTerminal 批次从进行中走到终态（或打开时已是终态）时回调一次，宿主据此刷新会话侧栏
 */

type Props = {
  sessionId: number;
  jobId: number;
  projectId: number;
  /** 跳缺陷审计页入口巡检 tab（覆盖视图） */
  onViewCoverage?: () => void;
  /** 「需人工复核」处理通道：跳覆盖视图并预置复核过滤（产品评审快赢2） */
  onViewReviewList?: () => void;
  /** 终态回调（只触发一次）：宿主刷新会话列表，侧栏百分比与转圈随之收口 */
  onTerminal?: (status: string) => void;
};

const RUNNING = ['pending', 'running'];

/** 进行中「最近结论」默认列出的条数 */
const LIVE_FEED_SIZE = 8;

/** 结果行按落库时间新→旧 */
const byNewest = (rows: PatrolResultRow[]): PatrolResultRow[] =>
  [...rows].sort((a, b) => (b.createdAt ?? '').localeCompare(a.createdAt ?? ''));

const VERDICT_COLOR: Record<PatrolVerdict, string> = {
  confirmed: 'red', review: 'orange', rejected: 'green', failed: 'default', skipped: 'default',
};

const VERDICT_SHORT: Record<PatrolVerdict, string> = {
  confirmed: '确认', review: '需人工复核', rejected: '控制完备', failed: '失败', skipped: '跳过',
};

/** 结论分组：默认仅展开需人工复核（评审快赢1）；顺序即展示顺序 */
const VERDICT_GROUPS: Array<{ key: PatrolResultRow['verdict']; label: string; color: string }> = [
  { key: 'review', label: '需人工复核', color: 'orange' },
  { key: 'confirmed', label: '确认', color: 'red' },
  { key: 'rejected', label: '控制完备', color: 'green' },
];

/** 严重度色阶：先归一化再匹配（severityDisplay 约定，禁止原始串直比） */
const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: 'red', HIGH: 'red', MEDIUM: 'orange', LOW: 'blue',
};

// ── 批次对比（评审 P1-2）：两批结果按物理入口对齐的结论变迁 ──────────────────

type VerdictToken = PatrolVerdict | 'absent';

type PatrolDiffRow = {
  /** 跨批次对齐用的键：文件 + 逻辑键（同名类在不同模块里是两个入口） */
  key: string;
  logicalId: string;
  filePath?: string | null;
  className?: string | null;
  methodName?: string | null;
  category?: string | null;
  route?: string | null;
  from: VerdictToken;
  to: VerdictToken;
};

const DIFF_VERDICT_LABEL: Record<VerdictToken, string> = {
  confirmed: '确认', review: '需复核', rejected: '控制完备', skipped: '跳过', failed: '失败', absent: '无',
};

const FINISHED_VERDICTS: PatrolVerdict[] = ['confirmed', 'review', 'rejected'];

/**
 * 两批逐入口结论 diff（skipped/failed 不参与；项目情报 / 业务流单元不是入口，也不参与）：
 * - 同结论只保留 确认→确认（存量未修复）与 需复核→复核（维持），控制完备→控制完备跳过；
 * - 上一批有风险的入口在本批消失（代码移除/入口变更）记 to=absent「入口移除」；
 * - 上一批控制完备的入口消失不报（无风险侧的噪音）。
 * 按「文件 + 逻辑键」对齐：PHP 入口的逻辑键是「类名@方法名」，只按逻辑键会把 admin 与 api 模块里的
 * 同名类当成同一个入口。导出供单测（entryPatrol 纯函数测试惯例）。
 */
export function diffPatrolBatches(prevRows: PatrolResultRow[], currRows: PatrolResultRow[]): PatrolDiffRow[] {
  const alignable = (r: PatrolResultRow): boolean => FINISHED_VERDICTS.includes(r.verdict) && !isAuxiliaryPatrolRow(r);
  const prevMap = new Map(prevRows.filter(alignable).map((r) => [patrolEntryKey(r), r] as const));
  const currMap = new Map(currRows.filter(alignable).map((r) => [patrolEntryKey(r), r] as const));
  const out: PatrolDiffRow[] = [];
  for (const [key, c] of currMap) {
    const p = prevMap.get(key);
    const from: VerdictToken = p ? p.verdict : 'absent';
    const to: VerdictToken = c.verdict;
    if (from === to && to !== 'confirmed' && to !== 'review') continue;
    out.push({
      key, logicalId: c.logicalId, filePath: c.filePath, className: c.className, methodName: c.methodName,
      category: c.category, route: c.route, from, to,
    });
  }
  for (const [key, p] of prevMap) {
    if (currMap.has(key)) continue;
    if (p.verdict === 'rejected') continue;
    out.push({
      key, logicalId: p.logicalId, filePath: p.filePath, className: p.className, methodName: p.methodName,
      category: p.category, route: p.route, from: p.verdict, to: 'absent',
    });
  }
  return out;
}

/** 对比分桶：顺序即展示顺序，「新增与回归」默认展开 */
const DIFF_BUCKETS: Array<{ key: string; label: string; color: string; match: (d: PatrolDiffRow) => boolean; defaultOpen?: boolean }> = [
  { key: 'worse', label: '新增与回归（→ 确认）', color: 'red', match: (d) => d.to === 'confirmed' && (d.from === 'absent' || d.from === 'rejected'), defaultOpen: true },
  { key: 'persist', label: '持续确认（两批未修复）', color: 'volcano', match: (d) => d.from === 'confirmed' && d.to === 'confirmed' },
  { key: 'toReview', label: '需复核变化（新增/维持/转入）', color: 'orange', match: (d) => d.to === 'review' },
  { key: 'reviewConfirmed', label: '复核转确认', color: 'geekblue', match: (d) => d.from === 'review' && d.to === 'confirmed' },
  { key: 'resolved', label: '好转（→ 控制完备 / 入口移除）', color: 'green', match: (d) => (d.from === 'confirmed' || d.from === 'review') && (d.to === 'rejected' || d.to === 'absent') },
];

/** 处置状态标签（评审 P0-2 回显；open/缺省 = 待处理） */
const DISPOSITION_META: Record<string, { label: string; color: string }> = {
  confirmed: { label: '已采信', color: 'green' },
  false_positive: { label: '误报·驳回', color: 'default' },
  risk_accepted: { label: '风险接受', color: 'blue' },
  ignored: { label: '已忽略', color: 'default' },
  fixed_candidate: { label: '修复中', color: 'cyan' },
  fixed: { label: '已修复', color: 'green' },
};

/** open / 未知 / 缺省 → 待处理 */
const isPendingDisposition = (status?: string | null): boolean =>
  status == null || status.trim() === '' || status.trim().toLowerCase() === 'open';

const PatrolSessionView: React.FC<Props> = ({ jobId, projectId, onViewCoverage, onViewReviewList, onTerminal }) => {
  const [job, setJob] = useState<PatrolJobBrief | null>(null);
  const [results, setResults] = useState<PatrolResultsResponse | null>(null);
  /** results 请求失败（区别于「无结果行」）：接口错误 / 断网 → 错误提示 + 重试 */
  const [resultsError, setResultsError] = useState(false);
  /** 重试计数：变化即重挂加载 effect */
  const [retryKey, setRetryKey] = useState(0);
  /** 分组展开态：需人工复核默认展开（评审快赢1） */
  const [expanded, setExpanded] = useState<Record<string, boolean>>({ review: true, confirmed: false, rejected: false });
  /** 批次对比（评审 P1-2）：展开时懒加载上一批结果，按 logicalId 对齐 */
  const [compareOpen, setCompareOpen] = useState(false);
  const [compareState, setCompareState] = useState<{ status: 'idle' | 'loading' | 'no-prev' | 'error' | 'ready'; prevJobId?: number; rows?: PatrolResultRow[] }>({ status: 'idle' });
  const [compareExpanded, setCompareExpanded] = useState<Record<string, boolean>>({});
  /** 查看类入口回归批次上下文（评审 P1-4b 增量版）：报告/执行过程弹窗受控开关 */
  const [reportOpen, setReportOpen] = useState(false);
  const [execOpen, setExecOpen] = useState(false);
  /** 进行中的实时结果行（新→旧）：计数、最近结论、估时都从这里派生，不等终态汇总 */
  const [liveRows, setLiveRows] = useState<PatrolResultRow[]>([]);
  const [feedOpen, setFeedOpen] = useState(false);
  /** 完成态逐行展开（按行 id：同名入口各自展开）：理由、证据与修复建议 */
  const [openRows, setOpenRows] = useState<Record<number, boolean>>({});
  const timerRef = useRef<number | null>(null);
  /** 已持有可信（终态）结果：终态确认时避免重复拉取 */
  const hasTrustedResultsRef = useRef(false);
  /** 终态回调只触发一次 */
  const terminalFiredRef = useRef(false);
  /** onTerminal 走 ref：宿主每次渲染传入新函数时不重挂轮询 effect */
  const onTerminalRef = useRef(onTerminal);
  useEffect(() => { onTerminalRef.current = onTerminal; }, [onTerminal]);

  useEffect(() => {
    let alive = true;
    // 切换批次 / 重试时复位：旧实现不清理会短暂渲染上一批次的结论行
    hasTrustedResultsRef.current = false;
    terminalFiredRef.current = false;
    setResults(null);
    setResultsError(false);
    setLiveRows([]);
    setFeedOpen(false);
    setOpenRows({});
    setCompareOpen(false);
    setCompareState({ status: 'idle' });
    setCompareExpanded({});
    let authoritativeFired = false;
    let tick = 0;

    const commit = (r: PatrolResultsResponse) => {
      if (!alive) return;
      setResults(r);
      setResultsError(false);
    };
    const commitLive = (r: PatrolResultsResponse) => {
      if (!alive) return;
      setLiveRows(byNewest(r.results ?? []));
    };
    const fail = () => { if (alive) setResultsError(true); };
    const fireTerminal = (status: string) => {
      if (terminalFiredRef.current) return;
      terminalFiredRef.current = true;
      onTerminalRef.current?.(status);
    };

    const stopTimer = () => {
      if (timerRef.current != null) {
        window.clearInterval(timerRef.current);
        timerRef.current = null;
      }
    };

    const poll = async () => {
      try {
        const status = await getPatrolJobStatus(jobId);
        if (!alive) return;
        setJob(status);
        if (!RUNNING.includes(status.status ?? '')) {
          stopTimer();
          fireTerminal(status.status ?? '');
          if (!authoritativeFired && !hasTrustedResultsRef.current) {
            authoritativeFired = true;
            getPatrolJobResults(jobId).then((r) => { hasTrustedResultsRef.current = true; commit(r); }).catch(fail);
          }
        } else {
          // 运行中每两个轮询周期（6s）拉一次结果行：实时计数与最近结论由结果行派生
          tick += 1;
          if (tick % 2 === 0) {
            getPatrolJobResults(jobId).then(commitLive).catch(() => { /* 实时行拉取失败：保持上一次 */ });
          }
        }
      } catch { /* 轮询失败保持现状 */ }
    };
    void poll();
    timerRef.current = window.setInterval(poll, 3000);

    // 并行投机预取：结果响应自带批次 status——终态则结果完整，直接提交（消除串行空窗）；
    // 运行中则作为实时行首批（可能不完整，随后续轮询覆盖）。
    getPatrolJobResults(jobId)
      .then((r) => {
        if (!alive) return;
        if (r.status != null && !RUNNING.includes(r.status)) {
          hasTrustedResultsRef.current = true;
          commit(r);
        } else {
          commitLive(r);
        }
      })
      .catch(() => { /* 预取失败：留给终态后的权威拉取与错误态处理 */ });

    return () => {
      alive = false;
      stopTimer();
    };
  }, [jobId, projectId, retryKey]);

  // 批次对比懒加载：首次展开时找上一批（jobId 更小的最近一批）并拉取其结果
  useEffect(() => {
    if (!compareOpen || compareState.status !== 'idle') return;
    let alive = true;
    setCompareState({ status: 'loading' });
    void (async () => {
      try {
        const jobs = await getPatrolJobs(projectId, 10);
        if (!alive) return;
        const prevJob = [...jobs].filter((j) => j.jobId < jobId).sort((a, b) => b.jobId - a.jobId)[0];
        if (prevJob == null) {
          setCompareState({ status: 'no-prev' });
          return;
        }
        const r = await getPatrolJobResults(prevJob.jobId);
        if (!alive) return;
        setCompareState({ status: 'ready', prevJobId: prevJob.jobId, rows: r.results ?? [] });
      } catch {
        if (alive) setCompareState({ status: 'error' });
      }
    })();
    return () => { alive = false; };
  }, [compareOpen, compareState.status, projectId, jobId]);

  const running = job == null || RUNNING.includes(job.status ?? '');
  const allRows = results?.results ?? [];
  /** 入口清单以外的单元（项目情报 / 业务流）：单独列出，不混进入口的结论分组，也不进完成卡的五类计数 */
  const auxRows = allRows.filter(isAuxiliaryPatrolRow);
  const rows = allRows.filter((r) => !isAuxiliaryPatrolRow(r));
  const finishedRows = rows.filter((r) => r.verdict !== 'skipped' && r.verdict !== 'failed');
  const finishedAuxRows = auxRows.filter((r) => r.verdict !== 'skipped' && r.verdict !== 'failed');

  /**
   * 完成卡的五类计数以结果行为准，每个入口只记一次：任务行上的计数按「完成事件」累加，改动前的批次会把
   * 项目情报单元算进去、补跑成功的入口仍留着一次失败（作业 184：入口 140，卡片合计 143）。结果行没拿到
   * （接口失败）或批次本来就没有结果行（旧版本批次）时退回任务行计数。
   */
  const finishedTally = tallyPatrolRows(rows);
  const cardCounts = allRows.length > 0
    // 入口总数仍取批次清单数：批次异常中止时没轮到的入口没有结果行，不能用行数代替
    ? { ...finishedTally, total: job?.totalCount ?? finishedTally.total }
    : {
      total: job?.totalCount ?? 0,
      confirmed: job?.confirmedCount ?? 0,
      review: job?.reviewCount ?? 0,
      rejected: job?.rejectedCount ?? 0,
      skipped: job?.skippedCount ?? 0,
      failed: job?.failedCount ?? 0,
    };
  const auxTally = tallyPatrolRows(auxRows).auxiliary;
  const auxiliaryNote = describeAuxiliary(
    auxTally.intel == null && auxTally.flowTotal === 0
      ? auxiliaryTallyFromSummary(parsePatrolSummary(job?.resultSummary))
      : auxTally,
  );
  /** 同名入口（类#方法相同、文件不同）在行里补上能区分的路径段 */
  const pathHints = entryPathHints(finishedRows);
  const labelCounts = new Map<string, number>();
  for (const r of finishedRows) {
    const label = entryLabel(r);
    labelCounts.set(label, (labelCounts.get(label) ?? 0) + 1);
  }

  const toggleRow = (rowId: number) => setOpenRows((prev) => ({ ...prev, [rowId]: !prev[rowId] }));

  const renderRow = (r: PatrolResultRow) => {
    const sev = r.severity ? normalizeSeverity(r.severity) : '';
    const disposition = !isPendingDisposition(r.dispositionStatus)
      ? DISPOSITION_META[(r.dispositionStatus ?? '').trim().toLowerCase()] : undefined;
    // 有理由、证据或修复建议才可展开（skipped/failed 行往往只有一句说明）
    const expandable = Boolean(r.detail) || (r.evidenceRefs?.length ?? 0) > 0 || Boolean(r.fixSuggestions);
    const open = openRows[r.id] ?? false;
    // 与同组另一行同名（admin 与 api 模块里的 Ajax@area）：补上短路径，不然两行看起来一模一样
    const pathHint = (labelCounts.get(entryLabel(r)) ?? 0) > 1 ? (pathHints.get(r.id) ?? '') : '';
    return (
      <div key={r.id} style={{ fontSize: 12 }} data-testid="patrol-result-row">
        <div
          role={expandable ? 'button' : undefined}
          tabIndex={expandable ? 0 : undefined}
          aria-expanded={expandable ? open : undefined}
          aria-label={`${VERDICT_SHORT[r.verdict]} ${entryLabel(r)}${pathHint ? ` ${pathHint}` : ''}，${expandable ? (open ? '收起' : '展开') : ''}理由与证据`}
          title={r.filePath ?? undefined}
          onClick={expandable ? () => toggleRow(r.id) : undefined}
          onKeyDown={expandable ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleRow(r.id); } } : undefined}
          style={{ display: 'flex', gap: 8, alignItems: 'center', cursor: expandable ? 'pointer' : 'default' }}
        >
          <Tag
            color={r.verdict === 'confirmed' ? 'red' : (r.verdict === 'review' ? 'orange' : 'green')}
            style={{ marginInlineEnd: 0, width: 76, textAlign: 'center', flexShrink: 0 }}
          >
            {r.verdict === 'confirmed' ? '确认' : (r.verdict === 'review' ? '需人工复核' : '控制完备')}
          </Tag>
          {sev ? (
            <Tag color={SEVERITY_COLOR[sev] ?? 'default'} style={{ marginInlineEnd: 0, flexShrink: 0 }}>
              {severityLabel(r.severity)}
            </Tag>
          ) : null}
          {disposition != null && (
            <Tag color={disposition.color} style={{ marginInlineEnd: 0, flexShrink: 0 }}>{disposition.label}</Tag>
          )}
          <Typography.Text code style={{ fontSize: 12 }}>{entryLabel(r)}</Typography.Text>
          {pathHint && (
            <Typography.Text type="secondary" style={{ fontSize: 11, flexShrink: 0 }} data-testid="patrol-result-row-path">
              {pathHint}
            </Typography.Text>
          )}
          {/* 一句话理由（F1）：结论摘要排在路径前，没有摘要时退回类目 */}
          <Typography.Text type="secondary" style={{ fontSize: 11, flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {summarizePatrolDetail(r.detail, 70, r.category) || (r.category ? (CATEGORY_ZH[r.category] ?? r.category) : '')}
            {r.route ? ` · ${r.route}` : ''}
          </Typography.Text>
          {expandable && (
            open
              ? <CaretDownOutlined style={{ fontSize: 10, color: '#8c8c8c', flexShrink: 0 }} />
              : <CaretRightOutlined style={{ fontSize: 10, color: '#8c8c8c', flexShrink: 0 }} />
          )}
        </div>
        {open && (
          <div style={{ margin: '4px 0 6px 16px', padding: '6px 10px', borderLeft: '2px solid rgba(128,128,128,0.25)', display: 'flex', flexDirection: 'column', gap: 4 }}>
            {r.detail && (
              <div style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                <Typography.Text type="secondary" style={{ fontSize: 11, marginRight: 6 }}>结论</Typography.Text>
                {humanizePatrolDetail(r.detail)}
              </div>
            )}
            {(r.evidenceRefs?.length ?? 0) > 0 && (
              <div>
                <Typography.Text type="secondary" style={{ fontSize: 11, marginRight: 6 }}>证据</Typography.Text>
                {r.evidenceRefs?.map((e, i) => (
                  <div key={`${r.id}-ev-${i}`} title={e.quote} style={{ fontSize: 11, color: '#595959' }}>
                    <Typography.Text code style={{ fontSize: 11 }}>{e.ref}</Typography.Text>
                    {e.note ? <Typography.Text type="secondary" style={{ fontSize: 11, marginLeft: 6 }}>{e.note}</Typography.Text> : null}
                  </div>
                ))}
              </div>
            )}
            {r.fixSuggestions && (
              <div style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                <Typography.Text type="secondary" style={{ fontSize: 11, marginRight: 6 }}>修复建议</Typography.Text>
                {r.fixSuggestions}
              </div>
            )}
            {onViewReviewList && (r.verdict === 'confirmed' || r.verdict === 'review') && (
              <Button size="small" type="link" style={{ padding: 0, alignSelf: 'flex-start' }} onClick={onViewReviewList}>
                去漏洞审计页采信或驳回 <ArrowRightOutlined />
              </Button>
            )}
          </div>
        )}
      </div>
    );
  };

  /** 进行中的一行最近结论：结论标签 + 严重级 + 入口 + 一句话摘要（新→旧） */
  const renderLiveRow = (r: PatrolResultRow) => {
    // 严重度只对有风险的结论显示：行上的 severity 是入口的预设优先级，
    // 给「控制完备」的入口挂一个「高危」会被读成结论
    const risky = r.verdict === 'confirmed' || r.verdict === 'review';
    const sev = risky && r.severity ? normalizeSeverity(r.severity) : '';
    const reason = summarizePatrolDetail(r.detail, 60, r.category)
      || (r.category ? (CATEGORY_ZH[r.category] ?? r.category) : '');
    const auxiliary = isAuxiliaryPatrolRow(r);
    return (
      <div key={r.id} style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12 }}>
        <Tag color={VERDICT_COLOR[r.verdict]} style={{ marginInlineEnd: 0, width: 76, textAlign: 'center', flexShrink: 0 }}>
          {VERDICT_SHORT[r.verdict]}
        </Tag>
        {sev ? (
          <Tag color={SEVERITY_COLOR[sev] ?? 'default'} style={{ marginInlineEnd: 0, flexShrink: 0 }}>
            {severityLabel(r.severity)}
          </Tag>
        ) : <span style={{ width: 40, flexShrink: 0 }} />}
        {auxiliary
          ? <Typography.Text style={{ fontSize: 12, flexShrink: 0 }}>{auxiliaryRowLabel(r)}</Typography.Text>
          : <Typography.Text code style={{ fontSize: 12, flexShrink: 0 }}>{entryLabel(r)}</Typography.Text>}
        <Typography.Text type="secondary" style={{ fontSize: 11, flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {reason}{r.route ? ` · ${r.route}` : ''}
        </Typography.Text>
      </div>
    );
  };

  /**
   * 进行中区块（A1–A3）：进度 + 已审/总数 + 已用/预计剩余 + token + 目前三态计数 + 最近结论。
   * 作业摘要的计数终态才汇总，这里全部由结果行派生，文案标「目前」。
   */
  const renderLiveSection = () => {
    const tally = tallyPatrolRows(liveRows);
    const liveAuxiliaryNote = describeAuxiliary(tally.auxiliary);
    const timing = estimatePatrolTiming({
      createdAt: job?.createdAt, now: Date.now(),
      done: tally.total, total: job?.totalCount ?? null, percent: job?.progressPercent ?? null,
    });
    const elapsed = formatBatchDuration(timing.elapsedMs);
    const remaining = formatBatchDuration(timing.remainingMs);
    const tokenUsed = job?.tokenUsed ?? 0;
    const feedRows = feedOpen ? liveRows : liveRows.slice(0, LIVE_FEED_SIZE);
    return (
      <div data-testid="patrol-live-section">
        <Progress percent={job?.progressPercent ?? 0} status="active" size="small" />
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '2px 16px', fontSize: 12 }}>
          <span data-testid="patrol-live-progress">
            已审 <span style={{ fontWeight: 700 }}>{tally.total}</span> / {job?.totalCount ?? '—'} 个入口
          </span>
          {elapsed && <Typography.Text type="secondary">已用 {elapsed}</Typography.Text>}
          {remaining && (
            <Typography.Text type="secondary" data-testid="patrol-live-eta">
              预计还需约 {remaining}
              <Tooltip title="按目前已审入口的平均用时估算，仅供参考">
                <Typography.Text type="secondary" style={{ fontSize: 11, marginLeft: 4 }}>（按目前速度）</Typography.Text>
              </Tooltip>
            </Typography.Text>
          )}
          {tokenUsed > 0 && (
            <Typography.Text type="secondary">已用 token {tokenUsed.toLocaleString()}</Typography.Text>
          )}
        </div>
        <div style={{ marginTop: 10, display: 'flex', gap: 6, flexWrap: 'wrap' }} data-testid="patrol-live-tally">
          <Typography.Text type="secondary" style={{ fontSize: 12, lineHeight: '20px' }}>目前结论</Typography.Text>
          <Tag color="red" style={{ marginInlineEnd: 0 }}>确认 {tally.confirmed}</Tag>
          <Tag color="orange" style={{ marginInlineEnd: 0 }}>需人工复核 {tally.review}</Tag>
          <Tag color="green" style={{ marginInlineEnd: 0 }}>控制完备 {tally.rejected}</Tag>
          {tally.skipped > 0 && <Tag style={{ marginInlineEnd: 0 }}>跳过 {tally.skipped}</Tag>}
          {tally.failed > 0 && <Tag color="default" style={{ marginInlineEnd: 0 }}>失败 {tally.failed}</Tag>}
          {liveAuxiliaryNote && (
            <Typography.Text type="secondary" style={{ fontSize: 12, lineHeight: '20px' }} data-testid="patrol-live-auxiliary">
              {liveAuxiliaryNote}
            </Typography.Text>
          )}
        </div>
        {tally.failed > 0 && (
          <Alert
            type="warning"
            showIcon
            style={{ marginTop: 8 }}
            message={`${tally.failed} 个入口审计失败（多为模型限流），结论缺口在批次结束后可单独重审`}
          />
        )}
        {liveRows.length > 0 ? (
          <div style={{ marginTop: 12 }}>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>最近结论（新→旧）</Typography.Text>
            <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 4 }} data-testid="patrol-live-feed">
              {feedRows.map(renderLiveRow)}
            </div>
            {liveRows.length > LIVE_FEED_SIZE && (
              <Button type="link" size="small" style={{ padding: 0 }} onClick={() => setFeedOpen((v) => !v)}>
                {feedOpen ? '只看最近几条' : `查看全部 ${liveRows.length} 条`}
              </Button>
            )}
          </div>
        ) : (
          <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 10 }}>
            正在审第一批入口，结论出来后会列在这里。
          </Typography.Text>
        )}
      </div>
    );
  };

  /** 风险构成（评审 P1-1）：确认 + 需复核按漏洞类型堆叠分布（控制完备不计入风险面），按总量降序 */
  const renderRiskDistribution = () => {
    const riskRows = finishedRows.filter((r) => r.verdict === 'confirmed' || r.verdict === 'review');
    if (riskRows.length === 0) return null;
    const byCategory = new Map<string, { confirmed: number; review: number }>();
    for (const r of riskRows) {
      const key = r.category || '未分类';
      const agg = byCategory.get(key) ?? { confirmed: 0, review: 0 };
      if (r.verdict === 'confirmed') agg.confirmed += 1;
      else agg.review += 1;
      byCategory.set(key, agg);
    }
    const entries = [...byCategory.entries()]
      .map(([cat, v]) => ({ cat, ...v, total: v.confirmed + v.review }))
      .sort((a, b) => b.total - a.total || a.cat.localeCompare(b.cat));
    const max = entries[0]?.total ?? 1;
    return (
      <div>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          风险构成（确认 + 需复核，按漏洞类型；控制完备不计入）
        </Typography.Text>
        <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 4 }}>
          {entries.map(({ cat, confirmed, review, total }) => (
            <div key={cat} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span
                title={cat}
                style={{ width: 96, flexShrink: 0, fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
              >
                {CATEGORY_ZH[cat] ?? cat}
              </span>
              <Tooltip title={`确认 ${confirmed} · 需复核 ${review}`}>
                <div style={{ flex: 1, minWidth: 0, height: 8, borderRadius: 4, background: 'rgba(128,128,128,0.15)', overflow: 'hidden', display: 'flex', cursor: 'default' }}>
                  <div style={{ width: `${(confirmed / max) * 100}%`, background: '#cf1322' }} />
                  <div style={{ width: `${(review / max) * 100}%`, background: '#d46b08' }} />
                </div>
              </Tooltip>
              <span style={{ width: 56, flexShrink: 0, fontSize: 12, textAlign: 'right', color: '#595959' }}>
                {total} <span style={{ fontSize: 11, color: '#8c8c8c' }}>条</span>
              </span>
            </div>
          ))}
        </div>
      </div>
    );
  };

  /** 批次对比（评审 P1-2）：与上一批按 logicalId 对齐的结论变迁，懒加载、默认折叠 */
  const renderCompareSection = () => {
    if (running || results == null || finishedRows.length === 0) return null;
    const diffRows = compareState.status === 'ready' ? diffPatrolBatches(compareState.rows ?? [], rows) : [];
    const bucketRows = DIFF_BUCKETS.map((b) => ({ ...b, list: diffRows.filter(b.match) }));
    const summary = compareState.status === 'ready' && compareState.prevJobId != null
      ? `#${compareState.prevJobId} → #${jobId}：${bucketRows.filter((b) => b.list.length > 0).map((b) => `${b.label.replace(/（.*）/, '')} ${b.list.length}`).join(' · ')}`
      : null;
    return (
      <div>
        <div
          role="button"
          tabIndex={0}
          aria-expanded={compareOpen}
          onClick={() => setCompareOpen((v) => !v)}
          onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') setCompareOpen((v) => !v); }}
          style={{ display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', userSelect: 'none', padding: '2px 0' }}
        >
          {compareOpen ? <CaretDownOutlined style={{ fontSize: 10, color: '#8c8c8c' }} /> : <CaretRightOutlined style={{ fontSize: 10, color: '#8c8c8c' }} />}
          <Typography.Text strong style={{ fontSize: 12 }}>与上一批对比</Typography.Text>
          {summary != null && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>{summary}</Typography.Text>
          )}
        </div>
        {compareOpen && (
          <div style={{ padding: '4px 0 4px 16px' }}>
            {compareState.status === 'loading' && (
              <div style={{ padding: '10px 0', textAlign: 'center' }}>
                <Spin size="small" />
                <Typography.Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>正在加载上一批结论…</Typography.Text>
              </div>
            )}
            {compareState.status === 'no-prev' && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>没有更早的巡检批次可对比</Typography.Text>
            )}
            {compareState.status === 'error' && (
              <Alert
                type="error"
                showIcon
                message="上一批结论加载失败"
                action={<Button size="small" icon={<ReloadOutlined />} onClick={() => setCompareState({ status: 'idle' })}>重试</Button>}
              />
            )}
            {compareState.status === 'ready' && diffRows.length === 0 && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>两批结论一致，无变化</Typography.Text>
            )}
            {compareState.status === 'ready' && diffRows.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                {bucketRows.filter((b) => b.list.length > 0).map((b) => {
                  const open = compareExpanded[b.key] ?? Boolean(b.defaultOpen);
                  return (
                    <div key={b.key}>
                      <div
                        role="button"
                        tabIndex={0}
                        aria-expanded={open}
                        aria-label={`${b.label}分组，共 ${b.list.length} 条`}
                        onClick={() => setCompareExpanded((prev) => ({ ...prev, [b.key]: !open }))}
                        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') setCompareExpanded((prev) => ({ ...prev, [b.key]: !open })); }}
                        style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '3px 2px', cursor: 'pointer', userSelect: 'none' }}
                      >
                        {open ? <CaretDownOutlined style={{ fontSize: 10, color: '#8c8c8c' }} /> : <CaretRightOutlined style={{ fontSize: 10, color: '#8c8c8c' }} />}
                        <Tag color={b.color} style={{ marginInlineEnd: 0, flexShrink: 0 }}>{b.label}</Tag>
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>{b.list.length} 条</Typography.Text>
                      </div>
                      {open && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 4, padding: '4px 0 4px 16px' }}>
                          {b.list.map((d) => (
                            <div key={d.key} style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12 }} title={d.filePath ?? undefined}>
                              <span style={{ width: 64, flexShrink: 0, fontSize: 11, color: '#8c8c8c', textAlign: 'right', whiteSpace: 'nowrap' }}>
                                {d.from === 'absent' ? '新增' : `${DIFF_VERDICT_LABEL[d.from]} →`}
                              </span>
                              <Tag
                                color={d.to === 'confirmed' ? 'red' : d.to === 'review' ? 'orange' : d.to === 'rejected' ? 'green' : 'default'}
                                style={{ marginInlineEnd: 0, width: 76, textAlign: 'center', flexShrink: 0 }}
                              >
                                {d.to === 'absent' ? '入口移除' : DIFF_VERDICT_LABEL[d.to]}
                              </Tag>
                              <Typography.Text code style={{ fontSize: 12 }}>{entryLabel(d)}</Typography.Text>
                              <Typography.Text type="secondary" style={{ fontSize: 11, flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {d.filePath ?? ''}{d.category ? ` · ${d.category}` : ''}{d.route ? ` · ${d.route}` : ''}
                              </Typography.Text>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    );
  };

  /** 取消巡检（A4）：不可续跑，先确认；请求发出后当前入口审完即停 */
  const [cancelling, setCancelling] = useState(false);
  // 请求发出到后端真正停下之间有空窗（当前入口审完才停）：记下「已请求取消」，按钮不再可点、状态旁给出提示
  const [cancelAsked, setCancelAsked] = useState(false);
  const cancelPending = running && (cancelAsked || job?.cancelRequested === true);
  const handleCancel = () => {
    const doneCount = tallyPatrolRows(liveRows).total;
    Modal.confirm({
      title: `取消入口巡检批次 #${jobId}？`,
      content: `已审完的 ${doneCount} 个入口的结论会保留；其余入口本批次不再审计，取消后不能续跑。`,
      okText: '取消巡检',
      okButtonProps: { danger: true },
      cancelText: '继续巡检',
      onOk: async () => {
        setCancelling(true);
        try {
          await cancelPatrolJob(jobId);
          setCancelAsked(true);
          antdMessage.success('已请求取消巡检，当前入口审完后停止');
        } catch {
          antdMessage.error('取消失败，请稍后重试');
        } finally {
          setCancelling(false);
        }
      },
    });
  };

  /** 终态用时：创建→最后更新；缺字段或时间倒置时不显示 */
  const finishedDuration = (() => {
    if (!job?.createdAt || !job.updatedAt) return null;
    const ms = Date.parse(job.updatedAt) - Date.parse(job.createdAt);
    return Number.isFinite(ms) && ms >= 0 ? formatBatchDuration(ms) : null;
  })();

  /** 结论区三态（加载中 / 失败 / 空）+ 分组列表——仅终态批次渲染结论 */
  const renderResultsSection = () => {
    if (running) return null;
    if (resultsError) {
      return (
        <Alert
          type="error"
          showIcon
          message="逐入口结论加载失败"
          description="结果接口请求失败（网络或服务异常）。这与「批次无结果行」不同，重试后仍失败请查看运维监控。"
          action={<Button size="small" icon={<ReloadOutlined />} onClick={() => setRetryKey((k) => k + 1)}>重试</Button>}
        />
      );
    }
    if (results == null) {
      return (
        <div style={{ padding: '18px 0', textAlign: 'center' }}>
          <Spin size="small" />
          <Typography.Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>正在加载逐入口结论…</Typography.Text>
        </div>
      );
    }
    if (finishedRows.length === 0 && finishedAuxRows.length === 0) {
      return (
        <Alert
          type="info"
          showIcon
          message="该批次无逐入口结果行（旧版本批次）——覆盖视图需重新发起巡检"
        />
      );
    }
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        {renderRiskDistribution()}
        {renderCompareSection()}
        {/* 入口清单以外的单元：项目级情报 1 个 + 业务流若干。结论是真的（情报命中会直接建漏洞），但不是入口，
            所以不进上面按入口的分组，也不进完成卡的五类计数 */}
        {finishedAuxRows.length > 0 && (
          <div data-testid="patrol-auxiliary-units">
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              入口以外的单元（项目情报 / 业务流）
            </Typography.Text>
            <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {finishedAuxRows.map((r) => (
                <div key={r.id} style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 12 }}>
                  <Tag color={VERDICT_COLOR[r.verdict]} style={{ marginInlineEnd: 0, width: 76, textAlign: 'center', flexShrink: 0 }}>
                    {VERDICT_SHORT[r.verdict]}
                  </Tag>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <Typography.Text strong style={{ fontSize: 12 }}>{auxiliaryRowLabel(r)}</Typography.Text>
                    {r.detail && (
                      <div style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word', color: '#595959' }}>
                        {humanizePatrolDetail(r.detail)}
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
        <div>
        {/* F4：三态计数已在上方表格，这里不再重复 */}
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          逐入口结论（点击行展开理由与证据）
        </Typography.Text>
        <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 4 }}>
          {VERDICT_GROUPS.map((g) => {
            let groupRows = finishedRows.filter((r) => r.verdict === g.key);
            if (groupRows.length === 0) return null;
            // 复核组：待处理排前（评审 P0-2——处置队列语义），并给出待处理/已处置拆分
            const pendingCount = g.key === 'review'
              ? groupRows.filter((r) => isPendingDisposition(r.dispositionStatus)).length : null;
            if (g.key === 'review') {
              groupRows = [...groupRows].sort((a, b) =>
                Number(isPendingDisposition(b.dispositionStatus)) - Number(isPendingDisposition(a.dispositionStatus)));
            }
            const open = expanded[g.key] ?? false;
            return (
              <div key={g.key}>
                <div
                  role="button"
                  tabIndex={0}
                  aria-expanded={open}
                  aria-label={`${g.label}分组，共 ${groupRows.length} 条`}
                  onClick={() => setExpanded((prev) => ({ ...prev, [g.key]: !prev[g.key] }))}
                  onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') setExpanded((prev) => ({ ...prev, [g.key]: !prev[g.key] })); }}
                  style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '4px 2px', cursor: 'pointer', userSelect: 'none' }}
                >
                  {open ? <CaretDownOutlined style={{ fontSize: 10, color: '#8c8c8c' }} /> : <CaretRightOutlined style={{ fontSize: 10, color: '#8c8c8c' }} />}
                  <Tag color={g.color} style={{ marginInlineEnd: 0, width: 76, textAlign: 'center' }}>{g.label}</Tag>
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    {groupRows.length} 条
                    {pendingCount != null && (
                      <> · 待处理 <span style={{ color: pendingCount > 0 ? '#d46b08' : '#389e0d', fontFamily: 'monospace' }}>{pendingCount}</span>
                        {' · '}已处置 <span style={{ color: '#389e0d', fontFamily: 'monospace' }}>{groupRows.length - pendingCount}</span></>
                    )}
                  </Typography.Text>
                  {g.key === 'review' && onViewReviewList && (
                    <Button
                      size="small"
                      type="link"
                      title="在漏洞审计页的入口巡检覆盖视图中处理这些复核项"
                      style={{ padding: 0, height: 'auto', fontSize: 12 }}
                      onClick={(e) => { e.stopPropagation(); onViewReviewList(); }}
                    >
                      去复核 <ArrowRightOutlined />
                    </Button>
                  )}
                </div>
                {open && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 4, padding: '4px 0 4px 16px' }}>
                    {groupRows.map(renderRow)}
                  </div>
                )}
              </div>
            );
          })}
        </div>
        </div>
      </div>
    );
  };

  return (
    <div
      className="audit-scroll"
      style={{
        padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 860,
        /* P0-5（2026-12-11 产品评审续查）：舞台是 overflow:hidden 的 flex 列，长列表被截断且无滚动——
           与 BatchAuditSessionView 同构，占满舞台并内部滚动（滚动后概览层/输入区天然常驻） */
        flex: 1, minHeight: 0, overflowY: 'auto',
      }}
    >
      <Space wrap>
        <RadarChartOutlined style={{ color: '#722ed1' }} />
        <Typography.Title level={5} style={{ margin: 0 }}>
          入口巡检批次 #{jobId}
        </Typography.Title>
        {/* partial（TODO-227 / W1）：批次跑完但覆盖不完整——有入口未纳入、失败或缓审 */}
        <Tag color={running ? 'processing' : (job?.status === 'success' ? 'success' : (job?.status === 'partial' || job?.status === 'paused' ? 'warning' : 'default'))}>
          {job?.status ? patrolJobStatusLabel(job.status) : '…'}
        </Tag>
        {/* 已请求取消、后端还没停（当前入口在收尾）：与批量审计的「取消请求中」同一说法 */}
        {cancelPending && <Tag color="warning" style={{ margin: 0 }} data-testid="patrol-cancel-pending">取消请求中</Tag>}
        {onViewCoverage && (
          <Button size="small" type="link" onClick={onViewCoverage} style={{ padding: 0 }}>
            查看巡检结果 <ArrowRightOutlined />
          </Button>
        )}
        {/* 评审 P1-4b：查看类入口放在结果所在处（增量式，Composer 原入口暂保留） */}
        <Button size="small" type="link" onClick={() => setReportOpen(true)} style={{ padding: 0 }}>
          批次报告
        </Button>
        <Button size="small" type="link" onClick={() => setExecOpen(true)} style={{ padding: 0 }}>
          执行过程
        </Button>
        {/* A4：运行中可取消（此前只有批量审计能取消）；取消不可续跑，保留确认 */}
        {running && (
          <Button
            size="small"
            danger
            icon={<StopOutlined />}
            loading={cancelling}
            disabled={cancelPending}
            onClick={handleCancel}
            data-testid="patrol-cancel-button"
          >
            取消巡检
          </Button>
        )}
      </Space>
      <BatchReportModal projectId={String(projectId)} hideTrigger open={reportOpen} onClose={() => setReportOpen(false)} />
      <BlackboardModal projectId={String(projectId)} hideTrigger open={execOpen} onClose={() => setExecOpen(false)} />

      {job != null ? (
        running ? (
          renderLiveSection()
        ) : (
          <>
            <Progress
              percent={job.progressPercent ?? 0}
              status={job.status === 'failed' ? 'exception' : 'normal'}
              size="small"
            />
            {/* F3：终态显示用时与 token（此前只有批量审计会话有耗时） */}
            {(finishedDuration || (job.tokenUsed ?? 0) > 0) && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }} data-testid="patrol-finished-timing">
                {[
                  finishedDuration ? `用时 ${finishedDuration}` : null,
                  (job.tokenUsed ?? 0) > 0 ? `token ${(job.tokenUsed ?? 0).toLocaleString()}` : null,
                  job.tokenBudget != null ? `（预算上限 ${job.tokenBudget.toLocaleString()}）` : null,
                ].filter(Boolean).join(' · ')}
              </Typography.Text>
            )}
            <Descriptions size="small" bordered column={{ xs: 1, sm: 3, md: 6 }} style={{ marginTop: 6 }} data-testid="patrol-finished-card">
              <Descriptions.Item label="入口总数">{cardCounts.total}</Descriptions.Item>
              <Descriptions.Item label={<span style={{ color: '#cf1322' }}>确认</span>}>
                {cardCounts.confirmed}
              </Descriptions.Item>
              <Descriptions.Item label={<span style={{ color: '#d46b08' }}>需人工复核</span>}>
                {cardCounts.review}
              </Descriptions.Item>
              <Descriptions.Item label="控制完备">{cardCounts.rejected}</Descriptions.Item>
              <Descriptions.Item label="跳过">{cardCounts.skipped}</Descriptions.Item>
              <Descriptions.Item label="失败">{cardCounts.failed}</Descriptions.Item>
            </Descriptions>
            {/* 五类只数入口：入口以外的单元在这里点名，用户不用自己把卡片加一遍去对总数 */}
            {auxiliaryNote && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }} data-testid="patrol-auxiliary-note">
                {auxiliaryNote}
              </Typography.Text>
            )}
          </>
        )
      ) : (
        <div style={{ padding: '24px 0', textAlign: 'center' }}>
          <Spin size="small" />
          <Typography.Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>正在加载批次状态…</Typography.Text>
        </div>
      )}

      {renderResultsSection()}
    </div>
  );
};

export default PatrolSessionView;
