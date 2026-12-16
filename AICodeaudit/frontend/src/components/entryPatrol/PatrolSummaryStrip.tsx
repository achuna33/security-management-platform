import React, { useEffect, useState } from 'react';
import { Tag, Typography } from 'antd';
import { getPatrolJobs } from './api';
import { patrolJobStatusLabel } from './patrolJobStatus';
import { describeExcluded } from './patrolCoverage';
import { parsePatrolSummary, type PatrolJobBrief } from './types';

/**
 * 入口巡检摘要带（TODO-226 / W0-3）——缺陷审计页页头下方常驻。
 *
 * 巡检发现不属于任何扫描任务，此前只存在于「入口巡检」页签：缺陷列表页看不出巡检跑过、
 * 跑出了什么，确认的漏洞"存在但到不了眼前"。数据取最近几批
 * （GET /api/ai-audit/entry-patrol/jobs?projectId&limit=3），形态沿用 DualTrackSummaryStrip。
 *
 * 口径：确认 / 需复核 / safe 取批次摘要（旧批次摘要非 JSON 时降级取批次计数）；未纳入 =
 * 批次内跳过 + 失败（进了批次但没得到判定）。批次之外的入口（低于优先级下限、超出单批上限）
 * 不在此接口内，不猜测——入口总数即批次覆盖面。展示对象是<b>最近一次有结果的批次</b>：
 * 实测（项目 #226，2026-11-23）重扫后自动巡检因 V2 契约冻结失败落了 0 入口的 failed 批次，
 * 只看最新批次会把上一个有效批次的确认数遮成一排 0——此时回退展示并标注最新尝试失败。
 */

type Props = { projectId: number | string; onOpenPatrol?: () => void };

const IN_PROGRESS_STATUSES = new Set(['PENDING', 'RUNNING']);

const statusOf = (job: PatrolJobBrief): string => (job.status ?? '').toUpperCase();
const isRunning = (job: PatrolJobBrief): boolean => IN_PROGRESS_STATUSES.has(statusOf(job));
const hasResults = (job: PatrolJobBrief): boolean =>
  (job.totalCount ?? 0) > 0 || statusOf(job) === 'SUCCESS';

const patrolSummaryItems = (job: PatrolJobBrief): string[] => {
  const summary = parsePatrolSummary(job.resultSummary);
  const coverage = summary?.coverage;
  const confirmed = summary?.confirmed ?? job.confirmedCount ?? null;
  const review = summary?.review ?? job.reviewCount ?? null;
  const rejected = summary?.rejected ?? job.rejectedCount ?? null;
  // 入口总数：有覆盖口径时报"清单总数 · 本批已审"（旧摘要只有选入数）；未纳入取接口值
  const scope = coverage?.inventoryTotal != null
    ? `清单 ${coverage.inventoryTotal} · 已审 ${coverage.selected ?? job.totalCount ?? 0}`
      + (coverage.reused ? ` · 复用 ${coverage.reused}` : '')
    : (job.totalCount != null ? `入口 ${job.totalCount}` : null);
  const items = [scope,
    confirmed != null ? `确认 ${confirmed}` : null,
    review != null ? `需人工复核 ${review}` : null,
    rejected != null ? `控制完备 ${rejected}` : null,
  ];
  if (coverage?.excluded?.length) {
    const { total, parts } = describeExcluded(coverage);
    if (total > 0) {
      items.push(`未纳入 ${total}${parts ? `（${parts}）` : ''}`);
    }
  } else if (summary?.skipped != null && summary?.failed != null) {
    items.push(`未纳入 ${summary.skipped + summary.failed}`);
  }
  return items.filter((item): item is string => item != null);
};

type StripState = { job: PatrolJobBrief; latestAttempt: PatrolJobBrief | null };

const PatrolSummaryStrip: React.FC<Props> = ({ projectId, onOpenPatrol }) => {
  const [state, setState] = useState<StripState | null>(null);

  useEffect(() => {
    let alive = true;
    void getPatrolJobs(projectId, 3)
      .then((jobs) => {
        if (!alive || jobs.length === 0) return;
        const latest = jobs[0];
        // 进行中的最新批次始终展示；无结果的最新批次（如契约冻结失败的 0 入口 failed 批次）
        // 回退到最近一次有结果的批次，避免一排 0 遮住有效结论
        const shown = isRunning(latest) || hasResults(latest)
          ? latest
          : jobs.find(hasResults) ?? null;
        setState(shown == null ? null : { job: shown, latestAttempt: shown === latest ? null : latest });
      })
      .catch(() => { /* 静默：摘要带失败不阻塞漏洞审计页 */ });
    return () => { alive = false; };
  }, [projectId]);

  if (state == null) return null;
  const { job, latestAttempt } = state;
  const running = isRunning(job);
  const failureHint = latestAttempt != null && !isRunning(latestAttempt)
    ? ` · 最新尝试 #${latestAttempt.jobId} ${patrolJobStatusLabel(latestAttempt.status)}`
    : '';
  const summary = running
    ? `进行中${job.progressPercent != null ? ` ${job.progressPercent}%` : ''}`
    : patrolSummaryItems(job).join(' · ') + failureHint;
  const style: React.CSSProperties = {
    display: 'flex', gap: 10, alignItems: 'center', padding: '7px 13px', minWidth: 0,
    borderRadius: 9, border: '1px solid rgba(128,128,128,0.3)', marginBottom: 10,
    width: '100%', textAlign: 'left', background: 'transparent',
    cursor: onOpenPatrol ? 'pointer' : 'default', font: 'inherit', color: 'inherit',
  };
  const body = (
    <>
      <Tag color="purple" style={{ marginInlineEnd: 0, borderRadius: 6 }}>②</Tag>
      <span style={{ fontSize: 13, fontWeight: 500, whiteSpace: 'nowrap' }}>
        入口巡检（{latestAttempt == null ? '最近批次' : '批次'} #{job.jobId}）
      </span>
      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
        {summary}
      </Typography.Text>
      {/* 整条摘要带即按钮（无嵌套交互元素）："查看 →" 只是视觉引导 */}
      {onOpenPatrol && (
        <Typography.Text style={{ fontSize: 12, whiteSpace: 'nowrap' }}>查看 →</Typography.Text>
      )}
    </>
  );
  if (!onOpenPatrol) return <div style={style}>{body}</div>;
  return (
    <button type="button" style={style} onClick={onOpenPatrol} title="查看入口巡检批次">
      {body}
    </button>
  );
};

export default PatrolSummaryStrip;
