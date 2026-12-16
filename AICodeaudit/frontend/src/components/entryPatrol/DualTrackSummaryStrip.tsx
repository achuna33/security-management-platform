import React, { useEffect, useState } from 'react';
import { Button, Tag, Typography } from 'antd';
import { ArrowRightOutlined } from '@ant-design/icons';
import { get } from '../../utils/api';
import { getPatrolJobs } from './api';
import { patrolJobStatusLabel } from './patrolJobStatus';
import type { PatrolJobBrief } from './types';

/**
 * 双轨摘要带（呈现设计 §8.2c）——AI 审计工作台顶部：
 * 轨道① 命中漏洞审计（SAST 候选 → 三态）｜ 轨道② 入口巡检（入口 → 三态）。
 * 轨道①三态来自批次 resultSummary（PR-H1 起随批落库；旧批次降级显示 处理/总数）。
 *
 * 空态/零态引导（2026-12-11 产品评审 P0-3 整改）：
 * - 未发起 → 「尚未发起 + 发起入口」，不再隐藏或留死胡同；
 * - 引擎报出 0（候选为空）→ 引导文案替代五个零的墙；
 * - 轨道②有待复核 → 「处理复核」直达覆盖视图复核过滤（评审快赢2）。
 */

type TrackStats = {
  track1: { processed?: number; total?: number; confirmed?: number; review?: number; falsePositive?: number };
  track2?: PatrolJobBrief;
  /** 最近批次时间线（驾驶舱阶段1）：两轨各取最近终态批次，点击切到对应会话 */
  timeline: Array<{ kind: 'patrol' | 'batch'; jobId: number; status?: string | null }>;
};

const TERMINAL_JOB_STATUSES = ['success', 'partial', 'paused', 'failed', 'cancelled'];

type Props = {
  projectId: number | string;
  /** 轨道①引导动作：发起批量审计（AI 审计页打开批量审计弹窗） */
  onLaunchBatchAudit?: () => void;
  /** 轨道②复核引导：跳覆盖视图并预置复核过滤 */
  onViewReviewList?: () => void;
  /** 时间线点击：切到批次会话（scene = entry_patrol:{jobId} / batch_audit:{jobId}） */
  onSelectSession?: (scene: string) => void;
};

const DualTrackSummaryStrip: React.FC<Props> = ({ projectId, onLaunchBatchAudit, onViewReviewList, onSelectSession }) => {
  const [stats, setStats] = useState<TrackStats | null>(null);

  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const [batchJobs, patrolJobs] = await Promise.all([
          get<{ batches?: Array<{ jobId: number; status?: string | null }> }>(`/api/ai-audit/projects/${projectId}/batch-jobs?limit=3`)
            .catch(() => null),
          getPatrolJobs(projectId, 3).catch(() => [] as PatrolJobBrief[]),
        ]);
        if (!alive) return;
        const latest = batchJobs?.batches?.[0] ?? null;
        let t1: TrackStats['track1'] = {};
        if (latest != null) {
          // batch-jobs 摘要行只有 jobId/状态——三态计数取批次状态详情（resultSummary PR-H1 起带三态）
          const status = await get<{
            totalCount?: number | null; processedCount?: number | null; resultSummary?: string | null;
          }>(`/api/ai-audit/hit-defects/jobs/${latest.jobId}`).catch(() => null);
          if (status != null) {
            t1 = { processed: status.processedCount ?? undefined, total: status.totalCount ?? undefined };
            if (status.resultSummary) {
              try {
                const s = JSON.parse(status.resultSummary) as {
                  confirmedCount?: number; reviewCount?: number; falsePositiveCount?: number;
                  processed?: number; total?: number;
                };
                t1 = {
                  processed: s.processed ?? t1.processed,
                  total: s.total ?? t1.total,
                  confirmed: s.confirmedCount,
                  review: s.reviewCount,
                  falsePositive: s.falsePositiveCount,
                };
              } catch { /* 旧摘要非 JSON 三态——保持降级口径 */ }
            }
          }
        }
        // 时间线（态势摘要；管理动作在会话侧栏）：两轨各取最近终态批次。
        // 跨轨 jobId/时间不可比（不同序列），不做全局混排，分轨展示避免假时序。
        const patrolTimeline = patrolJobs
          .filter((j) => TERMINAL_JOB_STATUSES.includes(j.status ?? ''))
          .sort((a, b) => (b.createdAt ?? '').localeCompare(a.createdAt ?? '') || b.jobId - a.jobId)
          .slice(0, 2)
          .map((j) => ({ kind: 'patrol' as const, jobId: j.jobId, status: j.status }));
        const batchTimeline = (batchJobs?.batches ?? [])
          .filter((b) => TERMINAL_JOB_STATUSES.includes(b.status ?? ''))
          .slice(0, 2)
          .map((b) => ({ kind: 'batch' as const, jobId: b.jobId, status: b.status }));
        setStats({ track1: t1, track2: patrolJobs[0], timeline: [...patrolTimeline, ...batchTimeline] });
      } catch { /* 静默：摘要带失败不阻塞工作台 */ }
    })();
    return () => { alive = false; };
  }, [projectId]);

  if (stats == null) return null;
  const { track1: t1, track2: t2 } = stats;
  const hasT1 = t1.total != null || t1.processed != null;
  /** 引擎报出 0：候选为空 → 无 AI 复核任务（区别于"未发起"） */
  const t1Zero = hasT1 && (t1.total ?? t1.processed ?? 0) === 0;

  return (
    <div
      style={{
        display: 'flex', gap: 0, flexWrap: 'wrap', borderRadius: 9, overflow: 'hidden',
        border: '1px solid rgba(128,128,128,0.3)', marginBottom: 10,
      }}
    >
      <div style={{ flex: '1 1 320px', display: 'flex', gap: 10, alignItems: 'center', padding: '7px 13px', minWidth: 0 }}>
        <Tag style={{ marginInlineEnd: 0, borderRadius: 6 }}>①</Tag>
        <span style={{ fontSize: 13, fontWeight: 500 }}>命中漏洞审计</span>
        <Typography.Text type="secondary" style={{ fontSize: 12, flex: 1, minWidth: 0 }}>
          {!hasT1
            ? '尚未发起'
            : t1Zero
              ? '本批引擎未报出候选漏洞——候选为空，无 AI 复核任务'
              : [
                t1.total != null ? `引擎报出 ${t1.total}` : null,
                t1.processed != null ? `处理 ${t1.processed}` : null,
                t1.confirmed != null ? `确认 ${t1.confirmed}` : null,
                t1.review != null ? `需人工复核 ${t1.review}` : null,
                t1.falsePositive != null ? `误报 ${t1.falsePositive}` : null,
              ].filter(Boolean).join(' · ')}
        </Typography.Text>
        {!hasT1 && onLaunchBatchAudit && (
          <Button size="small" type="link" style={{ padding: 0, fontSize: 12 }} onClick={onLaunchBatchAudit}>
            发起批量审计 <ArrowRightOutlined />
          </Button>
        )}
      </div>
      <div style={{ flex: '1 1 320px', display: 'flex', gap: 10, alignItems: 'center', padding: '7px 13px', minWidth: 0, borderLeft: '1px solid rgba(128,128,128,0.3)' }}>
        <Tag color="purple" style={{ marginInlineEnd: 0, borderRadius: 6 }}>②</Tag>
        <span style={{ fontSize: 13, fontWeight: 500 }}>入口巡检</span>
        <Typography.Text type="secondary" style={{ fontSize: 12, flex: 1, minWidth: 0 }}>
          {t2 != null
            ? [
              t2.totalCount != null ? `入口 ${t2.totalCount}` : null,
              t2.confirmedCount != null ? `确认 ${t2.confirmedCount}` : null,
              t2.reviewCount != null ? `需人工复核 ${t2.reviewCount}` : null,
              t2.rejectedCount != null ? `控制完备 ${t2.rejectedCount}` : null,
              `批次 #${t2.jobId}${t2.status ? ` · ${patrolJobStatusLabel(t2.status)}` : ''}`,
            ].filter(Boolean).join(' · ')
            : '尚未发起'}
        </Typography.Text>
        {t2 != null && (t2.reviewCount ?? 0) > 0 && onViewReviewList && (
          <Button
            size="small"
            type="link"
            title="在漏洞审计页的入口巡检覆盖视图中处理复核项"
            style={{ padding: 0, fontSize: 12 }}
            onClick={onViewReviewList}
          >
            去复核 <ArrowRightOutlined />
          </Button>
        )}
      </div>

      {/* 驾驶舱阶段1：最近批次时间线（终态态势摘要；点击切到对应批次会话） */}
      {stats.timeline.length > 0 && (
        <div
          style={{
            flexBasis: '100%', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap',
            padding: '5px 13px', borderTop: '1px solid rgba(128,128,128,0.3)',
          }}
        >
          <Typography.Text type="secondary" style={{ fontSize: 11 }}>最近批次</Typography.Text>
          {stats.timeline.map((b) => {
            const label = `${b.kind === 'patrol' ? '巡检' : '批量'} #${b.jobId}`;
            const tone = b.status === 'success' ? '#389e0d' : b.status === 'partial' || b.status === 'paused' ? '#d46b08' : '#8c8c8c';
            const scene = `${b.kind === 'patrol' ? 'entry_patrol' : 'batch_audit'}:${b.jobId}`;
            return (
              <span
                key={`${b.kind}-${b.jobId}`}
                role="button"
                tabIndex={0}
                title={`${label} · ${patrolJobStatusLabel(b.status)}——点击切换到该批次会话`}
                onClick={() => onSelectSession?.(scene)}
                onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') onSelectSession?.(scene); }}
                style={{
                  fontSize: 11, padding: '1px 9px', borderRadius: 999, cursor: onSelectSession ? 'pointer' : 'default',
                  border: `1px solid ${b.kind === 'patrol' ? 'rgba(114,46,209,0.45)' : 'rgba(22,119,255,0.45)'}`,
                  color: tone, userSelect: 'none',
                }}
              >
                {label} {b.status === 'success' ? '✓' : patrolJobStatusLabel(b.status)}
              </span>
            );
          })}
        </div>
      )}
    </div>
  );
};

export default DualTrackSummaryStrip;
