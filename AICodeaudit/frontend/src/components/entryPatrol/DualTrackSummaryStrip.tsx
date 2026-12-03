import React, { useEffect, useState } from 'react';
import { Tag, Typography } from 'antd';
import { get } from '../../utils/api';
import { getPatrolJobs } from './api';
import type { PatrolJobBrief } from './types';

/**
 * 双轨摘要带（呈现设计 §8.2c）——AI 审计工作台顶部：
 * 轨道① 命中漏洞审计（SAST 候选 → 三态）｜ 轨道② 入口巡检（入口 → 三态）。
 * 轨道①三态来自批次 resultSummary（PR-H1 起随批落库；旧批次降级显示 处理/总数）。
 */

type TrackStats = {
  track1: { processed?: number; total?: number; confirmed?: number; review?: number; falsePositive?: number };
  track2?: PatrolJobBrief;
};

type Props = { projectId: number | string };

const DualTrackSummaryStrip: React.FC<Props> = ({ projectId }) => {
  const [stats, setStats] = useState<TrackStats | null>(null);

  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const [batchJobs, patrolJobs] = await Promise.all([
          get<{ batches?: Array<{ jobId: number; status?: string | null }> }>(`/api/ai-audit/projects/${projectId}/batch-jobs?limit=1`)
            .catch(() => null),
          getPatrolJobs(projectId, 1).catch(() => [] as PatrolJobBrief[]),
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
        setStats({ track1: t1, track2: patrolJobs[0] });
      } catch { /* 静默：摘要带失败不阻塞工作台 */ }
    })();
    return () => { alive = false; };
  }, [projectId]);

  if (stats == null) return null;
  const { track1: t1, track2: t2 } = stats;
  const hasT1 = t1.total != null || t1.processed != null;
  if (!hasT1 && t2 == null) return null;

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
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {hasT1
            ? [
              t1.total != null ? `引擎报出 ${t1.total}` : null,
              t1.processed != null ? `处理 ${t1.processed}` : null,
              t1.confirmed != null ? `确认 ${t1.confirmed}` : null,
              t1.review != null ? `需人工复核 ${t1.review}` : null,
              t1.falsePositive != null ? `误报 ${t1.falsePositive}` : null,
            ].filter(Boolean).join(' · ')
            : '尚未发起'}
        </Typography.Text>
      </div>
      <div style={{ flex: '1 1 320px', display: 'flex', gap: 10, alignItems: 'center', padding: '7px 13px', minWidth: 0, borderLeft: '1px solid rgba(128,128,128,0.3)' }}>
        <Tag color="purple" style={{ marginInlineEnd: 0, borderRadius: 6 }}>②</Tag>
        <span style={{ fontSize: 13, fontWeight: 500 }}>入口巡检</span>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {t2 != null
            ? [
              t2.totalCount != null ? `入口 ${t2.totalCount}` : null,
              t2.confirmedCount != null ? `确认 ${t2.confirmedCount}` : null,
              t2.reviewCount != null ? `需人工复核 ${t2.reviewCount}` : null,
              t2.rejectedCount != null ? `控制完备 ${t2.rejectedCount}` : null,
              `批次 #${t2.jobId}${t2.status ? ` · ${t2.status}` : ''}`,
            ].filter(Boolean).join(' · ')
            : '尚未发起'}
        </Typography.Text>
      </div>
    </div>
  );
};

export default DualTrackSummaryStrip;
