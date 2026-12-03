import React, { useEffect, useRef, useState } from 'react';
import { Alert, Button, Descriptions, Progress, Space, Tag, Typography } from 'antd';
import { ArrowRightOutlined, RadarChartOutlined } from '@ant-design/icons';
import { getPatrolJobResults, getPatrolJobStatus } from './api';
import { entryLabel } from './ControlArgumentCard';
import type { PatrolJobBrief, PatrolResultsResponse } from './types';

/**
 * 巡检会话视图（呈现设计 §8.2b）——AI 审计页选中 entry_patrol:{jobId} 会话时
 * 替代聊天流：批次状态轮询 + 三态分桶卡 + 逐入口结论行 + 覆盖视图入口。
 */

type Props = {
  sessionId: number;
  jobId: number;
  projectId: number;
  /** 跳缺陷审计页入口巡检 tab（覆盖视图） */
  onViewCoverage?: () => void;
};

const RUNNING = ['pending', 'running'];

const PatrolSessionView: React.FC<Props> = ({ jobId, projectId, onViewCoverage }) => {
  const [job, setJob] = useState<PatrolJobBrief | null>(null);
  const [results, setResults] = useState<PatrolResultsResponse | null>(null);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    let alive = true;
    const poll = async () => {
      try {
        const status = await getPatrolJobStatus(jobId);
        if (!alive) return;
        setJob(status);
        if (!RUNNING.includes(status.status ?? '')) {
          if (timerRef.current != null) {
            window.clearInterval(timerRef.current);
            timerRef.current = null;
          }
          try {
            const r = await getPatrolJobResults(jobId);
            if (alive) setResults(r);
          } catch { /* 旧批次无结果行 */ }
        }
      } catch { /* 轮询失败保持现状 */ }
    };
    void poll();
    timerRef.current = window.setInterval(poll, 3000);
    return () => {
      alive = false;
      if (timerRef.current != null) window.clearInterval(timerRef.current);
    };
  }, [jobId, projectId]);

  const running = job == null || RUNNING.includes(job.status ?? '');
  const rows = results?.results ?? [];
  const finishedRows = rows.filter((r) => r.verdict !== 'skipped' && r.verdict !== 'failed');

  return (
    <div style={{ padding: '18px 20px', display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 860 }}>
      <Space>
        <RadarChartOutlined style={{ color: '#722ed1' }} />
        <Typography.Title level={5} style={{ margin: 0 }}>
          入口巡检批次 #{jobId}
        </Typography.Title>
        {/* partial（TODO-227 / W1）：批次跑完但覆盖不完整——有入口未纳入、失败或缓审 */}
        <Tag color={running ? 'processing' : (job?.status === 'success' ? 'success' : (job?.status === 'partial' || job?.status === 'paused' ? 'warning' : 'default'))}>
          {job?.status ?? '…'}
        </Tag>
        {onViewCoverage && (
          <Button size="small" type="link" onClick={onViewCoverage} style={{ padding: 0 }}>
            在漏洞审计页查看覆盖视图 <ArrowRightOutlined />
          </Button>
        )}
      </Space>

      {job != null && (
        <>
          <Progress
            percent={job.progressPercent ?? 0}
            status={running ? 'active' : (job.status === 'failed' ? 'exception' : 'normal')}
            size="small"
          />
          <Descriptions size="small" bordered column={{ xs: 1, sm: 3, md: 6 }}>
            <Descriptions.Item label="入口总数">{job.totalCount ?? 0}</Descriptions.Item>
            <Descriptions.Item label={<span style={{ color: '#cf1322' }}>确认</span>}>
              {job.confirmedCount ?? 0}
            </Descriptions.Item>
            <Descriptions.Item label={<span style={{ color: '#d46b08' }}>需人工复核</span>}>
              {job.reviewCount ?? 0}
            </Descriptions.Item>
            <Descriptions.Item label="控制完备">{job.rejectedCount ?? 0}</Descriptions.Item>
            <Descriptions.Item label="跳过">{job.skippedCount ?? 0}</Descriptions.Item>
            <Descriptions.Item label="失败">{job.failedCount ?? 0}</Descriptions.Item>
          </Descriptions>
        </>
      )}

      {rows.length > 0 ? (
        <div>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            逐入口结论（确认 {finishedRows.filter((r) => r.verdict === 'confirmed').length} · 需人工复核 {finishedRows.filter((r) => r.verdict === 'review').length} · 控制完备 {finishedRows.filter((r) => r.verdict === 'rejected').length}）
          </Typography.Text>
          <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 4 }}>
            {finishedRows.map((r) => (
              <div key={r.logicalId} style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12 }}>
                <Tag
                  color={r.verdict === 'confirmed' ? 'red' : (r.verdict === 'review' ? 'orange' : 'green')}
                  style={{ marginInlineEnd: 0, width: 76, textAlign: 'center', flexShrink: 0 }}
                >
                  {r.verdict === 'confirmed' ? '确认' : (r.verdict === 'review' ? '需人工复核' : '控制完备')}
                </Tag>
                <Typography.Text code style={{ fontSize: 12 }}>{entryLabel(r)}</Typography.Text>
                <Typography.Text type="secondary" style={{ fontSize: 11, flex: 1, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {r.category ?? ''}{r.route ? ` · ${r.route}` : ''}
                </Typography.Text>
              </div>
            ))}
          </div>
        </div>
      ) : !running && (
        <Alert
          type="info"
          showIcon
          message="该批次无逐入口结果行（旧版本批次）——覆盖视图需重新发起巡检"
        />
      )}
    </div>
  );
};

export default PatrolSessionView;
