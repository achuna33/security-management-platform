import React, { useEffect, useState } from 'react';
import { Alert, Table, Tag, Typography } from 'antd';
import { getLatestPatrolResults, getPatrolJobs } from './api';
import PatrolCoverageNotice from './PatrolCoverageNotice';
import { CATEGORY_ZH, parsePatrolSummary, type PatrolResultRow } from './types';
import type { PatrolCoverageInfo } from './patrolCoverage';

/**
 * 批次报告巡检段（呈现设计 §4.5/PR-H4）：漏斗 + 同形态聚类 + 逐入口结果表
 * （含复合缺陷构成数）——报告的"复杂漏洞"载体：巡检发现不再缺席于批次报告。
 */
const REPORT_VERDICT_LABEL: Record<string, string> = {
  confirmed: 'Agent 确认', review: '需人工复核', rejected: '控制完备', failed: '失败', skipped: '跳过',
};

const PatrolReportSection: React.FC<{ projectId: number | string }> = ({ projectId }) => {
  const [rows, setRows] = useState<PatrolResultRow[] | null>(null);
  const [groups, setGroups] = useState<Array<{ patternKey: string; category: string; entryCount: number; entries: Array<{ methodName?: string | null }> }>>([]);
  const [state, setState] = useState<'loading' | 'ok' | 'none'>('loading');
  const [coverage, setCoverage] = useState<PatrolCoverageInfo | null>(null);
  /** 最近批次的运行态：进行中时结果行只落了一部分，标题要说明「还在跑」 */
  const [latest, setLatest] = useState<{ jobId: number; status?: string | null; progressPercent?: number | null } | null>(null);

  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        // 最近批次的覆盖口径与结果并行取；批次摘要取不到只影响"未纳入"提示，不影响结果表
        const [data, jobs] = await Promise.all([
          getLatestPatrolResults(projectId),
          getPatrolJobs(projectId, 1).catch(() => []),
        ]);
        if (!alive) return;
        setRows(data.results ?? []);
        setGroups((data.patternGroups ?? []) as typeof groups);
        setCoverage(parsePatrolSummary(jobs[0]?.resultSummary)?.coverage ?? null);
        setLatest(jobs[0] ? { jobId: jobs[0].jobId, status: jobs[0].status, progressPercent: jobs[0].progressPercent } : null);
        setState((data.results ?? []).length > 0 ? 'ok' : 'none');
      } catch {
        if (alive) setState('none');
      }
    })();
    return () => { alive = false; };
  }, [projectId]);

  if (state === 'loading') return null;
  if (state === 'none' || rows == null) {
    return (
      <Alert
        type="info"
        showIcon
        style={{ marginTop: 12 }}
        message="入口巡检：该项目无巡检批次结果（未发起或旧版本批次）"
      />
    );
  }

  const counts = rows.reduce<Record<string, number>>((acc, r) => {
    acc[r.verdict] = (acc[r.verdict] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div style={{ marginTop: 20 }}>
      <Typography.Text strong style={{ display: 'block', margin: '8px 0 4px' }}>
        {latest != null && (latest.status === 'running' || latest.status === 'pending')
          ? `入口巡检（批次 #${latest.jobId} 进行中 ${latest.progressPercent ?? 0}% · 已出结论 ${rows.length} 个入口，数字还会变）`
          : `入口巡检（最近批次 · ${rows.length} 入口）`}
        {/* TODO-227 / W1：报告同样如实说明未纳入的入口（数量、原因、清单） */}
        <PatrolCoverageNotice coverage={coverage} />
      </Typography.Text>
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 8 }}>
        <Tag color="red">确认 {counts.confirmed ?? 0}</Tag>
        <Tag color="orange">需人工复核 {counts.review ?? 0}</Tag>
        <Tag color="green">控制完备 {counts.rejected ?? 0}</Tag>
        <Tag>跳过 {counts.skipped ?? 0}</Tag>
        <Tag>失败 {counts.failed ?? 0}</Tag>
      </div>
      {groups.length > 0 && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 8 }}
          message={groups.map((g) => (
            <span key={g.patternKey} style={{ marginRight: 12 }}>
              同形态 {CATEGORY_ZH[g.category] ?? g.category} ×{g.entryCount} 入口
              （{g.entries.slice(0, 3).map((e) => e.methodName).join('、')}{g.entries.length > 3 ? ' 等' : ''}）
            </span>
          ))}
        />
      )}
      {/* 行键用行 id：逻辑键相同的两个入口（不同模块里的同名类）各是一行 */}
      <Table<PatrolResultRow>
        size="small"
        rowKey="id"
        dataSource={rows}
        pagination={false}
        columns={[
          {
            title: '入口',
            dataIndex: 'methodName',
            render: (_, r) => (
              <span style={{ fontFamily: 'monospace', fontSize: 12 }}>
                {r.methodName || r.logicalId}
                <Typography.Text type="secondary" style={{ fontSize: 11 }}> {r.filePath}</Typography.Text>
              </span>
            ),
          },
          {
            title: '类目',
            dataIndex: 'category',
            width: 150,
            render: (c: string) => (c ? CATEGORY_ZH[c] ?? c : '—'),
          },
          {
            title: '问题构成',
            width: 90,
            render: (_, r) => {
              const n = (r.defectComponents ?? []).length;
              return n > 1 ? <Tag color="red">复合问题 ×{n}</Tag> : (n === 1 ? '单一问题' : '—');
            },
          },
          {
            title: '结论',
            dataIndex: 'verdict',
            width: 110,
            render: (v: string) => (
              <Tag color={v === 'confirmed' ? 'red' : (v === 'review' ? 'orange' : (v === 'rejected' ? 'green' : 'default'))}>
                {/* 报告口径里模型确认写作「Agent 确认」（区别于人工采信）；失败/跳过不再漏出内部码 */}
                {REPORT_VERDICT_LABEL[v] ?? v}
              </Tag>
            ),
          },
        ]}
      />
    </div>
  );
};

export default PatrolReportSection;
