import React, { useEffect, useState } from 'react';
import { Alert, Table, Tag, Typography } from 'antd';
import { getLatestPatrolResults } from './api';
import { CATEGORY_ZH, type PatrolResultRow } from './types';

/**
 * 批次报告巡检段（呈现设计 §4.5/PR-H4）：漏斗 + 同形态聚类 + 逐入口结果表
 * （含复合缺陷构成数）——报告的"复杂漏洞"载体：巡检发现不再缺席于批次报告。
 */
const PatrolReportSection: React.FC<{ projectId: number | string }> = ({ projectId }) => {
  const [rows, setRows] = useState<PatrolResultRow[] | null>(null);
  const [groups, setGroups] = useState<Array<{ patternKey: string; category: string; entryCount: number; entries: Array<{ methodName?: string | null }> }>>([]);
  const [state, setState] = useState<'loading' | 'ok' | 'none'>('loading');

  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const data = await getLatestPatrolResults(projectId);
        if (!alive) return;
        setRows(data.results ?? []);
        setGroups((data.patternGroups ?? []) as typeof groups);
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
        入口巡检（最近批次 · {rows.length} 入口）
      </Typography.Text>
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 8 }}>
        <Tag color="red">确认 {counts.confirmed ?? 0}</Tag>
        <Tag color="orange">需复核 {counts.review ?? 0}</Tag>
        <Tag color="green">safe {counts.rejected ?? 0}</Tag>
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
      <Table<PatrolResultRow>
        size="small"
        rowKey="logicalId"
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
            title: '缺陷构成',
            width: 90,
            render: (_, r) => {
              const n = (r.defectComponents ?? []).length;
              return n > 1 ? <Tag color="red">复合 ×{n}</Tag> : (n === 1 ? '单缺陷' : '—');
            },
          },
          {
            title: '结论',
            dataIndex: 'verdict',
            width: 110,
            render: (v: string) => (
              <Tag color={v === 'confirmed' ? 'red' : (v === 'review' ? 'orange' : (v === 'rejected' ? 'green' : 'default'))}>
                {v === 'confirmed' ? 'Agent 确认' : (v === 'review' ? '需人工复核' : (v === 'rejected' ? 'safe' : v))}
              </Tag>
            ),
          },
        ]}
      />
    </div>
  );
};

export default PatrolReportSection;
