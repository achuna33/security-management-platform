import React, { useEffect, useMemo, useState } from 'react';
import { Alert, Spin, Typography } from 'antd';
import ControlArgumentCard from '../../entryPatrol/ControlArgumentCard';
import { findPatrolResult } from '../../entryPatrol/api';
import type { PatrolResultRow } from '../../entryPatrol/types';
import type { DefectAuditRecord } from '../../../types/defectAudit';
import { findMergedPatrolEntry } from './patrolArgumentModel';

const { Text } = Typography;

type Props = {
  record: DefectAuditRecord;
  projectId: string | number | null;
  /** 双源合并行（HYBRID）：巡检论证在被并入的入口上，与污点链并排互证 */
  hybrid?: boolean;
};

type LoadState = 'ok' | 'missing' | 'error';
type Loaded = { key: string; state: LoadState; row?: PatrolResultRow | null; reason?: string };

const MISSING_NOTE = '这条入口巡检发现没有可展示的论证记录（早期批次未保存结构化论证）。';

/**
 * 入口巡检来源的发现渲染「论证卡」而不是「污点卡」（既定呈现原则）：
 * 证据单元是入口 + 控制层级论证，不是 source→sink 链。
 */
const PatrolArgumentSection: React.FC<Props> = ({ record, projectId, hybrid }) => {
  // 要查的入口：巡检行取自身位置；双源合并行取被并入的入口。同步推导，不在 effect 里改状态。
  const target = useMemo(
    () => (hybrid ? findMergedPatrolEntry(record.callGraph) : { file: record.file || '', methodName: record.methodName || '' }),
    [hybrid, record.callGraph, record.file, record.methodName],
  );
  const requestKey = `${record.id}|${target?.file ?? ''}|${target?.methodName ?? ''}|${projectId ?? ''}|${hybrid ? 1 : 0}`;
  const [loaded, setLoaded] = useState<Loaded | null>(null);

  const canQuery = Boolean(projectId != null && target?.file && target?.methodName);
  useEffect(() => {
    if (!canQuery || !target || projectId == null) return;
    let alive = true;
    void findPatrolResult(projectId, target.file, target.methodName)
      .then((result) => {
        if (!alive) return;
        setLoaded(result ? { key: requestKey, state: 'ok', row: result } : { key: requestKey, state: 'missing' });
      })
      .catch((error: unknown) => {
        if (!alive) return;
        // 早期批次没有保存结构化论证（404）：如实说明，不假装有
        if ((error as { status?: number })?.status === 404) {
          setLoaded({ key: requestKey, state: 'missing' });
          return;
        }
        setLoaded({ key: requestKey, state: 'error', reason: error instanceof Error ? error.message : '请求失败' });
      });
    return () => {
      alive = false;
    };
  }, [canQuery, target, projectId, requestKey]);

  if (!canQuery) {
    return (
      <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 12 }}>
        {MISSING_NOTE}
      </Text>
    );
  }
  const current = loaded && loaded.key === requestKey ? loaded : null;
  if (!current) {
    return (
      <div style={{ padding: '8px 0' }}>
        <Spin size="small" /> <Text type="secondary" style={{ fontSize: 12, marginLeft: 8 }}>正在读取入口巡检论证</Text>
      </div>
    );
  }
  if (current.state === 'missing') {
    return (
      <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 12 }}>
        {MISSING_NOTE}
      </Text>
    );
  }
  return (
    <div style={{ marginBottom: 12 }}>
      <Text strong>入口巡检论证{hybrid ? '（与污点链并排互证）' : ''}</Text>
      <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 6 }}>
        巡检论证来自 AI 对源码的静态分析，未经动态验证；AI 结论辅助判断，高危需人工终审。
      </Text>
      {current.state === 'error' && (
        <Alert type="warning" showIcon style={{ marginBottom: 8 }} title={`入口巡检论证取不到：${current.reason ?? ''}`} />
      )}
      {current.state === 'ok' && current.row && <ControlArgumentCard row={current.row} compact />}
    </div>
  );
};

export default PatrolArgumentSection;
