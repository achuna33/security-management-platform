import { describe, expect, it } from 'vitest';
import type { DefectAuditRecord } from '../types/defectAudit';
import { findScreeningHiddenRow, keepPulledScreeningHidden, splitByScreening } from './defectScreening';

const row = (id: number, extra: Record<string, unknown> = {}): DefectAuditRecord =>
  ({ id, findingId: id + 1000, requiresLlmScreening: false, ...extra }) as unknown as DefectAuditRecord;

describe('splitByScreening', () => {
  it('AI 审计开启：不隐藏任何行', () => {
    const rows = [row(1), row(2, { requiresLlmScreening: true })];
    expect(splitByScreening(rows, true)).toEqual({ visible: rows, hidden: [] });
  });

  it('AI 审计关闭：需 LLM 鉴别的候选进 hidden，其余保持原顺序进 visible', () => {
    // 回归：此前这类行在数据入口直接丢弃，队列里看得到、证据却打不开
    const rows = [row(1), row(2, { requiresLlmScreening: true }), row(3), row(4, { requiresLlmScreening: true })];
    const { visible, hidden } = splitByScreening(rows, false);
    expect(visible.map((item) => item.id)).toEqual([1, 3]);
    expect(hidden.map((item) => item.id)).toEqual([2, 4]);
  });

  it('requiresLlmScreening 为 null / undefined 按不需甄别处理', () => {
    const rows = [row(1, { requiresLlmScreening: null }), row(2, { requiresLlmScreening: undefined })];
    expect(splitByScreening(rows, false)).toEqual({ visible: rows, hidden: [] });
  });
});

describe('findScreeningHiddenRow', () => {
  const hidden = [row(162682, { findingId: 23675 }), row(162685, { findingId: 23677 })];

  it('按快照行 id 找到', () => {
    expect(findScreeningHiddenRow(hidden, { findingId: null, snapshotId: 162682 })?.findingId).toBe(23675);
  });

  it('按台账 id 找到', () => {
    expect(findScreeningHiddenRow(hidden, { findingId: 23677 })?.id).toBe(162685);
  });

  it('两个都有时以快照行 id 为准', () => {
    expect(findScreeningHiddenRow(hidden, { findingId: 23677, snapshotId: 162682 })?.id).toBe(162682);
  });

  it('找不到返回 undefined', () => {
    expect(findScreeningHiddenRow(hidden, { findingId: 1, snapshotId: 2 })).toBeUndefined();
    expect(findScreeningHiddenRow([], { findingId: 23675 })).toBeUndefined();
  });
});

describe('keepPulledScreeningHidden', () => {
  const hidden = [row(162682, { status: 'open' }), row(162685, { status: 'open' })];

  it('只保留补回过的行，并换成新数据', () => {
    const kept = keepPulledScreeningHidden(hidden, new Set([162685]));
    expect(kept.rows.map((item) => item.id)).toEqual([162685]);
    expect([...kept.ids]).toEqual([162685]);
  });

  it('新数据里已经没有的不再记', () => {
    const kept = keepPulledScreeningHidden([hidden[0]], new Set([162682, 162685]));
    expect(kept.ids).toEqual(new Set([162682]));
  });
});
