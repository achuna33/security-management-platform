import { describe, expect, it } from 'vitest';
import { batchTrackSummary, patrolTrackSummary } from './dualTrackSummary';
import type { PatrolJobBrief } from './types';

const job = (over: Partial<PatrolJobBrief>): PatrolJobBrief => ({
  jobId: 184, status: 'success', createdAt: '2026-12-17T00:07:51', ...over,
});

/**
 * 双轨摘要带文案（2026-12-17 工作台整改）：进行中不再摆一排 0，单位写清楚。
 */
describe('patrolTrackSummary', () => {
  it('进行中只显示规模与进度，不显示终态才汇总的零计数', () => {
    const running = job({
      status: 'running', progressPercent: 54, totalCount: 140,
      confirmedCount: 0, reviewCount: 0, rejectedCount: 0,
    });
    expect(patrolTrackSummary(running)).toBe('入口 140 · 批次 #184 · 进行中 54%');
  });

  it('终态显示三态计数', () => {
    expect(patrolTrackSummary(job({ totalCount: 140, confirmedCount: 68, reviewCount: 12, rejectedCount: 60 })))
      .toBe('入口 140 · 确认 68 · 需人工复核 12 · 控制完备 60 · 批次 #184 · 已完成');
  });

  it('没有批次时为「尚未发起」', () => {
    expect(patrolTrackSummary(null)).toBe('尚未发起');
  });
});

describe('batchTrackSummary', () => {
  it('写明单位：路径与漏洞分开', () => {
    expect(batchTrackSummary({ total: 8, processed: 8, confirmed: 1, review: 2, falsePositive: 5 }))
      .toBe('引擎报出 8 条路径，已处理 8：确认 1 · 需人工复核 2 · 误报 5');
    expect(batchTrackSummary({ total: 12, processed: 4 })).toBe('引擎报出 12 条路径，已处理 4');
  });

  it('只有旧口径（无三态）时也能成句', () => {
    expect(batchTrackSummary({ processed: 3 })).toBe('已处理 3 条路径');
  });
});
