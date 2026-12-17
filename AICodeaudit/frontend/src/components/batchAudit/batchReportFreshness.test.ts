import { describe, expect, it } from 'vitest';
import { findUnreportedBatch } from './batchReportFreshness';

const job = (over: object) => ({ jobId: 246, status: 'success', createdAt: '2026-12-17T00:44:15.943578', ...over });

/**
 * 批次报告是否落后于最新批次（2026-12-17 工作台整改 H1）：
 * 报告读的是「有审计结论的数据」，批次列表读的是作业表——两者口径不同，报告可能停在旧批次上。
 */
describe('findUnreportedBatch', () => {
  it('报告基于的批次完成之后又跑过批次 → 指出未计入的批次', () => {
    expect(findUnreportedBatch('2026-10-13T09:17:57.949759', [job({ jobId: 246 })]))
      .toEqual({ jobId: 246, status: 'success', running: false });
  });

  it('报告就是最新批次 → null', () => {
    expect(findUnreportedBatch('2026-12-17T00:44:15.943578', [job({})])).toBeNull();
    expect(findUnreportedBatch('2026-12-18T00:00:00', [job({})])).toBeNull();
  });

  it('报告完成之后才开始、仍在跑的批次也算未计入', () => {
    expect(findUnreportedBatch('2026-12-17T00:44:15', [job({ jobId: 250, status: 'running', createdAt: '2026-12-17T01:00:00' })]))
      .toEqual({ jobId: 250, status: 'running', running: true });
  });

  it('缺少报告批次完成时间或批次列表时判断不了 → null', () => {
    expect(findUnreportedBatch(null, [job({})])).toBeNull();
    expect(findUnreportedBatch('2026-10-13T09:17:57', [])).toBeNull();
    expect(findUnreportedBatch('2026-10-13T09:17:57', null)).toBeNull();
  });
});
