import { describe, expect, it } from 'vitest';
import {
  BATCH_SUMMARY_CATEGORY,
  batchCostHint,
  batchFindingLocation,
  batchSummaryCount,
  batchSummaryOmitted,
  formatBatchDuration,
  pickBatchSummary,
  readBatchSummary,
  type BatchSummary,
} from './batchSummary';

/**
 * 批量审计收尾总结的前端契约：/chat/history 的消息行 → 结构化总结的识别与兜底。
 * 后端在批次结束时写一条 category=batch_summary 的消息（/chat/history 附带 summary 对象）。
 */

const summary = (overrides: Partial<BatchSummary> = {}): BatchSummary => ({
  schema: 'batch_summary/1',
  status: 'done',
  counts: {
    defectTotal: 11, confirmed: 3, review: 2, falsePositive: 5, skipped: 1, failed: 0, unprocessed: 0,
  },
  confirmed: [],
  ...overrides,
});

const summaryRow = (s: BatchSummary, extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: 9,
  role: 'assistant',
  category: BATCH_SUMMARY_CATEGORY,
  content: '🏁 批次结束：完成 11 / 跳过 0 / 失败 0 / 总数 11',
  summary: s,
  ...extra,
});

describe('readBatchSummary', () => {
  it('batch_summary 行带可用 summary 时返回结构化总结', () => {
    const parsed = readBatchSummary(summaryRow(summary()));
    expect(parsed?.counts.confirmed).toBe(3);
    expect(parsed?.schema).toBe('batch_summary/1');
  });

  it('其它类别的行不算总结（即使带了同名字段）', () => {
    expect(readBatchSummary(summaryRow(summary(), { category: 'batch_event' }))).toBeNull();
    expect(readBatchSummary({ category: 'batch_defect', content: '✅ 缺陷 #1 审计完成' })).toBeNull();
  });

  it('summary 缺失、不是对象、schema 不符或没有 counts 时返回 null，让调用方退回纯文本行', () => {
    const withoutSummary = summaryRow(summary());
    delete withoutSummary.summary;
    expect(readBatchSummary(withoutSummary)).toBeNull();
    expect(readBatchSummary(summaryRow(summary(), { summary: 'broken' }))).toBeNull();
    expect(readBatchSummary(summaryRow(summary({ schema: 'something-else/1' })))).toBeNull();
    expect(readBatchSummary(summaryRow({ schema: 'batch_summary/1', status: 'done' } as unknown as BatchSummary))).toBeNull();
  });

  it('空值防护：行或 summary 里的可选清单缺失不会抛错', () => {
    expect(readBatchSummary({})).toBeNull();
    expect(batchSummaryCount(summary({ counts: undefined as unknown as BatchSummary['counts'] }), 'confirmed')).toBe(0);
  });
});

describe('pickBatchSummary', () => {
  it('取一页历史里最后一条总结（批次只收尾一次，取最后一条是防御）', () => {
    const first = summary({ status: 'cancelled' });
    const last = summary({ status: 'done' });
    const rows = [
      { category: 'batch_event', content: '🚀 批量审计已开始' },
      summaryRow(first, { id: 5 }),
      { category: 'batch_defect', content: '✅ 缺陷 #1 审计完成' },
      summaryRow(last, { id: 9 }),
    ];
    expect(pickBatchSummary(rows)?.status).toBe('done');
  });

  it('没有总结行（批次失败或改动前的历史会话）时返回 null', () => {
    expect(pickBatchSummary([{ category: 'batch_event', content: '❌ 批次执行失败：boom' }])).toBeNull();
    expect(pickBatchSummary([])).toBeNull();
  });
});

describe('formatBatchDuration', () => {
  it('按时长选合适精度', () => {
    expect(formatBatchDuration(750_000)).toBe('12 分 30 秒');
    expect(formatBatchDuration(3_725_000)).toBe('1 小时 2 分');
    expect(formatBatchDuration(45_000)).toBe('45 秒');
    expect(formatBatchDuration(0)).toBe('0 秒');
  });

  it('没有耗时可报时返回 null（未经 onStart 直接结束的批次）', () => {
    expect(formatBatchDuration(null)).toBeNull();
    expect(formatBatchDuration(undefined)).toBeNull();
    expect(formatBatchDuration(-5)).toBeNull();
    expect(formatBatchDuration(Number.NaN)).toBeNull();
  });
});

describe('batchCostHint', () => {
  it('报上一次批次的路径数、token 用量与预算上限；用量超预算也如实写', () => {
    expect(batchCostHint({
      jobId: 232,
      totalCount: 156,
      resultSummary: { budgetMaxTokens: 300_000, budgetUsedTokens: 692_196 },
    })).toBe('上次批次 #232：156 条路径 · token 692,196（预算上限 300,000）');
  });

  it('resultSummary 是 JSON 字符串时同样可读', () => {
    expect(batchCostHint({ jobId: 7, totalCount: 8, resultSummary: '{"budgetMaxTokens":1000,"budgetUsedTokens":0}' }))
      .toBe('上次批次 #7：8 条路径 · token 0（预算上限 1,000）');
  });

  it('预算未配置（0 或缺省）、总结不可读、没有批次时返回 null', () => {
    expect(batchCostHint({ jobId: 228, totalCount: 220, resultSummary: { total: 220 } })).toBeNull();
    expect(batchCostHint({ jobId: 1, resultSummary: { budgetMaxTokens: 0, budgetUsedTokens: 0 } })).toBeNull();
    expect(batchCostHint({ jobId: 1, resultSummary: '{broken' })).toBeNull();
    expect(batchCostHint({ jobId: 1, resultSummary: null })).toBeNull();
    expect(batchCostHint(null)).toBeNull();
  });
});

describe('batchSummaryOmitted / batchFindingLocation', () => {
  it('清单超上限省略的条数；没有 truncated 时为 0', () => {
    expect(batchSummaryOmitted(summary({ truncated: { confirmed: 20, failed: 10 } }), 'confirmed')).toBe(20);
    expect(batchSummaryOmitted(summary({ truncated: { confirmed: 20 } }), 'review')).toBe(0);
    expect(batchSummaryOmitted(summary(), 'failed')).toBe(0);
  });

  it('位置文本：文件加行号；缺行号只给文件；都没有为空串', () => {
    expect(batchFindingLocation({ file: 'src/A.java', line: 33 })).toBe('src/A.java:33');
    expect(batchFindingLocation({ file: 'src/A.java', line: '33' })).toBe('src/A.java:33');
    expect(batchFindingLocation({ file: ' src/A.java ', line: null })).toBe('src/A.java');
    expect(batchFindingLocation({ file: null, line: 33 })).toBe('');
    expect(batchFindingLocation({})).toBe('');
  });
});
