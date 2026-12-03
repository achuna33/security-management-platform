import { describe, expect, it } from 'vitest';
import {
  aiAgreementText,
  aiAgreementTip,
  countText,
  diffText,
  firstConclusionMedianHoursText,
  scanCompleteness,
  sortSystems,
} from './governanceModel';

describe('治理视角：计数不显示无说明的 0', () => {
  it('缺失显示破折号，有值才显示数字', () => {
    expect(countText(null)).toBe('—');
    expect(countText(undefined)).toBe('—');
    expect(countText(0)).toBe('0');
    expect(countText(12345)).toBe('12,345');
  });
});

describe('治理视角：扫描完整性', () => {
  it('没有扫描就说没有扫描', () => {
    expect(scanCompleteness({ lastScanAt: null }).text).toBe('尚无扫描');
  });

  it('部分完成要带上未完成的原因', () => {
    const result = scanCompleteness({ lastScanAt: '2026-11-11T00:36:00', lastScanComplete: false, incompleteReasons: ['调用链查询被截断'] });
    expect(result.level).toBe('warn');
    expect(result.tip).toContain('调用链查询被截断');
  });

  it('未报告不完整项不等于担保完整', () => {
    const result = scanCompleteness({ lastScanAt: '2026-11-11T00:36:00', lastScanComplete: true });
    expect(result.text).toBe('未报告不完整项');
    expect(result.tip).toContain('未发现不代表不存在');
  });
});

describe('治理视角：较上次', () => {
  it('没有可比基线时如实说明', () => {
    expect(diffText({ diffFromPrevious: null }, false)).toBe('无可比基线');
    expect(diffText({ diffFromPrevious: null }, true)).toBe('—');
  });

  it('重开为零时不显示，避免噪音', () => {
    expect(diffText({ diffFromPrevious: { added: 3, fixed: 5, regressed: 0 } })).toBe('+3 新增 · 5 已修复');
    expect(diffText({ diffFromPrevious: { added: 3, fixed: 5, regressed: 1 } })).toBe('+3 新增 · 5 已修复 · 1 重开');
  });
});

describe('治理视角：系统排序', () => {
  it('逾期多的在前，其次高危未关闭，其次待复核修复', () => {
    const sorted = sortSystems([
      { systemId: 1, systemName: 'a', overdue: 0, highOpen: 100 },
      { systemId: 2, systemName: 'b', overdue: 0, highOpen: 1, pendingReverify: 9 },
      { systemId: 3, systemName: 'c', overdue: 2, highOpen: 1 },
    ]);
    expect(sorted.map((row) => row.systemName)).toEqual(['c', 'a', 'b']);
  });
});

describe('治理视角：管理视角四指标（v2 设计 §6.5）', () => {
  it('首次结论时延中位数：小时、保留 1 位小数；缺失显示破折号', () => {
    expect(firstConclusionMedianHoursText(41.25)).toBe('41.3 小时');
    expect(firstConclusionMedianHoursText(0)).toBe('0.0 小时');
    expect(firstConclusionMedianHoursText(null)).toBe('—');
    expect(firstConclusionMedianHoursText(undefined)).toBe('—');
    expect(firstConclusionMedianHoursText(Number.NaN)).toBe('—');
  });

  it('AI 一致率：0..1 比例显示成百分数', () => {
    expect(aiAgreementText({ samples: 58, agree: 36, rate: 0.62 })).toBe('62%');
    expect(aiAgreementText({ samples: 40, agree: 40, rate: 1 })).toBe('100%');
    expect(aiAgreementText({ samples: 40, agree: 0, rate: 0 })).toBe('0%');
  });

  it('AI 一致率：样本不足显示「样本不足」而不是 0，整个字段缺失显示「—」', () => {
    expect(aiAgreementText({ samples: 12, agree: 9, rate: null })).toBe('样本不足');
    expect(aiAgreementText(null)).toBe('—');
    expect(aiAgreementText(undefined)).toBe('—');
  });

  it('AI 一致率悬停说明写清口径并带样本量 n', () => {
    const tip = aiAgreementTip({ samples: 58, agree: 36, rate: 0.62 });
    expect(tip).toContain('两者同向的比例');
    expect(tip).toContain('n=58');
    expect(aiAgreementTip(null)).not.toContain('n=');
  });
});
