import { describe, expect, it } from 'vitest';
import { describeScanSastCounts } from './scanSummaryCopy';

describe('扫描完成通知里的代码漏洞一句', () => {
  it('候选与入库相等：只报条数', () => {
    expect(describeScanSastCounts({ candidateCount: 4, persistedCount: 4 })).toBe('代码漏洞 4 条');
  });

  it('实机案例：台账口径下候选数为 0、入库 4 条——用入库数，不解释差额，更不能出现负数', () => {
    const text = describeScanSastCounts({ candidateCount: 0, persistedCount: 4 });
    expect(text).toBe('代码漏洞 4 条');
    expect(text).not.toMatch(/-4/);
  });

  it('候选多于入库：报入库数并解释被判定为已净化或不可达的条数', () => {
    expect(describeScanSastCounts({ candidateCount: 10, persistedCount: 8 })).toBe(
      '代码漏洞 8 条（引擎另报 2 条线索，经判定已净化或不可达，仅留证据）'
    );
  });

  it('候选全部被判定为已净化或不可达：如实报 0 条', () => {
    expect(describeScanSastCounts({ candidateCount: 10, persistedCount: 0 })).toBe(
      '代码漏洞 0 条（引擎另报 10 条线索，经判定已净化或不可达，仅留证据）'
    );
  });

  it('入库数缺省（旧任务 / 台账关闭）：回退候选数', () => {
    expect(describeScanSastCounts({ candidateCount: 12, persistedCount: null })).toBe('代码漏洞 12 条');
  });
});
