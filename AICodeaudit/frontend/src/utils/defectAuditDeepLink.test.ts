import { describe, expect, it } from 'vitest';
import { describeLocateParams, parseLocateTarget } from './defectAuditDeepLink';

const parse = (query: string) => parseLocateTarget(new URLSearchParams(query));

describe('审计页深链定位参数', () => {
  it('两个都不带：没有定位意图', () => {
    expect(parse('projectId=72&tab=defect')).toBeNull();
    expect(parse('')).toBeNull();
  });

  it('findingId（台账 id）与 snapshotId（快照行 id）各自可以单独使用，也可以一起带', () => {
    expect(parse('findingId=16679')).toEqual({ findingId: 16679, snapshotId: null });
    // 只带 snapshotId 此前会被当成没有定位意图（参数静默留在地址里）
    expect(parse('snapshotId=121050')).toEqual({ findingId: null, snapshotId: 121050 });
    expect(parse('findingId=16679&snapshotId=121050')).toEqual({ findingId: 16679, snapshotId: 121050 });
  });

  it('不是正整数的值忽略；两个都无效才算没有定位意图', () => {
    expect(parse('findingId=0')).toBeNull();
    expect(parse('findingId=-5&snapshotId=abc')).toBeNull();
    expect(parse('findingId=AVUL-SAST-00016679')).toBeNull();
    expect(parse('findingId=12.5&snapshotId=121050')).toEqual({ findingId: null, snapshotId: 121050 });
  });

  it('找不到目标时的提示只列实际带的参数', () => {
    expect(describeLocateParams({ findingId: 99999999, snapshotId: null })).toBe('findingId=99999999');
    expect(describeLocateParams({ findingId: 16679, snapshotId: 121050 })).toBe('snapshotId=121050、findingId=16679');
    expect(describeLocateParams({ findingId: null, snapshotId: 7 })).toBe('snapshotId=7');
  });
});
