import { describe, expect, it } from 'vitest';
import { describeExcluded, EXCLUDED_REASON_LABELS, type PatrolCoverageInfo } from './patrolCoverage';

/**
 * TODO-227 / W1：覆盖漏斗文案——没巡检的入口要有数量、有原因、有清单。
 * 此前漏斗对低于优先级门槛的入口只字不提（清单 145、巡检 107，却显示"跳过 0"）。
 */
describe('describeExcluded', () => {
  it('汇总未纳入数量并按原因给出分项', () => {
    const coverage: PatrolCoverageInfo = {
      coverageState: 'PARTIAL', inventoryTotal: 145, selected: 107, reused: 0,
      excluded: [
        { reason: 'PRIORITY_FLOOR', count: 36, entries: ['a#1', 'b#2'] },
        { reason: 'ENTRY_CAP', count: 2, entries: ['c#3'] },
      ],
    };
    expect(describeExcluded(coverage)).toEqual({ total: 38, parts: '门槛 36 · 上限 2' });
  });

  it('无未纳入入口或旧批次摘要（无 coverage）时不产生文案', () => {
    expect(describeExcluded({ coverageState: 'COMPLETE', inventoryTotal: 3, selected: 3, excluded: [] }))
      .toEqual({ total: 0, parts: '' });
    expect(describeExcluded(undefined)).toEqual({ total: 0, parts: '' });
    expect(describeExcluded(null)).toEqual({ total: 0, parts: '' });
  });

  it('每个原因码都有中文标签', () => {
    for (const reason of ['PRIORITY_FLOOR', 'ENTRY_CAP', 'BUDGET_TOKENS', 'BUDGET_TIME', 'PROVIDER_QUOTA', 'CANCELLED']) {
      expect(EXCLUDED_REASON_LABELS[reason]).toBeTruthy();
    }
  });
});
