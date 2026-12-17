import { describe, expect, it } from 'vitest';
import { createHitDefectsProgressTracker } from './hitDefectsProgress';

/** 项目 64 批次 #246 的真实派发序号：并发 4，总数 8（1,2,4,5 同时开始 → 6 → 3 → 8 → 7）。 */
const DISPATCH_ORDER_OF_JOB_246 = [1, 2, 4, 5, 6, 3, 8, 7];

describe('createHitDefectsProgressTracker', () => {
  it('新后端：进度取 completed 完成数，processing 的派发序号不推进也不回退', () => {
    const tracker = createHitDefectsProgressTracker();
    expect(tracker.setTotal(8)).toEqual({ current: 0, total: 8 });
    // 批次确定总量后的基线事件
    expect(tracker.onCompleted(0, 8)).toEqual({ current: 0, total: 8 });

    for (const idx of DISPATCH_ORDER_OF_JOB_246) {
      expect(tracker.onProcessing(idx, 8).current).toBe(0);
    }

    const seen = [];
    for (let completed = 1; completed <= 8; completed++) {
      seen.push(tracker.onCompleted(completed, 8).current);
    }
    expect(seen).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);

    // 批末补审轮：沿用主轮原序号 + 同一目标重复结算，进度停在已完成处
    expect(tracker.onProcessing(3, 8)).toEqual({ current: 8, total: 8 });
    expect(tracker.onCompleted(8, 8)).toEqual({ current: 8, total: 8 });
    expect(tracker.onCompleted(99, 8)).toEqual({ current: 8, total: 8 });
  });

  it('旧后端（无 completed 事件）：派发序号取历史最大，不回退', () => {
    const tracker = createHitDefectsProgressTracker();
    tracker.setTotal(8);

    const seen = DISPATCH_ORDER_OF_JOB_246.map((idx) => tracker.onProcessing(idx, 8).current);
    expect(seen).toEqual([1, 2, 4, 5, 6, 6, 8, 8]);
    // 序号越界封顶到总量
    expect(tracker.onProcessing(12, 8)).toEqual({ current: 8, total: 8 });
  });

  it('workflow_sync（total=0）与 stats 到达前的 processing 不污染总量', () => {
    const tracker = createHitDefectsProgressTracker();
    expect(tracker.onProcessing(0, 0)).toEqual({ current: 0, total: 0 });
    expect(tracker.setTotal(3)).toEqual({ current: 0, total: 3 });
    // stats 的 total=0 视为未知，不覆盖已知总量
    expect(tracker.setTotal(0)).toEqual({ current: 0, total: 3 });
    expect(tracker.onProcessing(2, 3)).toEqual({ current: 2, total: 3 });
  });

  it('迟订阅：首个 completed 即中段完成数；总量未知时先记完成数', () => {
    const tracker = createHitDefectsProgressTracker();
    expect(tracker.onCompleted(5, 0)).toEqual({ current: 5, total: 0 });
    expect(tracker.setTotal(8)).toEqual({ current: 5, total: 8 });
    expect(tracker.onCompleted(3, 8)).toEqual({ current: 5, total: 8 });
  });

  it('返回值为副本，外部改动不影响内部状态', () => {
    const tracker = createHitDefectsProgressTracker();
    const snapshot = tracker.setTotal(8);
    snapshot.current = 99;
    expect(tracker.current()).toEqual({ current: 0, total: 8 });
  });
});
