import { describe, expect, it } from 'vitest';
import { findMergedPatrolEntry } from './patrolArgumentModel';

describe('双源合并行：从调用图信封里找被并入的巡检入口', () => {
  it('取第一个带文件与方法的 LLM 入口', () => {
    const envelope = JSON.stringify({
      crossStreamMerge: {
        entries: [
          { discoverySource: 'SAST', file: 'a/Foo.java', methodName: 'bar' },
          { discoverySource: 'llm', file: 'a/AuthFilter.java', methodName: 'preHandle' },
        ],
      },
    });
    expect(findMergedPatrolEntry(envelope)).toEqual({ file: 'a/AuthFilter.java', methodName: 'preHandle' });
  });

  it('信封损坏、为空或没有 LLM 入口时返回 null，不抛错', () => {
    expect(findMergedPatrolEntry('not json')).toBeNull();
    expect(findMergedPatrolEntry('')).toBeNull();
    expect(findMergedPatrolEntry(null)).toBeNull();
    expect(findMergedPatrolEntry(JSON.stringify({ crossStreamMerge: { entries: [{ discoverySource: 'LLM' }] } }))).toBeNull();
  });
});
