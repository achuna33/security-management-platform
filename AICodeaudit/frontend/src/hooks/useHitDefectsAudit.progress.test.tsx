/**
 * useHitDefectsAudit 进度回退回归（vitest + @testing-library）：
 * SSE processing.current 是后端派发序号而非完成数——并发审计时多个漏洞各自上报序号、
 * 事件交错后忽大忽小，批末补审轮还沿用主轮原序号。按项目 64 批次 #246 的真实顺序回放：
 *  1. 新后端：进度取 completed 完成数，只增不减；
 *  2. 旧后端（无 completed）：退化为序号历史最大值，同样不回退；
 *  3. completed 不重发 onProgress（避免把刚结算的目标重新标成「审计中」）。
 */
import { act, renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

type Handler = (event: { data: string }) => void;

class FakeEventSource {
  static last: FakeEventSource | null = null;
  readonly listeners = new Map<string, Handler[]>();
  readyState = 0;
  onerror: (() => void) | null = null;
  closed = false;

  constructor() {
    FakeEventSource.last = this;
  }

  addEventListener(name: string, handler: Handler) {
    this.listeners.set(name, [...(this.listeners.get(name) ?? []), handler]);
  }

  close() {
    this.closed = true;
  }

  emit(name: string, data: Record<string, unknown>) {
    for (const handler of this.listeners.get(name) ?? []) {
      handler({ data: JSON.stringify(data) });
    }
  }
}

vi.mock('../utils/api', () => ({
  createAuthEventSource: vi.fn(() => new FakeEventSource()),
  post: vi.fn(),
}));

const aiPanel = {
  openPanel: vi.fn(),
  setLoading: vi.fn(),
  startNewMessage: vi.fn(),
  completeStreamMessage: vi.fn(),
  appendStreamThinking: vi.fn(),
  appendStreamAnswer: vi.fn(),
  attachUserRawQuestion: vi.fn(),
};
vi.mock('../contexts/AiPanelContext', () => ({
  useAiPanel: () => aiPanel,
}));

/** 项目 64 批次 #246：总数 8、并发 4，派发序号 1,2,4,5 同时开始 → 6 → 3 → 8 → 7。 */
const DISPATCH_ORDER_OF_JOB_246 = [1, 2, 4, 5, 6, 3, 8, 7];

async function startBatch() {
  const { useHitDefectsAudit } = await import('./useHitDefectsAudit');
  const onProgress = vi.fn();
  const rendered = renderHook(() => useHitDefectsAudit({ useLayoutPanel: false, onProgress }));
  await act(async () => {
    await rendered.result.current.start({ projectId: '64', scene: 'defect_audit', systemId: 232 });
  });
  const es = FakeEventSource.last;
  if (es == null) throw new Error('EventSource 未创建');
  const readCurrent = () => rendered.result.current.progress.current;
  return { es, onProgress, readCurrent, stop: rendered.result.current.stop };
}

describe('useHitDefectsAudit 进度', () => {
  beforeEach(() => {
    FakeEventSource.last = null;
  });

  it('新后端：进度取 completed 完成数，交错的派发序号不推进也不回退', async () => {
    const { es, onProgress, readCurrent, stop } = await startBatch();

    act(() => es.emit('stats', { total: 8 }));
    act(() => es.emit('completed', { completed: 0, total: 8 }));
    for (const idx of DISPATCH_ORDER_OF_JOB_246) {
      act(() => es.emit('processing', { current: idx, total: 8, defectId: 162685 + idx, phase: 'llm' }));
      expect(readCurrent()).toBe(0);
    }

    for (let completed = 1; completed <= 8; completed++) {
      act(() => es.emit('completed', { completed, total: 8 }));
      expect(readCurrent()).toBe(completed);
    }

    // 批末补审轮沿用主轮原序号 + 重复结算：停在全量完成处
    act(() => es.emit('processing', { current: 3, total: 8, defectId: 162688, phase: 'llm' }));
    act(() => es.emit('completed', { completed: 8, total: 8 }));
    expect(readCurrent()).toBe(8);

    const reported = onProgress.mock.calls.map(([info]) => info.defectCurrent as number);
    expect(reported.every((value, i) => i === 0 || value >= reported[i - 1])).toBe(true);
    stop();
  });

  it('旧后端（无 completed 事件）：派发序号取历史最大值，不回退', async () => {
    const { es, readCurrent, stop } = await startBatch();

    act(() => es.emit('stats', { total: 8 }));
    const seen: number[] = [];
    for (const idx of DISPATCH_ORDER_OF_JOB_246) {
      act(() => es.emit('processing', { current: idx, total: 8, defectId: 162685 + idx, phase: 'llm' }));
      seen.push(readCurrent());
    }
    expect(seen).toEqual([1, 2, 4, 5, 6, 6, 8, 8]);
    stop();
  });

  it('completed 事件只推进进度，不重发 onProgress', async () => {
    const { es, onProgress, readCurrent, stop } = await startBatch();

    act(() => es.emit('stats', { total: 2 }));
    act(() => es.emit('processing', { current: 1, total: 2, defectId: 11, phase: 'saving' }));
    expect(onProgress).toHaveBeenCalledTimes(1);

    act(() => es.emit('completed', { completed: 1, total: 2 }));
    expect(readCurrent()).toBe(1);
    expect(onProgress).toHaveBeenCalledTimes(1);
    stop();
  });
});
