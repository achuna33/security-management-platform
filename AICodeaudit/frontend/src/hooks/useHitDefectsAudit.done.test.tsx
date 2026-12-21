/**
 * useHitDefectsAudit 终态透传（vitest + @testing-library）：
 * 批次以 failed 收尾（如 INV-1 门禁未过）时，后端把未完成原因放进 audit_done 负载下发——上报器发完
 * 这一帧就关流，随后的 error 事件到不了页面。各入口靠 onComplete 收到的 status / reason 给出真实提示，
 * 不再把这种收尾显示成「AI 审计完成」。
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

async function startNamedAudit() {
  const { useHitDefectsAudit } = await import('./useHitDefectsAudit');
  const onComplete = vi.fn();
  const onError = vi.fn();
  const onSkippedEvent = vi.fn();
  const rendered = renderHook(() => useHitDefectsAudit({ useLayoutPanel: false, onComplete, onError, onSkippedEvent }));
  await act(async () => {
    await rendered.result.current.start({ projectId: '64', scene: 'defect_audit', systemId: 232, defectIds: [162693] });
  });
  const es = FakeEventSource.last;
  if (es == null) throw new Error('EventSource 未创建');
  act(() => es.emit('start', { sessionId: 's1' }));
  return { es, onComplete, onError, onSkippedEvent };
}

describe('useHitDefectsAudit 终态', () => {
  beforeEach(() => {
    FakeEventSource.last = null;
  });

  it('批次 failed 收尾：status 与未完成原因原样交给 onComplete，不当成连接错误', async () => {
    const { es, onComplete, onError } = await startNamedAudit();

    act(() => {
      es.emit('audit_done', {
        sessionId: 's1', total: 1, processed: 1, skippedCount: 0, failedCount: 0, status: 'failed',
        reason: '本批有 1 个必检项未完成审计（本批没有目标审计失败，它们是计划里尚未审计的单元，如 [vuln:162693]）；重新执行批量审计将自动补审未完成项并收口计划',
      });
    });

    expect(onComplete).toHaveBeenCalledTimes(1);
    const payload = onComplete.mock.calls[0][0];
    expect(payload.status).toBe('failed');
    expect(payload.reason).toContain('本批没有目标审计失败');
    expect(payload.processed).toBe(1);
    expect(onError).not.toHaveBeenCalled();
    expect(es.closed).toBe(true);
  });

  it('正常收尾与旧后端：负载里没有 reason 时 onComplete 不带这个字段', async () => {
    const { es, onComplete } = await startNamedAudit();

    act(() => es.emit('audit_done', { sessionId: 's1', total: 1, processed: 1, skippedCount: 0, failedCount: 0, status: 'done' }));
    expect(onComplete.mock.calls[0][0]).toEqual({
      total: 1, processed: 1, skippedCount: 0, failedCount: 0, sessionId: 's1', status: 'done',
      chainNodesProcessed: undefined, reason: undefined,
    });
  });

  it('互斥跳过：skipped 事件带原因码，终态负载如实给出被跳过的条数', async () => {
    const { es, onComplete, onSkippedEvent } = await startNamedAudit();

    act(() => {
      es.emit('skipped', {
        defectId: 162693, status: 'skipped', code: 'DEFECT_AUDIT_IN_FLIGHT',
        reason: '该漏洞正在被另一审计任务处理（单发/批量互斥），请稍后重试',
      });
    });
    expect(onSkippedEvent.mock.calls[0][0].code).toBe('DEFECT_AUDIT_IN_FLIGHT');
    expect(onSkippedEvent.mock.calls[0][0].defectId).toBe(162693);

    act(() => es.emit('audit_done', { sessionId: 's1', total: 1, processed: 0, skippedCount: 1, failedCount: 0, status: 'done' }));
    expect(onComplete.mock.calls[0][0].skippedCount).toBe(1);
  });
});
