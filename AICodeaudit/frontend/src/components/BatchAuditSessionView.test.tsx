import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createAuthEventSource, get } from '../utils/api';
import BatchAuditSessionView from './BatchAuditSessionView';

// 视图经 createAuthEventSource 订阅 SSE；jsdom 没有 EventSource，用可手动触发事件的桩。
// vi.hoisted 让桩类先于 vi.mock 工厂就绪
const { FakeEventSource } = vi.hoisted(() => {
  type Listener = (event: { data?: string }) => void;
  class FakeEventSource {
    static latest: FakeEventSource | null = null;
    readonly listeners = new Map<string, Listener[]>();
    closed = false;
    constructor(readonly url: string) {
      FakeEventSource.latest = this;
    }
    addEventListener(type: string, fn: Listener) {
      this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
    }
    close() {
      this.closed = true;
    }
    emit(type: string, data?: unknown) {
      const payload = data == null ? undefined : JSON.stringify(data);
      (this.listeners.get(type) ?? []).forEach((fn) => fn({ data: payload }));
    }
  }
  return { FakeEventSource };
});

vi.mock('../utils/api', () => ({
  get: vi.fn(),
  post: vi.fn(),
  createAuthEventSource: vi.fn((url: string) => new FakeEventSource(url)),
}));
vi.mock('../hooks/useThemeTokens', async () => {
  const { SKIN_REGISTRY } = await import('../themes/skins');
  return { useThemeTokens: () => SKIN_REGISTRY['default-light'].tokens };
});
// 顶部进度卡里的批次报告弹窗很重，与本视图的收尾逻辑无关
vi.mock('./BatchReportModal', () => ({ default: () => null }));

const mockedGet = get as unknown as ReturnType<typeof vi.fn>;
const mockedSubscribe = createAuthEventSource as unknown as ReturnType<typeof vi.fn>;

const JOB_URL = '/api/ai-audit/hit-defects/jobs/226';
/** 冷回放：最近 100 条 */
const REPLAY_URL = '/api/ai-audit/chat/history?projectId=240&sessionId=4067&page=0&size=100&view=summary';
/** 实时收尾取总结：最近 5 条 */
const SUMMARY_URL = '/api/ai-audit/chat/history?projectId=240&sessionId=4067&page=0&size=5&view=summary';

const RUNNING = { jobId: 226, status: 'running', progressPercent: 40, totalCount: 2, processedCount: 1, skippedCount: 0, failedCount: 0 };
const SUCCESS = { jobId: 226, status: 'success', progressPercent: 100, totalCount: 2, processedCount: 2, skippedCount: 0, failedCount: 0 };
const FAILED = { jobId: 226, status: 'failed', progressPercent: 50, totalCount: 2, processedCount: 1, skippedCount: 0, failedCount: 1, errorMessage: 'boom' };

const START_ROW = { id: 1, role: 'assistant', category: 'batch_event', content: '🚀 批量审计已开始' };
const SUMMARY_ROW = {
  id: 9,
  role: 'assistant',
  category: 'batch_summary',
  content: '🏁 批次结束：完成 2 / 跳过 0 / 失败 0 / 总数 2',
  summary: {
    schema: 'batch_summary/1',
    status: 'done',
    counts: { defectTotal: 2, confirmed: 1, review: 1, falsePositive: 0, skipped: 0, failed: 0, unprocessed: 0 },
    confirmed: [{ defectId: 42, name: 'SQL 注入', severity: 'HIGH', file: 'a.java', line: 1, conclusion: '存在漏洞' }],
    review: [{ defectId: 43, name: 'XSS', severity: 'LOW', conclusion: '需要复核' }],
  },
};

const renderView = (onTerminal?: () => void) => render(
  <BatchAuditSessionView sessionId={4067} jobId={226} projectId={240} onTerminal={onTerminal} />,
);
const summaryFetchCount = () => mockedGet.mock.calls.filter((call) => call[0] === SUMMARY_URL).length;

/**
 * 批量审计会话视图的收尾总结接线：冷回放按历史里的 batch_summary 行渲染卡片；
 * 实时路径在 audit_done / 轮询终态后取落库的总结追加到流末尾并触发一次终态回调。
 */
describe('BatchAuditSessionView 收尾总结', () => {
  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.clearAllMocks();
    FakeEventSource.latest = null;
  });

  it('冷回放：已完成的会话从历史里渲染总结卡片，不订阅 SSE、不触发终态回调', async () => {
    mockedGet.mockImplementation(async (url: string) => {
      if (url === JOB_URL) return SUCCESS;
      if (url === REPLAY_URL) return { messages: [START_ROW, SUMMARY_ROW] };
      return null;
    });
    const onTerminal = vi.fn();

    renderView(onTerminal);

    expect(await screen.findByTestId('batch-summary-card')).toBeInTheDocument();
    expect(screen.getByText('🚀 批量审计已开始')).toBeInTheDocument();
    expect(screen.getByText('#42 SQL 注入')).toBeInTheDocument();
    expect(screen.queryByText(/正在载入会话记录/)).toBeNull();
    expect(mockedSubscribe).not.toHaveBeenCalled();
    expect(onTerminal).not.toHaveBeenCalled();
    expect(summaryFetchCount()).toBe(0);
  });

  it('进度表上下排布：标签与数值各占一行，「2 / 2」不再被长标签挤成两行（E2 回归，1280 宽实测）', async () => {
    mockedGet.mockImplementation(async (url: string) => {
      if (url === JOB_URL) return SUCCESS;
      if (url === REPLAY_URL) return { messages: [START_ROW, SUMMARY_ROW] };
      return null;
    });

    renderView();

    const counters = await screen.findByTestId('batch-progress-counters');
    const label = within(counters).getByText('路径（完成/总数）');
    const value = within(counters).getByText('2 / 2');
    // 四等分后每格约 150px：横向排布时标签与数值同格争宽，数值被折成「2 /」+「2」；
    // 标签放得下却仍会被折成「…/总」+「数）」，所以标签、数值都不换行
    expect(label.closest('tr')).not.toBe(value.closest('tr'));
    expect(label).toHaveStyle({ whiteSpace: 'nowrap' });
    expect(value).toHaveStyle({ whiteSpace: 'nowrap' });
  });

  it('冷回放：改动前的历史会话没有总结行时照常回放文本，不出卡片', async () => {
    mockedGet.mockImplementation(async (url: string) => {
      if (url === JOB_URL) return SUCCESS;
      if (url === REPLAY_URL) return { messages: [START_ROW, { id: 2, role: 'assistant', category: 'batch_event', content: '🏁 批次结束：完成 2 / 跳过 0 / 失败 0 / 总数 2' }] };
      return null;
    });

    renderView();

    expect(await screen.findByText('🚀 批量审计已开始')).toBeInTheDocument();
    expect(screen.getByText('🏁 批次结束：完成 2 / 跳过 0 / 失败 0 / 总数 2')).toBeInTheDocument();
    expect(screen.queryByTestId('batch-summary-card')).toBeNull();
  });

  it('实时：audit_done 后取落库的总结追加到流末尾，并只触发一次终态回调', async () => {
    // 挂载时批次在跑（走实时订阅），之后轮询到的是终态
    let jobPolls = 0;
    mockedGet.mockImplementation(async (url: string) => {
      if (url === JOB_URL) {
        jobPolls += 1;
        return jobPolls === 1 ? RUNNING : SUCCESS;
      }
      if (url === SUMMARY_URL) return { messages: [SUMMARY_ROW] };
      return null;
    });
    const onTerminal = vi.fn();

    renderView(onTerminal);
    await waitFor(() => expect(mockedSubscribe).toHaveBeenCalledTimes(1));
    const es = FakeEventSource.latest as unknown as InstanceType<typeof FakeEventSource>;

    act(() => { es.emit('start'); });
    act(() => {
      es.emit('audit_done', { processed: 2, skippedCount: 0, failedCount: 0, total: 2, status: 'done' });
    });

    expect(await screen.findByTestId('batch-summary-card')).toBeInTheDocument();
    expect(screen.getByText(/批次结束：完成 2 \/ 跳过 0 \/ 失败 0 \/ 总数 2/)).toBeInTheDocument();
    expect(screen.getByText('#42 SQL 注入')).toBeInTheDocument();
    expect(onTerminal).toHaveBeenCalledTimes(1);
    expect(es.closed).toBe(true);
  });

  // 2026-12-17 现网：目标全部审成功、批次被门禁判 failed，会话流里这一行仍是绿色的「批次结束」
  it('实时：批次以 failed 收尾时事件行写「批次未完成」并带原因，圆点转红；总结卡标题同为未完成', async () => {
    const { buildAiAuditTokens } = await import('../themes/aiAuditStyles');
    const { SKIN_REGISTRY } = await import('../themes/skins');
    const T = buildAiAuditTokens(SKIN_REGISTRY['default-light'].tokens);
    let jobPolls = 0;
    mockedGet.mockImplementation(async (url: string) => {
      if (url === JOB_URL) {
        jobPolls += 1;
        return jobPolls === 1 ? RUNNING : { ...SUCCESS, status: 'failed', failedCount: 0 };
      }
      if (url === SUMMARY_URL) {
        return { messages: [{ ...SUMMARY_ROW, summary: { ...SUMMARY_ROW.summary, status: 'failed', reason: '本批有 1 个必检项未完成审计' } }] };
      }
      return null;
    });

    renderView();
    await waitFor(() => expect(mockedSubscribe).toHaveBeenCalledTimes(1));
    const es = FakeEventSource.latest as unknown as InstanceType<typeof FakeEventSource>;

    act(() => { es.emit('start'); });
    act(() => {
      es.emit('audit_done', {
        processed: 2, skippedCount: 0, failedCount: 0, total: 2, status: 'failed', reason: '本批有 1 个必检项未完成审计',
      });
    });

    const row = await screen.findByText('批次未完成：完成 2 / 跳过 0 / 失败 0 / 总数 2——本批有 1 个必检项未完成审计');
    expect(row.previousElementSibling).toHaveStyle({ background: T.red });
    expect(screen.queryByText(/^批次结束：完成 2/)).toBeNull();
    expect(await screen.findByTestId('batch-summary-title')).toHaveTextContent('批次审计未完成');
  });

  it('实时：总结还没落库时稍后重试一次，仍取不到就保持静默', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let attempt = 0;
    let jobPolls = 0;
    mockedGet.mockImplementation(async (url: string) => {
      if (url === JOB_URL) {
        jobPolls += 1;
        return jobPolls === 1 ? RUNNING : SUCCESS;
      }
      if (url === SUMMARY_URL) {
        attempt += 1;
        return { messages: attempt >= 2 ? [SUMMARY_ROW] : [] };
      }
      return null;
    });
    const onTerminal = vi.fn();

    renderView(onTerminal);
    await waitFor(() => expect(mockedSubscribe).toHaveBeenCalledTimes(1));
    const es = FakeEventSource.latest as unknown as InstanceType<typeof FakeEventSource>;
    act(() => {
      es.emit('audit_done', { processed: 2, skippedCount: 0, failedCount: 0, total: 2, status: 'done' });
    });

    expect(await screen.findByTestId('batch-summary-card', {}, { timeout: 5000 })).toBeInTheDocument();
    expect(summaryFetchCount()).toBe(2);
    expect(onTerminal).toHaveBeenCalledTimes(1);
  });

  it('实时：SSE 断开时由轮询发现终态，同样取总结并触发终态回调', async () => {
    vi.useFakeTimers();
    let jobPolls = 0;
    mockedGet.mockImplementation(async (url: string) => {
      if (url === JOB_URL) {
        jobPolls += 1;
        return jobPolls === 1 ? RUNNING : SUCCESS;
      }
      if (url === SUMMARY_URL) return { messages: [SUMMARY_ROW] };
      return null;
    });
    const onTerminal = vi.fn();

    await act(async () => { renderView(onTerminal); });
    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    expect(mockedSubscribe).toHaveBeenCalledTimes(1);

    // 轮询到终态：取总结 + 终态回调
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });

    expect(screen.getByTestId('batch-summary-card')).toBeInTheDocument();
    expect(onTerminal).toHaveBeenCalledTimes(1);
    expect(summaryFetchCount()).toBe(1);
  });

  it('实时：批次失败没有总结可取，重试一次后保持静默，终态回调仍触发', async () => {
    vi.useFakeTimers();
    let jobPolls = 0;
    mockedGet.mockImplementation(async (url: string) => {
      if (url === JOB_URL) {
        jobPolls += 1;
        return jobPolls === 1 ? RUNNING : FAILED;
      }
      if (url === SUMMARY_URL) return { messages: [] };
      return null;
    });
    const onTerminal = vi.fn();

    await act(async () => { renderView(onTerminal); });
    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });

    expect(onTerminal).toHaveBeenCalledTimes(1);
    expect(summaryFetchCount()).toBe(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(1300); });
    expect(summaryFetchCount()).toBe(2);
    expect(screen.queryByTestId('batch-summary-card')).toBeNull();
  });
});
