import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi, type Mock } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { message } from 'antd';
import { get, post } from '../utils/api';
import { createScanTask, fetchScanTaskDefaults, pollScanTaskUntilDone } from '../utils/scanTaskProgress';
import BatchExecutionPanel from './BatchExecutionPanel';

vi.mock('../utils/api', () => ({ get: vi.fn(), post: vi.fn() }));
vi.mock('../utils/scanTaskProgress', () => ({
  fetchScanTaskDefaults: vi.fn(),
  createScanTask: vi.fn(),
  formatScanStatusLabel: vi.fn(),
  pollScanTaskUntilDone: vi.fn(),
}));
vi.mock('antd', async (importOriginal) => ({
  ...(await importOriginal<typeof import('antd')>()),
  message: { info: vi.fn(), warning: vi.fn(), success: vi.fn(), error: vi.fn() },
}));

const mockedGet = get as unknown as Mock<(url: string) => Promise<unknown>>;
const mockedPost = post as unknown as Mock<(url: string, data: unknown) => Promise<unknown>>;
const mockedDefaults = fetchScanTaskDefaults as unknown as Mock<() => Promise<unknown>>;
const mockedCreateScanTask = createScanTask as unknown as Mock<() => Promise<unknown>>;
const mockedPoll = pollScanTaskUntilDone as unknown as Mock<() => Promise<unknown>>;
const mockedInfo = message.info as unknown as Mock<(content: unknown) => void>;

const BATCH_URL = '/api/ai-audit/hit-defects/jobs?projectId=240&attachIfActive=true';
const PATROL_URL = '/api/ai-audit/entry-patrol/jobs?projectId=240&attachIfActive=true';

/** 发起弹窗的 toast：批量审计为纯文本，巡检为带「查看巡检结果」按钮的 ReactNode */
const textNotices = () => mockedInfo.mock.calls.map((call) => call[0]).filter((arg) => typeof arg === 'string');
const patrolNoticeText = () => {
  const node = mockedInfo.mock.calls
    .map((call) => call[0])
    .find((arg) => typeof arg === 'object' && arg !== null && 'content' in (arg as Record<string, unknown>));
  return (node as { content: { props: { children: unknown[] } } } | undefined)?.content.props.children[0];
};

function renderPanel(onStarted: (jobId: number, sessionId: number | null) => void) {
  render(
    <MemoryRouter>
      <BatchExecutionPanel
        open
        projectId={240}
        projectName="opstoolkit"
        onStarted={onStarted}
        onClose={() => {}}
      />
    </MemoryRouter>,
  );
}

/** 弹窗打开时先查进行中批次与扫描口径；等「全量重审」渲染出来再点，避免 checking 态吞掉点击 */
async function clickLaunch() {
  await screen.findByText('全量重审');
  const launch = screen.getByRole('button', { name: /开始审计/ });
  await waitFor(() => expect(launch).toBeEnabled());
  fireEvent.click(launch);
}

/**
 * 发起批量审计的防重接线：批量审计与并行巡检两个发起请求都带 attachIfActive；后端返回
 * attached=true（项目已有进行中批次、未新建）时切到该批次会话并提示，而不是再建一批。
 * 背景（2026-11-27）：前置扫描成功后自动派发与本弹窗各建一批，出现 2 个批量审计 + 2 个巡检会话。
 */
describe('BatchExecutionPanel 发起防重', () => {
  // jsdom 未实现带伪元素参数的 getComputedStyle（antd Modal 的滚动条测量会调用）——测试内兜底
  const nativeGetComputedStyle = window.getComputedStyle.bind(window);
  beforeAll(() => {
    vi.spyOn(window, 'getComputedStyle')
      .mockImplementation((elt) => nativeGetComputedStyle(elt) as CSSStyleDeclaration);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  beforeEach(() => {
    mockedGet.mockResolvedValue({ batches: [] });
    mockedDefaults.mockResolvedValue({ defaultScanMode: 'full', firstScan: false });
  });

  it('已有进行中批次：请求带 attachIfActive，切到被复用的批次会话并提示', async () => {
    mockedPost.mockImplementation(async (url: string) => (url.startsWith('/api/ai-audit/hit-defects/jobs')
      ? { jobId: 226, sessionId: 4067, status: 'running', mode: 'increment', attached: true }
      : { jobId: 174, chatSessionId: 4068, attached: true }));
    const onStarted = vi.fn();
    renderPanel(onStarted);

    await clickLaunch();

    await waitFor(() => expect(onStarted).toHaveBeenCalledWith(226, 4067));
    expect(mockedPost).toHaveBeenCalledWith(BATCH_URL, {});
    await waitFor(() => expect(mockedPost).toHaveBeenCalledWith(PATROL_URL, {}));
    expect(textNotices()).toEqual(['项目已有进行中的审计批次 #226，已切换到该批次会话']);
    expect(patrolNoticeText()).toBe('入口巡检批次 #174 已在进行中，未重复发起');
    expect(message.success).not.toHaveBeenCalled();
  });

  it('被复用批次的会话不在：交棒不带会话，提示改为未重复发起', async () => {
    mockedPost.mockImplementation(async (url: string) => (url.startsWith('/api/ai-audit/hit-defects/jobs')
      ? { jobId: 226, sessionId: null, status: 'running', mode: 'increment', attached: true }
      : { jobId: 174, chatSessionId: '', attached: true }));
    const onStarted = vi.fn();
    renderPanel(onStarted);

    await clickLaunch();

    await waitFor(() => expect(onStarted).toHaveBeenCalledWith(226, null));
    expect(textNotices()).toEqual(['项目已有进行中的审计批次 #226，未重复发起']);
  });

  it('无进行中批次：照常发起并切到新建的批次会话，不出复用提示', async () => {
    mockedPost.mockImplementation(async (url: string) => (url.startsWith('/api/ai-audit/hit-defects/jobs')
      ? { jobId: 227, sessionId: 4070, status: 'running', mode: 'full', attached: false }
      : { jobId: 175, chatSessionId: 4071, attached: false }));
    const onStarted = vi.fn();
    renderPanel(onStarted);

    await clickLaunch();

    await waitFor(() => expect(onStarted).toHaveBeenCalledWith(227, 4070));
    expect(mockedPost).toHaveBeenCalledWith(BATCH_URL, {});
    await waitFor(() => expect(mockedPost).toHaveBeenCalledWith(PATROL_URL, {}));
    expect(textNotices()).toEqual([]);
    expect(patrolNoticeText()).toBe('入口巡检批次 #175 已并行发起');
  });

  it('未扫描项目：前置扫描带 ai-audit-prescan 触发源，扫描成功后才发起', async () => {
    // 触发源字符串与后端 ScanTaskSucceededEvent.TRIGGER_AI_AUDIT_PRESCAN 对齐：
    // 后端据此跳过扫描后自动派发，审计与巡检只由本弹窗发起一次
    mockedDefaults.mockResolvedValue({ defaultScanMode: 'full', firstScan: true });
    mockedCreateScanTask.mockResolvedValue({ id: 707 });
    mockedPoll.mockResolvedValue({ status: 'success' });
    mockedPost.mockImplementation(async (url: string) => (url.startsWith('/api/ai-audit/hit-defects/jobs')
      ? { jobId: 227, sessionId: 4070, status: 'running', mode: 'full', attached: false }
      : { jobId: 175, chatSessionId: 4071, attached: false }));
    const onStarted = vi.fn();
    renderPanel(onStarted);

    await clickLaunch();

    // 全量并行跑时这条「前置扫描 → 发起」的链路偶发超过 waitFor 默认的 1 秒（单跑稳定通过）
    await waitFor(() => expect(onStarted).toHaveBeenCalledWith(227, 4070), { timeout: 4000 });
    expect(mockedCreateScanTask).toHaveBeenCalledWith(expect.objectContaining({
      projectId: 240,
      triggerSource: 'ai-audit-prescan',
    }));
    expect(mockedPoll.mock.invocationCallOrder[0]).toBeLessThan(mockedPost.mock.invocationCallOrder[0]);
  });

  it('给出上次巡检的规模、用时与 token，让「是否同时发起巡检」有依据（G1）', async () => {
    mockedGet.mockImplementation(async (url: string) => {
      if (url.includes('/entry-patrol/jobs/178')) {
        return { jobId: 178, status: 'success', totalCount: 178, tokenUsed: 9190212, createdAt: '2026-12-11T00:46:10', updatedAt: '2026-12-11T02:25:31' };
      }
      if (url.includes('/entry-patrol/jobs?')) {
        return [{ jobId: 178, status: 'success', totalCount: 178, tokenUsed: 9190212, createdAt: '2026-12-11T00:46:10' }];
      }
      return { batches: [] };
    });
    renderPanel(vi.fn());

    expect(await screen.findByTestId('launch-patrol-cost'))
      .toHaveTextContent('上次巡检：178 个入口 · 用时 1 小时 39 分 · token 9,190,212');
  });

  it('列表行已带起止时间（新后端）：直接算用时，不再多取一次详情', async () => {
    mockedGet.mockImplementation(async (url: string) => (url.includes('/entry-patrol/jobs?')
      ? [{
        jobId: 178, status: 'success', totalCount: 178, tokenUsed: 9190212,
        createdAt: '2026-12-11T00:46:10', updatedAt: '2026-12-11T02:25:31',
      }]
      : { batches: [] }));
    renderPanel(vi.fn());

    expect(await screen.findByTestId('launch-patrol-cost'))
      .toHaveTextContent('上次巡检：178 个入口 · 用时 1 小时 39 分 · token 9,190,212');
    expect(mockedGet.mock.calls.some(([url]) => String(url).includes('/entry-patrol/jobs/178'))).toBe(false);
  });

  it('项目没跑过巡检时不显示成本提示', async () => {
    mockedGet.mockImplementation(async (url: string) => (url.includes('/entry-patrol/jobs?') ? [] : { batches: [] }));
    renderPanel(vi.fn());

    await screen.findByText('同时发起入口巡检');
    expect(screen.queryByTestId('launch-patrol-cost')).toBeNull();
  });

  it('批量审计同样给出上一次批次的规模与 token 预算（G1）：取最近一个带预算记录的已结束批次', async () => {
    mockedGet.mockImplementation(async (url: string) => {
      if (url.includes('/entry-patrol/jobs?')) return [];
      return {
        batches: [
          { jobId: 234, status: 'success', totalCount: 8, processedCount: 8, resultSummary: { total: 8 } },
          { jobId: 233, status: 'cancelled', totalCount: 150, processedCount: 9, resultSummary: { budgetMaxTokens: 300_000, budgetUsedTokens: 758_507 } },
        ],
      };
    });
    renderPanel(vi.fn());

    expect(await screen.findByTestId('launch-batch-cost'))
      .toHaveTextContent('上次批次 #233：150 条路径 · token 758,507（预算上限 300,000）');
  });

  it('历史批次没有预算记录时不显示批量审计成本提示', async () => {
    mockedGet.mockImplementation(async (url: string) => (url.includes('/entry-patrol/jobs?')
      ? []
      : { batches: [{ jobId: 228, status: 'success', totalCount: 220, processedCount: 64, resultSummary: { total: 220 } }] }));
    renderPanel(vi.fn());

    await screen.findByText('同时发起入口巡检');
    expect(screen.queryByTestId('launch-batch-cost')).toBeNull();
  });

  it('入口巡检勾选文案不含内部任务号（评审 A3）：用户可见文案为「同时发起入口巡检」', async () => {
    renderPanel(vi.fn());
    expect(await screen.findByText('同时发起入口巡检')).toBeInTheDocument();
    expect(screen.queryByText(/TODO-191/)).not.toBeInTheDocument();
  });
});
