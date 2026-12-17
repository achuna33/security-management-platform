import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PatrolSessionView from './PatrolSessionView';
import type { PatrolResultsResponse } from './types';

vi.mock('./api', () => ({
  getPatrolJobStatus: vi.fn(),
  getPatrolJobResults: vi.fn(),
  getPatrolJobs: vi.fn(async () => []),
  cancelPatrolJob: vi.fn(async () => ({ cancelled: true })),
}));
// 顶部「批次报告 / 执行过程」两个弹窗很重，与取消无关
vi.mock('../BatchReportModal', () => ({ default: () => null }));
vi.mock('../BlackboardModal', () => ({ default: () => null }));

const mockedStatus = vi.mocked((await import('./api')).getPatrolJobStatus);
const mockedResults = vi.mocked((await import('./api')).getPatrolJobResults);
const mockedCancel = vi.mocked((await import('./api')).cancelPatrolJob);

const runningJob = (cancelRequested: boolean) => ({
  jobId: 185, status: 'running', progressPercent: 0, totalCount: 165,
  confirmedCount: 0, rejectedCount: 0, reviewCount: 0, skippedCount: 0, failedCount: 0,
  cancelRequested, createdAt: '2026-12-17T05:06:38',
});

/**
 * A4 取消巡检：真实取消实测（项目 64 的 #185）暴露的空窗——请求发出后后端要等当前入口审完才转「已取消」，
 * 这段时间界面不能还像「没取消过」。确认框文案、取消接口调用、「取消请求中」提示与按钮禁用在此覆盖。
 */
describe('PatrolSessionView 取消巡检', () => {
  beforeEach(() => {
    mockedStatus.mockImplementation(async () => runningJob(false));
    mockedResults.mockImplementation(async () => ({ status: 'running', results: [], summary: {} } as unknown as PatrolResultsResponse));
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('运行中：取消按钮可点，没有「取消请求中」', async () => {
    render(<PatrolSessionView sessionId={1} jobId={185} projectId={64} />);

    expect(await screen.findByTestId('patrol-cancel-button')).toBeEnabled();
    expect(screen.queryByTestId('patrol-cancel-pending')).toBeNull();
  });

  it('确认框如实说明不可续跑；确认后调用取消接口，状态旁出现「取消请求中」，按钮不再可点', async () => {
    render(<PatrolSessionView sessionId={1} jobId={185} projectId={64} />);
    fireEvent.click(await screen.findByTestId('patrol-cancel-button'));

    const confirm = await waitFor(() => {
      const el = document.querySelector<HTMLElement>('.ant-modal-confirm');
      if (!el) throw new Error('confirm not rendered');
      return el;
    });
    // antd 确认框会把标题 / 内容各渲染一份给读屏，按「至少有一处」断言
    expect(within(confirm).getAllByText('取消入口巡检批次 #185？').length).toBeGreaterThan(0);
    expect(within(confirm).getAllByText(/结论会保留；其余入口本批次不再审计，取消后不能续跑/).length).toBeGreaterThan(0);

    await act(async () => {
      fireEvent.click(within(confirm).getByRole('button', { name: '取消巡检' }));
    });

    await waitFor(() => expect(mockedCancel).toHaveBeenCalledWith(185));
    expect(await screen.findByTestId('patrol-cancel-pending')).toHaveTextContent('取消请求中');
    expect(screen.getByTestId('patrol-cancel-button')).toBeDisabled();
  });

  it('打开时后端已在取消中（详情 cancelRequested=true）：直接显示「取消请求中」，按钮禁用', async () => {
    mockedStatus.mockImplementation(async () => runningJob(true));

    render(<PatrolSessionView sessionId={1} jobId={185} projectId={64} />);

    expect(await screen.findByTestId('patrol-cancel-pending')).toBeInTheDocument();
    expect(screen.getByTestId('patrol-cancel-button')).toBeDisabled();
    expect(mockedCancel).not.toHaveBeenCalled();
  });
});
