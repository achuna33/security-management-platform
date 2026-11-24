import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import EntryPatrolCoveragePanel from './EntryPatrolCoveragePanel';
import PatrolReportSection from './PatrolReportSection';
import {
  getEntryInventory, getLatestPatrolResults, getPatrolJobResults, getPatrolJobs, resumePatrolJob,
} from './api';

vi.mock('./api', () => ({
  getEntryInventory: vi.fn(), getLatestPatrolResults: vi.fn(), getPatrolJobResults: vi.fn(),
  getPatrolJobs: vi.fn(), resumePatrolJob: vi.fn(),
}));
vi.mock('./AuditPlanV2Panel', () => ({ default: () => null }));
vi.mock('./ControlArgumentCard', () => ({ default: () => null, entryLabel: () => 'legacy-entry' }));

const COVERAGE_SUMMARY = JSON.stringify({
  total: 107, confirmed: 67, rejected: 14, review: 27, skipped: 0, failed: 0, state: '完成',
  coverage: {
    coverageState: 'PARTIAL', inventoryTotal: 145, selected: 107, reused: 0,
    excluded: [
      { reason: 'PRIORITY_FLOOR', count: 36, entries: ['Cart.java#list#2'] },
      { reason: 'ENTRY_CAP', count: 2, entries: ['Refund.java#ticket#4'] },
    ],
  },
});

/**
 * TODO-227 / W1（INV-P5 前端半边）：漏斗显示的未纳入数等于接口返回值——
 * 覆盖视图与批次报告两处都要如实说明"清单 145、只巡了 107、另外 38 个为什么没巡"。
 */
describe('patrol coverage in views', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
    vi.mocked(getEntryInventory).mockResolvedValue([]);
    vi.mocked(getPatrolJobResults).mockResolvedValue({ results: [], patternGroups: [] });
  });
  afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

  it('coverage panel shows the excluded figure and breakdown from the job summary', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 157, status: 'partial', totalCount: 107, resultSummary: COVERAGE_SUMMARY }]);
    render(<EntryPatrolCoveragePanel projectId={226} />);
    const notice = await screen.findByTestId('patrol-coverage-notice');
    expect(notice).toHaveTextContent('未纳入 38（门槛 36 · 上限 2）');
  });

  it('batch report section shows the same figure for the latest batch', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 157, status: 'partial', resultSummary: COVERAGE_SUMMARY }]);
    vi.mocked(getLatestPatrolResults).mockResolvedValue({
      results: [{ id: 1, jobId: 157, projectId: 226, logicalId: 'Orders.java#close#1', filePath: 'Orders.java', methodName: 'close', verdict: 'confirmed', category: 'AUTH_BYPASS', detail: 'd' }],
      patternGroups: [],
    });
    render(<PatrolReportSection projectId={226} />);
    await waitFor(() => expect(getPatrolJobs).toHaveBeenCalledWith(226, 1));
    expect(await screen.findByTestId('patrol-coverage-notice')).toHaveTextContent('未纳入 38（门槛 36 · 上限 2）');
  });
});

/**
 * TODO-228 / W4-2（INV-P9）：供应商配额耗尽而暂停的批次，覆盖视图给出续跑入口——
 * 点击后续跑为新批次并刷新批次列表。
 */
describe('resuming a quota-paused patrol job', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
    vi.mocked(getEntryInventory).mockResolvedValue([]);
    vi.mocked(getPatrolJobResults).mockResolvedValue({ results: [], patternGroups: [] });
  });
  afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

  it('shows the pause reason with a resume action for a paused job and reloads the job list after resuming', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{
      jobId: 158, status: 'paused', totalCount: 5,
      resultSummary: JSON.stringify({
        total: 5, deferred: 3, paused: true, pauseReason: '已达到 5 小时的使用上限',
        coverage: { coverageState: 'PARTIAL', inventoryTotal: 5, selected: 2, excluded: [] },
      }),
    }]);
    vi.mocked(resumePatrolJob).mockResolvedValue({ jobId: 159, resumedFromJobId: 158 });
    render(<EntryPatrolCoveragePanel projectId={226} />);

    expect(await screen.findByText('配额暂停：已达到 5 小时的使用上限 · 缓审 3')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '续跑批次' }));

    await waitFor(() => expect(resumePatrolJob).toHaveBeenCalledWith(158));
    await waitFor(() => expect(getPatrolJobs).toHaveBeenCalledTimes(2));
  });

  it('offers no resume action for jobs that are not paused', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 157, status: 'partial', totalCount: 5 }]);
    render(<EntryPatrolCoveragePanel projectId={226} />);

    await waitFor(() => expect(getPatrolJobs).toHaveBeenCalledWith(226, 5));
    expect(screen.queryByRole('button', { name: '续跑批次' })).not.toBeInTheDocument();
  });
});
