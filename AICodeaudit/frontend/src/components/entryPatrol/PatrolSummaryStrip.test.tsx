import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PatrolSummaryStrip from './PatrolSummaryStrip';
import { getPatrolJobs } from './api';

vi.mock('./api', () => ({ getPatrolJobs: vi.fn() }));

/**
 * TODO-226 / W0-3（接缝⑧）：缺陷审计页页头下方的入口巡检摘要带——巡检发现不属于任何扫描
 * 任务，此前只存在于「入口巡检」页签，缺陷列表页看不出巡检跑过、跑出了什么。
 */
describe('PatrolSummaryStrip', () => {
  beforeEach(() => { vi.clearAllMocks(); });
  afterEach(() => { cleanup(); });

  it('summarises the latest patrol batch and opens the patrol tab on click', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{
      jobId: 42,
      status: 'SUCCESS',
      totalCount: 209,
      confirmedCount: 41,
      rejectedCount: 150,
      reviewCount: 12,
      resultSummary: JSON.stringify({ total: 209, confirmed: 41, rejected: 150, review: 12, skipped: 4, failed: 2 }),
    }]);
    const onOpenPatrol = vi.fn();
    render(<PatrolSummaryStrip projectId={226} onOpenPatrol={onOpenPatrol} />);

    const strip = await screen.findByRole('button', { name: /入口巡检（最近批次 #42）/ });
    expect(strip).toHaveTextContent('入口 209');
    expect(strip).toHaveTextContent('确认 41');
    expect(strip).toHaveTextContent('需人工复核 12');
    expect(strip).toHaveTextContent('控制完备 150');
    expect(strip).toHaveTextContent('未纳入 6');
    expect(getPatrolJobs).toHaveBeenCalledWith(226, 3);

    fireEvent.click(strip);
    expect(onOpenPatrol).toHaveBeenCalledTimes(1);

    // 用户最可能点的就是"查看 →"本身：不能被子元素的点击处理吞掉
    fireEvent.click(screen.getByText('查看 →'));
    expect(onOpenPatrol).toHaveBeenCalledTimes(2);
  });

  it('falls back to the brief counters and hides the not-covered figure when the summary is not JSON', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{
      jobId: 7, status: 'SUCCESS', totalCount: 30, confirmedCount: 3, reviewCount: 2, rejectedCount: 20, resultSummary: null,
    }]);
    render(<PatrolSummaryStrip projectId={7} onOpenPatrol={vi.fn()} />);

    const strip = await screen.findByRole('button', { name: /最近批次 #7/ });
    expect(strip).toHaveTextContent('确认 3');
    expect(strip).toHaveTextContent('需人工复核 2');
    expect(strip).toHaveTextContent('控制完备 20');
    expect(strip).not.toHaveTextContent('未纳入');
  });

  it('shows progress instead of counters while the latest batch is running', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 9, status: 'RUNNING', progressPercent: 37, totalCount: 100 }]);
    render(<PatrolSummaryStrip projectId={7} onOpenPatrol={vi.fn()} />);

    const strip = await screen.findByRole('button', { name: /最近批次 #9/ });
    expect(strip).toHaveTextContent('进行中 37%');
    expect(strip).not.toHaveTextContent('safe');
  });

  it('renders nothing when the project has no patrol batch', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([]);
    const { container } = render(<PatrolSummaryStrip projectId={7} onOpenPatrol={vi.fn()} />);

    await waitFor(() => expect(getPatrolJobs).toHaveBeenCalledWith(7, 3));
    expect(container).toBeEmptyDOMElement();
  });

  /** TODO-227 / W1：批次摘要带覆盖口径时，"未纳入"与清单总数取接口值（此前只能拿 跳过+失败 近似）。 */
  it('takes the not-covered figure and inventory total from the batch coverage when present', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{
      jobId: 159, status: 'PARTIAL', totalCount: 107, confirmedCount: 67, reviewCount: 27, rejectedCount: 14,
      resultSummary: JSON.stringify({
        total: 107, confirmed: 67, rejected: 14, review: 27, skipped: 0, failed: 0,
        coverage: {
          coverageState: 'PARTIAL', inventoryTotal: 145, selected: 107, reused: 0,
          excluded: [{ reason: 'PRIORITY_FLOOR', count: 36, entries: [] }, { reason: 'ENTRY_CAP', count: 2, entries: [] }],
        },
      }),
    }]);
    render(<PatrolSummaryStrip projectId={226} onOpenPatrol={vi.fn()} />);

    const strip = await screen.findByRole('button', { name: /批次 #159/ });
    expect(strip).toHaveTextContent('清单 145 · 已审 107');
    expect(strip).toHaveTextContent('未纳入 38（门槛 36 · 上限 2）');
  });

  /**
   * 实测场景（项目 #226，2026-11-23）：重扫后自动巡检因 V2 契约冻结失败落了一个
   * 0 入口的 failed 批次——只看最新批次会把上一个有效批次的 67 条确认遮成一排 0。
   */
  it('shows the latest meaningful batch and flags the latest failed attempt', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([
      { jobId: 158, status: 'FAILED', totalCount: 0 },
      {
        jobId: 157, status: 'SUCCESS', totalCount: 107, confirmedCount: 67, reviewCount: 27, rejectedCount: 14,
        resultSummary: JSON.stringify({ total: 107, confirmed: 67, rejected: 14, review: 27, skipped: 0, failed: 0 }),
      },
    ]);
    render(<PatrolSummaryStrip projectId={226} onOpenPatrol={vi.fn()} />);

    const strip = await screen.findByRole('button', { name: /批次 #157/ });
    expect(strip).toHaveTextContent('确认 67');
    expect(strip).toHaveTextContent('未纳入 0');
    expect(strip).toHaveTextContent('最新尝试 #158 失败');
  });
});
