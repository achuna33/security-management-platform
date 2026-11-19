import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import EntryPatrolCoveragePanel from './EntryPatrolCoveragePanel';
import { getEntryInventory, getLatestPatrolResults, getPatrolJobResults, getPatrolJobs } from './api';

vi.mock('./api', () => ({
  getEntryInventory: vi.fn(), getLatestPatrolResults: vi.fn(), getPatrolJobResults: vi.fn(), getPatrolJobs: vi.fn(),
}));
vi.mock('./AuditPlanV2Panel', () => ({ default: ({ planId }: { planId: number }) => <div>v2-plan-{planId}</div> }));
vi.mock('./ControlArgumentCard', () => ({ default: () => <div>legacy-detail</div>, entryLabel: () => 'legacy-entry' }));

describe('patrol mode authority', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    vi.stubGlobal('ResizeObserver', class {
      observe() {}
      unobserve() {}
      disconnect() {}
    });
    vi.mocked(getEntryInventory).mockResolvedValue([]);
    vi.mocked(getPatrolJobResults).mockResolvedValue({ results: [], patternGroups: [] });
  });
  afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

  it('enforce displays the frozen plan instead of loading legacy results', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 11, contractVersion: 2, publicationMode: 'ENFORCE_V2', contractState: 'READY', planId: 17 }]);
    render(<EntryPatrolCoveragePanel projectId={7} />);
    await waitFor(() => expect(screen.getByText('v2-plan-17')).toBeInTheDocument());
    expect(getPatrolJobResults).not.toHaveBeenCalled();
    expect(getLatestPatrolResults).not.toHaveBeenCalled();
    expect(screen.queryByText('safe')).not.toBeInTheDocument();
  });

  it('shadow retains legacy authority and labels the v2 plan as non-publishing', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 11, contractVersion: 2, publicationMode: 'SHADOW_V2', contractState: 'READY', planId: 17 }]);
    render(<EntryPatrolCoveragePanel projectId={7} />);
    await waitFor(() => expect(getPatrolJobResults).toHaveBeenCalledWith(11));
    expect(screen.getByText('影子评估：不发布、不替代下方 v1 权威结果，额外预算单独记账')).toBeInTheDocument();
    expect(screen.getByText('v2-plan-17')).toBeInTheDocument();
  });

  it('unknown or unfinished contract cannot silently fall back to legacy clean output', async () => {
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 11, contractVersion: 2, publicationMode: 'UNKNOWN', contractState: 'INVALID' }]);
    render(<EntryPatrolCoveragePanel projectId={7} />);
    await waitFor(() => expect(screen.getByText('运行契约未完成或损坏；不能回退为无问题结果')).toBeInTheDocument());
    expect(getPatrolJobResults).not.toHaveBeenCalled();
    expect(getLatestPatrolResults).not.toHaveBeenCalled();
    expect(screen.queryByText('safe')).not.toBeInTheDocument();
  });

  it('job read failure is not an empty clean inventory', async () => {
    vi.mocked(getPatrolJobs).mockRejectedValue(new Error('denied'));
    render(<EntryPatrolCoveragePanel projectId={7} />);
    await waitFor(() => expect(screen.getByText('加载巡检覆盖失败：denied')).toBeInTheDocument());
    expect(screen.queryByText('该项目还没有入口巡检批次')).not.toBeInTheDocument();
  });
});
