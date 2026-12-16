import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import EntryPatrolCoveragePanel from './EntryPatrolCoveragePanel';
import { adoptPatrolResult, getEntryInventory, getPatrolJobResults, getPatrolJobs } from './api';
import type { PatrolResultRow } from './types';

vi.mock('./api', () => ({
  adoptPatrolResult: vi.fn(), getEntryInventory: vi.fn(), getLatestPatrolResults: vi.fn(),
  getPatrolJobResults: vi.fn(), getPatrolJobs: vi.fn(), rejectPatrolResult: vi.fn(), resumePatrolJob: vi.fn(),
}));
vi.mock('./AuditPlanV2Panel', () => ({ default: () => null }));
// 论证卡替换为可触发 onAdopt 的桩：覆盖视图把处置徽标同步传给它（disposition）
vi.mock('./ControlArgumentCard', () => ({
  default: (props: { row?: { id: number }; disposition?: string | null; onAdopt?: (row: { id: number }) => void }) => (
    <div>
      <span data-testid="detail-disposition">{props.disposition ?? 'none'}</span>
      <button type="button" data-testid="detail-adopt" onClick={() => props.onAdopt?.({ id: props.row?.id ?? 0 })}>
        采信
      </button>
    </div>
  ),
  entryLabel: (r: { logicalId: string }) => r.logicalId,
}));

const mockedAdopt = adoptPatrolResult as unknown as ReturnType<typeof vi.fn>;

/** 最小结果行：覆盖视图表格只需 id / verdict / logicalId */
const row = (over: Partial<PatrolResultRow>): PatrolResultRow => ({
  id: 1, jobId: 11, projectId: 226, logicalId: 'Orders.java#close#1', verdict: 'confirmed', ...over,
});

async function renderPanel() {
  render(<EntryPatrolCoveragePanel projectId={226} />);
  // 等结果表渲染出来（批次列表 → 默认选最新 → 拉取结果）
  await screen.findByText('覆盖漏斗');
}

describe('处置徽标以服务端回显为准（评审 A8）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
    // 处置权限：采信 / 驳回按钮可点（与漏洞状态变更同一权限键）
    localStorage.setItem('user', JSON.stringify({ permissions: ['vulnerability:update_status'] }));
    vi.mocked(getEntryInventory).mockResolvedValue([]);
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 11, status: 'success', totalCount: 1 }]);
  });
  afterEach(() => {
    cleanup();
    localStorage.removeItem('user');
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('confirmed → 已采信、false_positive → 已驳回；open 行不显示徽标', async () => {
    vi.mocked(getPatrolJobResults).mockResolvedValue({
      results: [
        row({ id: 1, verdict: 'confirmed', dispositionStatus: 'confirmed' }),
        row({ id: 2, verdict: 'review', dispositionStatus: 'false_positive' }),
        row({ id: 3, verdict: 'confirmed', dispositionStatus: 'open' }),
      ],
      patternGroups: [],
    });
    await renderPanel();
    expect(await screen.findByText('已采信')).toBeInTheDocument();
    expect(screen.getByText('已驳回')).toBeInTheDocument();
    // open 行不产生徽标：已采信只出现一次（若 open 也被误标则为 2）
    expect(screen.getAllByText('已采信')).toHaveLength(1);
  });

  it('采信成功后本行徽标立即出现；重新进入后由服务端回显保持（离开页面不丢）', async () => {
    vi.mocked(getPatrolJobResults).mockResolvedValue({
      results: [row({ id: 5, verdict: 'confirmed' })],
      patternGroups: [],
    });
    mockedAdopt.mockResolvedValue({ findingId: 901, snapshotId: 17, status: 'confirmed' });
    await renderPanel();
    expect(await screen.findByText('Agent 确认')).toBeInTheDocument();
    expect(screen.queryByText('已采信')).not.toBeInTheDocument();

    // 论证卡「采信」→ 二次确认弹窗「确认采信」
    fireEvent.click(screen.getByTestId('detail-adopt'));
    fireEvent.click(await screen.findByText('确认采信'));
    await waitFor(() => expect(mockedAdopt).toHaveBeenCalledWith(5));
    expect(await screen.findByText('已采信')).toBeInTheDocument();

    // 离开（卸载）再进来：徽标不再依赖本地 state，来自服务端 dispositionStatus
    cleanup();
    vi.mocked(getPatrolJobResults).mockResolvedValue({
      results: [row({ id: 5, verdict: 'confirmed', dispositionStatus: 'confirmed' })],
      patternGroups: [],
    });
    await renderPanel();
    expect(await screen.findByText('已采信')).toBeInTheDocument();
    expect(screen.getByTestId('detail-disposition')).toHaveTextContent('adopted');
  });
});

describe('结果接口失败与空批次分开呈现', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
    vi.mocked(getEntryInventory).mockResolvedValue([]);
    vi.mocked(getPatrolJobs).mockResolvedValue([{ jobId: 11, status: 'success', totalCount: 0 }]);
  });
  afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

  it('请求失败 → 明确错误态 + 「重试」，不伪装成「旧版本批次」空态；重试成功后回到真实空态', async () => {
    vi.mocked(getPatrolJobResults).mockRejectedValue(new Error('网络断了'));
    await renderPanel();
    expect(await screen.findByText('逐入口结论加载失败')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /重试/ })).toBeInTheDocument();
    expect(screen.queryByText('该批次没有逐入口结果行（旧版本批次）——重新发起巡检后可查看覆盖视图'))
      .not.toBeInTheDocument();

    vi.mocked(getPatrolJobResults).mockResolvedValue({ results: [], patternGroups: [] });
    fireEvent.click(screen.getByRole('button', { name: /重试/ }));
    expect(await screen.findByText('该批次没有逐入口结果行（旧版本批次）——重新发起巡检后可查看覆盖视图'))
      .toBeInTheDocument();
    expect(screen.queryByText('逐入口结论加载失败')).not.toBeInTheDocument();
  });

  it('真实空批次只显示空态，不出错误态', async () => {
    vi.mocked(getPatrolJobResults).mockResolvedValue({ results: [], patternGroups: [] });
    await renderPanel();
    expect(await screen.findByText('该批次没有逐入口结果行（旧版本批次）——重新发起巡检后可查看覆盖视图'))
      .toBeInTheDocument();
    expect(screen.queryByText('逐入口结论加载失败')).not.toBeInTheDocument();
  });
});
