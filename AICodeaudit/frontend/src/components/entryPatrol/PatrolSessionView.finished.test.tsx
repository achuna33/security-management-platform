import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PatrolSessionView from './PatrolSessionView';
import type { PatrolJobBrief, PatrolResultRow, PatrolResultsResponse, PatrolVerdict } from './types';

vi.mock('./api', () => ({
  getPatrolJobStatus: vi.fn(),
  getPatrolJobResults: vi.fn(),
  getPatrolJobs: vi.fn(async () => []),
  cancelPatrolJob: vi.fn(async () => ({ cancelled: true })),
}));
// 顶部「批次报告 / 执行过程」两个弹窗很重，与完成态无关
vi.mock('../BatchReportModal', () => ({ default: () => null }));
vi.mock('../BlackboardModal', () => ({ default: () => null }));

const mockedStatus = vi.mocked((await import('./api')).getPatrolJobStatus);
const mockedResults = vi.mocked((await import('./api')).getPatrolJobResults);

let seq = 0;
const row = (over: Partial<PatrolResultRow> & Pick<PatrolResultRow, 'logicalId' | 'verdict'>): PatrolResultRow => ({
  id: ++seq, jobId: 184, projectId: 64, ...over,
});

/** 项目情报单元（作业 184 的真实一行）：framework=intel，结论「不是漏洞」 */
const intelRow = () => row({
  id: 6182, logicalId: 'project-intel', framework: 'intel', verdict: 'rejected',
  className: '(project)', methodName: 'known-cve-fingerprint', filePath: '(project)',
  detail: 'CVE 定位: confirmed=0 review=0',
});

/**
 * 作业 184 的片段：admin 与 api 模块里同名的 Ajax 控制器各是一个入口（逻辑键都是 Ajax@area）。
 * 2026-12-21 之前结果接口按逻辑键去重，每对只留一行——140 个入口只列得出 126 个。
 */
const sameNameRows = () => [
  row({ logicalId: 'Ajax@area', className: 'Ajax', methodName: 'area', verdict: 'rejected',
    filePath: 'app/admin/controller/Ajax.php', detail: '不是漏洞' }),
  row({ logicalId: 'Ajax@area', className: 'Ajax', methodName: 'area', verdict: 'rejected',
    filePath: 'app/api/controller/Ajax.php', detail: '不是漏洞' }),
  row({ logicalId: 'Ajax@upload', className: 'Ajax', methodName: 'upload', verdict: 'rejected',
    filePath: 'app/admin/controller/Ajax.php', detail: '不是漏洞' }),
];

/** 改动前落库的任务行：情报单元算进了「控制完备」，补跑成功的 2 个入口还留着「失败」 */
const finishedJob = (): PatrolJobBrief => ({
  jobId: 184,
  status: 'success',
  progressPercent: 100,
  totalCount: 140,
  confirmedCount: 23,
  reviewCount: 9,
  rejectedCount: 109,
  skippedCount: 0,
  failedCount: 2,
  resultSummary: JSON.stringify({
    total: 140, confirmed: 23, rejected: 109, review: 9, skipped: 0, failed: 0,
    coverage: { coverageState: 'COMPLETE', inventoryTotal: 140, selected: 140, reused: 0, deferred: 0, excluded: [] },
  }),
  createdAt: '2026-12-16T16:07:51',
  updatedAt: '2026-12-16T18:51:23',
  tokenUsed: 11_091_003,
});

const resultsOf = (rows: PatrolResultRow[]): PatrolResultsResponse =>
  ({ jobId: 184, projectId: 64, status: 'success', results: rows, summary: {} }) as unknown as PatrolResultsResponse;

const cardText = () => screen.getByTestId('patrol-finished-card').textContent ?? '';

const openGroup = async (label: string, count: number) => {
  const header = await screen.findByRole('button', { name: `${label}分组，共 ${count} 条` });
  fireEvent.click(header);
  return header.parentElement as HTMLElement;
};

/**
 * 巡检完成态（整改待办第 5 条补组件测试；第 8 条计数口径）：完成卡的五类只数入口、每个入口一次，
 * 项目情报单元单独点名；结果列表里同名入口各占一行，带能区分模块的路径。
 */
describe('PatrolSessionView 完成态', () => {
  beforeEach(() => {
    seq = 0;
    mockedStatus.mockImplementation(async () => finishedJob());
    mockedResults.mockImplementation(async () => resultsOf([
      intelRow(),
      row({ logicalId: 'Group@add', className: 'Group', methodName: 'add', verdict: 'confirmed',
        filePath: 'app/admin/controller/user/Group.php', detail: '权限在基类生效' }),
      row({ logicalId: 'Ajax@buildSuffixSvg', className: 'Ajax', methodName: 'buildSuffixSvg', verdict: 'review',
        filePath: 'app/api/controller/Ajax.php', detail: '智能体请求人工复核' }),
      ...sameNameRows(),
    ]));
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('完成卡的五类计数以结果行为准，不受任务行旧计数影响；入口总数仍是批次的入口数', async () => {
    render(<PatrolSessionView sessionId={1} jobId={184} projectId={64} />);

    expect(await screen.findByTestId('patrol-finished-card')).toBeInTheDocument();
    // 确认 1 · 需人工复核 1 · 控制完备 3 · 跳过 0 · 失败 0——情报单元不在里面，加起来等于下面列出的入口数
    await waitFor(() => expect(cardText()).toBe('入口总数140确认1需人工复核1控制完备3跳过0失败0'));
    expect(screen.getByTestId('patrol-auxiliary-note')).toHaveTextContent('入口以外：项目情报单元：控制完备');
  });

  it('项目情报单元单独列出，不在「控制完备」分组里冒充一个入口', async () => {
    render(<PatrolSessionView sessionId={1} jobId={184} projectId={64} />);

    const aux = await screen.findByTestId('patrol-auxiliary-units');
    expect(aux).toHaveTextContent('项目情报单元（已知漏洞指纹定位）');
    expect(aux).toHaveTextContent('CVE 定位: confirmed=0 review=0');
    const rejected = await openGroup('控制完备', 3);
    expect(within(rejected).queryByText(/project/)).toBeNull();
    expect(within(rejected).getAllByTestId('patrol-result-row')).toHaveLength(3);
  });

  it('同名入口两行都在，带能区分模块的路径；展开一行不会连带展开另一行', async () => {
    render(<PatrolSessionView sessionId={1} jobId={184} projectId={64} />);

    const rejected = await openGroup('控制完备', 3);
    const rows = within(rejected).getAllByTestId('patrol-result-row');
    expect(rows).toHaveLength(3);
    const areaRows = rows.filter((el) => within(el).queryByText('Ajax#area()') != null);
    expect(areaRows).toHaveLength(2);
    expect(within(areaRows[0]).getByTestId('patrol-result-row-path')).toHaveTextContent('admin/controller/Ajax.php');
    expect(within(areaRows[1]).getByTestId('patrol-result-row-path')).toHaveTextContent('api/controller/Ajax.php');
    // 没有同名冲突的行不加路径
    expect(within(rows[2]).queryByTestId('patrol-result-row-path')).toBeNull();

    fireEvent.click(areaRows[0].firstElementChild as HTMLElement);
    await waitFor(() => expect(areaRows[0].firstElementChild).toHaveAttribute('aria-expanded', 'true'));
    expect(areaRows[0]).toHaveTextContent('不是漏洞');
    expect(areaRows[1].firstElementChild).toHaveAttribute('aria-expanded', 'false');
    expect(within(areaRows[1]).queryByText('结论')).toBeNull();
  });

  it('结果接口失败：给出重试入口，完成卡退回任务行计数；摘要里的辅助单元仍能点名', async () => {
    mockedResults.mockRejectedValue(new Error('network'));
    mockedStatus.mockImplementation(async () => ({
      ...finishedJob(),
      resultSummary: JSON.stringify({ total: 1, rejected: 1, auxiliary: { intel: 'rejected' } }),
    }));

    render(<PatrolSessionView sessionId={1} jobId={184} projectId={64} />);

    expect(await screen.findByText('逐入口结论加载失败')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /重试/ })).toBeInTheDocument();
    expect(await screen.findByTestId('patrol-finished-card')).toBeInTheDocument();
    expect(cardText()).toBe('入口总数140确认23需人工复核9控制完备109跳过0失败2');
    expect(screen.getByTestId('patrol-auxiliary-note')).toHaveTextContent('项目情报单元：控制完备');
    expect(screen.queryByTestId('patrol-auxiliary-units')).toBeNull();
  });

  it('业务流单元：确认的业务流在「入口以外」里用确认标签列出', async () => {
    mockedResults.mockImplementation(async () => resultsOf([
      row({ logicalId: 'flow:9f2c', framework: 'flow', verdict: 'confirmed' as PatrolVerdict,
        className: '(flow:order)', methodName: '(3 steps)', route: '/order', detail: 'FLOW: 订单可越权查看' }),
      row({ logicalId: 'Index@index', className: 'Index', methodName: 'index', verdict: 'rejected' }),
    ]));

    render(<PatrolSessionView sessionId={1} jobId={184} projectId={64} />);

    const aux = await screen.findByTestId('patrol-auxiliary-units');
    expect(aux).toHaveTextContent('业务流 order');
    expect(within(aux).getByText('确认').closest('.ant-tag')).toHaveClass('ant-tag-red');
    expect(screen.getByTestId('patrol-auxiliary-note')).toHaveTextContent('入口以外：业务流单元 1 个（确认 1）');
    await waitFor(() => expect(cardText()).toBe('入口总数140确认0需人工复核0控制完备1跳过0失败0'));
  });
});
