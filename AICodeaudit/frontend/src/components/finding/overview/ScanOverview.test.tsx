import type { ComponentProps, ReactElement } from 'react';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ScanOverview from '../../../pages/ScanOverview';
import { useFindingScope, type FindingScope } from '../../../hooks/useFindingScope';
import type { OpsMetrics, RetestSummary } from '../../../types/finding';
import type { NextStep } from '../../../utils/nextStep';
import {
  useFindingDiff,
  useLedgerRows,
  useOpsMetrics,
  usePatrolJobs,
  usePendingAutoClose,
  useRetestSummary,
  useScanTasks,
  type LoaderState,
  type ScanTasksData,
} from './overviewData';
import type { ScanTaskRecord } from './overviewModel';

vi.mock('../../../hooks/useThemeTokens', async () => {
  const { SKIN_REGISTRY } = await import('../../../themes/skins');
  return { useThemeTokens: () => SKIN_REGISTRY['default-light'].tokens };
});
vi.mock('./overviewData', () => ({
  callStartScan: vi.fn(),
  useOpsMetrics: vi.fn(),
  usePatrolJobs: vi.fn(),
  useScanTasks: vi.fn(),
  // 版本对比抽屉随页面一起渲染（关闭状态），它们不应被调用
  useFindingDiff: vi.fn(),
  useLedgerRows: vi.fn(),
  usePendingAutoClose: vi.fn(),
  useRetestSummary: vi.fn(),
}));
// 埋点是 fire-and-forget 的真实 fetch；测试里替身掉，不发网络请求
vi.mock('../../../api/findings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../api/findings')>()),
  trackUsageEvent: vi.fn(),
}));
vi.mock('../../../hooks/useFindingScope', () => ({ useFindingScope: vi.fn() }));

/**
 * 扫描概览的结果首屏。数据 hook 全部替身，只验证"界面怎么说话"：
 * 取不到任务不装完整、零漏洞不当干净、首扫不显示一组 0、未展示的条目给计数、服务端模式给提示。
 */

const PRINCIPLE = '未分析的范围不能当作没有漏洞。';
const COMPLETE_SUMMARY = { completeness: 'COMPLETE', warnings: [] };

/** 本次扫描不是复测：名单为空，复测区块不出现。 */
const NO_RETEST: RetestSummary = {
  projectId: 9, taskId: 500, baselineTaskId: null, comparable: true, comparability: null,
  total: 0, notDetected: 0, detected: 0, undetermined: 0, items: [],
};

const task = (extra: Partial<ScanTaskRecord> = {}): ScanTaskRecord => ({
  id: 500,
  status: 'success',
  taskKind: 'SCAN',
  engine: '内置引擎',
  endTime: '2026-11-11T00:36:00',
  ...extra,
});

const loaded = <T,>(data: T): LoaderState<T> => ({
  data,
  loading: false,
  error: null,
  errorText: null,
  errorReason: null,
  reload: vi.fn(),
});

const useTasks = (tasks: ScanTaskRecord[], current: ScanTaskRecord | null): void => {
  vi.mocked(useScanTasks).mockReturnValue(loaded<ScanTasksData>({ tasks, task: current, listError: null, taskError: null }));
};

const useMetrics = (metrics: OpsMetrics): void => {
  vi.mocked(useOpsMetrics).mockReturnValue(loaded<OpsMetrics>(metrics));
};

type RowSpec = { id: number; step: NextStep; source?: 'task' | 'pending'; severity?: string };

/** 与工作队列同构的范围数据：计数由行派生，保证与真实 hook 的口径一致。 */
const scopeOf = (specs: RowSpec[], extra: Partial<FindingScope> = {}): FindingScope => {
  const rows = specs.map((spec) => ({
    id: spec.id,
    status: spec.step === 'pending_reverify' ? 'fixed_candidate' : 'open',
    severity: spec.severity ?? 'HIGH',
    step: { step: spec.step, engine: 'CANDIDATE', ai: 'unaudited', reasonBucket: 'none', divergent: false, unverifiedFix: false },
    overdue: false,
    clusterSize: 1,
    source: spec.source ?? 'task',
  }));
  const counts: Record<string, number> = {};
  for (const row of rows) counts[row.step.step] = (counts[row.step.step] ?? 0) + 1;
  return {
    rows,
    byId: new Map(rows.map((row) => [row.id, row])),
    total: rows.length,
    mode: 'client',
    loading: false,
    progress: null,
    error: null,
    aiAuditEnabled: true,
    counts,
    reasonCounts: {},
    matrix: {},
    severityCounts: {},
    overdueCount: 0,
    clusters: [],
    serverCounts: null,
    reload: vi.fn(async () => undefined),
    patchRow: vi.fn(),
    refreshRows: vi.fn(async () => undefined),
    ...extra,
  } as FindingScope;
};

const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 10));

/** "待你处理 3"这类一句话被拆进几个子元素：按整段文本匹配，取最深的那一层。 */
const getByOwnText = (text: string): HTMLElement => {
  const matches = screen.getAllByText((_, element) => element?.textContent === text);
  return matches[matches.length - 1];
};

type Props = ComponentProps<typeof ScanOverview>;

const overviewElement = (props: Props): ReactElement => <ScanOverview {...props} />;

/**
 * 真实的范围 hook 会先 loading 再出数据；这里照着走两拍——
 * 先 loading（让"这个任务的范围进入过加载"落地），等一拍后再给数据并重渲染。
 */
const renderSettled = async (specs: RowSpec[], extra: Partial<FindingScope> = {}, props: Partial<Props> = {}) => {
  const onOpenGroup = vi.fn();
  const onOpenLedger = vi.fn();
  const all: Props = { projectId: 9, taskId: 500, systemName: 'GeoServer', ...props, onOpenGroup, onOpenLedger };
  vi.mocked(useFindingScope).mockReturnValue(scopeOf(specs, { ...extra, loading: true }));
  const view = render(overviewElement(all));
  await tick();
  vi.mocked(useFindingScope).mockReturnValue(scopeOf(specs, extra));
  view.rerender(overviewElement(all));
  return { ...view, onOpenGroup, onOpenLedger };
};

describe('ScanOverview', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    vi.stubGlobal('ResizeObserver', class {
      observe() {}
      unobserve() {}
      disconnect() {}
    });
    vi.mocked(usePatrolJobs).mockReturnValue(loaded([]));
    vi.mocked(useOpsMetrics).mockReturnValue(loaded<OpsMetrics>({}));
    vi.mocked(useFindingDiff).mockReturnValue(loaded(null));
    vi.mocked(usePendingAutoClose).mockReturnValue(loaded(null));
    vi.mocked(useLedgerRows).mockReturnValue(loaded(null));
    vi.mocked(useRetestSummary).mockReturnValue(loaded(NO_RETEST));
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('取不到任务：写"未找到可用的扫描任务"并给重试，不显示检出与分组', () => {
    useTasks([], null);
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    render(overviewElement({ projectId: 9, taskId: 500 }));
    expect(screen.getByText('未找到可用的扫描任务')).toBeInTheDocument();
    expect(screen.getByText(PRINCIPLE)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /重\s*试/ })).toBeInTheDocument();
    expect(screen.queryByText('本次扫描检出')).toBeNull();
    expect(screen.queryByText('从这里开始')).toBeNull();
    expect(screen.queryByText('本次扫描未报告不完整项')).toBeNull();
  });

  it('任务接口失败：写"完整性信息取不到"及原因', () => {
    vi.mocked(useScanTasks).mockReturnValue(
      loaded<ScanTasksData>({
        tasks: [],
        task: null,
        listError: null,
        taskError: Object.assign(new Error('API请求失败: 500'), { status: 500 }),
      })
    );
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    render(overviewElement({ projectId: 9, taskId: 500 }));
    expect(screen.getByText(/完整性信息取不到。扫描任务取不到：服务端暂时不可用（500）/)).toBeInTheDocument();
    expect(screen.queryByText('未找到可用的扫描任务')).toBeNull();
  });

  it('任务失败：完整性块给出失败原因，检出与分组不显示', () => {
    const failed = task({ status: 'failed', errorMessage: 'java.lang.RuntimeException: 制品无法打开' });
    useTasks([failed], failed);
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    render(overviewElement({ projectId: 9, taskId: 500 }));
    expect(screen.getAllByText('扫描失败').length).toBeGreaterThan(0);
    expect(screen.getByText(/失败原因：制品无法打开/)).toBeInTheDocument();
    expect(screen.getByText(PRINCIPLE)).toBeInTheDocument();
    expect(screen.queryByText('本次扫描检出')).toBeNull();
  });

  it('范围尚未开始加载时不能闪成"0 条 / 未报出漏洞"（hook 初次渲染 loading 为 false）', () => {
    useTasks([task()], task());
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    render(overviewElement({ projectId: 9, taskId: 500 }));
    expect(screen.getByText('本次扫描检出')).toBeInTheDocument();
    expect(screen.queryByText('本次扫描未报出漏洞。')).toBeNull();
    expect(screen.queryByText('本次没有待你处理的分组。')).toBeNull();
    expect(screen.queryByText(/^待你处理 0$/)).toBeNull();
  });

  it('零漏洞：写"未报出漏洞"并声明"未发现不代表不存在"，完整性照常显示', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    await renderSettled([]);
    expect(screen.getByText('本次扫描未报出漏洞。')).toBeInTheDocument();
    expect(screen.getByText('未发现不代表不存在，请核对扫描完整性与入口巡检覆盖。')).toBeInTheDocument();
    expect(screen.getByText('本次扫描未报告不完整项')).toBeInTheDocument();
    expect(screen.getByText(PRINCIPLE)).toBeInTheDocument();
    expect(screen.queryByText(/台账里另有/)).toBeNull();
  });

  it('首扫：写"没有可对比的上一次扫描"，不把后端的一组 0 显示出来', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    useMetrics({
      scan: { diffFromPrevious: { added: 0, fixed: 0, regressed: 0 } },
      triage: { open: 0, confirmed: 0, riskAccepted: 0 },
      sla: { overdue: 0 },
    });
    await renderSettled([]);
    expect(screen.getByText('较上次：没有可对比的上一次扫描')).toBeInTheDocument();
    expect(screen.queryByText(/0 已修复/)).toBeNull();
    expect(screen.queryByText(/\+0 新增/)).toBeNull();
    expect(screen.queryByText(/0 重开/)).toBeNull();
  });

  it('指标缺失：写"已修复数无法计算"而不是 0', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([{ ...task(), id: 488, endTime: '2026-10-29T00:36:00' }, current], current);
    useMetrics({});
    await renderSettled([]);
    expect(getByOwnText('较上次：已修复数无法计算')).toBeInTheDocument();
    expect(screen.queryByText(/0 已修复/)).toBeNull();
  });

  it('部分完成：标题给出未完成的类数，明细给出每类计数，固定一句不折叠', async () => {
    const current = task({
      resultSummary: {
        completeness: 'PARTIAL',
        warnings: [
          { code: 'TAINT_QUERY_TRUNCATED', severity: 'ERROR', count: 3 },
          { code: 'PHP_PARSE_ERRORS', severity: 'WARNING', count: 23 },
        ],
      },
    });
    useTasks([current], current);
    await renderSettled([]);
    expect(screen.getByText('部分完成 · 2 类问题未完成')).toBeInTheDocument();
    expect(screen.getByText('调用链查询被截断，3 项未分析 · 文件解析失败，23 个文件')).toBeInTheDocument();
    expect(screen.getByText(PRINCIPLE)).toBeInTheDocument();
    // 引擎不产出"已分析文件数"：不出现文件比例
    expect(document.body.textContent).not.toMatch(/\d+\s*\/\s*\d+\s*个?文件/);
  });

  it('有结果：检出数、较上次、八组卡片与动作、"台账里另有 N 条"及其入口', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([{ ...task(), id: 488, endTime: '2026-10-29T00:36:00' }, current], current);
    useMetrics({
      scan: { diffFromPrevious: { added: 37, fixed: 61, regressed: 4 } },
      triage: { open: 13, confirmed: 31, riskAccepted: 8 },
      sla: { overdue: 5 },
    });
    const onStartScan = vi.fn();
    const { onOpenGroup, onOpenLedger } = await renderSettled(
      [
        { id: 1, step: 'priority_confirm', severity: 'CRITICAL' },
        { id: 2, step: 'suspected_fp' },
        { id: 3, step: 'pending_reverify', source: 'pending' },
        { id: 4, step: 'disposed' },
        { id: 5, step: 'follow_up' },
        { id: 6, step: 'pending_notify' },
        { id: 7, step: 'pending_retest' },
        { id: 8, step: 'pending_ai' },
      ],
      {},
      { onStartScan }
    );
    expect(screen.getByText('较上次（#488）')).toBeInTheDocument();
    expect(screen.getByText('+37 新增')).toBeInTheDocument();
    expect(screen.getByText('61 已修复')).toBeInTheDocument();
    expect(screen.getByText('4 重开')).toBeInTheDocument();
    // 待你处理 = 八组之和：优先确认、疑似误报、待复核修复、待通报、待复测、待 AI 审计各 1 = 6
    expect(getByOwnText('待你处理 6')).toBeInTheDocument();
    expect(getByOwnText('本次范围里已有处理状态：通报后待跟进 1 · 已结案 1（不在上面的分组里）')).toBeInTheDocument();
    // 卡片顺序与工作队列一致；计数为 0 的组不占位
    expect(Array.from(document.querySelectorAll('[data-next-step]')).map((node) => node.getAttribute('data-next-step'))).toEqual([
      'priority_confirm',
      'pending_notify',
      'pending_retest',
      'pending_ai',
      'pending_reverify',
      'suspected_fp',
    ]);
    // 「待 AI 审计」是并行动作：置顶一条横幅
    expect(screen.getByText(/可并行：先为本批/)).toBeInTheDocument();
    // 台账待处理 13 − 本次检出里待处理 2 = 11
    // 台账待处理 13 − 本次检出里待处理 3（优先确认 1、疑似误报 1、待 AI 审计 1）= 10；待通报 / 待复测 / 待复核修复不是待处理状态
    expect(screen.getByText('台账里另有 10 条待处理不在本次检出中（以前报过、这次没报）')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '查看全部台账' }));
    expect(onOpenLedger).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: '开始 →' }));
    expect(onOpenGroup).toHaveBeenCalledWith('priority_confirm');
    fireEvent.click(screen.getByRole('button', { name: '批量标误报…' }));
    expect(onOpenGroup).toHaveBeenCalledWith('suspected_fp');
    fireEvent.click(screen.getByRole('button', { name: '去确认' }));
    expect(onOpenGroup).toHaveBeenCalledWith('pending_reverify');
    fireEvent.click(screen.getByRole('button', { name: '去通报 →' }));
    expect(onOpenGroup).toHaveBeenCalledWith('pending_notify');
    // 「去发起扫描」不切分组：直接进入发起扫描
    fireEvent.click(screen.getByRole('button', { name: '去发起扫描 →' }));
    expect(onStartScan).toHaveBeenCalledTimes(1);
    expect(onOpenGroup).not.toHaveBeenCalledWith('pending_retest');
    expect(screen.getByRole('button', { name: '版本对比' })).toBeInTheDocument();
  });

  it('复测：本次扫描验证了已发起复测的漏洞时出现复测区块，三态计数与固定一句都在；名单为空不出现', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    const { onOpenGroup } = await renderSettled([{ id: 1, step: 'pending_reverify', source: 'pending' }]);
    expect(screen.queryByTestId('retest-block')).toBeNull();

    vi.mocked(useRetestSummary).mockReturnValue(
      loaded<RetestSummary>({
        ...NO_RETEST,
        baselineTaskId: 488,
        total: 12,
        notDetected: 8,
        detected: 3,
        undetermined: 1,
        items: [
          { findingId: 61, vulnNo: 'V-61', vulnType: 'SQL_INJECTION', severity: 'HIGH', conclusion: 'not_detected', status: 'fixed_candidate', evidenceLevel: 'strong' },
          { findingId: 62, vulnNo: 'V-62', vulnType: 'XSS', severity: 'HIGH', conclusion: 'detected', status: 'confirmed', assigneeName: 'alice' },
          { findingId: 63, vulnNo: 'V-63', vulnType: 'XXE', severity: 'MEDIUM', conclusion: 'undetermined', status: 'confirmed', reasonCode: 'not_comparable', reason: '本次扫描与基线不可比' },
        ],
      })
    );
    render(overviewElement({ projectId: 9, taskId: 500, onOpenGroup }));
    const block = await screen.findByTestId('retest-block');
    expect(within(block).getByText('复测 · 本次扫描验证了 12 条')).toBeInTheDocument();
    expect(within(block).getByText('8')).toBeInTheDocument();
    expect(within(block).getByText('3')).toBeInTheDocument();
    expect(within(block).getByText('1')).toBeInTheDocument();
    expect(within(block).getByTestId('retest-fixed-sentence')).toHaveTextContent('复测只回答"这次有没有再检出"，不等于已修复。');
    expect(within(block).getByText(/无法判定的 1 条仍在待复测/)).toBeInTheDocument();
    fireEvent.click(within(block).getByRole('button', { name: '看结论单' }));
    const drawer = await screen.findByTestId('retest-detected');
    expect(within(drawer).getByText('⚠ 再次检出 3')).toBeInTheDocument();
    expect(screen.getByTestId('retest-not-detected')).toHaveTextContent('逐条确认后才记为已修复');
    expect(screen.getByTestId('retest-not-detected')).toHaveTextContent('证据强 1');
    expect(screen.getByTestId('retest-detected')).toHaveTextContent('负责人 alice');
    expect(screen.getByTestId('retest-undetermined')).toHaveTextContent('本次扫描与基线不可比');
  });

  it('处置进度：ops-metrics 带了 progress 才显示；待通报 / 待复测有快捷入口', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    useMetrics({
      progress: { pending: 40, handledToday: 6, dailyAverage7d: 5, daysRemaining: 8, overdue: 2, firstConclusionMedianHours: 12, firstConclusionSamples: 30 },
    } as OpsMetrics);
    await renderSettled([{ id: 6, step: 'pending_notify' }, { id: 7, step: 'pending_retest' }]);
    expect(screen.getByTestId('disposition-progress')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '待通报 1 →' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '待复测 1 →' })).toBeInTheDocument();
  });

  it('处置进度：待通报 / 待复测为 0 时照常回显两个 0；服务端模式下「结论可能过期」如实说不统计', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    useMetrics({
      progress: { pending: 40, handledToday: 6, dailyAverage7d: 5, daysRemaining: 8, overdue: 2, firstConclusionMedianHours: 12, firstConclusionSamples: 30 },
    } as OpsMetrics);
    await renderSettled([{ id: 1, step: 'priority_confirm' }], {
      mode: 'server',
      total: 7000,
      serverCounts: { projectId: 9, taskId: 500, scopeTotal: 7000, groups: { priority_confirm: 7000 } },
    });
    const section = screen.getByTestId('disposition-progress');
    expect(within(section).getByText('待通报 0 · 待复测 0')).toBeInTheDocument();
    expect(within(section).queryByRole('button', { name: /待(通报|复测) 0/ })).toBeNull();
    expect(within(section).getByText('结论可能过期：范围较大，暂不统计')).toBeInTheDocument();
  });

  it('超大数据量（服务端模式）：计数来自服务端统计，并提示已切换为分页模式', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    await renderSettled([{ id: 1, step: 'priority_confirm' }], {
      mode: 'server',
      total: 7000,
      serverCounts: { projectId: 9, taskId: 500, scopeTotal: 7000, groups: { priority_confirm: 5000, needs_human: 2000 } },
    });
    expect(screen.getAllByText(/当前范围较大，已切换为分页模式/).length).toBeGreaterThan(0);
    expect(getByOwnText('待你处理 7000')).toBeInTheDocument();
    // 只加载了一部分行：卡片上不给半截的"严重 N / 外部可达 N"
    const card = document.querySelector('[data-next-step="priority_confirm"]') as HTMLElement;
    expect(within(card).getByText('5000')).toBeInTheDocument();
    expect(within(card).queryByText(/严重 \d+/)).toBeNull();
  });

  it('范围加载失败：分组区块给原因并可重试，不整页白屏', () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([], { error: 'API请求失败: 404' }));
    render(overviewElement({ projectId: 9, taskId: 500 }));
    expect(screen.getByText('本次扫描未报告不完整项')).toBeInTheDocument();
    expect(screen.getByText('分组取不到')).toBeInTheDocument();
    expect(screen.getByText('台账范围取不到：接口不存在或尚未就绪（404）')).toBeInTheDocument();
  });

  it('页头的"发起扫描"与"导出报告"只在给了回调时出现', () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    const bare = render(overviewElement({ projectId: 9, taskId: 500 }));
    expect(screen.queryByRole('button', { name: /发起扫描/ })).toBeNull();
    expect(screen.queryByRole('button', { name: '导出报告' })).toBeNull();
    // 外层页头已经展示项目、引擎、时间与任务号，概览自身不再重复渲染标题
    expect(screen.queryByText('漏洞审计')).toBeNull();
    bare.unmount();

    const onExportReport = vi.fn();
    render(overviewElement({ projectId: 9, taskId: 500, projectName: 'GeoServer', onExportReport }));
    expect(screen.getByRole('button', { name: '导出报告' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '导出报告' }));
    expect(onExportReport).toHaveBeenCalledTimes(1);
  });

  it('页签未激活时不发起加载', () => {
    vi.mocked(useScanTasks).mockReturnValue({
      ...loaded<ScanTasksData>({ tasks: [], task: null, listError: null, taskError: null }),
      loading: true,
    });
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    render(overviewElement({ projectId: 9, taskId: 500, active: false }));
    expect(useOpsMetrics).toHaveBeenCalledWith({ projectId: 9, taskId: null, active: false });
    expect(useFindingScope).toHaveBeenCalledWith({ projectId: 9, taskId: null, scope: 'task', active: false });
    expect(screen.queryByText('本次扫描检出')).toBeNull();
  });
});
