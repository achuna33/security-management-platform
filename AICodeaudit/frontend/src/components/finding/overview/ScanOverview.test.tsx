import type { ComponentProps, ReactElement } from 'react';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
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
import { uploadScanArtifact } from '../../../utils/scanUpload';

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
// 首扫空状态的上传走真实 fetch：这里替身掉，只验证成功 / 失败两条路
vi.mock('../../../utils/scanUpload', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../utils/scanUpload')>()),
  uploadScanArtifact: vi.fn(),
}));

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
  endTime: '2026-12-15T09:00:00',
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
    vi.spyOn(Date, 'now').mockReturnValue(new Date('2026-12-16T12:00:00').getTime());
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

  it('没有扫描任务（开了 AI 审计）：这里就是起点，写明去哪里发起；不再出现「未找到」加「重试」', () => {
    useTasks([], null);
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    const onStartScan = vi.fn();
    render(overviewElement({ projectId: 9, taskId: 500, aiAuditEnabled: true, onStartScan }));
    expect(screen.getByTestId('scan-start-panel')).toBeInTheDocument();
    expect(screen.getByText('这个项目还没有扫描结果。')).toBeInTheDocument();
    expect(screen.getByText('扫描在 AI 审计工作台发起，首次发起会自动完成静态扫描。')).toBeInTheDocument();
    expect(screen.getByText(PRINCIPLE)).toBeInTheDocument();
    expect(screen.queryByText('未找到可用的扫描任务')).toBeNull();
    expect(screen.queryByRole('button', { name: /重\s*试/ })).toBeNull();
    expect(screen.queryByText('本次扫描检出')).toBeNull();
    expect(screen.queryByText('从这里开始')).toBeNull();
    expect(screen.queryByText('本次扫描未报告不完整项')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '去发起扫描' }));
    expect(onStartScan).toHaveBeenCalledTimes(1);
  });

  it('没有扫描任务（未开 AI 审计）：代码包拖进来或点选即上传，成功后交给扫描面板，失败写原因', async () => {
    useTasks([], null);
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    const onArtifactUploaded = vi.fn();
    vi.mocked(uploadScanArtifact).mockRejectedValueOnce(new Error('文件超过大小限制'));
    vi.mocked(uploadScanArtifact).mockResolvedValueOnce({
      filename: 'f-uuid-77', originalFilename: 'app.zip', filePath: '/uploads/f-uuid-77', size: 3,
    });
    render(overviewElement({ projectId: 9, taskId: 500, aiAuditEnabled: false, onStartScan: vi.fn(), onArtifactUploaded }));
    const zone = screen.getByTestId('scan-start-upload');
    expect(within(zone).getByText('把代码包拖到这里，或点击选择文件')).toBeInTheDocument();
    expect(within(zone).getByText('支持 zip、rar、7z、tar 压缩包，以及 jar、war 等制品')).toBeInTheDocument();
    expect(screen.getByText('上传后会打开扫描面板，确认后开始第一次扫描。')).toBeInTheDocument();
    // 上传区就是全部：不再另给一个「开始第一次扫描」按钮
    expect(screen.queryByRole('button', { name: /第一次扫描/ })).toBeNull();
    const input = zone.querySelector('input[type="file"]') as HTMLInputElement;
    expect(input).toHaveAttribute('accept', '.zip,.rar,.jar,.war,.ear,.apk,.aar,.tar,.tar.gz,.tgz,.tar.bz2,.tbz2,.tar.xz,.txz,.7z');

    const drop = new Event('drop', { bubbles: true, cancelable: true });
    Object.defineProperty(drop, 'dataTransfer', { value: { files: [new File(['zip'], 'bad.zip')] } });
    fireEvent(zone, drop);
    expect(await screen.findByText('上传失败：文件超过大小限制')).toBeInTheDocument();
    expect(onArtifactUploaded).not.toHaveBeenCalled();

    fireEvent.change(input, { target: { files: [new File(['zip'], 'app.zip')] } });
    await waitFor(() => expect(onArtifactUploaded).toHaveBeenCalledWith('f-uuid-77'));
    expect(screen.queryByText(/上传失败/)).toBeNull();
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
    expect(screen.queryByText('这次没有需要你处理的漏洞。')).toBeNull();
    expect(screen.queryByText(/^待处理 0$/)).toBeNull();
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

  it('有结果：检出数与较上次、三张决定卡、一行状态、「另有 N 条」及其入口', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([{ ...task(), id: 488, endTime: '2026-10-29T00:36:00' }, current], current);
    useMetrics({
      scan: { diffFromPrevious: { added: 37, fixed: 61, regressed: 4 } },
      triage: { open: 13, confirmed: 31, riskAccepted: 8 },
      sla: { overdue: 5 },
    });
    const onStartScan = vi.fn();
    const onOpenComponents = vi.fn();
    const onOpenPatrol = vi.fn();
    const { onOpenGroup, onOpenLedger } = await renderSettled(
      [
        { id: 1, step: 'priority_confirm', severity: 'CRITICAL' },
        { id: 2, step: 'needs_human' },
        { id: 3, step: 'divergent' },
        { id: 4, step: 'suspected_fp' },
        { id: 5, step: 'pending_reverify', source: 'pending' },
        { id: 6, step: 'disposed' },
        { id: 7, step: 'follow_up' },
        { id: 8, step: 'pending_notify' },
        { id: 9, step: 'pending_retest' },
        { id: 10, step: 'pending_ai' },
      ],
      {},
      { onStartScan, onOpenComponents, onOpenPatrol, componentSummary: { totalComponents: 40, totalComponentVulns: 3 } }
    );
    expect(screen.getByText('较上次（#488）')).toBeInTheDocument();
    // 「+37 新增」点得开：直接看新增清单
    expect(screen.getByRole('button', { name: '+37 新增' })).toBeInTheDocument();
    expect(screen.getByText('61 已修复')).toBeInTheDocument();
    expect(screen.getByText('4 重开')).toBeInTheDocument();

    // 待处理 = 三张决定卡（待确认 1、需判断 2、疑似误报 1）+ 复测后待你确认 1
    expect(getByOwnText('待处理 5')).toBeInTheDocument();
    expect(screen.getByTestId('overdue-count')).toHaveTextContent('5');
    expect(screen.getByText('逾期 = 过了截止日期还没处理')).toBeInTheDocument();

    // 只有三张决定卡，顺序固定；「有分歧」并进「需判断」，不再单独占一张
    const decisions = Array.from(document.querySelectorAll('[data-decision]'));
    expect(decisions.map((node) => node.getAttribute('data-decision'))).toEqual(['confirm', 'judge', 'reject']);
    expect(decisions.map((node) => node.getAttribute('data-next-step'))).toEqual(['priority_confirm', 'needs_human', 'suspected_fp']);
    const judge = document.querySelector('[data-decision="judge"]') as HTMLElement;
    expect(within(judge).getByText('2')).toBeInTheDocument();
    expect(within(judge).getByText('其中 AI 与引擎判断不一致 1')).toBeInTheDocument();
    expect(document.querySelector('[data-next-step="divergent"]')).toBeNull();

    // 其余分组收成一行状态，顺序固定，每项带动作
    expect(
      Array.from(document.querySelectorAll('[data-status-step]')).map((node) => node.getAttribute('data-status-step'))
    ).toEqual(['pending_retest', 'pending_reverify', 'pending_notify', 'pending_ai']);
    expect(screen.queryByText(/可并行：先为本批/)).toBeNull();
    expect(getByOwnText('已有处理状态：通报后待跟进 1 · 已结案 1')).toBeInTheDocument();

    // 台账待处理 13 − 本次检出里待处理 5（待确认 1、需判断 2、疑似误报 1、等 AI 审计 1）= 8
    expect(screen.getByText('另有 8 条以前报出、这次没再报出，仍待处理')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '查看全部' }));
    expect(onOpenLedger).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole('button', { name: '开始 →' }));
    expect(onOpenGroup).toHaveBeenCalledWith('priority_confirm');
    fireEvent.click(screen.getByRole('button', { name: '人工判断' }));
    expect(onOpenGroup).toHaveBeenCalledWith('needs_human');
    fireEvent.click(screen.getByRole('button', { name: '批量标误报…' }));
    expect(onOpenGroup).toHaveBeenCalledWith('suspected_fp');
    fireEvent.click(screen.getByRole('button', { name: '去确认' }));
    expect(onOpenGroup).toHaveBeenCalledWith('pending_reverify');
    fireEvent.click(screen.getByRole('button', { name: '去通报 →' }));
    expect(onOpenGroup).toHaveBeenCalledWith('pending_notify');
    fireEvent.click(screen.getByRole('button', { name: '为本批发起 AI 审计 →' }));
    expect(onOpenGroup).toHaveBeenCalledWith('pending_ai');
    // 「去发起扫描」不是切分组：直接进入发起扫描
    fireEvent.click(screen.getByRole('button', { name: '去发起扫描 →' }));
    expect(onStartScan).toHaveBeenCalledTimes(1);
    expect(onOpenGroup).not.toHaveBeenCalledWith('pending_retest');

    // 组件漏洞、入口巡检发现不计入检出数，各自点得开
    fireEvent.click(screen.getByTestId('entry-components'));
    expect(onOpenComponents).toHaveBeenCalledTimes(1);
    expect(within(screen.getByTestId('entry-components')).getByText('3')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('entry-patrol'));
    expect(onOpenPatrol).toHaveBeenCalledTimes(1);

    // 口径明细、原始告警明细不上首屏
    expect(screen.queryByText('未展示与口径明细')).toBeNull();
    expect(screen.getByRole('button', { name: '版本对比' })).toBeInTheDocument();
  });

  it('「+N 新增」点开版本对比，并直接落在新增清单上', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([{ ...task(), id: 488, endTime: '2026-10-29T00:36:00' }, current], current);
    useMetrics({ scan: { diffFromPrevious: { added: 37, fixed: 61, regressed: 4 } } });
    await renderSettled([]);
    expect(screen.getAllByText('版本对比')).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: '+37 新增' }));
    await waitFor(() => expect(screen.getAllByText('版本对比').length).toBeGreaterThan(1));
  });

  it('没有新增时「+0 新增」只是文字，不是按钮', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([{ ...task(), id: 488, endTime: '2026-10-29T00:36:00' }, current], current);
    useMetrics({ scan: { diffFromPrevious: { added: 0, fixed: 61, regressed: 0 } } });
    await renderSettled([]);
    expect(screen.getByText('+0 新增')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /新增/ })).toBeNull();
  });

  it('完整性区块不再有「技术细节」折叠面板：只留归并后的未完成项明细', async () => {
    const current = task({
      resultSummary: {
        completeness: 'PARTIAL',
        warnings: [
          { code: 'PHP_PARSE_ERRORS', severity: 'WARNING', count: 23 },
          { code: 'DEP_LOCKFILE_MISSING', severity: 'INFO', count: 4 },
        ],
      },
    });
    useTasks([current], current);
    await renderSettled([]);
    expect(screen.getByText('部分完成 · 1 类问题未完成')).toBeInTheDocument();
    expect(screen.getByText('文件解析失败，23 个文件')).toBeInTheDocument();
    expect(screen.queryByText('技术细节')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '查看明细' }));
    expect(screen.getByText('未完成项（1 类）')).toBeInTheDocument();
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

  it('不再有处置进度行：日均、剩余天数不上首屏；「等修复后复测」「待同步到漏洞运营」在状态行里带动作', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    useMetrics({
      progress: { pending: 40, handledToday: 6, dailyAverage7d: 5, daysRemaining: 8, overdue: 2, firstConclusionMedianHours: 12, firstConclusionSamples: 30 },
    } as OpsMetrics);
    const { onOpenGroup } = await renderSettled([{ id: 6, step: 'pending_notify' }, { id: 7, step: 'pending_retest' }]);
    expect(screen.queryByTestId('disposition-progress')).toBeNull();
    expect(document.body.textContent).not.toMatch(/日均|还需|按此速度|今日已处理/);
    const line = screen.getByTestId('status-line');
    expect(within(line).getByText(/等修复后复测/)).toBeInTheDocument();
    expect(within(line).getByText(/待同步到漏洞运营/)).toBeInTheDocument();
    fireEvent.click(within(line).getByRole('button', { name: '去通报 →' }));
    expect(onOpenGroup).toHaveBeenCalledWith('pending_notify');
  });

  it('计数为 0 的分组不占位：没有待处理时只有一句话，没有空卡、没有状态行', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    useMetrics({ triage: { open: 0 }, sla: { overdue: 0 } });
    await renderSettled([{ id: 2, step: 'disposed' }]);
    expect(getByOwnText('待处理 0')).toBeInTheDocument();
    expect(screen.getByText('这次没有需要你处理的漏洞。')).toBeInTheDocument();
    expect(document.querySelector('[data-decision]')).toBeNull();
    expect(screen.queryByTestId('status-line')).toBeNull();
    expect(getByOwnText('已有处理状态：已结案 1')).toBeInTheDocument();
    expect(screen.queryByText(/逾期 = /)).toBeNull();
    expect(screen.queryByText(/另有 \d+ 条以前报出/)).toBeNull();
  });

  it('超大数据量（服务端模式）：计数来自服务端统计，卡片上不给半截的副行；分页模式只留一个标签', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    await renderSettled([{ id: 1, step: 'priority_confirm' }], {
      mode: 'server',
      total: 7000,
      serverCounts: { projectId: 9, taskId: 500, scopeTotal: 7000, groups: { priority_confirm: 5000, needs_human: 2000 } },
    });
    expect(screen.getByText('分页模式')).toBeInTheDocument();
    // 这句解释只放在标签的悬停里，不再另起一条提示
    expect(screen.queryByText(/已切换为分页模式/)).toBeNull();
    expect(getByOwnText('待处理 7000')).toBeInTheDocument();
    const card = document.querySelector('[data-decision="confirm"]') as HTMLElement;
    expect(within(card).getByText('5000')).toBeInTheDocument();
    expect(within(card).queryByText(/严重 \d+/)).toBeNull();
  });

  it('服务端模式：「结论可能过期」算不出来就如实说不统计，不给一个半截的数', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    await renderSettled([{ id: 1, step: 'priority_confirm' }], {
      mode: 'server',
      total: 7000,
      serverCounts: { projectId: 9, taskId: 500, scopeTotal: 7000, groups: { priority_confirm: 7000 } },
    });
    expect(screen.getByTestId('stale-server')).toHaveTextContent('结论可能过期：范围较大，暂不统计');
    expect(screen.queryByTestId('stale-line')).toBeNull();
  });

  it('结论可能过期（客户端模式）：给精确条数，把含义写在明面，并可一键去重审', async () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY });
    useTasks([current], current);
    const onOpenStaleReview = vi.fn();
    const specs: RowSpec[] = [{ id: 1, step: 'priority_confirm' }, { id: 2, step: 'priority_confirm' }];
    const base = scopeOf(specs);
    const [staleRow, freshRow] = base.rows as Array<Record<string, unknown>>;
    // 第一条的 AI 结论基于任务 #400，早于本次 #500；第二条是本次审的
    staleRow.aiAuditedTaskId = 400;
    staleRow.lastSeenTaskId = 500;
    freshRow.aiAuditedTaskId = 500;
    freshRow.lastSeenTaskId = 500;
    await renderSettled(specs, { rows: base.rows, byId: base.byId }, { onOpenStaleReview });
    const staleLine = screen.getByTestId('stale-line');
    expect(staleLine).toHaveTextContent('结论可能过期 1：这些 AI 结论基于更早的扫描，代码可能已变化');
    expect(screen.queryByTestId('stale-server')).toBeNull();
    fireEvent.click(within(staleLine).getByRole('button', { name: '重审 →' }));
    expect(onOpenStaleReview).toHaveBeenCalledTimes(1);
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

  it('概览自身没有发起扫描与导出报告按钮（它们在页头）', () => {
    useTasks([task()], task());
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    render(overviewElement({ projectId: 9, taskId: 500, onStartScan: vi.fn() }));
    expect(screen.queryByRole('button', { name: /发起扫描/ })).toBeNull();
    expect(screen.queryByRole('button', { name: '导出报告' })).toBeNull();
    // 结果是新鲜的：不出现「重新扫描」警示条
    expect(screen.queryByTestId('scan-stale')).toBeNull();
    // 外层页头已经展示项目、引擎、时间与任务号，概览自身不再重复渲染标题
    expect(screen.queryByText('漏洞审计')).toBeNull();
  });

  it('扫描新鲜度：首屏写「距上次扫描 N 天」；超过 30 天用警示条提醒并给「重新扫描」', () => {
    const onStartScan = vi.fn();
    const show = (endTime: string | null) => {
      const current = task({ resultSummary: COMPLETE_SUMMARY, endTime });
      vi.mocked(useScanTasks).mockReturnValue(loaded<ScanTasksData>({ tasks: [current], task: current, listError: null, taskError: null }));
      vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
      return render(overviewElement({ projectId: 9, taskId: 500, onStartScan }));
    };
    // 时钟钉在 2026-12-16 12:00
    const stale = show('2026-11-11T00:36:00');
    expect(screen.getByTestId('scan-freshness')).toHaveTextContent('距上次扫描 35 天');
    const alert = screen.getByTestId('scan-stale');
    expect(alert).toHaveTextContent('这份结果扫于 35 天前，代码可能已经变了');
    fireEvent.click(within(alert).getByRole('button', { name: '重新扫描' }));
    expect(onStartScan).toHaveBeenCalledTimes(1);
    stale.unmount();

    const recent = show('2026-12-14T09:00:00');
    expect(screen.getByTestId('scan-freshness')).toHaveTextContent('距上次扫描 2 天');
    expect(screen.queryByTestId('scan-stale')).toBeNull();
    recent.unmount();

    show('2026-12-16T08:00:00');
    expect(screen.getByTestId('scan-freshness')).toHaveTextContent('今天刚扫');
    expect(screen.queryByTestId('scan-stale')).toBeNull();
  });

  it('任务没有完成时间：写「扫描时间取不到」，不编一个时间，也不当成过期', () => {
    const current = task({ resultSummary: COMPLETE_SUMMARY, endTime: null });
    useTasks([current], current);
    vi.mocked(useFindingScope).mockReturnValue(scopeOf([]));
    render(overviewElement({ projectId: 9, taskId: 500, onStartScan: vi.fn() }));
    expect(screen.getByTestId('scan-freshness')).toHaveTextContent('扫描时间取不到');
    expect(screen.queryByTestId('scan-stale')).toBeNull();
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
