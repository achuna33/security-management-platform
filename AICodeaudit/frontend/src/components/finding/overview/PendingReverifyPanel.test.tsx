import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { confirmAutoClose, rejectAutoClose } from '../../../api/findings';
import type { ProjectFindingRow } from '../../../types/finding';
import { usePendingAutoClose } from './overviewData';
import PendingReverifyPanel from './PendingReverifyPanel';

vi.mock('../../../api/findings', () => ({
  confirmAutoClose: vi.fn(),
  rejectAutoClose: vi.fn(),
  listPendingAutoClose: vi.fn(),
}));
vi.mock('./overviewData', () => ({ usePendingAutoClose: vi.fn() }));
vi.mock('../../../hooks/useThemeTokens', async () => {
  const { SKIN_REGISTRY } = await import('../../../themes/skins');
  return { useThemeTokens: () => SKIN_REGISTRY['default-light'].tokens };
});

/**
 * 待复核修复面板（工作队列按同一契约嵌入）。守住三件事：
 * 固定一句复核提示不被弱化、证据弱或无法判断时明确要求人工确认、没有处置权限时只读。
 */

const HEADER = '上次报出、本次未报出，系统不能确认已修复，需要你确认。';
const UPDATE_STATUS = 'vulnerability:update_status';

const grant = (permissions: string[]): void => {
  window.localStorage.setItem('user', JSON.stringify({ username: 'sec', permissions }));
};

const strong: ProjectFindingRow = {
  id: 1,
  severity: 'CRITICAL',
  status: 'fixed_candidate',
  resolutionType: 'pending_code_fixed',
  vulnNo: 'AVUL-SAST-00000001',
  title: 'SQL注入',
  lastSeenFile: 'OrderDao.java',
  lastSeenLine: '214',
  lastSeenMethod: 'query',
  absenceEvidenceCode: 'FILE_DELETED',
  absenceEvidenceLabel: '落点文件已删除',
  lastAbsentTaskId: 500,
  absentCount: 2,
  firstSeenAt: '2026-10-02T11:20:00',
  lastSeenAt: '2026-10-29T11:20:00',
  regressionCount: 1,
  snapshotId: 9001,
};

const unknown: ProjectFindingRow = {
  id: 2,
  severity: 'HIGH',
  status: 'fixed_candidate',
  title: 'Config.java:L88',
  absenceEvidenceCode: null,
  // 后端对未知证据的文案是内部叫法，面板不得原样透出
  absenceEvidenceLabel: '证据未知',
  lastAbsentTaskId: 500,
  absentCount: 1,
};

const medium: ProjectFindingRow = {
  id: 3,
  severity: 'HIGH',
  status: 'fixed_candidate',
  vulnNo: 'AVUL-SAST-00000003',
  title: '硬编码密钥',
  lastSeenFile: 'Secrets.java',
  lastSeenLine: '9',
  absenceEvidenceCode: 'FILE_MODIFIED',
  absenceEvidenceLabel: '落点文件已修改',
  lastAbsentTaskId: 500,
  absentCount: 1,
};

const unchanged: ProjectFindingRow = {
  id: 4,
  severity: 'MEDIUM',
  status: 'fixed_candidate',
  title: '越权访问',
  absenceEvidenceCode: 'FILE_UNCHANGED',
  lastAbsentTaskId: 499,
  absentCount: 3,
};

/** 每一行带 data-finding-id，按台账 id 定位所在行。 */
const rowOf = (id: number): HTMLElement => {
  const row = document.querySelector(`[data-finding-id="${id}"]`);
  if (!row) throw new Error(`没有找到台账 #${id} 所在的行`);
  return row as HTMLElement;
};

const locationOf = (id: number): HTMLElement => {
  const location = rowOf(id).querySelector('[data-location]');
  if (!location) throw new Error(`台账 #${id} 的行里没有落点`);
  return location as HTMLElement;
};

const renderPanel = (rows?: ProjectFindingRow[], extra: Partial<Parameters<typeof PendingReverifyPanel>[0]> = {}) => {
  const onChanged = vi.fn();
  const onOpenAudit = vi.fn();
  const utils = render(
    <PendingReverifyPanel projectId={7} rows={rows} onChanged={onChanged} onOpenAudit={onOpenAudit} {...extra} />
  );
  return { ...utils, onChanged, onOpenAudit };
};

describe('PendingReverifyPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    grant([UPDATE_STATUS]);
    // jsdom 没有 ResizeObserver，也不实现带伪元素的 getComputedStyle：antd 的 Tooltip / 计数输入框会用到
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    vi.stubGlobal('ResizeObserver', class {
      observe() {}
      unobserve() {}
      disconnect() {}
    });
    vi.mocked(usePendingAutoClose).mockReturnValue({ data: null, loading: false, error: null, errorText: null, errorReason: null, reload: vi.fn() });
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('头部固定一句复核提示；每行有编号、落点、证据等级与一句解释', () => {
    renderPanel([strong, unknown]);
    expect(screen.getByText(HEADER)).toBeInTheDocument();
    expect(screen.getByText('AVUL-SAST-00000001')).toBeInTheDocument();
    expect(screen.getByText('OrderDao.java:L214 · query')).toBeInTheDocument();
    expect(screen.getByText('落点文件已删除 · 证据强')).toBeInTheDocument();
    expect(screen.getByText('上次报出的文件在本次制品中已不存在，修复可能性高')).toBeInTheDocument();
    expect(within(rowOf(1)).getByText(/自任务 #500 起未再报出 · 连续 2 次/)).toBeInTheDocument();
    expect(within(rowOf(1)).getByText(/已重开 1 次/)).toBeInTheDocument();
    // 没有统一编号时回退 #id；位置来自标题解析
    expect(within(rowOf(2)).getByText('#2')).toBeInTheDocument();
    expect(locationOf(2).textContent).toBe('Config.java:L88');
  });

  it('证据无法判断：解释要求人工确认，且不出现"证据未知"这个内部叫法', async () => {
    renderPanel([unknown]);
    expect(screen.getByText('无法判断是否修复，请人工确认')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('证据未知');
    fireEvent.mouseEnter(locationOf(2));
    expect(await screen.findByText('位置来自标题解析，没有文件路径')).toBeInTheDocument();
  });

  it('缺位置的存量条目如实写"位置未记录"并说明原因', async () => {
    renderPanel([{ ...unknown, id: 9, title: '硬编码密钥' }]);
    expect(locationOf(9).textContent).toBe('位置未记录');
    fireEvent.mouseEnter(locationOf(9));
    expect(await screen.findByText(/位置未记录：这条漏洞没有保存落点/)).toBeInTheDocument();
  });

  it('证据强：确认框显示证据等级与解释，可勾选同时确认其余证据强或中的条目', async () => {
    vi.mocked(confirmAutoClose).mockResolvedValue({ ...strong, status: 'fixed' });
    const { onChanged } = renderPanel([strong, medium, unchanged]);
    fireEvent.click(within(rowOf(1)).getByRole('button', { name: '已修复' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('证据等级：落点文件已删除 · 证据强');
    expect(dialog).toHaveTextContent('上次报出的文件在本次制品中已不存在，修复可能性高');
    expect(within(dialog).queryByText(/需要人工确认/)).toBeNull();
    fireEvent.click(within(dialog).getByRole('checkbox', { name: /同时确认本页其余证据强或中的 1 条/ }));
    fireEvent.click(within(dialog).getByRole('button', { name: '确认已修复' }));
    await waitFor(() => {
      expect(confirmAutoClose).toHaveBeenCalledWith(7, 1);
      expect(confirmAutoClose).toHaveBeenCalledWith(7, 3);
    });
    // 证据弱的条目不进批量
    expect(confirmAutoClose).not.toHaveBeenCalledWith(7, 4);
    expect(onChanged).toHaveBeenCalledWith([1, 3]);
    // 已处置的两行从列表移除；只剩证据弱的那一行
    // （关闭中的确认框在 jsdom 里不会走完退场动画，所以按行断言，而不是按全文查找）
    await waitFor(() => {
      const ids = [...document.querySelectorAll('[data-finding-id]')].map((node) => node.getAttribute('data-finding-id'));
      expect(ids).toEqual(['4']);
    });
  });

  it('证据弱或无法判断：确认框明确提示需要人工确认，且没有批量选项', async () => {
    renderPanel([unchanged, medium]);
    fireEvent.click(within(rowOf(4)).getByRole('button', { name: '已修复' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('落点文件未变 · 证据弱');
    expect(within(dialog).getByText('需要人工确认')).toBeInTheDocument();
    expect(within(dialog).getByText('证据不足以确认修复：请先人工核对代码，再决定是否标记为已修复。')).toBeInTheDocument();
    expect(within(dialog).queryByRole('checkbox')).toBeNull();
  });

  it('仍在：理由必填，提交后回到待处理并提示"证据不升级时不会再次提醒"', async () => {
    vi.mocked(rejectAutoClose).mockResolvedValue({ ...unknown, status: 'open' });
    const { onChanged } = renderPanel([unknown]);
    fireEvent.click(within(rowOf(2)).getByRole('button', { name: '仍在…' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('提交后这条漏洞回到待处理。证据不升级时不会再次提醒。')).toBeInTheDocument();
    const ok = within(dialog).getByRole('button', { name: /提\s*交/ });
    expect(ok).toBeDisabled();
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: '扫描器盲区' } });
    fireEvent.click(within(dialog).getByRole('button', { name: /提\s*交/ }));
    await waitFor(() => expect(rejectAutoClose).toHaveBeenCalledWith(7, 2, '扫描器盲区'));
    expect(onChanged).toHaveBeenCalledWith([2]);
  });

  it('服务端 403：给出可读的没有处置权限提示', async () => {
    vi.mocked(confirmAutoClose).mockRejectedValue(Object.assign(new Error('无权限执行此操作'), { status: 403 }));
    const { onChanged } = renderPanel([strong]);
    fireEvent.click(within(rowOf(1)).getByRole('button', { name: '已修复' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: '确认已修复' }));
    expect(await screen.findByText('没有处置权限：服务端拒绝了这次操作')).toBeInTheDocument();
    expect(onChanged).not.toHaveBeenCalled();
  });

  it('没有处置权限：按钮禁用并提示，面板只读', () => {
    grant([]);
    renderPanel([strong]);
    expect(screen.getByText('当前账号没有处置权限，只能查看。')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '已修复' })).toBeDisabled();
    expect(screen.getByRole('button', { name: '仍在…' })).toBeDisabled();
  });

  it('有代表快照行时才有"看证据"，点击带上 findingId 与 snapshotId', () => {
    const { onOpenAudit } = renderPanel([strong, unknown]);
    expect(screen.getAllByRole('button', { name: '看证据' })).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: '看证据' }));
    expect(onOpenAudit).toHaveBeenCalledWith({ findingId: 1, snapshotId: 9001 });
  });

  it('自己拉取：加载中显示骨架，失败给原因并可重试', () => {
    const reload = vi.fn();
    vi.mocked(usePendingAutoClose).mockReturnValue({ data: null, loading: true, error: null, errorText: null, errorReason: null, reload });
    const first = render(<PendingReverifyPanel projectId={7} />);
    expect(first.container.querySelector('.ant-skeleton')).not.toBeNull();
    expect(screen.getByText('—')).toBeInTheDocument();
    first.unmount();

    vi.mocked(usePendingAutoClose).mockReturnValue({
      data: null,
      loading: false,
      error: new Error('API请求失败: 404'),
      errorText: '待复核修复列表取不到：接口不存在或尚未就绪（404）',
      errorReason: '接口不存在或尚未就绪（404）',
      reload,
    });
    render(<PendingReverifyPanel projectId={7} />);
    expect(screen.getByText('待复核修复列表取不到')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /重\s*试/ }));
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('空列表不显示 0，紧凑模式去掉外层标题但保留固定的一句', () => {
    render(<PendingReverifyPanel projectId={7} rows={[]} />);
    expect(screen.getByText('没有待复核修复的条目')).toBeInTheDocument();

    cleanup();
    render(<PendingReverifyPanel projectId={7} rows={[strong]} compact />);
    expect(screen.queryByText('待复核修复')).toBeNull();
    expect(screen.getByText(HEADER)).toBeInTheDocument();
  });

  it('超过一页只展示前 50 条，并给出未展示的条数', () => {
    const many: ProjectFindingRow[] = Array.from({ length: 60 }, (_, index) => ({
      ...unknown,
      id: index + 100,
      title: `漏洞 ${index}`,
    }));
    render(<PendingReverifyPanel projectId={7} rows={many} />);
    expect(screen.getAllByRole('button', { name: '已修复' })).toHaveLength(50);
    expect(screen.getByText('另有 10 条未展示')).toBeInTheDocument();
  });
});
