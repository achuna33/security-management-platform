import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { get, post } from '../utils/api';
import { updateFindingStatus } from '../api/findings';
import ProjectComponentVulnList from './ProjectComponentVulnList';

vi.mock('../utils/api', () => ({
  get: vi.fn(),
  post: vi.fn(),
  patch: vi.fn(),
  getToken: vi.fn(() => null),
  // 队列词表（UNDO_REMARK）从这里 import ApiError——保持模块可用
  ApiError: class ApiError extends Error {},
}));
vi.mock('../api/findings', () => ({ updateFindingStatus: vi.fn() }));
vi.mock('../hooks/useThemeTokens', () => ({
  useThemeTokens: () => ({ color: { primary: '#1677ff', status: { error: '#cf1322' } } }),
}));
vi.mock('../contexts/VulnIntelSyncContext', () => ({
  useVulnIntelSync: () => ({ status: null }),
}));
vi.mock('../hooks/useHitDefectsAudit', () => ({
  getAiConclusionTagPropsFromRecord: () => ({ color: 'default', label: '—' }),
}));

const mockedGet = get as unknown as ReturnType<typeof vi.fn>;
const mockedPost = post as unknown as ReturnType<typeof vi.fn>;
const mockedUpdateStatus = updateFindingStatus as unknown as ReturnType<typeof vi.fn>;

/** 一条组件：vuln-lib 有漏洞（含各来源 finding），clean-lib 无漏洞（F3 默认应被过滤） */
const COMPONENTS_RESPONSE = {
  projectId: 5,
  taskId: 11,
  engine: 'semgrep',
  total: 2,
  vulnerableCount: 1,
  vulnCount: 5,
  components: [
    {
      id: 1,
      ecosystem: 'maven',
      packageName: 'vuln-lib',
      version: '1.0.0',
      resolutionSource: 'manifest',
      vulnCount: 5,
      findings: [
        { id: 101, vulnId: 'CVE-2024-0001', severity: 'HIGH', cvssScore: 8.1, summary: '反序列化', dataSource: 'local', status: 'open', findingId: 33, aiSuggestedStatus: 'confirmed' },
        { id: 102, vulnId: 'CVE-2024-0002', severity: 'LOW', summary: '弱哈希', dataSource: 'online', status: 'open' },
        { id: 103, vulnId: 'CVE-2024-0003', severity: 'MEDIUM', summary: '路径遍历', dataSource: 'hybrid', status: 'open' },
        { id: 104, vulnId: 'CVE-2024-0004', severity: 'LOW', summary: '调试接口', status: 'open' },
        { id: 105, vulnId: 'CVE-2024-0005', severity: 'LOW', summary: '旧版本', dataSource: 'osv-cache', status: 'open' },
      ],
    },
    { id: 2, ecosystem: 'npm', packageName: 'clean-lib', version: '2.0.0', vulnCount: 0, findings: [] },
  ],
};

const renderPage = () =>
  render(
    <MemoryRouter initialEntries={['/?projectId=5']}>
      <ProjectComponentVulnList />
    </MemoryRouter>,
  );

/** 展开第一行（vuln-lib）的漏洞明细表 */
async function expandFirstComponent() {
  await screen.findByText('vuln-lib');
  const expandIcon = document.querySelector('.ant-table-row-expand-icon');
  expect(expandIcon).not.toBeNull();
  fireEvent.click(expandIcon as Element);
}

describe('组件漏洞列表（评审整改：F3 / A4.1 / B5）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    // jsdom 无 ResizeObserver：antd Table 的响应式列宽依赖
    vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
    mockedGet.mockImplementation(async (url: string) => {
      if (url.startsWith('/api/projects/5/components')) return COMPONENTS_RESPONSE;
      if (url.includes('/audit-tasks')) return [];
      return null;
    });
  });
  afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

  it('默认只展示有漏洞的组件（F3），点「显示全部」才看全量', async () => {
    renderPage();
    expect(await screen.findByText('vuln-lib')).toBeInTheDocument();
    expect(screen.queryByText('clean-lib')).not.toBeInTheDocument();
    // 当前态是「仅有漏洞」，按钮文案给的是切换动作
    fireEvent.click(screen.getByRole('button', { name: '显示全部' }));
    expect(await screen.findByText('clean-lib')).toBeInTheDocument();
  });

  it('来源列翻译枚举（A4.1）：已知值出中文，空值出 —，未知值正文「其他来源」、原文只在悬浮提示', async () => {
    renderPage();
    await expandFirstComponent();
    expect(await screen.findByText('本地漏洞库')).toBeInTheDocument();
    expect(screen.getByText('在线 OSV')).toBeInTheDocument();
    expect(screen.getByText('本地未命中 + 在线 OSV')).toBeInTheDocument();
    expect(screen.getByText('其他来源')).toBeInTheDocument();
    // 空来源显示 —（来源列与其他空单元格共用该兜底文案）
    expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(1);
    // 原始枚举不当正文：osv-cache 不出现在文档里，悬浮后才进提示
    expect(screen.queryByText('osv-cache')).not.toBeInTheDocument();
    fireEvent.mouseEnter(screen.getByText('其他来源'));
    expect(await screen.findByText('osv-cache')).toBeInTheDocument();
  });

  it('组件行的「来源」也走词表：版本来源不显示 manifest / lock 这类内部取值', async () => {
    renderPage();
    expect(await screen.findByText('清单声明')).toBeInTheDocument();
    expect(screen.queryByText('manifest')).not.toBeInTheDocument();
  });

  it('一键确认后 toast 提供「撤销」：撤销走台账状态回退接口并带回原状态（B5）', async () => {
    mockedPost.mockResolvedValue({ id: 33, status: 'confirmed' });
    mockedUpdateStatus.mockResolvedValue({ id: 33, status: 'open' });
    renderPage();
    await expandFirstComponent();
    fireEvent.click(await screen.findByText('一键确认'));
    expect(mockedPost).toHaveBeenCalledWith('/api/projects/5/findings/33/accept-ai-suggestion', {});
    expect(await screen.findByText('已接受 AI 建议状态')).toBeInTheDocument();
    fireEvent.click(screen.getByText('撤销'));
    await waitFor(() =>
      expect(mockedUpdateStatus).toHaveBeenCalledWith('5', 33, { status: 'open', remark: '撤销误操作' }));
    expect(await screen.findByText('已撤销这次确认')).toBeInTheDocument();
  });

  it('接受请求进行中「一键确认」禁用，防重复提交', async () => {
    mockedPost.mockImplementation(() => new Promise(() => { /* 挂起，模拟请求中 */ }));
    renderPage();
    await expandFirstComponent();
    const button = await screen.findByText('一键确认');
    fireEvent.click(button);
    await waitFor(() => expect(button.closest('button')).toBeDisabled());
  });
});
