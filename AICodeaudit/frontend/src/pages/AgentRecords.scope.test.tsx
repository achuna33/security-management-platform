import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import AgentRecords from './AgentRecords';
import { get } from '../utils/api';
import { saveStoredUser } from '../utils/authz';

vi.mock('../utils/api', () => ({ get: vi.fn() }));
// 页面只用主题 token 取卡片样式；测试不挂 ThemeProvider，给一组最小桩值
vi.mock('../hooks/usePageStyles', () => ({
  usePageStyles: () => ({ card: {} }),
}));

const renderAt = (url: string) =>
  render(<MemoryRouter initialEntries={[url]}><AgentRecords /></MemoryRouter>);

describe('Agent 记录页的项目范围引导（TODO-241 / OPS-13）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    localStorage.clear();
    vi.mocked(get).mockResolvedValue({ content: [], totalElements: 0 });
    // jsdom 没有实现 ResizeObserver 与带伪元素参数的 getComputedStyle：antd 的表格 / 选择器会用到
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
    vi.stubGlobal('ResizeObserver', class {
      observe() { /* noop */ }
      unobserve() { /* noop */ }
      disconnect() { /* noop */ }
    });
  });
  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('管理员不指定项目时不发注定被拒绝的请求，改为引导先选项目', async () => {
    saveStoredUser({ userId: 2, username: 'ops-admin', role: 'ADMIN' });

    renderAt('/agent-records');

    expect(await screen.findByText('请先指定项目')).toBeInTheDocument();
    expect(screen.queryByText('记录加载失败')).not.toBeInTheDocument();
    await waitFor(() => expect(get).not.toHaveBeenCalled());
  });

  it('管理员带项目进入时按项目查询', async () => {
    saveStoredUser({ userId: 2, username: 'ops-admin', role: 'ADMIN' });

    renderAt('/agent-records?projectId=7');

    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(vi.mocked(get).mock.calls.some(([url]) => String(url).includes('/api/agent-records/runs?')
      && String(url).includes('projectId=7'))).toBe(true);
    expect(screen.queryByText('请先指定项目')).not.toBeInTheDocument();
  });

  it('超级管理员不指定项目也直接查看全部', async () => {
    saveStoredUser({ userId: 1, username: 'root', role: 'SUPER_ADMIN' });

    renderAt('/agent-records');

    await waitFor(() => expect(get).toHaveBeenCalled());
    expect(vi.mocked(get).mock.calls.some(([url]) => String(url).startsWith('/api/agent-records/runs?'))).toBe(true);
    expect(screen.queryByText('请先指定项目')).not.toBeInTheDocument();
  });
});
