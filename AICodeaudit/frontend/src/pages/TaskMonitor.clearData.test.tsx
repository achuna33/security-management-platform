/**
 * TaskMonitor「清空数据」入口测试（vitest + @testing-library）。
 * 清除审计任务的确认与执行只在设置页「数据清理」实现（见 Settings.dataClear.test.tsx）；
 * 任务页保留一个入口：带 op=audit-tasks 跳到设置页，由那里直接打开同一个确认弹窗。
 * 1. 可见性：没有数据清理权限、或进不了设置页的用户不渲染按钮；
 * 2. 点击后跳转 /settings?tab=neo4j&op=audit-tasks，本页不弹确认框、不发清除请求。
 */
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import React from 'react';

const getMock = vi.fn();
const postMock = vi.fn();

vi.mock('../utils/api', () => ({
  get: (...args: unknown[]) => getMock(...args),
  post: (...args: unknown[]) => postMock(...args),
}));

vi.mock('../hooks/useThemeTokens', () => ({
  useThemeTokens: () => ({
    color: {
      primary: '#1677ff',
      text: { primary: '#222', secondary: '#888', tertiary: '#aaa' },
      status: { error: '#ff4d4f', info: '#1677ff', success: '#52c41a', warning: '#faad14' },
    },
  }),
}));

import TaskMonitor from './TaskMonitor';

const PAGED_TASKS = {
  items: [
    { id: 2, name: 'task-b', status: 'running', progressPercent: 50, progressStage: 'SAST_SCAN' },
    { id: 1, name: 'task-a', status: 'success', progressPercent: 100 },
  ],
  total: 2,
  page: 0,
  size: 10,
  totalPages: 1,
};

function stubApis() {
  getMock.mockImplementation((url: string) => {
    if (url.startsWith('/api/audit-tasks?')) {
      return Promise.resolve(PAGED_TASKS);
    }
    if (url.includes('/metrics')) {
      return Promise.resolve({ totalCount: 412, runningCount: 1, pendingCount: 0, failedCount: 0, timeoutCount: 0 });
    }
    if (url.includes('queue-metrics')) {
      return Promise.resolve({ pendingCount: 0, runningCount: 0, deepAuditActiveProjects: 0 });
    }
    return Promise.resolve({});
  });
}

function loginAs(role: string, permissions: string[] = [], menus: string[] = ['settings']) {
  localStorage.setItem('user', JSON.stringify({ username: 'tester', role, permissions, menus }));
}

const LocationProbe = () => {
  const location = useLocation();
  return <div>location:{location.pathname}{location.search}</div>;
};

const renderMonitor = () =>
  render(
    <MemoryRouter initialEntries={['/system-monitor']}>
      <Routes>
        <Route path="/system-monitor" element={<TaskMonitor embedded />} />
        <Route path="/settings" element={<LocationProbe />} />
      </Routes>
    </MemoryRouter>,
  );

const fetchMock = vi.fn();

beforeEach(() => {
  getMock.mockReset();
  postMock.mockReset();
  fetchMock.mockReset();
  stubApis();
  vi.stubGlobal('fetch', fetchMock);
  localStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

describe('TaskMonitor 清空数据（跳转设置页）', () => {
  it('无权限用户不渲染清空按钮', async () => {
    loginAs('USER');
    renderMonitor();
    expect(await screen.findByText('task-b')).toBeInTheDocument();
    // 图标带 aria-label，可达名为 "delete 清空数据"——用正则匹配
    expect(screen.queryByRole('button', { name: /清空数据/ })).not.toBeInTheDocument();
  });

  it('有数据清理权限但进不了设置页的用户也不渲染（跳过去会被路由守卫拦下）', async () => {
    loginAs('USER', ['perm:system:data:clear'], ['system_monitor']);
    renderMonitor();
    expect(await screen.findByText('task-b')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /清空数据/ })).not.toBeInTheDocument();
  });

  it('SUPER_ADMIN 点击后跳到设置页数据清理，本页不弹确认框、不发清除请求', async () => {
    loginAs('SUPER_ADMIN');
    renderMonitor();
    const clearButton = await screen.findByRole('button', { name: /清空数据/ });
    expect(clearButton).toHaveAttribute('title', expect.stringContaining('设置页'));

    await userEvent.click(clearButton);

    expect(await screen.findByText('location:/settings?tab=neo4j&op=audit-tasks')).toBeInTheDocument();
    // 确认框不再由任务页承担：这里不出现任何清除相关的确认内容
    expect(screen.queryByText(/不可恢复/)).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText('清除审计任务')).not.toBeInTheDocument();
    expect(postMock).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('持有 perm:system:data:clear 的用户也可见并能跳转', async () => {
    loginAs('USER', ['perm:system:data:clear']);
    renderMonitor();
    await userEvent.click(await screen.findByRole('button', { name: /清空数据/ }));
    await waitFor(() => {
      expect(screen.getByText('location:/settings?tab=neo4j&op=audit-tasks')).toBeInTheDocument();
    });
  });
});
