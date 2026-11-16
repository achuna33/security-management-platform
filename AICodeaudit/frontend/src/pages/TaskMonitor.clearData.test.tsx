/**
 * TaskMonitor「清空数据」功能测试（vitest + @testing-library）：
 * 1. 权限可见性：无权限用户不渲染按钮，SUPER_ADMIN 渲染；
 * 2. 破坏性确认：点击弹出不可恢复警告，确认后 POST /api/clear/audit-tasks 并刷新列表。
 */
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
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
      return Promise.resolve({ runningCount: 1, pendingCount: 0, failedCount: 0, timeoutCount: 0 });
    }
    if (url.includes('queue-metrics')) {
      return Promise.resolve({ pendingCount: 0, runningCount: 0, deepAuditActiveProjects: 0 });
    }
    return Promise.resolve({});
  });
}

function loginAs(role: string, permissions: string[] = []) {
  localStorage.setItem('user', JSON.stringify({ username: 'tester', role, permissions, menus: [] }));
}

beforeEach(() => {
  getMock.mockReset();
  postMock.mockReset();
  stubApis();
  localStorage.clear();
});

afterEach(() => {
  cleanup();
  document.body.innerHTML = '';
});

describe('TaskMonitor 清空数据', () => {
  it('无权限用户不渲染清空按钮', async () => {
    loginAs('USER');
    render(<TaskMonitor embedded />);
    expect(await screen.findByText('task-b')).toBeInTheDocument();
    // 图标带 aria-label，可达名为 "delete 清空数据"——用正则匹配
    expect(screen.queryByRole('button', { name: /清空数据/ })).not.toBeInTheDocument();
  });

  it('SUPER_ADMIN 可见清空按钮，取消确认不触发请求', async () => {
    loginAs('SUPER_ADMIN');
    render(<TaskMonitor embedded />);
    const clearButton = await screen.findByRole('button', { name: /清空数据/ });
    await userEvent.click(clearButton);
    // 确认弹窗出现且带不可恢复警告（标题节点 antd 会渲染多份，断言唯一文案）
    expect(await screen.findByText(/不可恢复/)).toBeInTheDocument();
    // 取消：不发起清空请求
    await userEvent.click(screen.getByRole('button', { name: '取 消' }));
    await waitFor(() => expect(screen.queryByText(/不可恢复/)).not.toBeInTheDocument());
    expect(postMock).not.toHaveBeenCalled();
  });

  it('确认清空后 POST /api/clear/audit-tasks 并刷新列表', async () => {
    loginAs('SUPER_ADMIN');
    render(<TaskMonitor embedded />);
    await screen.findByText('task-b');
    const listCallsBefore = getMock.mock.calls.filter(([u]) => String(u).startsWith('/api/audit-tasks?')).length;

    await userEvent.click(screen.getByRole('button', { name: /清空数据/ }));
    await userEvent.click(await screen.findByRole('button', { name: '清 空' }));

    await waitFor(() => {
      expect(postMock).toHaveBeenCalledWith('/api/clear/audit-tasks', undefined);
    });
    await waitFor(() => {
      const listCallsAfter = getMock.mock.calls.filter(([u]) => String(u).startsWith('/api/audit-tasks?')).length;
      expect(listCallsAfter).toBeGreaterThan(listCallsBefore);
    });
  });

  it('持有 perm:system:data:clear 权限的用户也可见清空按钮', async () => {
    loginAs('USER', ['perm:system:data:clear']);
    render(<TaskMonitor embedded />);
    expect(await screen.findByRole('button', { name: /清空数据/ })).toBeInTheDocument();
  });
});
