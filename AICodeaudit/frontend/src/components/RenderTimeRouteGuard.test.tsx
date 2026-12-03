import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { Link, MemoryRouter, Navigate, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import RenderTimeRouteGuard from './RenderTimeRouteGuard';
import { canViewAgentRecords, saveStoredUser } from '../utils/authz';

// 复现真实路由的形态：路由表在「未登录」时拼好，登录只改 localStorage、不整页刷新
const renderApp = (element: ReactNode) =>
  render(
    <MemoryRouter initialEntries={['/login']}>
      <Link to="/agent-records">侧栏入口</Link>
      <Routes>
        <Route path="/login" element={<div>登录页</div>} />
        <Route path="/agent-records" element={element} />
        <Route path="/403" element={<div>403 页面</div>} />
      </Routes>
    </MemoryRouter>,
  );

const loginThenEnter = async () => {
  saveStoredUser({ userId: 1, username: 'root', role: 'SUPER_ADMIN', menus: ['agent_records'] });
  fireEvent.click(await screen.findByText('侧栏入口'));
};

describe('路由准入在渲染时求值（TODO-241 部署复测）', () => {
  beforeEach(() => {
    localStorage.clear();
  });
  afterEach(() => {
    cleanup();
    localStorage.clear();
  });

  it('登录后不整页刷新，从入口进入能正常打开页面', async () => {
    renderApp(
      <RenderTimeRouteGuard allowed={canViewAgentRecords}>
        <div>Agent 记录页</div>
      </RenderTimeRouteGuard>,
    );

    await loginThenEnter();

    expect(await screen.findByText('Agent 记录页')).toBeInTheDocument();
    expect(screen.queryByText('403 页面')).not.toBeInTheDocument();
  });

  it('没有日志查看权限的账号仍被挡在 403', async () => {
    renderApp(
      <RenderTimeRouteGuard allowed={canViewAgentRecords}>
        <div>Agent 记录页</div>
      </RenderTimeRouteGuard>,
    );
    saveStoredUser({ userId: 3, username: 'dev', role: 'USER', menus: ['agent_records'], permissions: [] });

    fireEvent.click(await screen.findByText('侧栏入口'));

    expect(await screen.findByText('403 页面')).toBeInTheDocument();
    expect(screen.queryByText('Agent 记录页')).not.toBeInTheDocument();
  });

  it('对照：把三元写进 element 会在未登录时定格，登录后进入落到 403（回归原因）', async () => {
    renderApp(canViewAgentRecords() ? <div>Agent 记录页</div> : <Navigate to="/403" replace />);

    await loginThenEnter();

    expect(await screen.findByText('403 页面')).toBeInTheDocument();
    expect(screen.queryByText('Agent 记录页')).not.toBeInTheDocument();
  });
});
