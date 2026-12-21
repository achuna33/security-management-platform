import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Login from './Login';
import { redirectToLoginOnUnauthorized } from '../utils/authRedirect';

// 登录页只从这几个 hook / 组件取主题与品牌信息；测试不挂对应 Provider，给最小桩值（图标用 1×1 透明图，避免空地址告警）
vi.mock('../hooks/useThemeTokens', () => ({ useThemeTokens: () => ({ color: { primary: '#1677ff' } }) }));
vi.mock('../contexts/UiBrandingContext', () => ({
  useUiBranding: () => ({
    systemTitle: '随影·代码审计系统',
    systemIconUrl: 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7',
  }),
}));
vi.mock('../components/SkinSwitcher', () => ({ default: () => null }));

const NOTICE = '登录状态已失效，请重新登录';
const renderLogin = (url: string) =>
  render(<MemoryRouter initialEntries={[url]}><Login /></MemoryRouter>);

describe('登录页的会话失效提示（TODO-241 / OPS-39）', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('会话被 401 清除后退回登录页时说明原因，并提示会回到之前的页面', async () => {
    localStorage.setItem('token', 't');
    // jsdom 不实现导航：用普通对象顶替 location，跳转后按目标地址改写，再渲染登录页
    const location = { ...window.location, pathname: '/audit-tasks', search: '?page=2', href: '' };
    vi.stubGlobal('location', location);
    redirectToLoginOnUnauthorized();
    const target = new URL(location.href, 'http://localhost');
    location.pathname = target.pathname;
    location.search = target.search;

    renderLogin(target.pathname + target.search);
    expect(await screen.findByText(NOTICE)).toBeTruthy();
    expect(screen.getByText('重新登录后会回到之前的页面。')).toBeTruthy();
    expect(sessionStorage.length).toBe(0);
  });

  it('直接打开登录页没有这条提示', () => {
    renderLogin('/login');
    expect(screen.queryByText(NOTICE)).toBeNull();
  });
});
