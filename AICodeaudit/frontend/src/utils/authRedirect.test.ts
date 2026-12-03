import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { consumeSessionExpiredNotice, redirectToLoginOnUnauthorized } from './authRedirect';

// jsdom 不实现导航：用一个普通对象顶替 location，既控制当前地址，也能读到「跳转目标」
const stubLocation = (pathname: string, search = '') => {
  const stub = { ...window.location, pathname, search, href: '' };
  vi.stubGlobal('location', stub);
  return stub;
};

describe('会话被 401 清除时留给登录页的提示（TODO-241 / OPS-39）', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('带着登录态在业务页被清除：留一条一次性提示，并带回跳地址', () => {
    localStorage.setItem('token', 't');
    const location = stubLocation('/audit-tasks', '?page=2');
    redirectToLoginOnUnauthorized();

    expect(localStorage.getItem('token')).toBeNull();
    expect(location.href).toBe('/login?redirect=%2Faudit-tasks%3Fpage%3D2');
    expect(consumeSessionExpiredNotice()).toBe(true);
    expect(consumeSessionExpiredNotice()).toBe(false);
  });

  it('本来就没有登录态（匿名请求被拒）：不留提示', () => {
    stubLocation('/license');
    redirectToLoginOnUnauthorized();

    expect(consumeSessionExpiredNotice()).toBe(false);
  });

  it('已经在登录页上（如登录页加载时的匿名请求被拒）：只清态、不留提示', () => {
    localStorage.setItem('token', 't');
    const location = stubLocation('/login');
    redirectToLoginOnUnauthorized();

    expect(localStorage.getItem('token')).toBeNull();
    expect(location.href).toBe('');
    expect(consumeSessionExpiredNotice()).toBe(false);
  });
});
