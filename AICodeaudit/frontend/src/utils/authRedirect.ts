import { clearAuthContext } from './authz';

/** 登录相关接口返回 401（如密码错误）时不应整页跳转 */
const AUTH_BYPASS_PREFIXES = ['/api/auth/'];

export function isAuthBypassApiPath(pathname: string): boolean {
  return AUTH_BYPASS_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

/**
 * 清除本地登录态并跳转登录页（已在登录页则只清态）。
 * 携带回跳地址（?redirect=当前路径+查询），登录成功后原路返回——
 * 长任务（AI 审计等）中途会话过期不再丢上下文。仅接受站内相对路径，防开放重定向。
 */
export function redirectToLoginOnUnauthorized(): void {
  clearAuthContext();
  if (window.location.pathname.startsWith('/login')) {
    return;
  }
  const returnTo = window.location.pathname + window.location.search;
  const target = returnTo && returnTo !== '/'
    ? `/login?redirect=${encodeURIComponent(returnTo)}`
    : '/login';
  window.location.href = target;
}

/** 读取并校验回跳地址：仅站内相对路径（以 / 开头且非 // 协议相对），否则回首页。 */
export function popLoginRedirect(): string {
  try {
    const raw = new URLSearchParams(window.location.search).get('redirect');
    if (!raw) return '/';
    if (!raw.startsWith('/') || raw.startsWith('//') || raw.includes('://')) {
      return '/';
    }
    if (raw.startsWith('/login')) {
      return '/';
    }
    return raw;
  } catch {
    return '/';
  }
}
