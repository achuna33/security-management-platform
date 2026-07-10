import { clearAuthContext } from './authz';

/** 登录相关接口返回 401（如密码错误）时不应整页跳转 */
const AUTH_BYPASS_PREFIXES = ['/api/auth/'];

export function isAuthBypassApiPath(pathname: string): boolean {
  return AUTH_BYPASS_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

/** 清除本地登录态并跳转登录页（已在登录页则只清态） */
export function redirectToLoginOnUnauthorized(): void {
  clearAuthContext();
  if (!window.location.pathname.startsWith('/login')) {
    window.location.href = '/login';
  }
}
