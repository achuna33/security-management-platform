import { clearAuthContext } from './authz';

/** 登录相关接口返回 401（如密码错误）时不应整页跳转 */
const AUTH_BYPASS_PREFIXES = ['/api/auth/'];

/**
 * 会话被 401 清除后留给登录页的一次性提示标记。
 * 用 sessionStorage：只在当前标签页、本次浏览会话内有效，不会串到别的标签页，也不会在下次打开浏览器时冒出来。
 */
const SESSION_EXPIRED_NOTICE_KEY = 'auth:session-expired-notice';

export function isAuthBypassApiPath(pathname: string): boolean {
  return AUTH_BYPASS_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

/**
 * 清除本地登录态并跳转登录页（已在登录页则只清态）。
 * 携带回跳地址（?redirect=当前路径+查询），登录成功后原路返回——
 * 长任务（AI 审计等）中途会话过期不再丢上下文。仅接受站内相对路径，防开放重定向。
 * 此前带着登录态被清除时，顺带给登录页留一条提示（TODO-241 / OPS-39）：
 * 否则用户只看到「回到登录页、没有任何报错」，容易误以为密码输错。
 */
export function redirectToLoginOnUnauthorized(): void {
  const hadSession = Boolean(localStorage.getItem('token'));
  clearAuthContext();
  if (window.location.pathname.startsWith('/login')) {
    return;
  }
  if (hadSession) {
    try {
      sessionStorage.setItem(SESSION_EXPIRED_NOTICE_KEY, '1');
    } catch {
      // 存储不可用（隐私模式等）时退化为不提示，不影响跳转
    }
  }
  const returnTo = window.location.pathname + window.location.search;
  const target = returnTo && returnTo !== '/'
    ? `/login?redirect=${encodeURIComponent(returnTo)}`
    : '/login';
  window.location.href = target;
}

/** 登录页取一次性提示：读到即清除，刷新登录页不会再出现。 */
export function consumeSessionExpiredNotice(): boolean {
  try {
    if (!sessionStorage.getItem(SESSION_EXPIRED_NOTICE_KEY)) {
      return false;
    }
    sessionStorage.removeItem(SESSION_EXPIRED_NOTICE_KEY);
    return true;
  } catch {
    return false;
  }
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
