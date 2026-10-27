/** 嵌入 AICodeaudit 子系统时的运行时配置 */

export const VULN_OPS_PARENT_ORIGIN_KEY = 'vuln_ops_parent_origin';
export const VULN_OPS_APP_PREFIX = '/vuln-ops-app';

export function getRouterBasename(): string | undefined {
  if (typeof window === 'undefined') {
    return undefined;
  }
  const pathname = window.location.pathname;
  return pathname === VULN_OPS_APP_PREFIX || pathname.startsWith(`${VULN_OPS_APP_PREFIX}/`)
    ? VULN_OPS_APP_PREFIX
    : undefined;
}

/**
 * 应用相对路径 → 浏览器绝对路径。嵌入模式下 window.location.href 赋值不受
 * Router basename 影响，裸 "/login" 会整页跳出 /vuln-ops-app 前缀、
 * 落到主系统 SPA 形成「应用嵌应用」（历史 BUG，I1）——所有整页跳转必须走本函数。
 */
export function toAbsoluteAppPath(path: string): string {
  const basename = getRouterBasename();
  if (!basename) {
    return path;
  }
  return `${basename}${path.startsWith('/') ? path : `/${path}`}`;
}

export function getAppPathname(): string {
  if (typeof window === 'undefined') {
    return '/';
  }
  const basename = getRouterBasename();
  if (!basename) {
    return window.location.pathname;
  }
  return window.location.pathname.slice(basename.length) || '/';
}

export function isEmbeddedMode(): boolean {
  if (typeof window === 'undefined') {
    return false;
  }
  const params = new URLSearchParams(window.location.search);
  if (params.get('embedded') === '1') {
    return true;
  }
  try {
    return window.self !== window.top;
  } catch {
    return true;
  }
}

export function getAuthTokenPrefix(): string {
  return isEmbeddedMode() ? 'vuln_ops_' : '';
}

export function getApiBaseUrl(): string {
  if (import.meta.env.VITE_API_BASE_URL) {
    return String(import.meta.env.VITE_API_BASE_URL);
  }
  return isEmbeddedMode() ? '/vuln-ops-api' : '/api';
}

export function appendEmbeddedQuery(path: string): string {
  if (!isEmbeddedMode()) {
    return path;
  }
  const hashIndex = path.indexOf('#');
  const hash = hashIndex >= 0 ? path.slice(hashIndex) : '';
  const pathWithoutHash = hashIndex >= 0 ? path.slice(0, hashIndex) : path;
  const [pathname, search = ''] = pathWithoutHash.split('?');
  const params = new URLSearchParams(search);
  params.set('embedded', '1');
  const query = params.toString();
  return `${pathname}${query ? `?${query}` : ''}${hash}`;
}

export function getEmbeddedLoginPath(): string {
  return buildEmbeddedLoginPath();
}

function getCurrentLocationPath(): string {
  if (typeof window === 'undefined') {
    return '/dashboard';
  }
  return `${getAppPathname()}${window.location.search}${window.location.hash}`;
}

function normalizeEmbeddedRedirectTarget(target: string | null): string | null {
  if (!target) {
    return null;
  }
  const trimmed = target.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('://')) {
    return null;
  }
  return trimmed;
}

export function resolveEmbeddedRedirectTarget(fallbackTarget = '/dashboard'): string {
  if (typeof window === 'undefined') {
    return fallbackTarget;
  }
  const params = new URLSearchParams(window.location.search);
  const explicitTarget = normalizeEmbeddedRedirectTarget(params.get('redirect'));
  if (explicitTarget) {
    return explicitTarget;
  }
  if (getAppPathname() !== '/login') {
    return getCurrentLocationPath();
  }
  return fallbackTarget;
}

export function buildEmbeddedLoginPath(redirectTarget?: string): string {
  const target = normalizeEmbeddedRedirectTarget(redirectTarget || resolveEmbeddedRedirectTarget());
  const loginPath = appendEmbeddedQuery('/login');
  if (!target) {
    return loginPath;
  }
  const separator = loginPath.includes('?') ? '&' : '?';
  return `${loginPath}${separator}redirect=${encodeURIComponent(target)}`;
}

export function notifyParentNavigation(pathname: string, search: string) {
  if (!isEmbeddedMode() || typeof window === 'undefined') {
    return;
  }
  const path = `${pathname}${search || ''}`;
  window.parent.postMessage(
    {
      type: 'vuln-ops-navigate',
      path,
    },
    '*'
  );
}

export function notifyParentReady(pathname: string, search: string) {
  if (!isEmbeddedMode() || typeof window === 'undefined') {
    return;
  }
  const path = `${pathname}${search || ''}`;
  window.parent.postMessage(
    {
      type: 'vuln-ops-ready',
      path,
    },
    '*'
  );
}

export type SastContextParams = {
  sastProjectId: string | null;
  sastProjectName: string | null;
  sastSystemId: string | null;
  sastSystemName: string | null;
  sastTaskId: string | null;
};

export function getSastContextFromSearchParams(searchParams: URLSearchParams): SastContextParams {
  return {
    sastProjectId: searchParams.get('sastProjectId'),
    sastProjectName: searchParams.get('sastProjectName'),
    sastSystemId: searchParams.get('sastSystemId'),
    sastSystemName: searchParams.get('sastSystemName'),
    sastTaskId: searchParams.get('sastTaskId'),
  };
}

export function hasSastContext(context: SastContextParams): boolean {
  return Boolean(context.sastProjectId || context.sastSystemId);
}
