import { isAuthBypassApiPath, redirectToLoginOnUnauthorized } from './authRedirect';
import { invalidateLicenseStatusCache, isLicenseError } from './license';

const LICENSE_PUBLIC_PATHS = new Set(['/license', '/login']);

/** 与后端 LicenseBypassRegistry 对齐，这些接口 403 不应触发授权页跳转 */
const LICENSE_BYPASS_PREFIXES = ['/api/auth/', '/api/system/ui-icon'];
const LICENSE_BYPASS_EXACT = new Set([
  '/api/license/status',
  '/api/license/upload',
  '/api/system/ui-config',
]);

function resolveRequestPath(input: RequestInfo | URL): string {
  if (typeof input === 'string') {
    try {
      return new URL(input, window.location.origin).pathname;
    } catch {
      return input.split('?')[0];
    }
  }
  if (input instanceof URL) {
    return input.pathname;
  }
  try {
    return new URL(input.url).pathname;
  } catch {
    return input.url.split('?')[0];
  }
}

export function isLicenseBypassApiPath(pathname: string): boolean {
  if (LICENSE_BYPASS_EXACT.has(pathname)) {
    return true;
  }
  return LICENSE_BYPASS_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

/** 后端返回 LICENSE_REQUIRED 时跳转授权页；返回 true 表示已处理跳转 */
export function redirectToLicenseIfRequired(body: unknown): boolean {
  if (!isLicenseError(body)) {
    return false;
  }
  if (LICENSE_PUBLIC_PATHS.has(window.location.pathname)) {
    return true;
  }
  invalidateLicenseStatusCache();
  window.location.href = '/license';
  return true;
}

/** 拦截所有 fetch：401 跳登录；403 + LICENSE_REQUIRED 跳授权页 */
export function installFetchLicenseGuard(): void {
  const originalFetch = window.fetch.bind(window);

  window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const response = await originalFetch(input, init);
    const pathname = resolveRequestPath(input);

    if (response.status === 401) {
      if (pathname.startsWith('/api/') && !isAuthBypassApiPath(pathname)) {
        redirectToLoginOnUnauthorized();
      }
      return response;
    }

    if (response.status !== 403) {
      return response;
    }

    if (!pathname.startsWith('/api/') || isLicenseBypassApiPath(pathname)) {
      return response;
    }

    try {
      const body = await response.clone().json();
      redirectToLicenseIfRequired(body);
    } catch {
      // ignore non-JSON bodies
    }

    return response;
  };
}
