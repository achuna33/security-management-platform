/** 嵌入 AICodeaudit 子系统时的运行时配置 */

export const VULN_OPS_PARENT_ORIGIN_KEY = 'vuln_ops_parent_origin';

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
  return appendEmbeddedQuery('/login');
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
