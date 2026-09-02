import { getApiBaseUrl } from '../config/embedConfig';
import { getAccessToken } from './authStorage';

/**
 * Rewrite stored `/api/...` paths to the active API base.
 * Embedded mode uses `/vuln-ops-api`; standalone keeps `/api`.
 */
export function rewriteApiUrl(url?: string | null): string {
  if (!url) {
    return '';
  }
  const trimmed = url.trim();
  if (!trimmed) {
    return '';
  }

  const apiBase = (getApiBaseUrl() || '/api').replace(/\/$/, '');

  if (trimmed.startsWith('/api/')) {
    return `${apiBase}${trimmed.slice(4)}`;
  }

  // Legacy absolute paths that still point at the host `/api` prefix while embedded.
  if (apiBase !== '/api' && typeof window !== 'undefined') {
    try {
      const parsed = new URL(trimmed, window.location.origin);
      if (parsed.origin === window.location.origin && parsed.pathname.startsWith('/api/')) {
        parsed.pathname = `${apiBase}${parsed.pathname.slice(4)}`;
        return `${parsed.pathname}${parsed.search}${parsed.hash}`;
      }
    } catch {
      // keep original
    }
  }

  return trimmed;
}

function isProtectedImageUrl(url: string): boolean {
  return url.includes('/api/files/image/') || /\/files\/image\//.test(url);
}

/**
 * Resolve image URLs for <img> tags:
 * 1) rewrite `/api` → `/vuln-ops-api` when embedded
 * 2) append JWT (`access_token`) because <img> cannot send Authorization headers
 */
export function withAccessToken(url?: string | null): string {
  if (!url) {
    return '';
  }
  const rewritten = rewriteApiUrl(url);
  if (!isProtectedImageUrl(url) && !isProtectedImageUrl(rewritten)) {
    return rewritten;
  }
  if (rewritten.includes('access_token=')) {
    return rewritten;
  }
  const token = getAccessToken();
  if (!token) {
    return rewritten;
  }
  const sep = rewritten.includes('?') ? '&' : '?';
  return `${rewritten}${sep}access_token=${encodeURIComponent(token)}`;
}
