/** postMessage protocol for AICodeaudit ↔ vuln-ops SSO */

export const HOST_AUTH_MESSAGE_TYPE = 'aicodeaudit-auth';
export const HOST_AUTH_REQUEST_TYPE = 'aicodeaudit-auth-request';

export interface HostAuthMessage {
  type: typeof HOST_AUTH_MESSAGE_TYPE;
  token: string;
}

export function isHostAuthMessage(data: unknown): data is HostAuthMessage {
  if (!data || typeof data !== 'object') {
    return false;
  }
  const msg = data as Record<string, unknown>;
  return msg.type === HOST_AUTH_MESSAGE_TYPE && typeof msg.token === 'string' && msg.token.length > 0;
}

/** Request host JWT from parent frame (embed mode). */
export function requestHostAuthToken(): void {
  if (typeof window === 'undefined' || window.self === window.top) {
    return;
  }
  window.parent.postMessage({ type: HOST_AUTH_REQUEST_TYPE }, window.location.origin);
}

/** Listen for host JWT and invoke callback once a valid token arrives. */
export function listenForHostAuthToken(onToken: (token: string) => void): () => void {
  const handler = (event: MessageEvent) => {
    if (event.origin !== window.location.origin) {
      return;
    }
    if (isHostAuthMessage(event.data)) {
      onToken(event.data.token);
    }
  };
  window.addEventListener('message', handler);
  return () => window.removeEventListener('message', handler);
}
