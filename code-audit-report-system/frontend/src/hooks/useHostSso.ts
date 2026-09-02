import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { appendEmbeddedQuery, isEmbeddedMode, resolveEmbeddedRedirectTarget } from '../config/embedConfig';
import { authApi } from '../services/api';
import { getAccessToken, saveAuthTokens } from '../utils/authStorage';
import { listenForHostAuthToken, requestHostAuthToken } from '../utils/hostAuthBridge';

export type SsoStatus = 'idle' | 'pending' | 'success' | 'failed';

let ssoAttempted = false;
let sharedStatus: SsoStatus = 'idle';
const listeners = new Set<(status: SsoStatus) => void>();

const setSharedStatus = (status: SsoStatus) => {
  sharedStatus = status;
  listeners.forEach((fn) => fn(status));
};

/**
 * In embed mode, exchange AICodeaudit host JWT for vuln-ops tokens via /auth/sso.
 * Singleton: safe to call from multiple components.
 */
export function useHostSso() {
  const navigate = useNavigate();
  const [status, setStatus] = useState<SsoStatus>(() => {
    if (!isEmbeddedMode()) {
      return 'idle';
    }
    if (getAccessToken()) {
      return 'success';
    }
    return sharedStatus === 'idle' ? 'pending' : sharedStatus;
  });

  useEffect(() => {
    const listener = (next: SsoStatus) => setStatus(next);
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  }, []);

  useEffect(() => {
    if (!isEmbeddedMode() || getAccessToken() || ssoAttempted) {
      return;
    }
    ssoAttempted = true;
    setSharedStatus('pending');

    const exchange = async (hostToken: string) => {
      try {
        const response = await authApi.sso(hostToken);
        saveAuthTokens({
          token: response.token,
          refreshToken: response.refreshToken,
          expiresIn: response.expiresIn ?? 604800,
        });
        setSharedStatus('success');
        try {
          const user = await authApi.getCurrentUser();
          if (user?.forcePasswordChange) {
            navigate(appendEmbeddedQuery('/force-password-change'), { replace: true });
            return;
          }
          const fallback = user?.role === 'developer' ? '/vulnerabilities/my' : '/dashboard';
          navigate(appendEmbeddedQuery(resolveEmbeddedRedirectTarget(fallback)), {
            replace: true,
          });
        } catch {
          navigate(appendEmbeddedQuery(resolveEmbeddedRedirectTarget('/dashboard')), { replace: true });
        }
      } catch {
        setSharedStatus('failed');
      }
    };

    const cleanup = listenForHostAuthToken(exchange);
    requestHostAuthToken();

    return cleanup;
  }, [navigate]);

  return status;
}
