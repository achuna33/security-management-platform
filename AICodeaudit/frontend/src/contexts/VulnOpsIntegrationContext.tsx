import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from 'react';
import { get, getToken } from '../utils/api';

interface VulnOpsIntegrationContextValue {
  configured: boolean;
  loading: boolean;
  refresh: () => Promise<void>;
}

const VulnOpsIntegrationContext = createContext<VulnOpsIntegrationContextValue>({
  configured: false,
  loading: true,
  refresh: async () => {},
});

export const VulnOpsIntegrationProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [configured, setConfigured] = useState(false);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    if (!getToken()) {
      setConfigured(false);
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const data = await get<{ configured: boolean }>(
        '/api/integrations/vuln-ops/system-mappings/status'
      );
      setConfigured(!!data.configured);
    } catch {
      setConfigured(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const onAuthUpdated = () => void refresh();
    const onIntegrationUpdated = () => void refresh();
    // 登录成功（登录页不整页刷新）后登录态才可用：此前在登录页加载时取不到状态、记为「未配置」，
    // 不重取的话整个会话里「漏洞运营」入口都是灰的（TODO-241 角色验证时发现）
    window.addEventListener('auth-login', onAuthUpdated);
    window.addEventListener('authz-updated', onAuthUpdated);
    window.addEventListener('vuln-ops-integration-updated', onIntegrationUpdated);
    return () => {
      window.removeEventListener('auth-login', onAuthUpdated);
      window.removeEventListener('authz-updated', onAuthUpdated);
      window.removeEventListener('vuln-ops-integration-updated', onIntegrationUpdated);
    };
  }, [refresh]);

  return (
    <VulnOpsIntegrationContext.Provider value={{ configured, loading, refresh }}>
      {children}
    </VulnOpsIntegrationContext.Provider>
  );
};

export function useVulnOpsIntegration(): VulnOpsIntegrationContextValue {
  return useContext(VulnOpsIntegrationContext);
}
