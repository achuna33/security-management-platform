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
    window.addEventListener('authz-updated', onAuthUpdated);
    window.addEventListener('vuln-ops-integration-updated', onIntegrationUpdated);
    return () => {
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
