import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  DEFAULT_SYSTEM_ICON,
  DEFAULT_SYSTEM_TITLE,
  fetchUiConfig,
} from '../services/themePreferences';

interface UiBrandingContextValue {
  systemTitle: string;
  systemIconUrl: string;
  loading: boolean;
  refreshBranding: () => Promise<void>;
  applyBranding: (title: string, iconUrl: string) => void;
}

const UiBrandingContext = createContext<UiBrandingContextValue | null>(null);

function applyDocumentBranding(title: string, iconUrl: string) {
  document.title = title;
  let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
  if (!link) {
    link = document.createElement('link');
    link.rel = 'icon';
    document.head.appendChild(link);
  }
  link.href = iconUrl;
  if (iconUrl.endsWith('.svg') || iconUrl.includes('.svg?')) {
    link.type = 'image/svg+xml';
  } else if (iconUrl.endsWith('.png') || iconUrl.includes('.png') || iconUrl.includes('ui-icon')) {
    link.type = 'image/png';
  }
}

export const UiBrandingProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [systemTitle, setSystemTitle] = useState(DEFAULT_SYSTEM_TITLE);
  const [systemIconUrl, setSystemIconUrl] = useState(DEFAULT_SYSTEM_ICON);
  const [loading, setLoading] = useState(true);

  const applyBranding = useCallback((title: string, iconUrl: string) => {
    const nextTitle = title.trim() || DEFAULT_SYSTEM_TITLE;
    const nextIcon = iconUrl.trim() || DEFAULT_SYSTEM_ICON;
    setSystemTitle(nextTitle);
    setSystemIconUrl(nextIcon);
    applyDocumentBranding(nextTitle, nextIcon);
  }, []);

  const refreshBranding = useCallback(async () => {
    const config = await fetchUiConfig();
    applyBranding(config.systemTitle, config.systemIconUrl);
  }, [applyBranding]);

  useEffect(() => {
    refreshBranding().finally(() => setLoading(false));
  }, [refreshBranding]);

  const value = useMemo(
    () => ({ systemTitle, systemIconUrl, loading, refreshBranding, applyBranding }),
    [systemTitle, systemIconUrl, loading, refreshBranding, applyBranding],
  );

  return (
    <UiBrandingContext.Provider value={value}>
      {children}
    </UiBrandingContext.Provider>
  );
};

export function useUiBranding(): UiBrandingContextValue {
  const ctx = useContext(UiBrandingContext);
  if (!ctx) {
    throw new Error('useUiBranding must be used within UiBrandingProvider');
  }
  return ctx;
}
