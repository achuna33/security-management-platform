import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  applyCssVariables,
  DEFAULT_SKIN_ID,
  persistSkinId,
  readStoredSkinId,
  SKIN_REGISTRY,
  type SkinDefinition,
  type SkinId,
  type ThemeTokens,
} from '../themes';
import { fetchUserUiSkin, fetchSystemDefaultSkin, syncUserUiSkin } from '../services/themePreferences';

interface ThemeContextValue {
  skinId: SkinId;
  skin: SkinDefinition;
  tokens: ThemeTokens;
  setSkinId: (skinId: SkinId) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function resolveInitialSkinId(): SkinId {
  return readStoredSkinId() ?? DEFAULT_SKIN_ID;
}

export const ThemeProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [skinId, setSkinIdState] = useState<SkinId>(resolveInitialSkinId);
  const serverLoadedRef = useRef(false);
  const systemDefaultLoadedRef = useRef(false);

  const skin = SKIN_REGISTRY[skinId];
  const tokens = skin.tokens;

  const applySkin = useCallback((nextSkinId: SkinId) => {
    setSkinIdState(nextSkinId);
    persistSkinId(nextSkinId);
  }, []);

  const setSkinId = useCallback((nextSkinId: SkinId) => {
    applySkin(nextSkinId);
    syncUserUiSkin(nextSkinId);
  }, [applySkin]);

  // 无本地偏好时，从系统默认皮肤初始化（首次访问 / 登录页）
  useEffect(() => {
    if (systemDefaultLoadedRef.current || readStoredSkinId()) return;
    systemDefaultLoadedRef.current = true;
    fetchSystemDefaultSkin().then((systemSkin) => {
      if (systemSkin) applySkin(systemSkin);
    });
  }, [applySkin]);

  // 登录后从服务端加载皮肤偏好（服务端优先于 localStorage）
  useEffect(() => {
    const loadFromServer = () => {
      const token = localStorage.getItem('token');
      if (!token) return;
      fetchUserUiSkin().then((serverSkin) => {
        if (serverSkin) applySkin(serverSkin);
      });
    };

    if (!serverLoadedRef.current) {
      serverLoadedRef.current = true;
      loadFromServer();
    }

    const onLogin = () => loadFromServer();
    window.addEventListener('auth-login', onLogin);
    return () => window.removeEventListener('auth-login', onLogin);
  }, [applySkin]);

  useEffect(() => {
    applyCssVariables(skinId, tokens);
  }, [skinId, tokens]);

  const value = useMemo(
    () => ({
      skinId,
      skin,
      tokens,
      setSkinId,
    }),
    [skinId, skin, tokens, setSkinId],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
};

export function useThemeContext(): ThemeContextValue {
  const context = useContext(ThemeContext);
  if (!context) {
    throw new Error('useThemeContext must be used within ThemeProvider');
  }
  return context;
}

export { ThemeContext };
