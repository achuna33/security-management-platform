import { useThemeContext } from '../contexts/ThemeContext';
import type { ThemeTokens } from '../themes';

export function useThemeTokens(): ThemeTokens {
  return useThemeContext().tokens;
}

export function useSkin() {
  const { skinId, skin, setSkinId } = useThemeContext();
  return { skinId, skin, setSkinId };
}
