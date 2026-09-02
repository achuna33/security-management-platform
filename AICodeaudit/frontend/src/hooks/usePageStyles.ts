import { useMemo } from 'react';
import { useThemeTokens } from './useThemeTokens';
import { getPageStyles, type PageStyles } from '../themes/pageStyles';

export function usePageStyles(): PageStyles {
  const tokens = useThemeTokens();
  return useMemo(() => getPageStyles(tokens), [tokens]);
}
