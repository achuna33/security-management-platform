import { useMemo } from 'react';
import { useThemeTokens } from './useThemeTokens';
import { getBadgeStyles, type BadgeStyles } from '../themes/badgeStyles';

export function useBadgeStyles(): BadgeStyles {
  const tokens = useThemeTokens();
  return useMemo(() => getBadgeStyles(tokens), [tokens]);
}
