import { useMemo } from 'react';
import { useThemeTokens } from './useThemeTokens';
import { getDefectAuditStyles, type DefectAuditStyles } from '../themes/defectAuditStyles';

export function useDefectAuditStyles(): DefectAuditStyles {
  const tokens = useThemeTokens();
  return useMemo(() => getDefectAuditStyles(tokens), [tokens]);
}

export function useThemeStyles() {
  const tokens = useThemeTokens();
  return tokens;
}
