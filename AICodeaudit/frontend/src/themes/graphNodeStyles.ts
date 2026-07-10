import type { ThemeTokens } from './types';

export function getCpgNodeColor(tokens: ThemeTokens, type: string): string {
  const { color } = tokens;
  const map: Record<string, string> = {
    CLASS: color.secondary,
    METHOD: color.status.success,
    VARIABLE: color.status.warning,
    CALL: color.status.error,
    FIELD: color.secondary,
    PARAMETER: color.accent.warning,
    LITERAL: color.text.tertiary,
    CONTROL_FLOW: color.status.info,
    DATA_FLOW: color.accent.warning,
  };
  return map[type] ?? color.text.tertiary;
}
