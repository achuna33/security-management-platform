export type SkinId = 'default-light' | 'default-dark' | 'soft-light';

export type ThemeMode = 'light' | 'dark';

export type CodeHighlightTheme = 'vscDarkPlus' | 'oneLight' | 'ghcolors';

export interface RiskColorSet {
  fg: string;
  bg: string;
  border: string;
}

export interface LineHighlightSet {
  bg: string;
  border: string;
  inset: string;
}

export interface ThemeTokens {
  mode: ThemeMode;
  color: {
    primary: string;
    primaryHover: string;
    secondary: string;
    bg: {
      page: string;
      surface: string;
      elevated: string;
      overlay: string;
      muted: string;
    };
    text: {
      primary: string;
      secondary: string;
      tertiary: string;
      inverse: string;
    };
    border: {
      default: string;
      subtle: string;
      divider: string;
    };
    status: {
      error: string;
      warning: string;
      success: string;
      info: string;
    };
    risk: {
      critical: RiskColorSet;
      high: RiskColorSet;
      medium: RiskColorSet;
      low: RiskColorSet;
    };
    accent: {
      warning: string;
      success: string;
    };
    interactive: {
      selectedBg: string;
      selectedBorder: string;
      hoverBg: string;
    };
  };
  effect: {
    glassBlur: string;
    shadowSm: string;
    shadowMd: string;
    gradientPrimary: string;
    gradientBg: string;
    gradientAccent: string;
  };
  code: {
    theme: CodeHighlightTheme;
    bg: string;
    lineHighlight: {
      primary: LineHighlightSet;
      secondary: LineHighlightSet;
    };
  };
  graph: {
    nodeBg: string;
    edgeColor: string;
    bg: string;
    border: string;
    panelBg: string;
    gridColor: string;
  };
  radius: {
    sm: number;
    md: number;
    lg: number;
  };
}

export interface SkinDefinition {
  id: SkinId;
  label: string;
  description: string;
  mode: ThemeMode;
  tokens: ThemeTokens;
}

export const SKIN_STORAGE_KEY = 'ui.skin';

export const DEFAULT_SKIN_ID: SkinId = 'default-light';
