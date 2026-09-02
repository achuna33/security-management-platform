import React, { useMemo, type ReactNode } from 'react';
import { ConfigProvider } from 'antd';
import { useThemeContext } from '../contexts/ThemeContext';
import { toAntdTheme } from '../themes';

interface AppThemeProvidersProps {
  children: ReactNode;
}

const AppThemeProviders: React.FC<AppThemeProvidersProps> = ({ children }) => {
  const { tokens } = useThemeContext();
  const antdTheme = useMemo(() => toAntdTheme(tokens), [tokens]);

  return <ConfigProvider theme={antdTheme}>{children}</ConfigProvider>;
};

export default AppThemeProviders;
