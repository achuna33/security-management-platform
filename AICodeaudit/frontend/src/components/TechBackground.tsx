import React from 'react';
import { useThemeTokens } from '../hooks/useThemeTokens';

/** 页面底层背景：纯色纸面，随皮肤 token 切换 */
const TechBackground: React.FC = () => {
  const tokens = useThemeTokens();

  return (
    <div
      style={{
        position: 'fixed',
        top: 0,
        left: 0,
        width: '100vw',
        height: '100vh',
        background: tokens.effect.gradientBg,
        overflow: 'visible',
        zIndex: -1,
        transition: 'background 0.25s ease',
      }}
    />
  );
};

export default TechBackground;
