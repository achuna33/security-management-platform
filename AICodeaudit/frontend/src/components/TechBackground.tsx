import React from 'react';
import { useThemeTokens } from '../hooks/useThemeTokens';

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
    >
      <div
        style={{
          position: 'absolute',
          top: 0,
          left: 0,
          width: '100%',
          height: '100%',
          backgroundImage: tokens.effect.gradientAccent,
          animation: 'theme-pulse 10s ease-in-out infinite',
        }}
      />
    </div>
  );
};

export default TechBackground;
