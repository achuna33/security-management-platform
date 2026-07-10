import React from 'react';

/** 简约文档图标，与系统蓝紫渐变风格一致 */
const DocsIcon: React.FC<{ size?: number; className?: string }> = ({ size = 18, className }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 24 24"
    fill="none"
    className={className}
    aria-hidden
  >
    <defs>
      <linearGradient id="docs-icon-gradient" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stopColor="#1890ff" />
        <stop offset="100%" stopColor="#722ed1" />
      </linearGradient>
    </defs>
    <rect x="4" y="3" width="14" height="18" rx="2" stroke="url(#docs-icon-gradient)" strokeWidth="1.6" />
    <path d="M8 8h6M8 12h6M8 16h4" stroke="url(#docs-icon-gradient)" strokeWidth="1.6" strokeLinecap="round" />
    <path
      d="M18 7v13a2 2 0 0 0 2-2V9l-2-2z"
      stroke="url(#docs-icon-gradient)"
      strokeWidth="1.6"
      strokeLinejoin="round"
    />
  </svg>
);

export default DocsIcon;
