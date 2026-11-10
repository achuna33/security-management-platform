import React, { useState } from 'react';

/**
 * 折叠区惰性挂载（前端内存整改 P0，见《开发设计方案-前端大内容内存崩溃整改.md》§3.3）：
 * `<details>` 原生的写法里 children 无论是否展开都会进 DOM——长 thinking / 工具参数
 * 等大文本随消息数量线性堆积 DOM 文本节点，是页面崩溃的渲染层根因之一。
 * 此组件在首次展开前不挂载 children（视觉与原生 details 完全一致），展开过即保持挂载。
 */
const LazyDetails: React.FC<{
  summary: React.ReactNode;
  summaryStyle?: React.CSSProperties;
  open?: boolean;
  style?: React.CSSProperties;
  children: React.ReactNode;
}> = ({ summary, summaryStyle, open, style, children }) => {
  const [everOpened, setEverOpened] = useState(Boolean(open));
  return (
    <details
      open={open}
      style={style}
      onToggle={(e) => {
        if ((e.target as HTMLDetailsElement).open) setEverOpened(true);
      }}
    >
      <summary style={{ cursor: 'pointer', listStyle: 'none', userSelect: 'none', ...summaryStyle }}>
        {summary}
      </summary>
      {everOpened && children}
    </details>
  );
};

export default LazyDetails;
