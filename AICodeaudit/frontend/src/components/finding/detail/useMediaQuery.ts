import { useEffect, useState } from 'react';

/**
 * 媒体查询订阅（matchMedia）。服务端渲染或没有 window 时按 false 处理。
 * 详情面板用它判断「宽度 ≥ 1440px 走两栏」。
 */
export const useMediaQuery = (query: string): boolean => {
  const [matches, setMatches] = useState<boolean>(() =>
    typeof window === 'undefined' || typeof window.matchMedia !== 'function'
      ? false
      : window.matchMedia(query).matches
  );

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mql = window.matchMedia(query);
    const onChange = (event: MediaQueryListEvent) => setMatches(event.matches);
    // 挂载后窗口可能已经变了：以当前值为准
    if (mql.matches !== matches) {
      setMatches(mql.matches);
    }
    mql.addEventListener('change', onChange);
    return () => mql.removeEventListener('change', onChange);
    // matches 只用于首帧对齐，不作为依赖：订阅本身只跟 query 走
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query]);

  return matches;
};
