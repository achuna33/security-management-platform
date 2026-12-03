/**
 * 让表格区域填满视口剩余高度：虚拟滚动需要一个确定的像素高度。
 *
 * 不用写死的偏移量——量的是元素在文档里的绝对位置，宿主页的页头高一点矮一点都自适应。
 * 只在挂载、窗口尺寸变化和调用方指定的时机（布局变了）重新量，不跟随滚动，
 * 避免「滚动 → 变高 → 再滚动」的回环。
 */
import { useLayoutEffect, useRef, useState } from 'react';
import type { RefObject } from 'react';

export const useFillHeight = <T extends HTMLElement>(options: {
  /** 元素下方要预留的高度（底栏、内边距）。 */
  reserve: number;
  min: number;
  max?: number;
  /** 布局可能变化的时机：任一值变化就重新量一次。 */
  remeasureKey?: unknown;
}): [RefObject<T | null>, number] => {
  const { reserve, min, max, remeasureKey } = options;
  const ref = useRef<T | null>(null);
  const [height, setHeight] = useState(min);

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const measure = (): void => {
      if (!ref.current) return;
      const top = ref.current.getBoundingClientRect().top + window.scrollY;
      let next = Math.floor(window.innerHeight - top - reserve);
      if (max != null) next = Math.min(max, next);
      setHeight(Math.max(min, next));
    };
    measure();
    window.addEventListener('resize', measure);
    return () => window.removeEventListener('resize', measure);
  }, [reserve, min, max, remeasureKey]);

  return [ref, height];
};
