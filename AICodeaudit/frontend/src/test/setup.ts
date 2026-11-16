// vitest 全局 setup：jest-dom 匹配器（toBeInTheDocument 等）
import '@testing-library/jest-dom/vitest';

// jsdom 环境下 localStorage 可能缺席（authz 等模块依赖它读登录态）——内存 shim 兜底
interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
  clear(): void;
  key(index: number): string | null;
  readonly length: number;
}

function createMemoryStorage(): StorageLike {
  const store = new Map<string, string>();
  return {
    getItem: (key) => store.get(key) ?? null,
    setItem: (key, value) => store.set(key, String(value)),
    removeItem: (key) => store.delete(key),
    clear: () => store.clear(),
    key: (index) => Array.from(store.keys())[index] ?? null,
    get length() {
      return store.size;
    },
  };
}

const win = globalThis.window as (Window & { localStorage?: StorageLike }) | undefined;
if (win && !win.localStorage) {
  try {
    Object.defineProperty(win, 'localStorage', {
      value: createMemoryStorage(),
      configurable: true,
      writable: true,
    });
  } catch {
    // window.localStorage 不可重定义时退化为全局变量
    (globalThis as { localStorage?: StorageLike }).localStorage = createMemoryStorage();
  }
} else if (!win && !(globalThis as { localStorage?: StorageLike }).localStorage) {
  (globalThis as { localStorage?: StorageLike }).localStorage = createMemoryStorage();
}

// jsdom 无 matchMedia：antd 响应式监听（Grid/responsiveObserver）依赖——恒不匹配的静态 mock
if (win && typeof win.matchMedia !== 'function') {
  Object.defineProperty(win, 'matchMedia', {
    writable: true,
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => undefined,
      removeListener: () => undefined,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      dispatchEvent: () => false,
    }),
  });
}
