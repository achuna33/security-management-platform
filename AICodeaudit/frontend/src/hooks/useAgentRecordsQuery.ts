import { useCallback, useEffect, useState } from 'react';
import { get } from '../utils/api';

/** 只读轮询：切换运行后丢弃迟到响应；上一请求结束后才安排下一次刷新。 */
export function useAgentRecordsQuery<T>(url: string | null, refreshMs = 0) {
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<{
    url: string | null; data?: T; error?: string; loading: boolean;
  }>({ url: null, loading: false });
  const refresh = useCallback(() => setRevision((value) => value + 1), []);

  useEffect(() => {
    if (!url) return;
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      setState((previous) => ({
        url, data: previous.url === url ? previous.data : undefined, loading: true,
      }));
      try {
        const data = await get<T>(url);
        if (active) setState({ url, data, loading: false });
      } catch (error) {
        if (active) setState((previous) => ({
          url, data: previous.url === url ? previous.data : undefined, loading: false,
          error: error instanceof Error ? error.message : '加载记录失败',
        }));
      } finally {
        if (active && refreshMs > 0) timer = setTimeout(() => { void load(); }, refreshMs);
      }
    };
    void load();
    return () => { active = false; if (timer) clearTimeout(timer); };
  }, [url, refreshMs, revision]);

  const current = state.url === url ? state : { data: undefined, error: undefined, loading: Boolean(url) };
  return { ...current, refresh };
}
