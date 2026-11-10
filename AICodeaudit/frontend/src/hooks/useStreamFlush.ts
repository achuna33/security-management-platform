/**
 * SSE 流式 chunk 合并节流（前端内存整改 P0，见《开发设计方案-前端大内容内存崩溃整改.md》§3.1）。
 *
 * 问题：流式链路（hit-defects / stream-chat）每个 SSE chunk 直接 setState，
 * 高频帧每次触发整数组/长字符串重建 + 全列表重渲染，是批量审计页面崩溃的放大器。
 *
 * 方案：chunk 先写入缓冲，定时（默认 120ms，约 8fps——打字机观感无感）合并 flush 一次。
 * 保序、不丢帧：flush/reset/dispose 都会强制清空缓冲；定时器惰性启动（首帧才计时），
 * 无流量时零开销。供 SSE 事件回调闭包直接使用，不绑死 React 状态形态。
 */

export interface StreamBuffer<T> {
  /** 追加一段 chunk；启动（或复用）定时器，到点合并 flush */
  push(chunk: T): void;
  /** 立即 flush 缓冲（终态/断流收口时调用，防尾部帧滞留） */
  flush(): void;
  /** 丢弃缓冲并停表（切换目标对象时用） */
  reset(): void;
  /** 停表并丢弃缓冲（组件卸载/连接关闭） */
  dispose(): void;
}

export const STREAM_FLUSH_INTERVAL_MS = 120;

export function createStreamBuffer<T>(
  flushFn: (pending: T[]) => void,
  intervalMs: number = STREAM_FLUSH_INTERVAL_MS,
): StreamBuffer<T> {
  let pending: T[] = [];
  let timer: number | null = null;

  const fire = () => {
    timer = null;
    if (pending.length === 0) return;
    const batch = pending;
    pending = [];
    flushFn(batch);
  };

  return {
    push(chunk: T) {
      pending.push(chunk);
      if (timer == null) {
        timer = window.setTimeout(fire, intervalMs);
      }
    },
    flush() {
      if (timer != null) {
        window.clearTimeout(timer);
        timer = null;
      }
      fire();
    },
    reset() {
      if (timer != null) {
        window.clearTimeout(timer);
        timer = null;
      }
      pending = [];
    },
    dispose() {
      this.reset();
    },
  };
}

/**
 * 按 key 聚合的多目标流缓冲（批量审计：多缺陷 thinking/answer 交错流）。
 * 每个 key 独立缓冲数组，同批 flush 时按 key 分组一次应用——保持「同一缺陷内 chunk 有序」
 * 的同时，不同缺陷的帧合进同一次 setState。
 */
export interface KeyedStreamBuffer<K, T> {
  push(key: K, chunk: T): void;
  /** 立即 flush 全部 key 的缓冲 */
  flush(): void;
  /** 丢弃指定 key 的缓冲（该缺陷终态后不再需要增量） */
  drop(key: K): void;
  /** 停表并丢弃全部缓冲 */
  dispose(): void;
}

export function createKeyedStreamBuffer<K, T>(
  flushFn: (grouped: Map<K, T[]>) => void,
  intervalMs: number = STREAM_FLUSH_INTERVAL_MS,
): KeyedStreamBuffer<K, T> {
  const buffers = new Map<K, T[]>();
  let timer: number | null = null;

  const fire = () => {
    timer = null;
    if (buffers.size === 0) return;
    const snapshot = new Map(buffers);
    buffers.clear();
    flushFn(snapshot);
  };

  const ensureTimer = () => {
    if (timer == null) {
      timer = window.setTimeout(fire, intervalMs);
    }
  };

  return {
    push(key: K, chunk: T) {
      const arr = buffers.get(key);
      if (arr) arr.push(chunk);
      else buffers.set(key, [chunk]);
      ensureTimer();
    },
    flush() {
      if (timer != null) {
        window.clearTimeout(timer);
        timer = null;
      }
      fire();
    },
    drop(key: K) {
      buffers.delete(key);
    },
    dispose() {
      if (timer != null) {
        window.clearTimeout(timer);
        timer = null;
      }
      buffers.clear();
    },
  };
}
