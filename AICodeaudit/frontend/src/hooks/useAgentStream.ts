import { useRef, useCallback, useEffect } from 'react';

interface StreamEvent {
  event?: string;
  thinking?: string;
  answer?: string;
  message?: string;
  status?: string;
  error?: string;
}

interface UseSSEOptions {
  onMessage?: (event: StreamEvent) => void;
  onComplete?: () => void;
  onError?: (error: string) => void;
}

export const useAgentStream = () => {
  const eventSourceRef = useRef<EventSource | null>(null);

  const connect = useCallback((
    type: string,
    slink: string,
    stack: string,
    code: string,
    options: UseSSEOptions = {},
    context?: { systemId?: string | number; projectId?: string | number }
  ) => {
    disconnect();

    const token = localStorage.getItem('token');
    const params = new URLSearchParams({
      type,
      slink,
      stack,
      code,
    });
    if (token) {
      params.append('token', token);
    }
    if (context?.systemId) {
      params.append('systemId', String(context.systemId));
    }
    if (context?.projectId) {
      params.append('projectId', String(context.projectId));
    }

    const url = `/api/ai-audit/stream-chat?${params.toString()}`;
    const eventSource = new EventSource(url);
    eventSourceRef.current = eventSource;

    eventSource.addEventListener('message', (event) => {
      try {
        const data = JSON.parse(event.data) as StreamEvent;
        options.onMessage?.(data);
      } catch (err) {
        console.error('Failed to parse SSE message:', err);
      }
    });

    eventSource.addEventListener('complete', (event) => {
      try {
        options.onComplete?.();
        disconnect();
      } catch (err) {
        console.error('Failed to handle complete event:', err);
      }
    });

    eventSource.addEventListener('error', (event: MessageEvent) => {
      try {
        const data = JSON.parse(event.data) as StreamEvent;
        options.onError?.(data.error || 'Unknown error');
        disconnect();
      } catch (err) {
        console.error('Failed to handle error event:', err);
      }
    });

    eventSource.onerror = (err) => {
      // CONNECTING = 正在重连（短暂网络抖动），忽略；CLOSED = 连接已彻底断开，终止
      if (eventSource.readyState === EventSource.CONNECTING) return;
      console.error('SSE connection error:', err);
      options.onError?.('SSE 连接中断');
      disconnect();
    };

    return eventSource;
  }, []);

  const disconnect = useCallback(() => {
    if (eventSourceRef.current) {
      eventSourceRef.current.close();
      eventSourceRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      disconnect();
    };
  }, [disconnect]);

  return { connect, disconnect };
};

export default useAgentStream;
