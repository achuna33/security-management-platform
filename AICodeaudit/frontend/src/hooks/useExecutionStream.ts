/**
 * 执行事件 SSE hook——订阅 /api/ai-audit/defects/{id}/execution/stream，
 * 把 turn/tool/done 增量事件回调给消费方（驱动 applyToolEvent 实时插入工具节点）。
 * active=false 或 defectId 为空时自动关闭；断线由浏览器 EventSource 自动重连，
 * 快照由轮询 /execution 兜底，本 hook 不做重试逻辑。
 */
import { useEffect } from 'react';
import { createAuthEventSource } from '../utils/api';
import type { ExecutionStreamEvent } from '../utils/executionSteps';

const SSE_EVENT_NAMES = ['hello', 'turn_start', 'tool_executed', 'turn_end', 'phase', 'done', 'conversation'] as const;

export function useExecutionStream(
  defectId: number | string | null | undefined,
  active: boolean,
  onEvent: (event: ExecutionStreamEvent) => void,
): void {
  useEffect(() => {
    if (!active || defectId == null || `${defectId}` === '') return;
    const source = createAuthEventSource(
      `/api/ai-audit/defects/${defectId}/execution/stream`,
    );
    const listeners: Array<[string, (e: MessageEvent) => void]> = [];
    for (const name of SSE_EVENT_NAMES) {
      const handler = (e: MessageEvent) => {
        if (name === 'hello') return;
        try {
          const parsed = JSON.parse(e.data) as ExecutionStreamEvent;
          if (parsed && parsed.type) {
            onEvent(parsed);
          }
        } catch {
          // 非 JSON 帧忽略
        }
      };
      source.addEventListener(name, handler as EventListener);
      listeners.push([name, handler]);
    }
    return () => {
      for (const [name, handler] of listeners) {
        source.removeEventListener(name, handler as EventListener);
      }
      source.close();
    };
    // onEvent 由消费方以 stable ref 包装；defectId/active 变更才重建连接
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [defectId, active]);
}
