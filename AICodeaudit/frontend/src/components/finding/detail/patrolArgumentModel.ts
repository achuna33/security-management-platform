/** 从调用图信封的 crossStreamMerge.entries 里找出被并入的巡检入口（文件 + 方法）。 */
export const findMergedPatrolEntry = (callGraph?: string | null): { file: string; methodName: string } | null => {
  const raw = typeof callGraph === 'string' ? callGraph : '';
  if (!raw) return null;
  try {
    const envelope = JSON.parse(raw) as {
      crossStreamMerge?: { entries?: Array<{ discoverySource?: string; file?: string; methodName?: string }> };
    };
    const entry = (envelope.crossStreamMerge?.entries ?? []).find(
      (item) => (item.discoverySource ?? '').toUpperCase() === 'LLM' && item.file && item.methodName,
    );
    return entry?.file && entry.methodName ? { file: entry.file, methodName: entry.methodName } : null;
  } catch {
    // 信封损坏按无双源处理
    return null;
  }
};
