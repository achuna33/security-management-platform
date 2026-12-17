/**
 * 批量 AI 审计进度（每轮审计一个实例）。
 *
 * SSE `processing` 事件的 `current` 是后端「派发序号」而不是完成数：并发审计时多个
 * 漏洞同时在跑，各自在 extracting/llm/saving 阶段上报自己的序号，事件交错后序号
 * 忽大忽小；批末补审轮还沿用主轮原序号。直接当进度展示就会出现「进度回退」。
 *
 * 口径：后端发 `completed`（目标结算完成数）时以其为准，`processing` 不再推进进度；
 * 旧后端不发 `completed` 时退化为「派发序号取历史最大」，同样只增不减。
 */
export type HitDefectsProgress = { current: number; total: number };

export function createHitDefectsProgressTracker() {
  let value: HitDefectsProgress = { current: 0, total: 0 };
  let completedSeen = false;

  const assign = (next: HitDefectsProgress): HitDefectsProgress => {
    value = next;
    return { ...value };
  };

  return {
    current: (): HitDefectsProgress => ({ ...value }),

    setTotal: (total: number): HitDefectsProgress =>
      assign(total > 0 ? { current: value.current, total } : { ...value }),

    onProcessing: (rawCurrent: number, total: number): HitDefectsProgress => {
      const bounded = total > 0 ? Math.min(Math.max(rawCurrent, 0), total) : Math.max(rawCurrent, 0);
      const sameBatch = total > 0 && total === value.total;
      const next = completedSeen
        ? value.current
        : sameBatch
          ? Math.max(value.current, bounded)
          : bounded;
      return assign({ current: next, total: total > 0 ? total : value.total });
    },

    onCompleted: (completed: number, total: number): HitDefectsProgress => {
      completedSeen = true;
      const safeTotal = total > 0 ? total : value.total;
      const safeCompleted = safeTotal > 0 ? Math.min(Math.max(completed, 0), safeTotal) : Math.max(completed, 0);
      return assign({ current: Math.max(value.current, safeCompleted), total: safeTotal });
    },
  };
}

export type HitDefectsProgressTracker = ReturnType<typeof createHitDefectsProgressTracker>;
