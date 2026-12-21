/**
 * AI 审计批次收尾时的页面提示（纯函数，工作队列 / 漏洞审计页 / AI 审计页共用）。
 *
 * 按后端给的真实终态归类，不再只看失败数：批次以 failed 收尾时（如 INV-1 门禁未过）目标可能
 * 全部审成功，只看 failedCount 会显示成「AI 审计完成」；整批被同缺陷互斥跳过时一条结论都没
 * 生成，也不该是一条绿色的「完成」。
 */

/** 同缺陷互斥跳过的事件码（后端 skipped 事件的 code）。 */
export const AI_AUDIT_IN_FLIGHT_CODE = 'DEFECT_AUDIT_IN_FLIGHT';

/** audit_done 负载里与收尾提示有关的字段（HitDefectsDonePayload 的子集）。 */
export type AiRunDonePayload = {
  total?: number;
  processed?: number;
  skippedCount?: number;
  failedCount?: number;
  status?: string;
  reason?: string;
};

/** 页面自己按事件累计的计数（终态负载没给时兜底）。 */
export type AiRunCounts = {
  done: number;
  failed: number;
  skipped: number;
  /** 其中因为「正在被另一审计任务处理」被跳过的条数 */
  skippedInFlight?: number;
};

export type AiRunSettleNotice = { level: 'success' | 'warning' | 'info'; text: string };

/**
 * 页面自己按终态事件累计的计数（终态负载没给数字时兜底；「互斥跳过」更是只有事件里带原因码）。
 * 只认本批快照里的事件，其余原样返回。调用方要把返回值同时写回收尾结算读的那个对象和展示用的
 * state——只更新 state 的话，结算时读到的还是发起时的 0。
 */
export type AiRunEventKind = 'done' | 'failed' | 'skipped';

export function applyAiRunEvent<T extends AiRunCounts & { snapshotIds: number[] }>(
  run: T,
  defectId: number | undefined,
  kind: AiRunEventKind,
  code?: string,
): T {
  if (defectId == null || !run.snapshotIds.includes(defectId)) return run;
  if (kind === 'done') return { ...run, done: run.done + 1 };
  if (kind === 'failed') return { ...run, failed: run.failed + 1 };
  return {
    ...run,
    skipped: run.skipped + 1,
    skippedInFlight: (run.skippedInFlight ?? 0) + (code === AI_AUDIT_IN_FLIGHT_CODE ? 1 : 0),
  };
}

/** 批次未完成的原因：后端随终态给了就原文转述；旧后端的终态里没有原因时给通用说明。 */
export const describeIncompleteBatch = (payload?: Pick<AiRunDonePayload, 'reason'> | null): string =>
  payload?.reason?.trim() || '有必检项未完成审计';

/**
 * 点名审计一条都没进候选（终态 total=0）。候选取自项目当前引擎最近一次成功扫描任务里的行，
 * 点名的漏洞如果是别的扫描任务的行，就一条都不会审——这不是「没有可审计的条目」，要说清楚原因。
 * 单漏洞点名时后面再补一句：面板里留着的是上一次的审计记录。
 */
export const namedAuditOutOfScopeText = (subject = '该漏洞'): string =>
  `${subject}不在当前候选范围，本次没有发起审计${subject === '该漏洞' ? '；面板里显示的是上一次的审计记录' : ''}`;

export const isNamedAuditOutOfScope = (payload?: AiRunDonePayload | null): boolean =>
  payload != null
  && payload.total === 0
  && (payload.processed ?? 0) === 0
  && (payload.skippedCount ?? 0) === 0
  && (payload.failedCount ?? 0) === 0
  && payload.status !== 'failed';

export function describeAiRunSettle(counts: AiRunCounts, payload?: AiRunDonePayload | null): AiRunSettleNotice {
  const done = payload?.processed ?? counts.done;
  const failed = payload?.failedCount ?? counts.failed;
  const skipped = payload?.skippedCount ?? counts.skipped;

  if (payload?.status === 'failed') {
    return {
      level: 'warning',
      text: `AI 审计未完成：完成 ${done}，失败 ${failed}，跳过 ${skipped}。${describeIncompleteBatch(payload)}`,
    };
  }
  if (isNamedAuditOutOfScope(payload) && counts.done === 0 && counts.skipped === 0) {
    // 页面自己数到过跳过事件（旧后端把互斥跳过也报成 total=0）时不算「不在候选范围」
    return { level: 'warning', text: namedAuditOutOfScopeText('所选漏洞') };
  }
  if (failed > 0) {
    return { level: 'warning', text: `AI 审计结束：完成 ${done}，失败 ${failed}，跳过 ${skipped}` };
  }
  if (done > 0) {
    return { level: 'success', text: `AI 审计完成：完成 ${done}${skipped > 0 ? `，跳过 ${skipped}` : ''}` };
  }
  if ((counts.skippedInFlight ?? 0) > 0 && (counts.skippedInFlight ?? 0) >= counts.skipped) {
    // 一条都没审、全是互斥跳过。条数以终态负载为准；旧后端这种批次报 0，退回页面自己数的事件数
    const held = Math.max(skipped, counts.skippedInFlight ?? 0);
    return { level: 'warning', text: `AI 审计被跳过：${held} 条正在被另一审计任务处理，请等它结束后重试` };
  }
  if (skipped > 0) {
    return {
      level: 'warning',
      text: `AI 审计结束，${skipped} 条被跳过（可能缺少调用链/代码帧），未生成新的 AI 审计结果`,
    };
  }
  return { level: 'info', text: 'AI 审计结束，未生成新的 AI 审计结果' };
}
