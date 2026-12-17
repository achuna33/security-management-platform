/**
 * 批量审计会话「回放行」的整理纯函数（2026-12-17 工作台整改 E2 / E3）。
 *
 * 预算熔断的批次会有上百条「⏭️ 缺陷 #N 跳过：……」回放行，把真正的结论淹掉；
 * 这里只按文本识别跳过行并把成串的同原因行折成一组，是否展开由界面决定。
 */

/** 文本里的跳过行：返回缺陷号与原因；不是跳过行返回 null */
export const isSkippedReplayText = (text: string): { defectId: string; reason: string } | null => {
  const m = /^⏭\ufe0f?\s*缺陷\s*#(\d+)\s*跳过\s*[：:]\s*(.*)$/u.exec(text.trim());
  return m ? { defectId: m[1], reason: m[2].trim() } : null;
};

export type SkippedGroupRow<T> = {
  kind: 'skipped-group';
  key: string;
  /** 组内各行的跳过原因（同组相同） */
  reason: string;
  rows: T[];
};

/** 低于这个条数的跳过行照常逐行显示 */
export const SKIPPED_GROUP_MIN = 3;

/** 后端对同一原因有两种写法（「批次 token 预算耗尽…」与「组会话熔断：批次 token 预算耗尽…」），归一后再分组 */
const normalizeReason = (reason: string): string => reason.replace(/^[\u4e00-\u9fa5]{2,8}熔断[：:]\s*/, '').trim();

/**
 * 把回放行（kind=replay）里的跳过行按原因折成分组行：同一原因共 ≥ MIN 条的折成一组
 * （组放在该原因第一次出现的位置），不足的照常逐行显示；其余行原样、原序保留。
 *
 * 不要求相邻：并发审计时跳过行与结论行交错出现，只折相邻的几乎折不动。
 * 只认 kind=replay，实时事件行等不受影响。
 */
export const collapseSkippedRows = <T extends { kind: string; key: string; text?: string }>(
  items: T[],
  minRun = SKIPPED_GROUP_MIN,
): Array<T | SkippedGroupRow<T>> => {
  const reasonOf = (item: T): string | null => {
    if (item.kind !== 'replay' || item.text == null) return null;
    const skipped = isSkippedReplayText(item.text);
    return skipped ? normalizeReason(skipped.reason) : null;
  };
  const totals = new Map<string, number>();
  for (const item of items) {
    const reason = reasonOf(item);
    if (reason != null) totals.set(reason, (totals.get(reason) ?? 0) + 1);
  }
  const out: Array<T | SkippedGroupRow<T>> = [];
  const groups = new Map<string, SkippedGroupRow<T>>();
  for (const item of items) {
    const reason = reasonOf(item);
    if (reason == null || (totals.get(reason) ?? 0) < minRun) {
      out.push(item);
      continue;
    }
    let group = groups.get(reason);
    if (group == null) {
      group = { kind: 'skipped-group', key: `skip-group-${item.key}`, reason, rows: [] };
      groups.set(reason, group);
      out.push(group);
    }
    group.rows.push(item);
  }
  return out;
};

/**
 * 批次涉及的漏洞数：取作业状态 resultSummary（JSON 字符串）里 defects 的条数。
 * 旧批次摘要没有该字段、或还没生成摘要（运行中）时返回 null，界面不显示。
 */
export const batchDefectCount = (resultSummary?: string | null): number | null => {
  if (!resultSummary) return null;
  try {
    const parsed: unknown = JSON.parse(resultSummary);
    const defects = parsed != null && typeof parsed === 'object' && Array.isArray((parsed as { defects?: unknown }).defects)
      ? ((parsed as { defects: unknown[] }).defects)
      : null;
    return defects == null ? null : defects.length;
  } catch {
    return null;
  }
};
