/**
 * 入口巡检批次状态 → 用户可读文案（共享口径）。
 * 此前覆盖视图 / 会话视图 / 双轨摘要带 / 摘要带四处各自呈现，摘要带还把
 * running / partial / failed 等内部码原样拼进文案——统一从这里翻译。
 * 未收录的状态原样兜底（新状态出现时不掩盖，便于发现漏配）。
 */

/** 批次状态码 → 中文标签（与后端 EntryPatrolJob 状态枚举对齐） */
export const PATROL_JOB_STATUS_LABEL: Record<string, string> = {
  running: '进行中',
  success: '已完成',
  partial: '部分完成',
  paused: '已暂停',
  failed: '失败',
  cancelled: '已取消',
};

/** 批次状态 → 中文标签（大小写不敏感；空值返回空串，未收录原样返回） */
export function patrolJobStatusLabel(status?: string | null): string {
  const raw = (status ?? '').trim();
  if (!raw) {
    return '';
  }
  return PATROL_JOB_STATUS_LABEL[raw.toLowerCase()] ?? raw;
}
