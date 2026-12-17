/**
 * AI 审计工作台「记住上次选的系统 / 项目」（2026-12-17 工作台整改 B4）。
 *
 * 只在用户手动选择时写入；从「开始审计」等带项目参数进入时不读它（那类入口已指定项目）。
 */

export type AiAuditLastSelection = { systemId: string; projectId: string };

export const AI_AUDIT_LAST_SELECTION_KEY = 'ai_audit_last_selection';

export const serializeAiAuditLastSelection = (selection: AiAuditLastSelection): string =>
  JSON.stringify({ systemId: String(selection.systemId ?? ''), projectId: String(selection.projectId ?? '') });

/** 解析本地记录；结构不完整（非 JSON / 缺字段 / 类型不对 / 系统为空）一律视为没有记录 */
export const readAiAuditLastSelection = (raw: string | null): AiAuditLastSelection | null => {
  if (!raw) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (parsed == null || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const record = parsed as Record<string, unknown>;
  const { systemId, projectId } = record;
  if (typeof systemId !== 'string' || systemId === '' || typeof projectId !== 'string') return null;
  return { systemId, projectId };
};

export const loadAiAuditLastSelection = (): AiAuditLastSelection | null => {
  try {
    return readAiAuditLastSelection(localStorage.getItem(AI_AUDIT_LAST_SELECTION_KEY));
  } catch {
    return null;
  }
};

export const saveAiAuditLastSelection = (selection: AiAuditLastSelection): void => {
  try {
    localStorage.setItem(AI_AUDIT_LAST_SELECTION_KEY, serializeAiAuditLastSelection(selection));
  } catch {
    // 隐私模式等存储不可用：记不住就算了，不影响本次使用
  }
};
