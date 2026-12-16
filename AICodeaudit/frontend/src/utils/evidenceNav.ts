/**
 * 证据抽屉的连续处置（评审 B2 / C14）：「漏洞」页点开一条即看证据，
 * 抽屉带「上一条 / 下一条」，顺序就是队列当前看到的顺序。
 *
 * 队列（pages/WorkQueue.tsx）负责在打开时给出这份顺序；页签壳（pages/DefectAudit.tsx）负责翻页。
 */

export type OpenAuditTarget = { findingId: number; snapshotId?: number | null };

export type EvidenceNavItem = { findingId: number; snapshotId: number | null };

export type EvidenceNav = {
  items: EvidenceNavItem[];
  /** 当前条目在 items 里的下标。 */
  index: number;
  /** `list` = 队列里连续处置；`sample` = 批量处置前的抽样核对（不自动跳下一条）。 */
  kind: 'list' | 'sample';
};

export type OpenAuditHandler = (target: OpenAuditTarget, nav?: EvidenceNav) => void;

/** 翻页提示里写明快捷键：J 下一条、K 上一条（与 vi 方向一致）。 */
export const EVIDENCE_NAV_KEYS_HINT = '快捷键：J 下一条 · K 上一条';

export const prevNavItem = (nav: EvidenceNav): EvidenceNavItem | null =>
  nav.index > 0 ? nav.items[nav.index - 1] : null;

export const nextNavItem = (nav: EvidenceNav): EvidenceNavItem | null =>
  nav.index < nav.items.length - 1 ? nav.items[nav.index + 1] : null;

/** 焦点在输入框、下拉、可编辑区域里时不响应翻页快捷键。 */
export const isTypingTarget = (target: EventTarget | null): boolean => {
  const element = target as HTMLElement | null;
  if (!element || typeof element.closest !== 'function') return false;
  return element.closest('input, textarea, select, [contenteditable="true"], [role="textbox"], [role="combobox"]') != null;
};

/**
 * 处置完成后自动打开下一条的动作：确认、误报、已忽略、风险接受、采纳建议、标记已修复。
 * 指派、发起复测、重开、不认同 AI 不跳——人多半还要留在这一条上继续操作。
 */
export const AUTO_NEXT_DISPOSITIONS: ReadonlySet<string> = new Set([
  'confirm_assign',
  'false_positive',
  'ignored',
  'risk_accept',
  'accept_suggestion',
  'confirm_fixed',
  'manual_close',
]);
