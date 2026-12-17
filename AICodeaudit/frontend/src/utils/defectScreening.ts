/**
 * 漏洞甄别口径与「看证据」的衔接。
 *
 * 项目关闭 AI 审计时，需 LLM 鉴别的 SAST 候选不在结果列表里展示（SAST 判不了这类问题，
 * 展示即误导）；但「漏洞」页的队列读的是台账，照样列出它们——那是人工判定的入口。
 * 两边口径不同，队列里看得到的那一行可能在结果列表里不存在，打开它的证据就会落空
 * （抽屉空白，处置后自动跳下一条也停在原地）。所以被口径隐藏的行另存一份，定位时按需补回。
 */
import type { DefectAuditRecord } from '../types/defectAudit';

/** 定位目标：快照行 id 或台账 id，至少有一个。 */
export type ScreeningLocateTarget = { findingId: number | null; snapshotId?: number | null };

/** 按甄别口径把一页漏洞行拆成「列表里展示的」和「被口径隐藏的」。AI 审计开启时不隐藏任何行。 */
export const splitByScreening = (
  rows: DefectAuditRecord[],
  aiAuditEnabled: boolean,
): { visible: DefectAuditRecord[]; hidden: DefectAuditRecord[] } => {
  if (aiAuditEnabled) return { visible: rows, hidden: [] };
  const visible: DefectAuditRecord[] = [];
  const hidden: DefectAuditRecord[] = [];
  for (const row of rows) {
    (row.requiresLlmScreening ? hidden : visible).push(row);
  }
  return { visible, hidden };
};

/**
 * 在被口径隐藏的行里找定位目标，找不到返回 undefined。
 * 与页面的定位顺序一致：先按快照行 id，再按台账 id。
 */
export const findScreeningHiddenRow = (
  hidden: DefectAuditRecord[],
  target: ScreeningLocateTarget,
): DefectAuditRecord | undefined =>
  hidden.find((row) => (
    (target.snapshotId != null && row.id === target.snapshotId)
    || (target.findingId != null && row.findingId === target.findingId)
  ));

/**
 * 刷新后继续留在列表里的隐藏行：只留之前因「看证据」补回过的，并换成新数据。
 * 返回的 id 集合用于回写记录（新数据里已经没有的就不再记）。
 */
export const keepPulledScreeningHidden = (
  hidden: DefectAuditRecord[],
  pulledIds: ReadonlySet<number>,
): { rows: DefectAuditRecord[]; ids: Set<number> } => {
  const rows = hidden.filter((row) => pulledIds.has(row.id));
  return { rows, ids: new Set(rows.map((row) => row.id)) };
};
