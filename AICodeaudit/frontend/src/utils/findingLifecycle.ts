/**
 * 台账生命周期（TODO-235）：待复核列表的证据文案。
 *
 * 证据来自后端的缺席证据分级——「这次没报出」只是线索，两版之间落点文件/依赖包有没有变化
 * 才是「真修复」与「检测丢失」的区分依据。列表上要让复核人看得到这个依据。
 */
export type AbsenceEvidenceFields = {
  lastAbsentTaskId?: number | null;
  absentCount?: number | null;
  absenceEvidenceLabel?: string | null;
};

/** 把证据拼成一行说明；没有任何证据时返回空串，调用方据此不渲染。 */
export function formatAbsenceEvidence(item: AbsenceEvidenceFields): string {
  const parts: string[] = [];
  if (item.lastAbsentTaskId) {
    parts.push(`缺席于任务 #${item.lastAbsentTaskId}`);
  }
  if (item.absenceEvidenceLabel) {
    parts.push(item.absenceEvidenceLabel);
  }
  if (item.absentCount && item.absentCount > 1) {
    parts.push(`连续 ${item.absentCount} 次`);
  }
  return parts.join(' · ');
}

/** 驳回原因长度上限（后端写入台账备注与活动日志） */
export const REJECT_REASON_MAX_LENGTH = 500;

/** 去掉首尾空白；空白原因视为「未填写」，不随后端请求发送。 */
export function normalizeRejectReason(reason: string): string {
  return reason.trim().slice(0, REJECT_REASON_MAX_LENGTH);
}
