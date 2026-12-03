/**
 * /defect-audit 的深链定位参数。
 * - findingId：漏洞台账 id（漏洞编号 AVUL-SAST-00016679 里的数字）；
 * - snapshotId：快照行 id（本次扫描结果里那一行的 id）。
 * 两个至少带一个；都不是正整数时视为没有定位意图。
 */
export type LocateTarget = { findingId: number | null; snapshotId?: number | null };

const parsePositiveIntParam = (raw: string | null): number | null => {
  const value = Number(raw);
  return raw && Number.isInteger(value) && value > 0 ? value : null;
};

export const parseLocateTarget = (params: URLSearchParams): LocateTarget | null => {
  const findingId = parsePositiveIntParam(params.get('findingId'));
  const snapshotId = parsePositiveIntParam(params.get('snapshotId'));
  if (findingId == null && snapshotId == null) return null;
  return { findingId, snapshotId };
};

/** 找不到目标时提示里列出的参数：`findingId=…`、`snapshotId=…`（只列实际带的） */
export const describeLocateParams = (target: LocateTarget): string =>
  [
    target.snapshotId != null ? `snapshotId=${target.snapshotId}` : null,
    target.findingId != null ? `findingId=${target.findingId}` : null,
  ]
    .filter(Boolean)
    .join('、');
