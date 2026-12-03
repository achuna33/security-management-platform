/**
 * 扫描任务页「AI 审计覆盖」块的用户可读文案：未覆盖项（auditSummary.unresolved）的类别中文映射。
 *
 * 类别码与后端 AuditSummaryValidator 的白名单一致（file / entry / branch / sink / dispatch /
 * dependency / archive / runtime）。后端新增类别时这里补一行；没映射的原样返回（mapped=false），
 * 渲染方降为次要颜色——不吞掉未覆盖项，覆盖诚实提示不能因为不认识类别而消失。
 */

export const UNRESOLVED_KIND_LABELS: Record<string, string> = {
  file: '未读完的文件',
  entry: '未覆盖的入口',
  branch: '未覆盖的分支',
  sink: '未分析的危险操作',
  dispatch: '未确认的调用关系',
  dependency: '未展开的依赖',
  archive: '未读取的制品',
  runtime: '运行时未能完成的部分',
};

export interface UnresolvedCopy {
  /** 类别的中文名；未映射时是原样的类别码 */
  kindLabel: string;
  /** 具体原因 / 标识；两者都没有时为「未说明」 */
  detail: string;
  /** false = 类别码没有中文映射，渲染方降为次要颜色 */
  mapped: boolean;
}

export function unresolvedKindLabel(kind?: string | null): { label: string; mapped: boolean } {
  const raw = (kind ?? '').trim();
  if (!raw) {
    return { label: '未覆盖的范围', mapped: true };
  }
  const label = UNRESOLVED_KIND_LABELS[raw.toLowerCase()];
  return label ? { label, mapped: true } : { label: raw, mapped: false };
}

/** 未覆盖项 → 「类别：原因」。原因优先于标识，标识优先于「未说明」。 */
export function describeUnresolvedItem(item?: {
  kind?: string;
  id?: string;
  reason?: string;
  nextAction?: string;
} | null): UnresolvedCopy {
  const kind = unresolvedKindLabel(item?.kind);
  const reason = (item?.reason ?? '').trim();
  const id = (item?.id ?? '').trim();
  return {
    kindLabel: kind.label,
    detail: reason || id || '未说明',
    mapped: kind.mapped,
  };
}
