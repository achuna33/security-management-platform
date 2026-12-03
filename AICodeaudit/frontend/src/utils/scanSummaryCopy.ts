/**
 * 扫描完成通知里「代码漏洞」一句的取数口径。
 *
 * persistedCount 是入库的漏洞数；candidateCount 是引擎原始候选数（含被判定已净化 / 不可达、
 * 只留证据的项）。只有「候选多于入库」才解释差额——两者相等、候选数缺失或更小时都不解释。
 * 主数字一律用入库数，它才是漏洞列表里能看到的条数。
 *
 * 此前的写法是「两数不等就解释差额」，而台账口径下候选数可能是 0，实机出现过
 * 「确认漏洞 4 条（检出候选 0 条，其中 -4 条经判定已净化/不可达，仅留证据）」。
 */
export const describeScanSastCounts = ({
  candidateCount,
  persistedCount,
}: {
  candidateCount: number;
  persistedCount: number | null;
}): string => {
  const candidates = Number.isFinite(candidateCount) ? Math.max(0, Math.trunc(candidateCount)) : 0;
  if (persistedCount == null || !Number.isFinite(persistedCount)) {
    return `代码漏洞 ${candidates} 条`;
  }
  const persisted = Math.max(0, Math.trunc(persistedCount));
  const filteredOut = candidates - persisted;
  if (filteredOut > 0) {
    // v2 设计 §7：主数字是入库数，「另报」的是被判定拦截的差额，不写「候选」这个内部词
    return `代码漏洞 ${persisted} 条（引擎另报 ${filteredOut} 条线索，经判定已净化或不可达，仅留证据）`;
  }
  return `代码漏洞 ${persisted} 条`;
};
