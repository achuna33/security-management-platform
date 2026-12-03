/**
 * 后端原文里的内部词 → 用户语言。
 *
 * 概览的"技术细节"折叠区、扫描任务列表、任务监控、执行步骤条共用这一张替换表：
 * 同一句后端原文在四个地方不该有四种说法。只用于"技术细节"类原文，
 * 各处明细区一律用自己的用户语言标签。
 */
const TECHNICAL_REPLACEMENTS: Array<[RegExp, string]> = [
  [/INV-1\s*通过/g, '必检项已全部处置'],
  [/INV-1\s*未过/g, '仍有必检项未处置'],
  [/(?<![\w-])sinks?(?![\w-])/gi, '危险操作'],
  [/(?<![\w-])workers?(?![\w-])/gi, '分析进程'],
  [/(?<![\w-])CLI(?![\w-])/g, '命令行'],
  [/(?<![\w-])JVM(?![\w-])/g, '平台运行时'],
  [/落库/g, '保存'],
  [/兼容分片/g, '批次'],
  [/分片/g, '批次'],
  [/投影/g, '视图'],
  [/覆盖债务/g, '未完成的分析'],
  [/黑板/g, '调用图'],
  [/修边/g, '调用链补全'],
  [/\bpass\s+\d+\s*\/\s*\d+/gi, ''],
  [/\bINV-\d+\b/g, ''],
];

export const humanizeTechnicalText = (text?: string | null): string => {
  let out = String(text ?? '');
  for (const [pattern, replacement] of TECHNICAL_REPLACEMENTS) {
    out = out.replace(pattern, replacement);
  }
  return out.replace(/\s{2,}/g, ' ').trim();
};
