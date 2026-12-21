/**
 * AI 审计抽屉里「模型设置」折叠行的说明文字（工作台整改第 30 条）。
 *
 * 抽屉里两个模型说的不是一回事，原来折叠行只写了后一个，看起来就像「设置 glm-4.5、实际用了 glm-5.3」：
 * - 本次审计使用的：审计结果里记下的模型（pathResults[].modelSnapshot）；
 * - 重新审计默认：在抽屉里点「重新审计」会带的模型，默认取扫描配置 → AI 审计的值，可以在抽屉里临时改选。
 */

export type AuditDrawerModelSummaryInput = {
  /** 本次审计实际使用的代码审计模型（带供应商时已拼好）；没有审计结果、或老结果没记模型时为空 */
  usedAuditModel?: string | null;
  /** 本次审计实际使用的 RAG 生成模型；没有为空 */
  usedRagModel?: string | null;
  /** 在抽屉里重新审计默认会带的模型（扫描配置 → AI 审计 的默认值）；未选择为空 */
  defaultAuditModel?: string | null;
  /** 重新审计默认会带的 RAG 模型；没有为空 */
  defaultRagModel?: string | null;
};

/** 模型展示名：带供应商时写成「模型 (供应商)」。 */
export const formatAuditModelLabel = (model?: string | null, provider?: string | null): string => {
  const name = model?.trim();
  if (!name) return '';
  const vendor = provider?.trim();
  return vendor ? `${name} (${vendor})` : name;
};

/**
 * 本次审计各路径实际使用的模型（按路径顺序去重；各路径用的模型不同时都列出来，用「 / 」隔开）。
 * 从台账行打开抽屉时 record 是不带模型的轻量行，模型只在各路径的审计结果里。
 */
export const auditModelsUsedOnPaths = <T>(
  paths: T[],
  modelOf: (path: T) => string | null | undefined,
  providerOf?: (path: T) => string | null | undefined,
): string => {
  const labels: string[] = [];
  for (const path of paths ?? []) {
    const label = formatAuditModelLabel(modelOf(path), providerOf ? providerOf(path) : null).trim();
    if (label && !labels.includes(label)) labels.push(label);
  }
  return labels.join(' / ');
};

const NO_MODEL = '未选择审计模型';

const ragSuffix = (ragModel?: string | null): string => {
  const rag = ragModel?.trim();
  return rag ? ` · RAG：${rag}` : '';
};

export const auditDrawerModelSummary = ({
  usedAuditModel,
  usedRagModel,
  defaultAuditModel,
  defaultRagModel,
}: AuditDrawerModelSummaryInput): string => {
  const used = usedAuditModel?.trim();
  const fallback = `${defaultAuditModel?.trim() || NO_MODEL}${ragSuffix(defaultRagModel)}`;
  if (!used) {
    // 没有可展示的「本次使用」：保持原来的写法，只说默认值
    return `${fallback}（默认跟随扫描配置，此处仅本次审计临时改选）`;
  }
  const sameModel = used === defaultAuditModel?.trim();
  if (sameModel) {
    return `本次审计使用 ${used}${ragSuffix(usedRagModel)}（重新审计默认同一模型，可临时改选）`;
  }
  return `本次审计使用 ${used}${ragSuffix(usedRagModel)} · 重新审计默认 ${fallback}（可临时改选）`;
};
