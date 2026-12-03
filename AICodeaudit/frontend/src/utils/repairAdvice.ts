import type { DefectAuditRecord } from '../types/defectAudit';
import { parseAiAuditResult } from './aiAuditContent';

/**
 * 后端在规则没有修复建议时写入的占位句（含内部术语），不是给用户看的建议。
 * 见 FindingEvidencePersistenceService 对 recommendation 的兜底，以及各引擎工厂
 * （DefaultEngineFindingFactory 等）的缺省文案。比较时忽略首尾空白。
 */
const PLACEHOLDER_ADVICE = [
  '查看证据链并修复 Sink',
  '根据值流证据修复 Source 到 Sink 的传播路径',
  '参见规则描述中的修复建议。',
  '按 playbook 核对入口、鉴权、对象范围与副作用后修复。',
];

type RepairAdviceFields = Pick<DefectAuditRecord, 'recommendation' | 'title' | 'name' | 'ruleName'>;

/** AI 修复建议的来源：rule = 规则自带的建议；ai = 从 AI 审计结果回填。 */
export type RepairAdviceSource = 'rule' | 'ai';

export type PickedRepairAdvice = {
  text: string;
  source: RepairAdviceSource;
};

/** parseAiAuditResult 的返回里与本模块有关的部分。 */
export type AiParsedLike = { parsedJson?: Record<string, unknown> } | null | undefined;

/**
 * 修复建议是否值得显示。
 *
 * 默认引擎把规则名写进了修复建议字段（DefaultEngineFindingFactory），所以详情页的
 * 「修复建议」一度显示成「XPath 注入检测」这样的规则名。以下情况一律不算建议——
 * 宁可不显示，也不拿别的东西冒充：
 * - 空值；
 * - 等于规则名。优先用规则目录里的规则名集合比对（ruleNames）；这类记录的标题与
 *   漏洞名往往是自动生成的「类.方法:行.规则类型」，只和标题、漏洞名比会漏判。
 *   没有集合时退回与记录自身的标题 / 漏洞名 / 规则名字段比对；
 * - 只是后端的占位句（共 4 句，忽略首尾空白后比较）。
 */
export const hasRepairAdvice = (
  record: RepairAdviceFields,
  ruleNames?: ReadonlySet<string>
): boolean => {
  const advice = (record.recommendation ?? '').trim();
  if (!advice) {
    return false;
  }
  if (ruleNames?.has(advice)) {
    return false;
  }
  const notAdvice = [...PLACEHOLDER_ADVICE, record.title, record.name, record.ruleName]
    .map((value) => (value ?? '').trim())
    .filter(Boolean);
  return !notAdvice.includes(advice);
};

/** AI 修复建议的字段名：与 aiAuditContent.ts 的 FIELD_ALIASES.fix_suggestions 同源。 */
const AI_FIX_SUGGESTION_KEYS = ['fix_suggestions', '修复建议', '修复方案'];

/** 修复建议条目为对象时的正文字段名（模型偶发输出 [{file, suggestion}] 形态）。 */
const AI_FIX_ITEM_TEXT_KEYS = ['suggestion', 'suggestion_text', 'fix', 'text', 'description', '建议', '说明'];

const trimNonEmpty = (value: unknown): string => {
  if (value == null) return '';
  return typeof value === 'string' ? value.trim() : '';
};

const pickItemText = (item: unknown): string => {
  if (item == null || typeof item !== 'object' || Array.isArray(item)) {
    return trimNonEmpty(item);
  }
  const record = item as Record<string, unknown>;
  for (const key of AI_FIX_ITEM_TEXT_KEYS) {
    const text = trimNonEmpty(record[key]);
    if (text) return text;
  }
  return '';
};

/** 把 AI 的 fix_suggestions（字符串 / 数组 / 对象数组）规整成分号分隔的一段文字；没有返回空串。 */
const joinFixSuggestions = (value: unknown): string => {
  if (Array.isArray(value)) {
    return value.map(pickItemText).filter(Boolean).join('；');
  }
  return pickItemText(value);
};

const isPlaceholder = (text: string): boolean =>
  PLACEHOLDER_ADVICE.some((placeholder) => placeholder.trim() === text);

/** 一段候选文字是否算「修复建议」：占位句、规则名都不算。 */
const isRealAdvice = (text: string, ruleNames?: ReadonlySet<string>): boolean =>
  text.length > 0 && !isPlaceholder(text) && !(ruleNames?.has(text) ?? false);

/** 聚合结果里取代表路径的嵌套 JSON：优先 representativePathId 指向的路径，其次首个「存在漏洞」路径。 */
const representativePathJson = (json: Record<string, unknown>): Record<string, unknown> | null => {
  const rows = json.pathResults;
  if (!Array.isArray(rows)) {
    return null;
  }
  const recordRows = rows.filter(
    (row): row is Record<string, unknown> =>
      row != null && typeof row === 'object' && !Array.isArray(row)
  );
  const representativeId = json.representativePathId;
  const pick = (row: Record<string, unknown>): Record<string, unknown> | null => {
    const nested = parseAiAuditResult(trimNonEmpty(row.aiAuditResult));
    return nested?.parsedJson ?? null;
  };
  if (representativeId != null) {
    const matched = recordRows.find((row) => row.pathId === representativeId || row.id === representativeId);
    if (matched) {
      return pick(matched);
    }
  }
  for (const row of recordRows) {
    const nested = pick(row);
    if (nested && trimNonEmpty(nested.is_vulnerable).includes('存在漏洞')) {
      return nested;
    }
  }
  return null;
};

/**
 * 从 AI 审计结果里取修复建议（`fix_suggestions` 或其别名「修复建议」「修复方案」）。
 *
 * 单路径结果取顶层字段；聚合结果（pathResults）顶层不提升修复建议，取代表路径的
 * 嵌套字段。条目本身是占位句或规则名时同样不算建议。
 */
export const extractAiFixSuggestions = (
  aiParsed?: AiParsedLike,
  ruleNames?: ReadonlySet<string>
): string | null => {
  const json = aiParsed?.parsedJson;
  if (!json) {
    return null;
  }
  const candidates: Array<{ json: Record<string, unknown> }> = [{ json }];
  const representative = representativePathJson(json);
  if (representative) {
    candidates.push({ json: representative });
  }
  for (const candidate of candidates) {
    for (const key of AI_FIX_SUGGESTION_KEYS) {
      if (candidate.json[key] == null) continue;
      const text = joinFixSuggestions(candidate.json[key]);
      if (isRealAdvice(text, ruleNames)) {
        return text;
      }
    }
  }
  return null;
};

/**
 * 详情页「修复建议」一行显示什么。
 *
 * 规则建议有效就用它（source=rule）；否则若 AI 审计结果里有修复建议，回填 AI 的
 * （source=ai，界面须标「AI 生成，未经人工确认」）；都没有返回 null，整行不显示。
 *
 * @param record    漏洞行（recommendation / 标题 / 规则名）
 * @param aiParsed  parseAiAuditResult(aiAuditResult) 的返回
 * @param ruleNames 规则目录里的规则名集合；缺省时只与记录自身字段比对
 */
export const pickRepairAdvice = (
  record: RepairAdviceFields,
  aiParsed?: AiParsedLike,
  ruleNames?: ReadonlySet<string>
): PickedRepairAdvice | null => {
  const ruleAdvice = (record.recommendation ?? '').trim();
  if (ruleAdvice && hasRepairAdvice(record, ruleNames)) {
    return { text: ruleAdvice, source: 'rule' };
  }
  const aiAdvice = extractAiFixSuggestions(aiParsed, ruleNames);
  return aiAdvice ? { text: aiAdvice, source: 'ai' } : null;
};
