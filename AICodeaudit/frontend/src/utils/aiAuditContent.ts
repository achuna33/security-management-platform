export type ParsedAiAuditContent = {
  thinking?: string;
  displayText: string;
  parsedJson?: Record<string, unknown>;
};

/** 兼容 <think> / <redacted_thinking> 推理标签（用字符拼接避免工具链改写标签字面量）。 */
const THINK_OPEN = '<' + 'think>';
const THINK_CLOSE = '</' + 'think>';
const REDACTED_OPEN = '<' + 'redacted_thinking>';
const REDACTED_CLOSE = '</' + 'redacted_thinking>';
const THINKING_RE = new RegExp(
  `(?:${escapeRegExp(THINK_OPEN)}[\\s\\S]*?${escapeRegExp(THINK_CLOSE)}|${escapeRegExp(REDACTED_OPEN)}[\\s\\S]*?${escapeRegExp(REDACTED_CLOSE)})`,
  'gi'
);
const THINKING_CAPTURE_RE = new RegExp(
  `(?:${escapeRegExp(THINK_OPEN)}([\\s\\S]*?)${escapeRegExp(THINK_CLOSE)}|${escapeRegExp(REDACTED_OPEN)}([\\s\\S]*?)${escapeRegExp(REDACTED_CLOSE)})`,
  'gi'
);
const CODE_FENCE_RE = /^```(?:json)?\s*\n?([\s\S]*?)\n?```$/i;
const IS_VULNERABLE_RE = /"is_vulnerable"\s*:\s*"((?:\\.|[^"\\])*)"/i;
const FIELD_ALIASES: Record<string, string[]> = {
  is_vulnerable: ['is_vulnerable', 'isVulnerable', '结论', '漏洞结论', '审计结论', '是否漏洞', '是否存在漏洞'],
  reason: ['reason', '原因', '分析原因', '判断原因'],
  evidence: ['evidence', '证据', '依据', '分析依据', '调用栈', '调用链详情'],
  recommendation: ['recommendation', '建议', '处置建议'],
  fix_suggestions: ['fix_suggestions', '修复建议', '修复方案'],
  exploitation_steps: ['exploitation_steps', 'exploitationSteps', '利用方式', '利用步骤', 'PoC', 'poc_steps', '复现步骤'],
  poc_http_request: ['poc_http_request', 'pocHttpRequest', 'HTTP请求数据包', '请求数据包', '原始请求'],
  severity: ['severity', '严重程度', '风险等级'],
  propagation_path: ['propagation_path', '传播路径', '调用路径'],
  core_risk_file: ['core_risk_file', '核心风险文件', '关键文件', '风险文件'],
  status: ['status', '状态'],
  method: ['method', '方法', '风险方法'],
};

const FIELD_ENTRIES = Object.entries(FIELD_ALIASES);

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function stripCodeFence(text: string): string {
  const trimmed = text.trim();
  const m = trimmed.match(CODE_FENCE_RE);
  return m ? m[1].trim() : trimmed;
}

function normalizeFieldLine(line: string): string {
  return line
    .replace(/^\s*[-*+]\s*/, '')
    .replace(/^\s*\d+[.)]\s*/, '')
    .replace(/^\s*#{1,6}\s*/, '')
    .replace(/\*\*/g, '')
    .replace(/__/g, '')
    .trim();
}

function matchFieldStart(line: string): { key: string; rest: string } | null {
  const normalized = normalizeFieldLine(line);
  for (const [key, aliases] of FIELD_ENTRIES) {
    for (const alias of aliases) {
      const re = new RegExp(`^${escapeRegExp(alias)}\\s*[:：]\\s*(.*)$`, 'i');
      const m = normalized.match(re);
      if (m) {
        return { key, rest: (m[1] || '').trim() };
      }
    }
  }
  return null;
}

function extractStructuredFieldsFromText(text: string): Record<string, unknown> | undefined {
  if (!text.trim()) return undefined;
  const lines = text.split(/\r?\n/);
  const result: Record<string, string> = {};
  let currentKey: string | null = null;
  let buffer: string[] = [];

  const flush = () => {
    if (!currentKey) return;
    const value = buffer.join('\n').trim();
    if (value && !result[currentKey]) {
      result[currentKey] = value;
    }
    currentKey = null;
    buffer = [];
  };

  for (const rawLine of lines) {
    const match = matchFieldStart(rawLine);
    if (match) {
      flush();
      currentKey = match.key;
      if (match.rest) {
        buffer.push(match.rest);
      }
      continue;
    }
    if (!currentKey) continue;
    const normalized = rawLine.trim();
    if (!normalized) {
      if (buffer.length > 0) {
        buffer.push('');
      }
      continue;
    }
    buffer.push(normalized);
  }
  flush();

  return Object.keys(result).length > 0 ? result : undefined;
}

function inferConclusionFromText(text: string): string | null {
  const normalized = text.trim();
  if (!normalized) return null;
  const reviewPatterns = [/需要人工复核/, /人工复核/, /needs_review/i, /needs review/i];
  const uncertainPatterns = [/还不确定/, /无法确认/, /需要更多代码/, /需要补充代码/, /insufficient context/i, /uncertain/i];
  const negativePatterns = [/不是漏洞/, /未发现漏洞/, /漏洞不成立/, /误报/, /false positive/i, /not vulnerable/i, /no vulnerability/i];
  const positivePatterns = [/存在漏洞/, /确认为漏洞/, /漏洞成立/, /是漏洞/, /可被利用/, /可以利用/, /vulnerable/i, /true positive/i];
  if (reviewPatterns.some((pattern) => pattern.test(normalized))) return '需要人工复核';
  if (uncertainPatterns.some((pattern) => pattern.test(normalized))) return '还不确定';
  if (negativePatterns.some((pattern) => pattern.test(normalized))) return '不是漏洞';
  if (positivePatterns.some((pattern) => pattern.test(normalized))) return '存在漏洞';
  return null;
}

/**
 * 解析 vulnerabilities.ai_audit_result 字段（兼容 JSON、markdown 代码块、思考标签）
 */
export function parseAiAuditResult(raw: string | null | undefined): ParsedAiAuditContent | null {
  if (raw == null || !raw.trim()) return null;

  const thinkingParts: string[] = [];
  let m: RegExpExecArray | null;
  const thinkRe = new RegExp(THINKING_CAPTURE_RE.source, 'gi');
  while ((m = thinkRe.exec(raw)) !== null) {
    const part = (m[1] || m[2] || '').trim();
    if (part) thinkingParts.push(part);
  }
  const thinking = thinkingParts.join('\n\n').trim();

  let body = raw.replace(THINKING_RE, '').trim();
  body = stripCodeFence(body);

  if (!body && thinking) {
    return { thinking, displayText: '' };
  }
  if (!body) return null;

  let parsedJson: Record<string, unknown> | undefined;
  try {
    if (body.startsWith('{') || body.startsWith('[')) {
      const parsed = JSON.parse(body) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        parsedJson = parsed as Record<string, unknown>;
      }
    }
  } catch {
    parsedJson = undefined;
  }

  if (!parsedJson) {
    const start = body.indexOf('{');
    const end = body.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        const parsed = JSON.parse(body.slice(start, end + 1)) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          parsedJson = parsed as Record<string, unknown>;
        }
      } catch {
        parsedJson = undefined;
      }
    }
  }

  const extractedFields = parsedJson ? undefined : extractStructuredFieldsFromText(body);
  if (!parsedJson && extractedFields) {
    parsedJson = extractedFields;
  }
  if (parsedJson && typeof parsedJson.is_vulnerable !== 'string') {
    const inferred = inferConclusionFromText(body);
    if (inferred) {
      parsedJson.is_vulnerable = inferred;
    }
  }

  const displayText = parsedJson
    ? body
    : body;

  return {
    thinking: thinking || undefined,
    displayText,
    parsedJson,
  };
}

function formatJsonAsText(obj: Record<string, unknown>): string {
  const lines: string[] = [];
  for (const [key, value] of Object.entries(obj)) {
    if (value == null) continue;
    if (typeof value === 'object') {
      lines.push(`${key}: ${JSON.stringify(value, null, 2)}`);
    } else {
      lines.push(`${key}: ${String(value)}`);
    }
  }
  return lines.length > 0 ? lines.join('\n') : JSON.stringify(obj, null, 2);
}

function extractIsVulnerableFromText(text: string): string | null {
  const m = text.match(IS_VULNERABLE_RE);
  if (!m?.[1]) return null;
  try {
    return JSON.parse(`"${m[1]}"`) as string;
  } catch {
    return m[1].trim() || null;
  }
}

export function extractAiAuditConclusion(
  aiAuditResult?: string | null,
  aiAuditConclusion?: string | null
): string | null {
  if (aiAuditConclusion?.trim()) {
    return aiAuditConclusion.trim();
  }
  const parsed = parseAiAuditResult(aiAuditResult);
  const isVulnerable = parsed?.parsedJson?.is_vulnerable ?? parsed?.parsedJson?.isVulnerable;
  if (typeof isVulnerable === 'string' && isVulnerable.trim()) {
    return isVulnerable.trim();
  }
  if (aiAuditResult?.trim()) {
    return extractIsVulnerableFromText(aiAuditResult) || inferConclusionFromText(aiAuditResult);
  }
  return null;
}

export function hasAiAuditContent(
  aiAuditResult?: string | null,
  aiAuditConclusion?: string | null
): boolean {
  return Boolean(
    extractAiAuditConclusion(aiAuditResult, aiAuditConclusion) ||
    (aiAuditResult && aiAuditResult.trim())
  );
}

/** 复核分桶码（TODO-121 S5c 透出）：守门改写的 JSON 带 review_reason_code；
 *  无码但结论为「需要人工复核」= 模型自请复核/中间态 → MODEL_UNCERTAIN；终局结论返回 null。 */
export function extractReviewReasonCode(
  aiAuditResult?: string | null,
  aiAuditConclusion?: string | null
): string | null {
  const parsed = parseAiAuditResult(aiAuditResult);
  const code = parsed?.parsedJson?.review_reason_code;
  if (typeof code === 'string' && code.trim()) {
    return code.trim();
  }
  const conclusion = extractAiAuditConclusion(aiAuditResult, aiAuditConclusion);
  if (conclusion && conclusion.includes('人工复核')) {
    return 'MODEL_UNCERTAIN';
  }
  return null;
}

/** 分桶码 → 前端短标签（中文）。TODO-198 单一化：码表移至 reviewReason.ts 并扩为
 *  后端 15 码并集（含 PATH_AUDIT_*、EXEMPT_CODE_ZONE 等 v2 桶码），此处同源 re-export。 */
export { REVIEW_REASON_LABELS } from './reviewReason';

export type ParsedStreamingThinkTags = {
  thinking: string;
  answer: string;
  thinkingDone: boolean;
};

/** 流式解析 think / redacted_thinking 标签，闭标签未到时将增量归入 thinking。 */
export function parseStreamingThinkTags(
  text: string,
  streamDone = false
): ParsedStreamingThinkTags {
  const startRe = /<(?:think|redacted_thinking)\b[^>]*>/i;
  const endRe = /<\/(?:think|redacted_thinking)>/i;
  const startMatch = text.match(startRe);
  if (!startMatch || startMatch.index == null) {
    return { thinking: '', answer: text, thinkingDone: true };
  }

  const startIdx = startMatch.index + startMatch[0].length;
  const endMatch = text.slice(startIdx).match(endRe);

  if (!endMatch || endMatch.index == null) {
    const thinkingBody = text.substring(startIdx);
    if (streamDone) {
      return { thinking: thinkingBody.trim(), answer: '', thinkingDone: true };
    }
    return { thinking: thinkingBody, answer: '', thinkingDone: false };
  }

  const endIdx = startIdx + endMatch.index;
  const thinking = text.substring(startIdx, endIdx).trim();
  const answer = text.substring(endIdx + endMatch[0].length).trim();
  return { thinking, answer, thinkingDone: true };
}
