import type { PanelMessage } from '../components/AIThinkingPanel.types';
import { get } from './api';
import { parseAiAuditResult } from './aiAuditContent';

export type DefectChatHistoryRow = {
  id?: number;
  role?: string;
  category?: string;
  content?: string;
  thinking?: string | null;
  timestamp?: string;
};

/** 去掉落库时加的「[漏洞#id] / [组件漏洞#id]」前缀 */
export function stripDefectMessagePrefix(content: string): string {
  return content.replace(/^\[(?:组件)?漏洞#\d+\]\s*/u, '').trim();
}

/**
 * 将超长审计 prompt 压缩为对话区可读的「用户提问」摘要。
 */
export function summarizeDefectAuditPrompt(raw: string): string {
  const text = stripDefectMessagePrefix(raw);
  if (!text) return '请对该漏洞进行 AI 安全审计，并给出是否漏洞的结论。';

  const typeMatch = text.match(/(?:漏洞类型|类型|Type)\s*[:：]\s*(.+)/i);
  const sinkMatch = text.match(/(?:Sink|汇聚点|危险点)\s*[:：]\s*(.+)/i);
  const nameMatch = text.match(/(?:漏洞名称|规则|Rule)\s*[:：]\s*(.+)/i);

  const lines: string[] = ['请对该漏洞进行 AI 安全审计，判断是否为真实漏洞，并给出结论与修复建议。'];
  if (nameMatch?.[1]) lines.push(`漏洞：${nameMatch[1].trim().slice(0, 120)}`);
  if (typeMatch?.[1]) lines.push(`类型：${typeMatch[1].trim().slice(0, 80)}`);
  if (sinkMatch?.[1]) lines.push(`Sink：${sinkMatch[1].trim().slice(0, 120)}`);

  // 若未能提取字段，给一段短摘要，避免把整份 prompt 塞进对话
  if (lines.length === 1) {
    const compact = text.replace(/\s+/g, ' ').trim();
    lines.push(compact.length > 180 ? `${compact.slice(0, 180)}…` : compact);
  }
  return lines.join('\n');
}

/**
 * 将助手原文拆成：思考过程 + 对话区正式回答。
 * 思考过程不进入对话正文；若仅有思考，则尝试从中提炼结论摘要。
 */
export function splitAssistantDialogue(raw: string, dbThinking?: string | null): {
  thinking?: string;
  answer?: string;
} {
  const text = stripDefectMessagePrefix(raw || '');
  const parsed = parseAiAuditResult(text);
  const fromDb = typeof dbThinking === 'string' && dbThinking.trim() ? dbThinking.trim() : '';
  let thinking = fromDb || parsed?.thinking || undefined;
  let answer = (parsed?.displayText || '').trim();

  // 有结构化结论字段时，对话区只展示结论卡片
  if (parsed?.parsedJson && Object.keys(parsed.parsedJson).length > 0) {
    const formatted = formatConclusionAnswer(parsed.parsedJson, '');
    if (formatted) {
      // 若正文是长推理 + 尾部 JSON，把非 JSON 部分并入思考
      const narrative = stripStructuredTail(answer);
      if (narrative && isLikelyReasoningNarrative(narrative)) {
        thinking = [thinking, narrative].filter(Boolean).join('\n\n').trim() || thinking;
      }
      answer = formatted;
    }
  } else if (answer && isLikelyReasoningNarrative(answer)) {
    // 无结构化结论、全文像逐步推理：整段进思考区，对话区给提示/短结论
    thinking = [thinking, answer].filter(Boolean).join('\n\n').trim() || thinking;
    const inferred = extractLooseConclusion(answer);
    answer = inferred
      ? `【审计结论】\n${inferred}\n\n（正式结构化结论未输出，以上由分析过程推断；完整推理见「深度思考」）`
      : '';
  }

  if (!answer && thinking) {
    const fromThinking = parseAiAuditResult(thinking);
    if (fromThinking?.parsedJson && Object.keys(fromThinking.parsedJson).length > 0) {
      answer = formatConclusionAnswer(fromThinking.parsedJson, fromThinking.displayText);
    } else {
      const inferred = extractLooseConclusion(thinking);
      answer = inferred
        ? `【审计结论】\n${inferred}\n\n（模型未输出正式结论结构，以上由思考内容推断；完整推理见「深度思考」）`
        : '模型未返回正式对话结论，仅有思考过程。请展开「深度思考」查看，或重新审计。';
    }
  }

  if (!answer && !thinking && text) {
    answer = text;
  }

  return {
    thinking: thinking || undefined,
    answer: answer || undefined,
  };
}

/** 去掉文末 JSON / 代码块，留下前面的叙述 */
function stripStructuredTail(text: string): string {
  if (!text) return '';
  const fence = text.search(/```(?:json)?/i);
  if (fence > 0) return text.slice(0, fence).trim();
  const brace = text.lastIndexOf('{');
  if (brace > 80) return text.slice(0, brace).trim();
  return '';
}

/**
 * 识别「逐步推理 / 角色扮演分析」长文，避免当成正式对话回答。
 */
function isLikelyReasoningNarrative(text: string): boolean {
  const t = text.trim();
  if (t.length < 120) return false;
  // 已是短结论结构则不算推理文
  if (/^\s*(\*\*)?(是否漏洞|审计结论|结论)\s*[:：]/m.test(t) && t.length < 800) {
    return false;
  }
  const signals = [
    /用户希望我/,
    /扮演.*(?:专家|审计)/,
    /我需要(?:分析|逐步|仔细)/,
    /让我(?:来|先|逐步)/,
    /首先(?:分析|看|检查)/,
    /接下来(?:分析|看)/,
    /Frame\s*\d+/i,
    /第\s*\d+\s*帧/,
    /调用栈.*分析/,
    /逐步分析/,
    /思考过程/,
  ];
  const hit = signals.filter((re) => re.test(t)).length;
  if (hit >= 1 && t.length > 200) return true;
  if (hit >= 2) return true;
  // 很长且没有 is_vulnerable 字段，也视为推理叙述
  if (t.length > 600 && !/"is_vulnerable"\s*:/i.test(t) && !/是否漏洞\s*[:：]/.test(t)) {
    return true;
  }
  return false;
}

function formatConclusionAnswer(
  json: Record<string, unknown>,
  fallbackBody: string
): string {
  const labels: Array<[string, string]> = [
    ['is_vulnerable', '是否漏洞'],
    ['isVulnerable', '是否漏洞'],
    ['propagation_path', '传播路径'],
    ['core_risk_file', '核心风险文件'],
    ['call_stack_details', '调用栈详情'],
    ['fix_suggestions', '修复建议'],
    ['status', '状态'],
    ['method', '相关方法'],
    ['reason', '原因'],
    ['evidence', '证据'],
    ['recommendation', '建议'],
    ['severity', '严重程度'],
  ];
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const [key, label] of labels) {
    const value = json[key];
    if (value == null) continue;
    const normKey = key.toLowerCase() === 'isvulnerable' ? 'is_vulnerable' : key;
    if (seen.has(normKey)) continue;
    seen.add(normKey);
    const text =
      typeof value === 'string'
        ? value.trim()
        : typeof value === 'object'
          ? JSON.stringify(value, null, 2)
          : String(value);
    if (!text) continue;
    lines.push(`**${label}**：${text}`);
  }
  if (lines.length > 0) return lines.join('\n\n');
  return fallbackBody.trim();
}

function extractLooseConclusion(text: string): string | null {
  const patterns = [
    /(?:结论|是否漏洞|is_vulnerable)\s*[:：]\s*([^\n]+)/i,
    /(存在漏洞[!！]?|不是漏洞[!！]?|还不确定[～~]?)/,
  ];
  for (const re of patterns) {
    const m = text.match(re);
    if (m?.[1]) return m[1].trim();
  }
  return null;
}

export function buildDefectAuditUserQuestion(record: {
  id?: number | string;
  name?: string | null;
  ruleType?: string | null;
  type?: string | null;
  file?: string | null;
}): string {
  const name = record.name?.trim() || (record.id != null ? `漏洞 #${record.id}` : '该漏洞');
  const type = (record.ruleType || record.type || '').trim();
  const file = (record.file || '').trim();
  const lines = [
    `请对「${name}」进行 AI 安全审计。`,
    '请判断是否为真实漏洞，并给出结论、传播路径与修复建议。',
  ];
  if (type) lines.push(`漏洞类型：${type}`);
  if (file) lines.push(`相关文件：${file}`);
  return lines.join('\n');
}

export function mapDefectHistoryToPanelMessages(
  rows: DefectChatHistoryRow[] | undefined | null
): PanelMessage[] {
  if (!rows?.length) return [];
  const messages: PanelMessage[] = [];
  for (const row of rows) {
    const role = (row.role || '').toLowerCase();
    const category = (row.category || '').toLowerCase();
    const raw = typeof row.content === 'string' ? row.content : '';

    if (role === 'user') {
      if (category && category !== 'prompt') continue;
      const question = summarizeDefectAuditPrompt(raw);
      if (!question) continue;
      const rawQuestion = stripDefectMessagePrefix(raw);
      messages.push({
        role: 'user',
        question,
        // 仅当摘要与原文不同时挂上原文，供悬停查看真实发送内容
        ...(rawQuestion && rawQuestion !== question ? { rawQuestion } : {}),
      });
      continue;
    }

    if (role && role !== 'assistant') continue;
    if (category && category !== 'response' && category !== 'error') continue;
    const split = splitAssistantDialogue(raw, row.thinking);
    if (!split.answer && !split.thinking) continue;
    messages.push({
      role: 'assistant',
      thinking: split.thinking,
      answer: split.answer,
    });
  }
  return messages;
}

export async function fetchDefectPanelHistory(
  projectId: string | number,
  defectId: string | number
): Promise<PanelMessage[]> {
  const params = new URLSearchParams({
    projectId: String(projectId),
    scene: `defect_audit:${defectId}`,
  });
  const data = await get<{ messages?: DefectChatHistoryRow[] }>(
    `/api/ai-audit/chat/history?${params.toString()}`
  );
  return mapDefectHistoryToPanelMessages(data?.messages);
}
