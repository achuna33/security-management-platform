/**
 * AI 审计对话消息的共享纯函数（工作台 AIAudit 页与消息行组件共用）。
 * 从 pages/AIAudit.tsx 抽出（消息列表 memo 化 + 虚拟化整改），语义与原实现一致。
 *
 * 其中 createIncrementalNoiseFilter 为流式噪声过滤的增量化算法（整改 ②）：
 * 把「每 120ms flush 对累积全文重跑全局正则替换」的 O(L²) 写放大降为每帧 O(delta)。
 */

/** 过滤上游流式控制事件名（历史遗留 Dify 命名，兼容旧记录） */
const WORKFLOW_NOISE_RE = /(?:workflow_started|workflow_finished|node_started|node_finished|message_end)+/g;
/** 噪声词最长 17 字符（workflow_finished）；折叠保留区取 32 留足余量 */
const NOISE_OVERLAP_CHARS = 32;
const NOISE_PATTERNS = ['workflow_started', 'workflow_finished', 'node_started', 'node_finished', 'message_end'];

/** 全量清洗（终态/替换整段文本时使用）：删噪声词 + 首尾 trim */
export function stripWorkflowNoise(text: string): string {
  return text.replace(WORKFLOW_NOISE_RE, '').trim();
}

/** 折叠区清洗：只删噪声词，不动首尾空白——中间态逐段拼接不能吃掉块间换行 */
function stripWorkflowNoiseKeepSpace(text: string): string {
  return text.replace(WORKFLOW_NOISE_RE, '');
}

/**
 * 流式噪声过滤增量折叠器。
 *
 * 算法：维护已定稿前缀 committed 与未折叠尾部 pending。每次 push(delta) 只把
 * pending 中「安全边界」之前的部分清洗后并入 committed——安全边界指该位置前
 * 不存在任何噪声词的不完整前缀（词头可能跨界到未来 chunk），实现为在切点附近
 * 回退到无前缀匹配的位置。finalize 把残余 pending 全量清洗，最终结果与
 * stripWorkflowNoise(全文) 逐字节一致（中间态最多滞后一个噪声词，120ms 内自愈）。
 */
export function createIncrementalNoiseFilter() {
  let committed = '';
  let pending = '';

  /** 切点回退：若 text 以某个噪声词的真前缀结尾（跨界词的头），回退到该前缀之前 */
  const retreatToSafeBoundary = (text: string, cut: number): number => {
    let safe = cut;
    for (const pattern of NOISE_PATTERNS) {
      // 找最长的 k：text[cut-k, cut) 是 pattern 的真前缀（k < pattern.length）
      const maxK = Math.min(pattern.length - 1, cut);
      for (let k = maxK; k >= 1; k -= 1) {
        if (text.startsWith(pattern.slice(0, k), cut - k)) {
          safe = Math.min(safe, cut - k);
          break;
        }
      }
    }
    return Math.max(0, safe);
  };

  return {
    /** 追加增量并返回当前可展示文本 */
    push(delta: string): string {
      pending += delta;
      if (pending.length <= NOISE_OVERLAP_CHARS) return committed;
      const rawCut = pending.length - NOISE_OVERLAP_CHARS;
      const safe = retreatToSafeBoundary(pending, rawCut);
      if (safe === 0) return committed;
      committed += stripWorkflowNoiseKeepSpace(pending.slice(0, safe));
      pending = pending.slice(safe);
      return committed;
    },
    /** 整段替换（fullAnswer 语义）：直接全量清洗 */
    replace(fullText: string): string {
      committed = stripWorkflowNoiseKeepSpace(fullText).trim();
      pending = '';
      return committed;
    },
    /** 收口：折叠残余，保证与全量清洗逐字节一致；返回最终文本 */
    finalize(): string {
      if (pending) {
        committed += stripWorkflowNoiseKeepSpace(pending);
        pending = '';
      }
      committed = committed.trim();
      return committed;
    },
    reset(): void {
      committed = '';
      pending = '';
    },
  };
}

export function isModelFailureText(text: string | null | undefined): boolean {
  if (!text) return false;
  const t = text.trim();
  if (!t) return false;
  return (
    t.includes('工作流执行失败') ||
    t.includes('没有可用的模型供应商') ||
    t.includes('模型供应商 API Key') ||
    t.includes('模型供应商额度不足') ||
    t.includes('指定的模型不存在') ||
    t.includes('模型不存在') ||
    t.includes('模型调用触发限流') ||
    t.includes('Dify 工作流执行失败') ||
    t.includes('模型未返回有效内容') ||
    /has no provider supported/i.test(t) ||
    /PluginInvokeError/i.test(t)
  );
}

/** 模型类错误对最终用户的指引（配置入口在项目配置页，消息行内无配置能力） */
export const MODEL_FAILURE_GUIDE =
  '请到「应用列表 → 目标系统 → 项目配置 → 扫描策略」检查审计/RAG 模型绑定后，在下方输入框重试。';

const THINK_OPEN_TAG = '<think>';
const THINK_CLOSE_TAG = '</think>';

export type ParsedThink = { content: string; thinking?: string; thinkClosed: boolean };

/** 拆出 <think> 段：闭合成对删除并入 thinking；未闭合尾部视为进行中思考 */
export function parseThinkFromContent(rawContent: string, explicitThinking?: string): ParsedThink {
  let content = rawContent || '';
  const thinkingParts: string[] = [];
  content = content.replace(/<think>([\s\S]*?)<\/think>/g, (_, inner: string) => {
    if (inner.trim()) thinkingParts.push(inner.trim());
    return '';
  });
  let thinkClosed = true;
  const openIndex = content.lastIndexOf(THINK_OPEN_TAG);
  if (openIndex >= 0) {
    const thoughtTail = content.slice(openIndex + THINK_OPEN_TAG.length);
    if (thoughtTail.trim()) thinkingParts.push(thoughtTail.trim());
    content = content.slice(0, openIndex);
    thinkClosed = false;
  }
  if (explicitThinking?.trim()) thinkingParts.unshift(explicitThinking.trim());
  const mergedThinking = thinkingParts.join('\n').trim();
  return {
    content: content.replaceAll(THINK_OPEN_TAG, '').replaceAll(THINK_CLOSE_TAG, '').trim(),
    thinking: mergedThinking || undefined,
    thinkClosed: thinkClosed || !mergedThinking,
  };
}

/** Agent 工具卡片展示元数据（未登记工具按通用 🔧 样式兜底） */
export const TOOL_CARD_META: Record<string, { icon: string; label: string }> = {
  rag_search: { icon: '📚', label: '知识库检索' },
  get_project_context: { icon: '📦', label: '读取项目数据' },
  list_findings: { icon: '🗂️', label: '查询漏洞台账' },
  get_current_model: { icon: '🤖', label: '查询当前模型' },
};
