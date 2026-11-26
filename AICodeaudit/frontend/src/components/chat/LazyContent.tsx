import React, { useMemo, useState } from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { Button } from 'antd';
import type { AiAuditTokens } from '../../themes/aiAuditStyles';

/**
 * 长内容惰性渲染（内存整改 C1，见《开发设计方案-前端大内容内存崩溃整改.md》§3.3）
 * + 流式块级记忆化渲染（整改 ②）。
 *
 * - 非流式：>6KB 默认只挂载 2KB 预览，首次展开才全文渲染，收起即释放 DOM（数据不截断）。
 * - 流式：按空行把累积文本切块，已完成块的字符串值稳定 → React.memo 命中直接复用
 *   ReactMarkdown 的解析结果，每帧（120ms 合帧）只重解析尾部未完成块——把整段
 *   重解析的 O(L²) 总量降为 O(L)。终态消息走非流式路径全文单次完整解析，渲染
 *   结果与块拼接的中间态可能短暂不同（如逐块出现的列表），流结束即恢复一致。
 */

const LAZY_CONTENT_THRESHOLD = 6 * 1024;
const LAZY_PREVIEW_CHARS = 2048;
/** 流式单块超过该长度时在换行处强切，防「无空行长文」把尾部块退化回整段重解析 */
const STREAM_BLOCK_SPLIT_THRESHOLD = 8 * 1024;

/** 单块 markdown 渲染（memo）：块文本值不变即跳过 ReactMarkdown 重解析 */
const MarkdownBlock = React.memo(function MarkdownBlock({ text }: { text: string }) {
  return <ReactMarkdown remarkPlugins={[remarkGfm]}>{text}</ReactMarkdown>;
});

/** 按空行切块；超阈值块在换行处二次切分（仅流式中间态，终态走全文单次解析） */
function splitStreamBlocks(text: string): string[] {
  const raw = text.split(/\n[ \t]*\n+/);
  const out: string[] = [];
  for (const block of raw) {
    if (block.length <= STREAM_BLOCK_SPLIT_THRESHOLD) {
      if (block.length > 0) out.push(block);
      continue;
    }
    let start = 0;
    while (start < block.length) {
      let end = Math.min(block.length, start + STREAM_BLOCK_SPLIT_THRESHOLD);
      if (end < block.length) {
        const nl = block.lastIndexOf('\n', end);
        if (nl > start) end = nl;
      }
      out.push(block.slice(start, end));
      start = end;
    }
  }
  return out;
}

/** 流式 markdown：块级 memo 渲染，仅尾部块重解析 */
const StreamingMarkdown: React.FC<{ text: string }> = ({ text }) => {
  const blocks = useMemo(() => (text ? splitStreamBlocks(text) : []), [text]);
  return (
    <>
      {blocks.map((block, index) => (
        <MarkdownBlock key={index} text={block} />
      ))}
    </>
  );
};

const LazyContent: React.FC<{ text: string; theme: AiAuditTokens; isStreaming?: boolean }> = ({ text, theme, isStreaming }) => {
  const [expanded, setExpanded] = useState(false);
  // 流式气泡始终直出（正在打字的内容不宜折叠；写放大已由 SSE 合帧节流 + 块级 memo 控制）
  if (isStreaming || text.length <= LAZY_CONTENT_THRESHOLD) {
    return (
      <div className="audit-markdown">
        {isStreaming ? <StreamingMarkdown text={text} /> : <ReactMarkdown remarkPlugins={[remarkGfm]}>{text}</ReactMarkdown>}
      </div>
    );
  }
  return (
    <>
      <div className="audit-markdown">
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{expanded ? text : `${text.slice(0, LAZY_PREVIEW_CHARS)}\n\n…（预览截断）`}</ReactMarkdown>
      </div>
      <Button
        size="small"
        style={{ height: 24, fontSize: 11, marginTop: 6, color: theme.accent, borderColor: theme.borderSub }}
        onClick={() => setExpanded((v) => !v)}
      >
        {expanded ? '收起完整内容' : `展开完整内容（共 ${text.length.toLocaleString()} 字符）`}
      </Button>
    </>
  );
};

export default LazyContent;
