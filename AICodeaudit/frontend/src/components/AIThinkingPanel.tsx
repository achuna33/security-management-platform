import React, { useState, useEffect, useRef } from 'react';
import { Spin, Button, Typography, Tag, Popover } from 'antd';
import {
  CloseOutlined,
  LoadingOutlined,
  CheckCircleOutlined,
  RightOutlined,
  RobotOutlined,
  CheckOutlined,
} from '@ant-design/icons';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import CodeBlock from './CodeBlock';
import type { PanelMessage } from './AIThinkingPanel.types';
import { resolveLiveStreamDisplay } from '../utils/defectPanelHistory';
import { parseStreamingThinkTags } from '../utils/aiAuditContent';
import { useThemeTokens } from '../hooks/useThemeTokens';

export type { PanelMessage } from './AIThinkingPanel.types';

const { Text } = Typography;

// ─── 全局 CSS 注入（cursor 动画）─────────────────────────────────────────────
const PANEL_STYLE_ID = 'ai-panel-cursor-style';
function injectPanelStyle() {
  if (document.getElementById(PANEL_STYLE_ID)) return;
  const s = document.createElement('style');
  s.id = PANEL_STYLE_ID;
  s.textContent = `
    @keyframes ai-cursor-blink { 50% { opacity: 0; } }
    .ai-streaming-cursor {
      display: inline-block;
      width: 2px;
      height: 1em;
      background: var(--color-primary, #1890ff);
      margin-left: 2px;
      animation: ai-cursor-blink 1s step-end infinite;
      vertical-align: text-bottom;
      border-radius: 1px;
    }
  `;
  document.head.appendChild(s);
}

// ─── 接口 ──────────────────────────────────────────────────────────────────
import type { ToolEvent } from '../utils/toolTimeline';
import ToolTimeline from './ToolTimeline';

interface StreamEvent {
  event?: string;
  thinking?: string;
  answer?: string;
  message?: string;
  status?: string;
  error?: string;
}

interface AIThinkingPanelProps {
  visible: boolean;
  onClose: () => void;
  onStartStream?: (callback: (event: StreamEvent) => void) => void;
  externalMessages?: PanelMessage[];
  externalLoading?: boolean;
  currentStreamThinking?: string;
  currentStreamAnswer?: string;
  /** 缺陷审计阶段：workflow_sync / llm / saving */
  auditPhase?: string;
  /** 审计失败时的错误摘要，用于避免误显示「已完成」 */
  auditIssue?: string;
  toolEvents?: ToolEvent[];
}

const AUDIT_PHASE_LABELS: Record<string, string> = {
  workflow_sync: '正在检查 Agent 就绪',
  dify: '正在调用模型',
  llm: '正在调用模型',
  saving: '正在保存审计结果',
};

function StreamWaitIndicator({ phase }: { phase?: string }) {
  const tokens = useThemeTokens();
  const [elapsedSec, setElapsedSec] = useState(0);
  useEffect(() => {
    setElapsedSec(0);
    const timer = window.setInterval(() => setElapsedSec((s) => s + 1), 1000);
    return () => window.clearInterval(timer);
  }, [phase]);
  const phaseLabel = phase ? AUDIT_PHASE_LABELS[phase] || phase : 'AI 正在分析漏洞';
  return (
    <div
      style={{
        textAlign: 'center',
        padding: '24px 16px',
        marginBottom: 12,
        background: tokens.color.bg.surface,
        borderRadius: 8,
        border: `1px dashed ${tokens.color.interactive.selectedBorder}`,
      }}
    >
      <Spin indicator={<LoadingOutlined style={{ fontSize: 28, color: tokens.color.primary }} spin />} />
      <div style={{ marginTop: 12 }}>
        <Text strong style={{ display: 'block', fontSize: 13 }}>
          {phaseLabel}
        </Text>
        <Text type="secondary" style={{ fontSize: 12 }}>
          已等待 {elapsedSec}s · 工作流节点与模型输出将实时显示在下方
        </Text>
      </div>
    </div>
  );
}

function resolvePanelMessageAnswer(message?: PanelMessage | null): string {
  if (!message) return '';
  if (typeof message.answer === 'string' && message.answer.trim()) return message.answer;
  if (typeof message.content === 'string' && message.content.trim()) return message.content;
  if (typeof message.message === 'string' && message.message.trim()) return message.message;
  return '';
}

function resolvePanelMessageQuestion(message?: PanelMessage | null): string {
  if (!message) return '';
  if (typeof message.question === 'string' && message.question.trim()) return message.question;
  if (message.role === 'user') {
    if (typeof message.content === 'string' && message.content.trim()) return message.content;
    if (typeof message.message === 'string' && message.message.trim()) return message.message;
  }
  return '';
}

function resolvePanelMessageRawQuestion(message?: PanelMessage | null): string {
  if (!message) return '';
  if (typeof message.rawQuestion === 'string' && message.rawQuestion.trim()) {
    return message.rawQuestion.trim();
  }
  return '';
}

/** 用户提问气泡（摘要展示；有原文时悬停 2s 查看真实发送内容） */
const UserQuestionBubble: React.FC<{ index: number; question: string; rawQuestion?: string }> = ({
  index,
  question,
  rawQuestion,
}) => {
  const tokens = useThemeTokens();
  const raw = (rawQuestion || '').trim();
  const showRawHint = Boolean(raw && raw !== question.trim());

  const bubble = (
    <div
      style={{
        maxWidth: '92%',
        background: tokens.color.interactive.selectedBg,
        border: `1px solid ${tokens.color.interactive.selectedBorder}`,
        borderRadius: '8px 8px 3px 8px',
        padding: '12px 14px',
        cursor: showRawHint ? 'help' : undefined,
      }}
    >
      <Text strong style={{ fontSize: 12, color: tokens.color.primary, display: 'block', marginBottom: 6 }}>
        提问 #{index}
        {showRawHint ? (
          <Text type="secondary" style={{ fontSize: 11, fontWeight: 400, marginLeft: 8 }}>
            悬停 2 秒查看原始发送内容
          </Text>
        ) : null}
      </Text>
      <div
        style={{
          fontSize: 13,
          lineHeight: 1.7,
          color: tokens.color.text.primary,
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-word',
        }}
      >
        {question}
      </div>
    </div>
  );

  return (
    <div
      style={{
        marginBottom: 12,
        display: 'flex',
        justifyContent: 'flex-end',
      }}
    >
      {showRawHint ? (
        <Popover
          trigger="hover"
          mouseEnterDelay={2}
          mouseLeaveDelay={0.15}
          placement="leftTop"
          styles={{ root: { maxWidth: 480, zIndex: 2100 } }}
          title="原始发送内容"
          content={
            <div
              style={{
                maxWidth: 440,
                maxHeight: 360,
                overflow: 'auto',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                fontSize: 12,
                lineHeight: 1.65,
                color: tokens.color.text.primary,
              }}
            >
              {raw}
            </div>
          }
        >
          {/* span 承接 Popover 的 ref / 事件，避免被 Drawer 裁剪时无法触发 */}
          <span style={{ display: 'inline-block', maxWidth: '100%' }}>{bubble}</span>
        </Popover>
      ) : (
        bubble
      )}
    </div>
  );
};

// ─── 解析 <think>...</think> 标签 ────────────────────────────────────────────
interface ParsedContent {
  thinking: string;
  answer: string;
  thinkingDone: boolean;
}

function parseThinkTags(text: string, options?: { streamDone?: boolean }): ParsedContent {
  return parseStreamingThinkTags(text, options?.streamDone ?? false);
}

// ─── 可折叠「思考」区块（带实时计时器）────────────────────────────────────────
const ThinkingBlock: React.FC<{ thinking: string; isStreaming?: boolean }> = ({
  thinking,
  isStreaming = false,
}) => {
  const [expanded, setExpanded] = useState(isStreaming);
  const [seconds, setSeconds] = useState(0);

  useEffect(() => {
    if (isStreaming) {
      setExpanded(true);
    }
  }, [isStreaming]);

  useEffect(() => {
    if (!isStreaming) return;
    const resetTimer = window.setTimeout(() => setSeconds(0), 0);
    const timer = window.setInterval(() => setSeconds((value) => value + 1), 1000);
    return () => {
      clearTimeout(resetTimer);
      clearInterval(timer);
    };
  }, [isStreaming]);

  const label = isStreaming
    ? `思考中... (${seconds}s)`
    : `已深度思考${seconds > 0 ? `(${seconds}s)` : ''}`;

  return (
    <div style={{ marginBottom: 12 }}>
      {/* 折叠触发行 */}
      <div
        role="button"
        onClick={() => setExpanded((v) => !v)}
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: 5,
          cursor: 'pointer',
          userSelect: 'none',
          padding: '4px 10px',
          background: '#f5f5f5',
          borderRadius: 20,
          fontSize: 12,
          color: '#555',
          fontWeight: 500,
          transition: 'background 0.15s',
        }}
        onMouseEnter={(e) => ((e.currentTarget as HTMLDivElement).style.background = '#ebebeb')}
        onMouseLeave={(e) => ((e.currentTarget as HTMLDivElement).style.background = '#f5f5f5')}
      >
        <RightOutlined
          style={{
            fontSize: 9,
            color: '#bbb',
            transform: expanded ? 'rotate(90deg)' : 'rotate(0deg)',
            transition: 'transform 0.2s',
          }}
        />
        {isStreaming ? (
          <LoadingOutlined style={{ color: '#faad14', fontSize: 12 }} />
        ) : (
          <CheckCircleOutlined style={{ color: '#52c41a', fontSize: 12 }} />
        )}
        <span>{label}</span>
      </div>

      {/* 展开内容 */}
      {expanded && thinking && (
        <div
          style={{
            marginTop: 8,
            padding: '10px 14px',
            background: '#fafafa',
            border: '1px solid #f0f0f0',
            borderRadius: 8,
            fontSize: 12,
            color: '#aaa',
            fontFamily: '"SFMono-Regular", Consolas, monospace',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-word',
            lineHeight: 1.7,
            maxHeight: 280,
            overflowY: 'auto',
          }}
        >
          {thinking}
        </div>
      )}
    </div>
  );
};

// ─── Markdown 渲染器 ──────────────────────────────────────────────────────
const MarkdownAnswer: React.FC<{ content: string; isStreaming?: boolean }> = ({
  content,
  isStreaming,
}) => (
  <div
    style={{
      fontSize: 14,
      lineHeight: 1.85,
      color: '#222',
      wordBreak: 'break-word',
      overflowWrap: 'break-word',
    }}
  >
    <ReactMarkdown
      remarkPlugins={[remarkGfm]}
      components={{
        // 移除默认 pre 包裹，由 SyntaxHighlighter 自己管理
        pre: ({ children }) => <>{children}</>,
        code({ className, children }) {
          const match = /language-(\w+)/.exec(className || '');
          if (match) {
            return (
              <CodeBlock
                language={match[1]}
                PreTag="div"
                customStyle={{ borderRadius: 8, fontSize: 12.5, margin: '8px 0' }}
              >
                {String(children).replace(/\n$/, '')}
              </CodeBlock>
            );
          }
          return (
            <code
              style={{
                background: 'rgba(0,0,0,0.07)',
                padding: '1px 5px',
                borderRadius: 3,
                fontSize: '0.88em',
                fontFamily: '"SFMono-Regular", Consolas, monospace',
              }}
            >
              {children}
            </code>
          );
        },
        p: ({ children }) => (
          <p style={{ margin: '0 0 10px', lineHeight: 1.85 }}>{children}</p>
        ),
        h1: ({ children }) => (
          <h1 style={{ fontSize: 20, fontWeight: 700, margin: '16px 0 8px', color: '#111' }}>
            {children}
          </h1>
        ),
        h2: ({ children }) => (
          <h2 style={{ fontSize: 17, fontWeight: 600, margin: '14px 0 6px', color: '#111' }}>
            {children}
          </h2>
        ),
        h3: ({ children }) => (
          <h3 style={{ fontSize: 15, fontWeight: 600, margin: '12px 0 5px', color: '#111' }}>
            {children}
          </h3>
        ),
        ul: ({ children }) => (
          <ul style={{ margin: '0 0 10px', paddingLeft: 22 }}>{children}</ul>
        ),
        ol: ({ children }) => (
          <ol style={{ margin: '0 0 10px', paddingLeft: 22 }}>{children}</ol>
        ),
        li: ({ children }) => <li style={{ marginBottom: 4 }}>{children}</li>,
        blockquote: ({ children }) => (
          <blockquote
            style={{
              margin: '8px 0',
              paddingLeft: 12,
              borderLeft: '3px solid #1890ff',
              color: '#666',
            }}
          >
            {children}
          </blockquote>
        ),
        strong: ({ children }) => (
          <strong style={{ fontWeight: 600 }}>{children}</strong>
        ),
        a: ({ href, children }) => (
          <a
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            style={{ color: '#1890ff', textDecoration: 'none' }}
          >
            {children}
          </a>
        ),
        table: ({ children }) => (
          <div style={{ overflowX: 'auto', margin: '8px 0 12px' }}>
            <table style={{ borderCollapse: 'collapse', width: '100%', fontSize: 13 }}>
              {children}
            </table>
          </div>
        ),
        th: ({ children }) => (
          <th
            style={{
              border: '1px solid #e8e8e8',
              padding: '7px 12px',
              background: '#f5f5f5',
              fontWeight: 600,
              textAlign: 'left',
            }}
          >
            {children}
          </th>
        ),
        td: ({ children }) => (
          <td style={{ border: '1px solid #e8e8e8', padding: '7px 12px' }}>{children}</td>
        ),
        hr: () => (
          <hr style={{ border: 'none', borderTop: '1px solid #e8e8e8', margin: '12px 0' }} />
        ),
      }}
    >
      {content}
    </ReactMarkdown>
    {/* 流式光标 */}
    {isStreaming && <span className="ai-streaming-cursor" />}
  </div>
);

// ─── 单条消息气泡 ──────────────────────────────────────────────────────────
// 内部自动解析 answer 中的 <think>...</think> 标签：
//   - 提取 <think> 内容补充到 ThinkingBlock
//   - 只展示 </think> 之后的干净文本
const MessageBubble: React.FC<{
  index: number;
  role?: 'user' | 'assistant';
  question?: string;
  /** 实际发给模型的原始 prompt */
  rawQuestion?: string;
  /** Dify 独立 thinking 字段 */
  thinking?: string;
  /** 原始 answer 文本（可能含 <think> 标签） */
  answer?: string;
  thinkingIsStreaming?: boolean;
  answerIsStreaming?: boolean;
}> = ({
  index,
  role = 'assistant',
  question,
  rawQuestion,
  thinking,
  answer,
  thinkingIsStreaming = false,
  answerIsStreaming = false,
}) => {
  if (role === 'user') {
    const q = (question || '').trim();
    if (!q) return null;
    return <UserQuestionBubble index={index} question={q} rawQuestion={rawQuestion} />;
  }

  // 解析 answer 文本中的 <think> 标签
  const parsed = answer
    ? parseThinkTags(answer, { streamDone: !thinkingIsStreaming && !answerIsStreaming })
    : { thinking: '', answer: '', thinkingDone: true };

  // 思考只进折叠区；对话区只用正式 answer（不再把 thinking 提升为正文）
  const displayThinking = thinking || parsed.thinking;
  const displayAnswer = parsed.answer;

  const realThinkingStreaming = thinkingIsStreaming && (!parsed.thinkingDone || !answer);
  const realAnswerStreaming = answerIsStreaming && parsed.thinkingDone;

  const showThinkingOnlyHint =
    !displayAnswer && !!displayThinking && !realThinkingStreaming;

  return (
    <div
      style={{
        marginBottom: 16,
        background: '#fff',
        borderRadius: 12,
        padding: '16px 18px',
        boxShadow: '0 1px 4px rgba(0,0,0,0.07)',
        border: '1px solid #f0f0f0',
      }}
    >
      <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 8 }}>
        回答 #{index}
      </Text>

      {displayThinking && (
        <ThinkingBlock thinking={displayThinking} isStreaming={realThinkingStreaming} />
      )}

      {displayAnswer && (
        <div style={{ marginTop: displayThinking ? 4 : 0 }}>
          <MarkdownAnswer content={displayAnswer} isStreaming={realAnswerStreaming} />
        </div>
      )}

      {showThinkingOnlyHint && (
        <Text type="secondary" style={{ fontSize: 13 }}>
          模型尚未输出正式结论，请展开上方「深度思考」查看推理过程，或重新审计。
        </Text>
      )}

      {!displayThinking && !displayAnswer && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: '#999' }}>
          <Spin size="small" />
          <Text type="secondary" style={{ fontSize: 13 }}>
            分析中...
          </Text>
        </div>
      )}
    </div>
  );
};

// ─── 主组件 ────────────────────────────────────────────────────────────────
const AIThinkingPanel: React.FC<AIThinkingPanelProps> = ({
  visible,
  onClose,
  onStartStream,
  externalMessages,
  externalLoading,
  currentStreamThinking = '',
  currentStreamAnswer = '',
  auditPhase,
  auditIssue,
    toolEvents,
}) => {
  // 流式模式专用状态
  const [streamThinking, setStreamThinking] = useState('');
  const [streamAnswer, setStreamAnswer] = useState('');
  const [isComplete, setIsComplete] = useState(false);
  const [isError, setIsError] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');
  const [isStreaming, setIsStreaming] = useState(false);

  const contentRef = useRef<HTMLDivElement>(null);
  const isExternalMode = Array.isArray(externalMessages);

  // 注入光标动画 CSS
  useEffect(() => {
    injectPanelStyle();
  }, []);

  // 流式模式：visible 变为 true 时自动开始
  useEffect(() => {
    if (!isExternalMode && visible && !isStreaming && !isComplete) {
      startStream();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visible]);

  // 内容更新时自动滚动到底部
  useEffect(() => {
    if (contentRef.current) {
      contentRef.current.scrollTop = contentRef.current.scrollHeight;
    }
  }, [streamThinking, streamAnswer, externalMessages, currentStreamThinking, currentStreamAnswer]);

  const startStream = () => {
    if (!onStartStream) return;
    setIsStreaming(true);
    setStreamThinking('');
    setStreamAnswer('');
    setIsComplete(false);
    setIsError(false);
    setErrorMsg('');

    onStartStream((event: StreamEvent) => {
      if (event.event === 'error') {
        setIsError(true);
        setErrorMsg(event.error || '未知错误');
        setIsStreaming(false);
        return;
      }
      if (event.event === 'complete') {
        setIsComplete(true);
        setIsStreaming(false);
        return;
      }
      if (event.thinking) setStreamThinking((prev) => prev + event.thinking);
      if (event.answer) setStreamAnswer((prev) => prev + event.answer);
      if (event.message) setStreamAnswer((prev) => prev + event.message);
    });
  };

  if (!visible) return null;

  // 已归档的有效消息
  const realMessages = isExternalMode
    ? (externalMessages ?? []).filter(
        (m) =>
          Boolean(resolvePanelMessageQuestion(m)) ||
          Boolean(resolvePanelMessageAnswer(m) || m.thinking)
      )
    : [];
  const hasRealContent = realMessages.length > 0;
  const hasCurrentStream = !!(currentStreamThinking || currentStreamAnswer);

  // 判断 thinking 是否仍在流式（answer 尚未开始）
  // 外部模式下必须以 externalLoading 为准，避免流结束后因未闭合 think 标签一直「思考中」
  const thinkingIsStreaming = isExternalMode
    ? !!externalLoading && (!!currentStreamThinking || !!currentStreamAnswer)
    : !!streamThinking && !streamAnswer && isStreaming;

  // 判断 answer 是否仍在流式
  const answerIsStreaming = isExternalMode
    ? !!currentStreamAnswer && !!externalLoading
    : !!streamAnswer && isStreaming;

  const globalLoading = isExternalMode ? externalLoading : isStreaming;
  const globalComplete = isExternalMode
    ? !externalLoading && hasRealContent && !auditIssue
    : isComplete;
  const globalFailed = isExternalMode && !externalLoading && !!auditIssue;

  let userIndex = 0;
  let assistantIndex = 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', background: '#f8f9fa' }}>
      {/* ── 顶部 Header ── */}
      <div
        style={{
          padding: '12px 16px',
          background: '#fff',
          borderBottom: '1px solid #f0f0f0',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {/* 机器人 Logo */}
          <div
            style={{
              width: 30,
              height: 30,
              borderRadius: '50%',
              background: 'linear-gradient(135deg, #1890ff, #722ed1)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            <RobotOutlined style={{ color: '#fff', fontSize: 15 }} />
          </div>
          <Text strong style={{ fontSize: 14 }}>
            AI 审计分析
          </Text>
          {globalLoading && (
            <Tag icon={<LoadingOutlined />} color="processing" style={{ fontSize: 11 }}>
              分析中
            </Tag>
          )}
          {globalComplete && (
            <Tag color="success" style={{ fontSize: 11 }}>
              <CheckOutlined /> 已完成
            </Tag>
          )}
          {globalFailed && (
            <Tag color="error" style={{ fontSize: 11 }}>
              未完成
            </Tag>
          )}
          {!isExternalMode && isError && (
            <Tag color="error" style={{ fontSize: 11 }}>
              出错
            </Tag>
          )}
        </div>
        <Button type="text" icon={<CloseOutlined />} onClick={onClose} size="small" />
      </div>

      {/* ── 内容区 ── */}
      <div ref={contentRef} style={{ flex: 1, overflow: 'auto', padding: 16 }}>

        {/* ══ 外部消息模式（缺陷审计 SSE）══ */}
        {isExternalMode && (
          <>
            {/* 等待首 token / 节点进度（有历史轮次时也展示） */}
            {externalLoading && !hasCurrentStream ? (
              <StreamWaitIndicator phase={auditPhase} />
            ) : null}

            {/* 已归档的历史消息（一问一答） */}
            {realMessages.map((msg, i) => {
              if (msg.role === 'user') {
                userIndex += 1;
                return (
                  <MessageBubble
                    key={`u-${i}`}
                    index={userIndex}
                    role="user"
                    question={resolvePanelMessageQuestion(msg)}
                    rawQuestion={resolvePanelMessageRawQuestion(msg)}
                  />
                );
              }
              assistantIndex += 1;
              return (
                <MessageBubble
                  key={`a-${i}`}
                  index={assistantIndex}
                  role="assistant"
                  thinking={msg.thinking}
                  answer={resolvePanelMessageAnswer(msg)}
                  thinkingIsStreaming={false}
                  answerIsStreaming={false}
                />
              );
            })}

            {/* 当前正在流式生成的消息：实时拆分思考/结论，避免推理长文占满对话区 */}
            {hasCurrentStream && (() => {
              const live = resolveLiveStreamDisplay(
                currentStreamThinking || '',
                currentStreamAnswer || '',
                !!externalLoading
              );
              return (
                <MessageBubble
                  key={`stream-${realMessages.length}`}
                  index={assistantIndex + 1}
                  role="assistant"
                  thinking={live.thinking}
                  answer={live.answer}
                  thinkingIsStreaming={live.thinkingStreaming}
                  answerIsStreaming={live.answerStreaming}
                />
              );
            })()}
          </>
        )}

        {/* ══ 流式模式（单次对话）══ */}
        {!isExternalMode && (
          <>
            {/* 初始加载 */}
            {!streamThinking && !streamAnswer && !isError && (
              <div style={{ textAlign: 'center', padding: '60px 20px' }}>
                <Spin indicator={<LoadingOutlined style={{ fontSize: 36, color: '#1890ff' }} spin />} />
                <div style={{ marginTop: 16 }}>
                  <Text type="secondary">正在启动 AI 分析...</Text>
                </div>
              </div>
            )}

            {/* 错误提示 */}
            {isError && (
              <div
                style={{
                  padding: 16,
                  background: '#fff2f0',
                  borderRadius: 8,
                  marginBottom: 16,
                  border: '1px solid #ffccc7',
                }}
              >
                <Text type="danger">{errorMsg}</Text>
                <br />
                <Button size="small" style={{ marginTop: 8 }} onClick={startStream}>
                  重试
                </Button>
              </div>
            )}

            {/* 消息气泡 */}
            {(streamThinking || streamAnswer) && (
              <MessageBubble
                index={1}
                thinking={streamThinking || undefined}
                answer={streamAnswer || undefined}
                thinkingIsStreaming={!!streamThinking && !streamAnswer && isStreaming}
                answerIsStreaming={!!streamAnswer && isStreaming}
              />
            )}
          </>
        )}
      </div>
          {toolEvents && toolEvents.length > 0 && (
        <div style={{ marginTop: 12, borderTop: '1px solid #f0f0f0', paddingTop: 8 }}>
          <Text type='secondary' style={{ fontSize: 12, fontWeight: 500, display: 'block', marginBottom: 6 }}>
            工具调用时间线
          </Text>
          <ToolTimeline events={toolEvents} />
        </div>
      )}
    </div>
  );
};

export default AIThinkingPanel;
