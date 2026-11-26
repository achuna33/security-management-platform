import React, { memo } from 'react';
import { Button, Spin, message as antdMessage } from 'antd';
import { ThunderboltOutlined } from '@ant-design/icons';
import LazyDetails from '../LazyDetails';
import LazyContent from './LazyContent';
import VulnFindingsTable from '../VulnFindingsTable';
import { formatStepMs } from '../../utils/executionSteps';
import { getToken } from '../../utils/api';
import {
  MODEL_FAILURE_GUIDE,
  TOOL_CARD_META,
  isModelFailureText,
  parseThinkFromContent,
} from '../../utils/chatMessage';
import type { ChatMessage, ToolTraceEntry } from '../../types/chatMessage';
import type { AiAuditTokens } from '../../themes/aiAuditStyles';

/**
 * 单条对话气泡（整改 ①：renderBubble 闭包 → React.memo 组件）。
 *
 * 原实现里消息列表 `visibleMessages.map(renderBubble)` 是普通函数直出——任何
 * state 变化（每 120ms 流式 flush / tool 事件 / append）都会重渲染全部 N 条气泡
 * 并对每条重跑 parseThinkFromContent 正则，一次渲染 pass 是 O(全部消息字符数)。
 * memo 化后：消息对象不可变（append-only），props 稳定即跳过整棵子树——
 * 流式期间只有 streaming 气泡重渲染。这也是虚拟化（整改 ③）的前置条件。
 */

const Dot = ({ color }: { color: string }) => (
  <span style={{ display: 'inline-block', width: 6, height: 6, borderRadius: '50%', background: color, flexShrink: 0 }} />
);

/** 消息级技能产物下载：后端把脚本声明的 data.export 渲染成完整 CSV（BOM/分节），鉴权 fetch + blob 落地 */
const downloadSkillExport = async (backendId: number, fallbackName?: string) => {
  try {
    const response = await fetch(`/api/ai-audit/chat/messages/${backendId}/skill-export`, {
      headers: { Authorization: `Bearer ${getToken() || ''}` },
    });
    if (!response.ok) throw new Error(response.status === 404 ? '该消息无完整产物（脚本未声明导出）' : '导出失败');
    const disposition = response.headers.get('Content-Disposition') || '';
    const named = disposition.match(/filename="([^"]+)"/);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = named?.[1] || fallbackName || `skill-export-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  } catch (err) {
    antdMessage.error(err instanceof Error ? err.message : '导出失败');
  }
};

/** Agent 工具轨迹卡片（流式/历史共用视觉语言：running 蓝 spinner → done 绿 ✓+时长 → error 红 ✗） */
const ToolTraceList: React.FC<{ entries: ToolTraceEntry[]; theme: AiAuditTokens }> = ({ entries, theme: T }) => (
  <div style={{ display: 'flex', flexDirection: 'column', gap: 4, marginBottom: 8 }}>
    {entries.map((entry) => {
      const meta = TOOL_CARD_META[entry.tool] ?? { icon: '🔧', label: entry.tool };
      const isRunning = entry.status === 'running';
      const isDone = entry.status === 'done';
      const tone = isRunning ? '#1677ff' : isDone ? '#52c41a' : '#ff4d4f';
      return (
        <LazyDetails
          key={entry.seq}
          style={{
            border: `1px solid ${isRunning ? 'rgba(22,119,255,0.45)' : T.borderSub}`,
            borderLeft: `2px solid ${tone}`,
            borderRadius: T.radius,
            background: T.bgSurface,
            padding: '4px 10px',
            fontSize: 11,
            fontFamily: T.fontMono,
          }}
          summary={(
            <>
              <span style={{ fontSize: 12 }}>{meta.icon}</span>
              <span style={{ color: T.text, fontWeight: 600 }}>{meta.label}</span>
              {entry.args && entry.args !== '{}' && (
                <span style={{ color: T.textMuted, opacity: 0.75, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 320 }}>
                  {entry.args}
                </span>
              )}
              <span style={{ marginLeft: 'auto', display: 'inline-flex', alignItems: 'center', gap: 6, color: tone }}>
                {isRunning && <Spin size="small" />}
                {isDone && <span>✓ {formatStepMs(entry.durationMs)}</span>}
                {entry.status === 'error' && <span title={entry.error}>✗ 失败</span>}
              </span>
            </>
          )}
          summaryStyle={{ display: 'flex', alignItems: 'center', gap: 8 }}
        >
          {(entry.args || entry.error) && (
            <div style={{ marginTop: 6, whiteSpace: 'pre-wrap', wordBreak: 'break-all', color: T.textSub, lineHeight: 1.6 }}>
              {entry.args && <div>参数：{entry.args}</div>}
              {entry.error && <div style={{ color: '#ff4d4f' }}>错误：{entry.error}</div>}
            </div>
          )}
        </LazyDetails>
      );
    })}
  </div>
);

export type ChatMessageRowProps = {
  msg: ChatMessage;
  theme: AiAuditTokens;
  isStreaming?: boolean;
  /** 错误气泡「重试（回填输入框）」的回填文本：父级统一计算（最近失败提问 ?? 会话内最后一条用户消息） */
  retryPrompt?: string;
  /** 重试回填回调（父级 useCallback 固定引用） */
  onRetry: (text: string) => void;
};

const ChatMessageRow: React.FC<ChatMessageRowProps> = ({ msg, theme: T, isStreaming, retryPrompt, onRetry }) => {
  const isUser = msg.role === 'user';
  const parsed = parseThinkFromContent(msg.content, msg.thinking);
  const showThinking = Boolean(parsed.thinking);
  const thinkingOpen = isStreaming && showThinking && !parsed.thinkClosed;

  const categoryDot =
    msg.category === 'error' ? T.red :
    msg.category === 'prompt' ? T.blue :
    msg.category === 'response' ? T.green :
    msg.category === 'progress' ? T.orange :
    msg.category === 'system' ? T.textMuted : 'transparent';

  const isErrorMsg = !isUser && msg.category === 'error';
  const modelFailure = isErrorMsg && isModelFailureText(parsed.content);

  const roleLabel = isUser ? 'you' : 'audit';
  const modelMeta: string[] = [];
  const pushModelMeta = (label: string, model?: string | null, provider?: string | null) => {
    const name = model?.trim();
    if (!name) return;
    const vendor = provider?.trim();
    modelMeta.push(vendor ? `${label}: ${name} (${vendor})` : `${label}: ${name}`);
  };
  pushModelMeta('审计模型', msg.modelSnapshot?.llmModelAudit, msg.modelSnapshot?.llmModelAuditProvider);
  pushModelMeta('RAG 模型', msg.modelSnapshot?.llmModelRag, msg.modelSnapshot?.llmModelRagProvider);

  // 内容卡片仅在确有内容（thinking/正文/模型快照/错误）时渲染，杜绝空白卡片
  const showCard = showThinking || modelMeta.length > 0 || Boolean(parsed.content) || isErrorMsg;

  return (
    <div className={`audit-message-row ${isUser ? 'is-user' : ''}`}>
      <div className="audit-message-badge">
        <div
          title={isUser ? '我们发送' : 'AI 审计回复'}
          style={{
            minWidth: 42,
            height: 22,
            padding: '0 9px',
            borderRadius: 999,
            background: isUser ? T.accentDim : T.bgSurface,
            border: `1px solid ${isUser ? T.accent : T.borderSub}`,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <span
            style={{
              fontSize: 9,
              fontFamily: T.fontMono,
              fontWeight: 700,
              letterSpacing: '0.06em',
              color: isUser ? T.text : T.textSub,
              textTransform: 'lowercase',
            }}
          >
            {roleLabel}
          </span>
        </div>
      </div>

      <div className={`audit-message-body ${isUser ? 'is-user' : ''}`}>
        <div className="audit-message-meta">
          {msg.category && <Dot color={categoryDot} />}
          <span
            style={{
              fontSize: 10,
              fontFamily: T.fontMono,
              fontWeight: 600,
              letterSpacing: '0.06em',
              color: isUser ? T.textSub : T.textMuted,
              textTransform: 'lowercase',
            }}
          >
            {roleLabel}
          </span>
          <span style={{ fontSize: 10, fontFamily: T.fontMono, color: T.textMuted, opacity: 0.55 }}>{msg.timestamp}</span>
        </div>

        {!isUser && msg.skillHit && msg.skillHit.skills.length > 0 && (
          <div
            title={`本轮回复已注入命中的审计技能规则段（命中关键词：${msg.skillHit.matchedKeywords.join('、') || '—'}）${msg.skillHit.dataContexts && msg.skillHit.dataContexts.length > 0 ? `；已注入项目数据：${msg.skillHit.dataContexts.join('、')}` : ''}；明细见项目「AI 审计日志」`}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              marginBottom: 6,
              padding: '2px 10px',
              borderRadius: 999,
              border: `1px solid ${T.accent}`,
              background: T.accentDim,
              fontSize: 11,
              fontFamily: T.fontMono,
              color: T.text,
              cursor: 'default',
            }}
          >
            <ThunderboltOutlined style={{ color: T.accent, fontSize: 11 }} />
            <span>
              已命中技能：{msg.skillHit.skills.map((s) => s.name || s.id).join(' / ')}
            </span>
          </div>
        )}

        {!isUser && msg.skillHit?.scriptResult && (
          <VulnFindingsTable
            result={msg.skillHit.scriptResult}
            theme={T}
            exportInfo={msg.skillHit.export}
            onDownload={msg.skillHit.export && msg.backendId != null
              ? () => void downloadSkillExport(msg.backendId as number, msg.skillHit?.export?.filename)
              : undefined}
          />
        )}

        {!isUser && msg.toolTrace && msg.toolTrace.length > 0 && <ToolTraceList entries={msg.toolTrace} theme={T} />}

        {showCard && (
        <div className={`audit-message-card ${isUser ? 'is-user' : ''} ${msg.category ? `is-${msg.category}` : ''}`}>
          {showThinking && (
            <LazyDetails
              open={thinkingOpen}
              style={{ marginBottom: 10 }}
              summary={thinkingOpen ? '▾ thinking...' : '▸ show thinking'}
              summaryStyle={{
                fontSize: 10,
                color: T.textMuted,
                fontFamily: T.fontMono,
                letterSpacing: '0.05em',
              }}
            >
              <pre className="audit-message-thinking">
                {parsed.thinking}
              </pre>
            </LazyDetails>
          )}
          <div
            style={{
              fontSize: 13,
              lineHeight: 1.75,
              whiteSpace: 'pre-wrap',
              wordBreak: 'break-word',
              fontFamily: T.fontSans,
              color: isUser ? T.textSub : T.text,
            }}
          >
            {modelMeta.length > 0 && (
              <div
                style={{
                  marginBottom: 10,
                  padding: '8px 10px',
                  borderRadius: T.radius,
                  background: T.bgPanel,
                  border: `1px solid ${T.borderSub}`,
                  fontSize: 11,
                  lineHeight: 1.65,
                  color: T.textMuted,
                  fontFamily: T.fontMono,
                  whiteSpace: 'pre-wrap',
                }}
              >
                {modelMeta.join('\n')}
              </div>
            )}
            {isErrorMsg ? (
              <>
                <div style={{ fontWeight: 700, color: T.red, marginBottom: 6 }}>
                  {modelFailure ? 'AI 审计模型当前不可用' : '请求出错'}
                </div>
                {modelFailure && (
                  <div style={{ fontSize: 12, color: T.textSub, marginBottom: 8, lineHeight: 1.7 }}>
                    {MODEL_FAILURE_GUIDE}
                  </div>
                )}
                <LazyDetails
                  style={{ marginBottom: 8 }}
                  summary="▸ 技术详情"
                  summaryStyle={{
                    fontSize: 10,
                    color: T.textMuted,
                    fontFamily: T.fontMono,
                    letterSpacing: '0.05em',
                  }}
                >
                  <pre className="audit-message-thinking">{parsed.content}</pre>
                </LazyDetails>
                {!isStreaming && retryPrompt?.trim() && (
                  <Button
                    size="small"
                    style={{ height: 26, fontSize: 12 }}
                    onClick={() => onRetry(retryPrompt)}
                  >
                    重试（回填输入框）
                  </Button>
                )}
              </>
            ) : (
              <>
                <LazyContent text={parsed.content} theme={T} isStreaming={isStreaming} />
                {isStreaming && <span className="cursor-blink" />}
              </>
            )}
          </div>
        </div>)}
      </div>
    </div>
  );
};

export default memo(ChatMessageRow);
