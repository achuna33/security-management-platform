import React, { useCallback, useEffect, useRef } from 'react';
import { Virtuoso, type VirtuosoHandle } from 'react-virtuoso';
import { Spin } from 'antd';
import ChatMessageRow from './ChatMessageRow';
import type { ChatMessage } from '../../types/chatMessage';
import type { AiAuditTokens } from '../../themes/aiAuditStyles';

/**
 * 虚拟化消息列表（整改 ③）。
 *
 * 原实现 `visibleMessages.map(renderBubble)` 全量挂载：DOM 节点数随消息条数线性
 * 增长（LazyContent 只限制单条上限，不限制条数），长会话/批量审计内嵌 prompt 时
 * 十万级 DOM 节点直接压垮标签页。虚拟化后 DOM = O(可视区 + overscan)，与会话
 * 总长解耦。
 *
 * 聊天场景三件套的处理：
 * - 变高行（气泡高度差异大 / 流式增长 / 展开完整内容）：Virtuoso 内建
 *   ResizeObserver 动态测量；
 * - 顶部 prepend（「加载更早消息」）：firstItemIndex 从大基数起步、每次 prepend
 *   递减新增条数——Virtuoso 据此保持视口锚定，替代原手写 scrollHeight 差值补偿；
 * - 吸底跟随（流式打字机）：距底 <80px 视为跟随态（沿用原阈值），跟随态下
 *   followOutput 对新增消息生效 + 尾部内容变化时 scrollToIndex 贴底。
 *
 * 行间距用包裹层 padding-bottom 实现（.chat-virtual-row），因绝对定位下 item 的
 * margin 不计入测量高度，保留 .audit-message-row 的 margin 会造成行重叠。
 */

/** firstItemIndex 起步基数：prepend 只会递减，正数约束下足以支撑约百万条历史 */
export const CHAT_LIST_FIRST_INDEX_BASE = 1_000_000;

/** 跟随态判定阈值：距底小于该值时随新内容贴底（对齐原 chatScroll 逻辑） */
const STICK_TO_BOTTOM_THRESHOLD_PX = 80;

const LIST_CSS = `
.chat-virtual-row { padding-bottom: 18px; }
.chat-virtual-row .audit-message-row { margin-bottom: 0; }
.chat-virtual-list .chat-virtual-empty { padding: 24px 12px; }
`;

/** 发送等待占位气泡（isSending 且尚无流内容）：与原内联 JSX 等价 */
const PendingBubble: React.FC<{ theme: AiAuditTokens }> = ({ theme: T }) => (
  <div className="audit-message-row">
    <div className="audit-message-badge">
      <div
        title="AI 审计回复"
        style={{
          minWidth: 42,
          height: 22,
          padding: '0 9px',
          borderRadius: 999,
          background: T.bgSurface,
          border: `1px solid ${T.borderSub}`,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
        }}
      >
        <span style={{ fontSize: 9, fontFamily: T.fontMono, fontWeight: 700, letterSpacing: '0.06em', color: T.textSub, textTransform: 'lowercase' }}>
          audit
        </span>
      </div>
    </div>
    <div className="audit-message-body">
      <div className="audit-message-card is-system" style={{ display: 'flex', alignItems: 'center', gap: 8, color: T.textMuted }}>
        <Spin size="small" />
        <span>thinking...</span>
      </div>
    </div>
  </div>
);

export type ChatVirtualMessageListProps = {
  /** 正序消息（流式/等待占位已由父级作为尾部项合入，见 streamingId/pendingId） */
  items: ChatMessage[];
  /** 流式气泡项 id：对应行按 isStreaming 渲染（thinking 默认展开 + 打字光标） */
  streamingId?: string | null;
  /** 等待占位项 id：对应行渲染 pending 气泡（spinner + thinking...） */
  pendingId?: string | null;
  /** Virtuoso prepend 锚：数据首项的绝对序号，prepend 时递减（须保持正数） */
  firstItemIndex: number;
  theme: AiAuditTokens;
  /** 错误气泡「重试」回填文本（父级统一计算） */
  retryPrompt?: string;
  onRetry: (text: string) => void;
  /** 顶部「加载更早消息」区域（按钮/无更多时的空占位） */
  header?: React.ReactNode;
};

const ChatVirtualMessageList: React.FC<ChatVirtualMessageListProps> = ({
  items,
  streamingId,
  pendingId,
  firstItemIndex,
  theme,
  retryPrompt,
  onRetry,
  header,
}) => {
  const virtuosoRef = useRef<VirtuosoHandle | null>(null);
  /** 跟随态（距底 <80px）；ref 存放避免滚动高频 setState */
  const stickRef = useRef(true);

  const handleScrollerRef = useCallback((ref: HTMLElement | null | Window) => {
    if (ref instanceof HTMLElement) {
      const onScroll = () => {
        stickRef.current = ref.scrollHeight - ref.scrollTop - ref.clientHeight < STICK_TO_BOTTOM_THRESHOLD_PX;
      };
      onScroll();
      ref.addEventListener('scroll', onScroll, { passive: true });
    }
  }, []);

  // 尾部内容变化（流式增长/追加消息）时贴底：followOutput 只对「新增条目」生效，
  // 流式尾项内容增长需显式 scrollToIndex 补齐（行为等价于原 scrollTop = scrollHeight）
  useEffect(() => {
    if (!stickRef.current || items.length === 0) return;
    virtuosoRef.current?.scrollToIndex({ index: items.length - 1, align: 'end', behavior: 'auto' });
  }, [items]);

  const itemContent = useCallback(
    (_index: number, msg: ChatMessage) => {
      // 包裹层承载行距（padding-bottom）：绝对定位下 item 的 margin 不计入测量高度
      if (pendingId != null && msg.id === pendingId) {
        return (
          <div className="chat-virtual-row">
            <PendingBubble theme={theme} />
          </div>
        );
      }
      return (
        <div className="chat-virtual-row">
          <ChatMessageRow
            msg={msg}
            theme={theme}
            isStreaming={streamingId != null && msg.id === streamingId}
            retryPrompt={retryPrompt}
            onRetry={onRetry}
          />
        </div>
      );
    },
    [theme, streamingId, pendingId, retryPrompt, onRetry]
  );

  const computeItemKey = useCallback((_index: number, msg: ChatMessage) => msg.id, []);

  const HeaderComponent = useCallback(() => <>{header}</>, [header]);

  return (
    <div className="chat-virtual-list" style={{ height: '100%', minHeight: 0 }}>
      <style>{LIST_CSS}</style>
      <Virtuoso
        ref={virtuosoRef}
        data={items}
        scrollerRef={handleScrollerRef}
        computeItemKey={computeItemKey}
        firstItemIndex={firstItemIndex}
        initialTopMostItemIndex={Math.max(0, items.length - 1)}
        followOutput={(isAtBottom) => (stickRef.current || isAtBottom ? 'auto' : false)}
        increaseViewportBy={{ top: 600, bottom: 600 }}
        components={{ Header: HeaderComponent }}
        itemContent={itemContent}
        style={{ height: '100%' }}
      />
    </div>
  );
};

export default ChatVirtualMessageList;
