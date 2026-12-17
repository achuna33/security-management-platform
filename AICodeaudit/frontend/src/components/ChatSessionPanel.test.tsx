import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ChatSessionPanel, { type ChatSessionSummary } from './ChatSessionPanel';
import type { AiAuditTokens } from '../themes/aiAuditStyles';

const noop = () => {};
const tokens = {} as AiAuditTokens;

const session = (over: Partial<ChatSessionSummary>): ChatSessionSummary => ({
  id: 1,
  title: '入口巡检 · 12-11 00:46',
  scene: 'entry_patrol:178',
  createdAt: '2026-12-11T00:46:00',
  lastMessageAt: '2026-12-11T02:25:00',
  messageCount: 181,
  createdBy: 'entry-patrol',
  kind: 'patrol',
  jobId: 178,
  jobStatus: 'success',
  jobProgress: 100,
  confirmedCount: 68,
  reviewCount: 12,
  rejectedCount: 99,
  ...over,
});

const renderPanel = (sessions: ChatSessionSummary[]) => render(
  <ChatSessionPanel
    tokens={tokens}
    projectName="java 漏洞测试"
    sessions={sessions}
    activeSessionId={sessions[0]?.id ?? null}
    busy={false}
    onSelect={noop}
    onNew={noop}
    onRename={noop}
    onDelete={noop}
  />,
);

/**
 * 会话侧栏（2026-12-17 工作台整改 C1 / C2 / C4）：
 * 状态如实（取消不是完成）、不漏内部名、系统批次与对话分开。
 */
describe('ChatSessionPanel', () => {
  afterEach(cleanup);

  it('已取消、已暂停、失败的批次不打绿勾，并标出状态', () => {
    renderPanel([
      session({ id: 1, kind: 'batch', scene: 'batch_audit:233', title: '批量审计 · 12-11 07:55', jobStatus: 'cancelled', confirmedCount: undefined, reviewCount: undefined }),
      session({ id: 2, kind: 'batch', scene: 'batch_audit:232', title: '批量审计 · 12-11 07:41', jobStatus: 'paused', confirmedCount: undefined, reviewCount: undefined }),
      session({ id: 3, kind: 'batch', scene: 'batch_audit:9', title: '批量审计 · 12-10 09:00', jobStatus: 'failed', confirmedCount: undefined, reviewCount: undefined }),
    ]);
    expect(screen.queryByLabelText('check-circle')).not.toBeInTheDocument();
    expect(screen.getAllByText('已取消')).toHaveLength(1);
    expect(screen.getAllByText('已暂停')).toHaveLength(1);
    expect(screen.getAllByText('失败')).toHaveLength(1);
  });

  it('完成的批次才有绿勾；巡检会话显示确认与复核数', () => {
    renderPanel([session({})]);
    expect(screen.getByLabelText('check-circle')).toBeInTheDocument();
    expect(screen.getByText('确认 68 · 复核 12')).toBeInTheDocument();
    expect(screen.getByText('已完成')).toBeInTheDocument();
  });

  it('系统批次不显示 entry-patrol / batch-audit 这类内部名', () => {
    renderPanel([
      session({ createdBy: 'entry-patrol' }),
      session({ id: 2, kind: 'batch', scene: 'batch_audit:228', title: '批量审计 · 11-28 11:27', createdBy: 'batch-audit', confirmedCount: undefined, reviewCount: undefined }),
    ]);
    expect(screen.queryByText(/entry-patrol/)).not.toBeInTheDocument();
    expect(screen.queryByText(/batch-audit/)).not.toBeInTheDocument();
  });

  it('系统批次归到「审计记录」，普通对话归到「对话」', () => {
    renderPanel([
      session({}),
      session({ id: 2, kind: 'chat', title: '分析一下依赖漏洞。', createdBy: 'admin', jobStatus: null, jobProgress: null }),
    ]);
    const recordItem = screen.getByText('入口巡检 · 12-11 00:46').closest('.audit-session-item');
    const chatItem = screen.getByText('分析一下依赖漏洞。').closest('.audit-session-item');
    const recordsHeader = screen.getByText('审计记录');
    const chatsHeader = screen.getByText('对话');
    expect(recordsHeader.compareDocumentPosition(recordItem as Node) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(chatsHeader.compareDocumentPosition(chatItem as Node) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('点击会话触发选择；运行中显示百分比', () => {
    const onSelect = vi.fn();
    render(
      <ChatSessionPanel tokens={tokens} sessions={[session({ jobStatus: 'running', jobProgress: 46 })]}
        activeSessionId={null} busy={false} onSelect={onSelect} onNew={noop} onRename={noop} onDelete={noop} />,
    );
    expect(screen.getByText('46%')).toBeInTheDocument();
    fireEvent.click(screen.getByText('入口巡检 · 12-11 00:46'));
    expect(onSelect).toHaveBeenCalledWith(1);
    cleanup();
  });
});
