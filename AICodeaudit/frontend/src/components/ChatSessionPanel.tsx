import React from 'react';
import { Button, Empty, Tooltip } from 'antd';
import {
  PlusOutlined, EditOutlined, DeleteOutlined, MessageOutlined,
  ThunderboltOutlined, LoadingOutlined, CheckCircleOutlined, RadarChartOutlined,
  PauseCircleOutlined, StopOutlined, CloseCircleOutlined, ExclamationCircleOutlined,
} from '@ant-design/icons';
import type { AiAuditTokens } from '../themes/aiAuditStyles';
import { jobSessionState, type JobSessionState } from '../utils/auditSessionActivity';

/** 后端 GET /api/ai-audit/projects/{projectId}/chat-sessions 返回的会话摘要 */
export type ChatSessionSummary = {
  id: number;
  title?: string | null;
  scene?: string | null;
  createdAt?: string | null;
  lastMessageAt?: string | null;
  messageCount?: number | null;
  createdBy?: string | null;
  /** 会话类别：普通对话（chat，缺省）/ 批量审计动态会话（batch）/ 入口巡检动态会话（patrol） */
  kind?: 'chat' | 'batch' | 'patrol';
  /** kind=batch/patrol 时的批次 id 与状态（scene=batch_audit:{jobId} / entry_patrol:{jobId}） */
  jobId?: number;
  jobStatus?: string | null;
  jobProgress?: number | null;
  /** kind=patrol 附带三态计数（§8.2a） */
  confirmedCount?: number | null;
  reviewCount?: number | null;
  rejectedCount?: number | null;
};

const formatSessionTime = (raw?: string | null): string => {
  if (!raw) return '';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
};

type Props = {
  tokens: AiAuditTokens;
  /** 项目名仅用于空态文案 */
  projectName?: string;
  sessions: ChatSessionSummary[];
  /** null = 「新建会话」草稿（尚未发送首条消息） */
  activeSessionId: number | null;
  /** 发送/批量审计进行中：禁切换与新建，避免打断 SSE */
  busy: boolean;
  onSelect: (id: number) => void;
  onNew: () => void;
  onRename: (session: ChatSessionSummary) => void;
  onDelete: (session: ChatSessionSummary) => void;
};

const isJobSession = (s: ChatSessionSummary): boolean => s.kind === 'batch' || s.kind === 'patrol';

/** 批次状态短字（C1）：此前非运行态一律绿勾，已取消 / 已暂停的批次看起来像「已完成」 */
const STATE_LABEL: Record<JobSessionState, string> = {
  running: '进行中',
  success: '已完成',
  partial: '部分完成',
  paused: '已暂停',
  cancelled: '已取消',
  failed: '失败',
};

const stateColor = (T: AiAuditTokens, state: JobSessionState): string => {
  if (state === 'success') return T.green;
  if (state === 'partial' || state === 'paused') return T.orange;
  if (state === 'failed') return T.red;
  if (state === 'cancelled') return T.textMuted;
  return T.accent;
};

const StateIcon: React.FC<{ state: JobSessionState }> = ({ state }) => {
  if (state === 'success') return <CheckCircleOutlined />;
  if (state === 'partial') return <ExclamationCircleOutlined />;
  if (state === 'paused') return <PauseCircleOutlined />;
  if (state === 'cancelled') return <StopOutlined />;
  if (state === 'failed') return <CloseCircleOutlined />;
  return <LoadingOutlined spin />;
};

/** AI 审计工作台左侧会话列表：一项目多会话（对齐 ZCode 心智模型） */
const ChatSessionPanel: React.FC<Props> = ({
  tokens: T,
  projectName,
  sessions,
  activeSessionId,
  busy,
  onSelect,
  onNew,
  onRename,
  onDelete,
}) => {
  const renderSessionItem = (s: ChatSessionSummary) => {
    const active = s.id === activeSessionId;
    const isBatch = s.kind === 'batch';
    const isPatrol = s.kind === 'patrol';
    const jobSession = isBatch || isPatrol;
    const state = jobSession ? jobSessionState(s) : null;
    const jobRunning = state === 'running';
    const title = s.title || (isBatch ? '批量审计会话' : isPatrol ? '入口巡检会话' : '未命名会话');
    // 系统批次（批量审计 / 入口巡检）第二行只放状态与结果，不放「N 条 · entry-patrol」这类内部名
    const jobMeta = (
      <>
        {state != null && (
          <span style={{ color: stateColor(T, state), fontFamily: T.fontSans }}>
            <StateIcon state={state} /> {STATE_LABEL[state]}
          </span>
        )}
        {isPatrol && state && state !== 'running' && typeof s.confirmedCount === 'number' && (
          <span>{`确认 ${s.confirmedCount} · 复核 ${s.reviewCount ?? 0}`}</span>
        )}
      </>
    );
    const chatMeta = [
      formatSessionTime(s.lastMessageAt || s.createdAt),
      typeof s.messageCount === 'number' ? `${s.messageCount} 条` : null,
      s.createdBy || null,
    ].filter(Boolean).join(' · ');
    return (
      <div
        key={s.id}
        className={`audit-session-item${active ? ' is-active' : ''}`}
        style={{
          borderColor: active ? T.accent : T.border,
          background: active ? T.blueDim : T.bgSurface,
          opacity: busy && !active ? 0.6 : 1,
          cursor: busy ? 'not-allowed' : 'pointer',
        }}
        onClick={() => { if (!busy) onSelect(s.id); }}
        title={title}
      >
        <div className="audit-session-item-main">
          <div className="audit-session-item-title" style={{ display: 'flex', alignItems: 'flex-start', gap: 6 }}>
            {isBatch && (
              jobRunning
                ? <LoadingOutlined spin style={{ color: T.accent, fontSize: 12, marginTop: 3 }} />
                : <ThunderboltOutlined style={{ color: T.accent, fontSize: 12, marginTop: 3 }} />
            )}
            {isPatrol && (
              jobRunning
                ? <LoadingOutlined spin style={{ color: T.accent, fontSize: 12, marginTop: 3 }} />
                : <RadarChartOutlined style={{ color: T.accent, fontSize: 12, marginTop: 3 }} />
            )}
            <span style={{ flex: 1, minWidth: 0 }}>{title}</span>
            {jobSession && jobRunning && (
              <span data-testid={`session-progress-${s.id}`} style={{ fontSize: 10, color: T.accent, fontFamily: T.fontMono, flexShrink: 0 }}>{s.jobProgress ?? 0}%</span>
            )}
          </div>
          <div className="audit-session-item-meta" style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            {jobSession ? jobMeta : <span>{chatMeta}</span>}
          </div>
        </div>
        {!busy && (
          <div className="audit-session-item-actions" onClick={(e) => e.stopPropagation()}>
            {/* 批量/巡检会话也可重命名（评审 P2-1：自动标题无法区分意图；标题仅批次创建时生成，改名不会被覆盖）；
                运行中的批次会话禁用，避免与过程态展示冲突 */}
            {(!jobSession || !jobRunning) && (
              <Tooltip title="重命名">
                <Button
                  type="text"
                  size="small"
                  icon={<EditOutlined />}
                  onClick={() => onRename(s)}
                />
              </Tooltip>
            )}
            <Tooltip title="删除会话">
              <Button
                type="text"
                size="small"
                danger
                icon={<DeleteOutlined />}
                onClick={() => onDelete(s)}
              />
            </Tooltip>
          </div>
        )}
      </div>
    );
  };

  // C4：系统批次与人的对话是两类东西，分组呈现（各自保持接口给出的新→旧顺序）
  const jobSessions = sessions.filter(isJobSession);
  const chatSessions = sessions.filter((s) => !isJobSession(s));

  return (
    <aside className="audit-session-panel">
      <div className="audit-session-panel-head">
        <span className="audit-session-panel-title">
          <MessageOutlined style={{ marginRight: 6, color: T.accent }} />
          会话
          <span className="audit-session-panel-count">{sessions.length}</span>
        </span>
        <Button
          size="small"
          type="primary"
          ghost
          icon={<PlusOutlined />}
          disabled={busy}
          onClick={onNew}
          title="新建会话（发送首条消息时创建）"
        >
          新建
        </Button>
      </div>
      <div className="audit-session-list audit-scroll">
        {activeSessionId == null && (
          <div className="audit-session-item is-active is-draft" style={{ borderColor: T.accent, background: T.blueDim }}>
            <div className="audit-session-item-main">
              <div className="audit-session-item-title">+ 新会话</div>
              <div className="audit-session-item-meta">发送首条消息后创建</div>
            </div>
          </div>
        )}
        {sessions.length === 0 && activeSessionId != null && (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description={projectName ? '该项目还没有会话' : '未选择项目'}
            style={{ marginTop: 32 }}
          />
        )}
        {jobSessions.length > 0 && (
          <>
            <div className="audit-session-group-title">审计记录</div>
            {jobSessions.map(renderSessionItem)}
          </>
        )}
        {chatSessions.length > 0 && (
          <>
            <div className="audit-session-group-title">对话</div>
            {chatSessions.map(renderSessionItem)}
          </>
        )}
      </div>
    </aside>
  );
};

export default ChatSessionPanel;
