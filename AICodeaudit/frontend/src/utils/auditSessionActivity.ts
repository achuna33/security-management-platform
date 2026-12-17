/**
 * AI 审计工作台的「批次运行态」纯函数（2026-12-17 工作台整改 B1 / A5 / C1 / C3）。
 *
 * 数据源只有会话列表（GET /projects/{id}/chat-sessions，轻量）：批量审计与入口巡检的会话行
 * 自带 jobStatus / jobProgress。顶栏状态、完成通知、侧栏图标都从这里派生，
 * 不再用「本页有没有在发消息」冒充项目是否空闲。
 */
import type { ChatSessionSummary } from '../components/ChatSessionPanel';

/** 派生计算只依赖的字段（与 ChatSessionSummary 结构兼容，便于单测构造） */
export type ActivitySession = Pick<ChatSessionSummary, 'id' | 'kind' | 'jobId' | 'jobStatus' | 'jobProgress'>;

export type JobSessionState = 'running' | 'success' | 'partial' | 'paused' | 'failed' | 'cancelled';

const isRunningStatus = (status?: string | null): boolean => status === 'pending' || status === 'running';

/** 批次会话的运行态；普通对话（无 jobStatus）返回 null */
export const jobSessionState = (s: ActivitySession): JobSessionState | null => {
  const status = (s.jobStatus ?? '').trim().toLowerCase();
  if (!status) return null;
  if (isRunningStatus(status)) return 'running';
  if (status === 'success' || status === 'partial' || status === 'paused' || status === 'failed' || status === 'cancelled') {
    return status;
  }
  return 'failed';
};

const isJobSession = (s: ActivitySession): boolean =>
  (s.kind === 'batch' || s.kind === 'patrol') && (s.jobStatus ?? '').trim() !== '';

/**
 * 顶栏状态文案：列出所有进行中的批次；没有则 null（不显示任何状态标签）。
 */
export const projectActivityLabel = (sessions: ActivitySession[]): string | null => {
  const running = sessions.filter((s) => isJobSession(s) && jobSessionState(s) === 'running');
  if (running.length === 0) return null;
  const parts = running.map((s) =>
    `${s.kind === 'patrol' ? '入口巡检' : '批量审计'}进行中 ${Math.max(0, Math.min(100, s.jobProgress ?? 0))}%`);
  return parts.join(' · ');
};

/**
 * 上一轮还在跑、这一轮已走到终态的批次会话（完成通知 / 摘要带刷新的触发点）。
 * 首次加载（prev 为空）不算「刚结束」。
 */
export const newlyTerminalSessions = <T extends ActivitySession>(prev: T[], next: T[]): T[] => {
  const wasRunning = new Set(prev.filter((s) => isJobSession(s) && jobSessionState(s) === 'running').map((s) => s.id));
  if (wasRunning.size === 0) return [];
  return next.filter((s) => wasRunning.has(s.id) && jobSessionState(s) !== 'running' && jobSessionState(s) != null);
};

/** 完成通知还会用到会话行上的标题与巡检三态计数 */
export type NoticeSession = ActivitySession & Partial<Pick<ChatSessionSummary, 'title' | 'confirmedCount' | 'reviewCount'>>;

const NOTICE_OUTCOME: Record<string, string> = {
  success: '已完成', partial: '部分完成', paused: '已暂停', cancelled: '已取消', failed: '失败',
};

/**
 * A5：批次走到终态时的提示文案（页面内提示与系统通知共用）。
 * 巡检带三态计数，批量审计只有会话标题。
 */
export const completionNotice = (s: NoticeSession): { title: string; description: string } => {
  const kindLabel = s.kind === 'patrol' ? '入口巡检' : '批量审计';
  const title = `${kindLabel}${NOTICE_OUTCOME[jobSessionState(s) ?? ''] ?? '已结束'}`;
  const description = s.kind === 'patrol' && typeof s.confirmedCount === 'number'
    ? `确认 ${s.confirmedCount} · 需人工复核 ${s.reviewCount ?? 0}${s.title ? ` · ${s.title}` : ''}`
    : (s.title ?? '');
  return { title, description };
};

/** 系统通知构造器的最小形状（真实环境是 window.Notification） */
type NotificationConstructor = new (title: string, options?: { body?: string }) => unknown;
type NotificationHost = {
  Notification?: NotificationConstructor;
};

/**
 * A5：页面在后台、且用户此前已授权时才发系统通知——不申请权限，没授权过就不打扰。
 * 返回是否发出；系统通知失败不影响页面内提示。
 */
export const sendSystemNotification = (
  page: { hidden: boolean },
  host: NotificationHost | undefined,
  title: string,
  body: string,
): boolean => {
  if (!page.hidden || host == null || typeof host.Notification !== 'function') return false;
  const Ctor = host.Notification as NotificationConstructor & { permission?: string };
  if (Ctor.permission !== 'granted') return false;
  try {
    new Ctor(title, { body });
    return true;
  } catch {
    return false;
  }
};
