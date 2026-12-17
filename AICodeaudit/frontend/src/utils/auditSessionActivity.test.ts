import { describe, expect, it, vi } from 'vitest';
import {
  completionNotice,
  jobSessionState,
  newlyTerminalSessions,
  projectActivityLabel,
  sendSystemNotification,
  type ActivitySession,
  type NoticeSession,
} from './auditSessionActivity';

const job = (over: Partial<ActivitySession>): ActivitySession => ({
  id: 1, kind: 'patrol', jobId: 184, jobStatus: 'success', jobProgress: 100, ...over,
});
const notice = (over: Partial<NoticeSession>): NoticeSession => ({ ...job({}), ...over });

/** 顶栏状态与完成通知都从会话列表的批次状态派生：有任务在跑就说在跑，没有就不说 */
describe('projectActivityLabel', () => {
  it('有巡检在跑时显示巡检进度，不再显示「当前空闲」', () => {
    expect(projectActivityLabel([job({ jobStatus: 'running', jobProgress: 46 })])).toBe('入口巡检进行中 46%');
  });

  it('批量审计与巡检同时在跑时并列显示', () => {
    const batch = job({ id: 1, kind: 'batch', jobId: 246, jobStatus: 'running', jobProgress: 12 });
    const patrol = job({ id: 2, kind: 'patrol', jobId: 184, jobStatus: 'running', jobProgress: 46 });
    expect(projectActivityLabel([batch, patrol])).toBe('批量审计进行中 12% · 入口巡检进行中 46%');
  });

  it('没有进行中的批次时返回 null（顶栏不显示状态标签）', () => {
    const finished = job({ kind: 'batch', jobStatus: 'success' });
    const cancelled = job({ kind: 'patrol', jobStatus: 'cancelled' });
    const chat = job({ kind: 'chat', jobId: undefined, jobStatus: null, jobProgress: null });
    expect(projectActivityLabel([finished, cancelled, chat])).toBeNull();
    expect(projectActivityLabel([])).toBeNull();
  });
});

/** 批次从进行中走到终态：宿主据此发完成通知、刷新摘要带 */
describe('newlyTerminalSessions', () => {
  it('返回上一轮还在跑、这一轮已结束的批次会话', () => {
    const prev = [
      job({ id: 1, jobStatus: 'running', jobProgress: 46 }),
      job({ id: 2, kind: 'batch', jobStatus: 'running', jobProgress: 80 }),
    ];
    const next = [
      job({ id: 1, jobStatus: 'success', jobProgress: 100 }),
      job({ id: 2, kind: 'batch', jobStatus: 'running', jobProgress: 90 }),
    ];
    expect(newlyTerminalSessions(prev, next).map((s) => s.id)).toEqual([1]);
  });

  it('首次加载就是终态的批次不算「刚结束」', () => {
    const done = job({ jobStatus: 'success' });
    expect(newlyTerminalSessions([], [done])).toEqual([]);
    expect(newlyTerminalSessions([done], [done])).toEqual([]);
  });
});

/** 会话侧栏图标口径：只有真正完成才是绿勾 */
describe('jobSessionState', () => {
  it('区分进行中 / 完成 / 部分完成 / 暂停 / 失败 / 取消', () => {
    expect(jobSessionState(job({ jobStatus: 'running' }))).toBe('running');
    expect(jobSessionState(job({ jobStatus: 'pending', jobProgress: 0 }))).toBe('running');
    expect(jobSessionState(job({ jobStatus: 'success' }))).toBe('success');
    expect(jobSessionState(job({ jobStatus: 'partial' }))).toBe('partial');
    expect(jobSessionState(job({ jobStatus: 'paused' }))).toBe('paused');
    expect(jobSessionState(job({ jobStatus: 'failed' }))).toBe('failed');
    expect(jobSessionState(job({ jobStatus: 'cancelled' }))).toBe('cancelled');
  });

  it('普通对话没有批次状态，返回 null', () => {
    const chat = job({ kind: 'chat', jobId: undefined, jobStatus: null, jobProgress: null });
    expect(jobSessionState(chat)).toBeNull();
  });
});

/** A5 完成提示：标题说清是哪条轨道、走到了什么终态；巡检带三态计数 */
describe('completionNotice', () => {
  it('巡检完成：标题「入口巡检已完成」，描述带确认 / 需人工复核与会话标题', () => {
    const done = notice({
      jobStatus: 'success', confirmedCount: 23, reviewCount: 9, title: '入口巡检 · 12-17 00:07',
    });
    expect(completionNotice(done)).toEqual({
      title: '入口巡检已完成',
      description: '确认 23 · 需人工复核 9 · 入口巡检 · 12-17 00:07',
    });
  });

  it('批量审计只带会话标题；取消 / 失败 / 部分完成各有各的说法', () => {
    expect(completionNotice(notice({ kind: 'batch', jobId: 247, jobStatus: 'success', title: '批量审计 · 12-17 02:15' })))
      .toEqual({ title: '批量审计已完成', description: '批量审计 · 12-17 02:15' });
    expect(completionNotice(notice({ jobStatus: 'cancelled' })).title).toBe('入口巡检已取消');
    expect(completionNotice(notice({ kind: 'batch', jobStatus: 'failed' })).title).toBe('批量审计失败');
    expect(completionNotice(notice({ jobStatus: 'partial' })).title).toBe('入口巡检部分完成');
  });
});

/** A5 系统通知：只在页面切到后台且用户已授权时发，从不主动申请权限 */
describe('sendSystemNotification', () => {
  const makeHost = (permission: string, throws = false) => {
    const created: Array<{ title: string; body?: string }> = [];
    class FakeNotification {
      static permission = permission;
      static requestPermission = vi.fn();
      constructor(title: string, options?: { body?: string }) {
        if (throws) throw new Error('blocked');
        created.push({ title, ...options });
      }
    }
    return { host: { Notification: FakeNotification }, created, FakeNotification };
  };

  it('页面在后台且已授权：带正文发出', () => {
    const { host, created } = makeHost('granted');
    expect(sendSystemNotification({ hidden: true }, host, '入口巡检已完成 · build-admin', '确认 23 · 需人工复核 9')).toBe(true);
    expect(created).toEqual([{ title: '入口巡检已完成 · build-admin', body: '确认 23 · 需人工复核 9' }]);
  });

  it('页面在前台时不发（页面内提示已经够了）', () => {
    const { host, created } = makeHost('granted');
    expect(sendSystemNotification({ hidden: false }, host, 't', 'b')).toBe(false);
    expect(created).toEqual([]);
  });

  it('没授权过（denied / default / 没有构造器）就不发，也不申请权限', () => {
    for (const permission of ['denied', 'default']) {
      const { host, created, FakeNotification } = makeHost(permission);
      expect(sendSystemNotification({ hidden: true }, host, 't', 'b')).toBe(false);
      expect(created).toEqual([]);
      expect(FakeNotification.requestPermission).not.toHaveBeenCalled();
    }
    expect(sendSystemNotification({ hidden: true }, {}, 't', 'b')).toBe(false);
    expect(sendSystemNotification({ hidden: true }, undefined, 't', 'b')).toBe(false);
  });

  it('系统通知构造失败时吞掉异常，返回没发出', () => {
    const { host } = makeHost('granted', true);
    expect(sendSystemNotification({ hidden: true }, host, 't', 'b')).toBe(false);
  });
});
