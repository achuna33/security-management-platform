import { describe, expect, it } from 'vitest';
import {
  applyAiRunEvent, describeAiRunSettle, isNamedAuditOutOfScope, namedAuditOutOfScopeText,
} from './aiAuditSettleNotice';

/**
 * AI 审计收尾提示的归类（工作队列两个页面的底栏结算共用）：
 * 2026-12-17 现网——工作队列点名的三次审计目标全部成功、批次却被门禁判 failed，页面仍然提示
 * 「AI 审计完成」；整批被互斥跳过的那次则提示「未生成新的 AI 审计结果」，看不出是被别的审计占着。
 */
describe('describeAiRunSettle', () => {
  const idle = { done: 0, failed: 0, skipped: 0, skippedInFlight: 0 };

  it('批次 failed：目标全部审成功也不报完成，带上后端给的未完成原因', () => {
    const notice = describeAiRunSettle({ ...idle, done: 1 }, {
      processed: 1, skippedCount: 0, failedCount: 0, status: 'failed', reason: '本批有 1 个必检项未完成审计（本批没有目标审计失败）',
    });
    expect(notice.level).toBe('warning');
    expect(notice.text).toBe('AI 审计未完成：完成 1，失败 0，跳过 0。本批有 1 个必检项未完成审计（本批没有目标审计失败）');
  });

  it('批次 failed 且旧后端没给原因：用通用说明，不留空', () => {
    const notice = describeAiRunSettle(idle, { processed: 0, skippedCount: 0, failedCount: 2, status: 'failed' });
    expect(notice.level).toBe('warning');
    expect(notice.text).toBe('AI 审计未完成：完成 0，失败 2，跳过 0。有必检项未完成审计');
  });

  it('成功 / 部分失败 / 空批次：沿用原来的文案', () => {
    expect(describeAiRunSettle(idle, { processed: 3, skippedCount: 1, failedCount: 0, status: 'done' }))
      .toEqual({ level: 'success', text: 'AI 审计完成：完成 3，跳过 1' });
    expect(describeAiRunSettle(idle, { processed: 2, skippedCount: 0, failedCount: 1, status: 'done' }))
      .toEqual({ level: 'warning', text: 'AI 审计结束：完成 2，失败 1，跳过 0' });
    expect(describeAiRunSettle(idle, { processed: 0, skippedCount: 0, failedCount: 0, status: 'done' }))
      .toEqual({ level: 'info', text: 'AI 审计结束，未生成新的 AI 审计结果' });
    // 终态负载缺席（手动停止）时退回页面自己累计的计数
    expect(describeAiRunSettle({ ...idle, done: 2 }, null))
      .toEqual({ level: 'success', text: 'AI 审计完成：完成 2' });
  });

  it('整批被互斥跳过：说明是被另一审计任务占着，不是一句「未生成新的结果」', () => {
    const notice = describeAiRunSettle({ ...idle, skipped: 2, skippedInFlight: 2 }, {
      processed: 0, skippedCount: 2, failedCount: 0, status: 'done',
    });
    expect(notice.level).toBe('warning');
    expect(notice.text).toBe('AI 审计被跳过：2 条正在被另一审计任务处理，请等它结束后重试');
  });

  it('旧后端把整批互斥跳过报成 0/0：按页面数到的互斥跳过事件给提示', () => {
    const notice = describeAiRunSettle({ ...idle, skipped: 1, skippedInFlight: 1 }, {
      processed: 0, skippedCount: 0, failedCount: 0, status: 'done',
    });
    expect(notice.text).toBe('AI 审计被跳过：1 条正在被另一审计任务处理，请等它结束后重试');
  });

  it('跳过的原因里不全是互斥：不声称被别的任务占着，退回缺少调用链/代码帧的说法', () => {
    const mixed = describeAiRunSettle({ ...idle, skipped: 2, skippedInFlight: 1 }, {
      processed: 0, skippedCount: 2, failedCount: 0, status: 'done',
    });
    expect(mixed.level).toBe('warning');
    expect(mixed.text).toBe('AI 审计结束，2 条被跳过（可能缺少调用链/代码帧），未生成新的 AI 审计结果');

    // 页面没数到互斥事件（旧前端的事件处理 / 事件缺失）：同样不乱归因
    expect(describeAiRunSettle({ ...idle, skipped: 1 }, { processed: 0, skippedCount: 1, failedCount: 0, status: 'done' }).text)
      .toBe('AI 审计结束，1 条被跳过（可能缺少调用链/代码帧），未生成新的 AI 审计结果');
  });

  /**
   * 点名审计一条都没进候选（2026-12-17 现网：对任务 #733 的行点名，候选取的是任务 #734 的行）：
   * 终态 total=0。以前落回「未生成新的 AI 审计结果」，抽屉里把上一次的问答当成这次的结果。
   */
  it('点名没进候选（total=0）：说明不在候选范围、这次没审', () => {
    const notice = describeAiRunSettle(idle, { total: 0, processed: 0, skippedCount: 0, failedCount: 0, status: 'done' });
    expect(notice).toEqual({ level: 'warning', text: '所选漏洞不在当前候选范围，本次没有发起审计' });

    expect(isNamedAuditOutOfScope({ total: 0, processed: 0, skippedCount: 0, failedCount: 0, status: 'done' })).toBe(true);
    // 负载里没有 total（旧后端）、有跳过 / 失败、批次 failed、或页面自己数到过跳过事件：都不算
    expect(isNamedAuditOutOfScope({ processed: 0, skippedCount: 0, failedCount: 0, status: 'done' })).toBe(false);
    expect(isNamedAuditOutOfScope({ total: 0, processed: 0, skippedCount: 1, failedCount: 0, status: 'done' })).toBe(false);
    expect(isNamedAuditOutOfScope({ total: 0, processed: 0, skippedCount: 0, failedCount: 2, status: 'done' })).toBe(false);
    expect(isNamedAuditOutOfScope({ total: 0, processed: 0, skippedCount: 0, failedCount: 0, status: 'failed' })).toBe(false);
    expect(isNamedAuditOutOfScope(null)).toBe(false);
    expect(describeAiRunSettle({ ...idle, skipped: 1, skippedInFlight: 1 }, { total: 0, processed: 0, skippedCount: 0, failedCount: 0, status: 'done' }).text)
      .toBe('AI 审计被跳过：1 条正在被另一审计任务处理，请等它结束后重试');
  });

  it('单漏洞点名的说法多一句：面板里留着的是上一次的记录', () => {
    expect(namedAuditOutOfScopeText()).toBe('该漏洞不在当前候选范围，本次没有发起审计；面板里显示的是上一次的审计记录');
    expect(namedAuditOutOfScopeText('所选漏洞')).toBe('所选漏洞不在当前候选范围，本次没有发起审计');
  });
});

/**
 * 页面自己按终态事件累计计数。2026-12-21 页面点击实测：队列页的事件处理只更新 state，收尾结算
 * 从 ref 读到的还是发起时的 0，于是旧后端报 0/0 的整批互斥跳过被显示成「未生成新的 AI 审计结果」。
 */
describe('applyAiRunEvent', () => {
  const run = { snapshotIds: [162698, 162693], done: 0, failed: 0, skipped: 0, skippedInFlight: 0 };

  it('只累计本批快照里的事件；互斥跳过的事件单独计数；不改原对象', () => {
    const first = applyAiRunEvent(run, 162698, 'skipped', 'DEFECT_AUDIT_IN_FLIGHT');
    expect(first).toEqual({ ...run, skipped: 1, skippedInFlight: 1 });
    expect(run.skipped, '返回新对象，原快照不动').toBe(0);

    const second = applyAiRunEvent(first, 162693, 'skipped', 'PATH_AUDIT_FAILED');
    expect(second).toEqual({ ...run, skipped: 2, skippedInFlight: 1 });

    expect(applyAiRunEvent(second, 999999, 'done'), '不属于本批的事件原样返回').toBe(second);
    expect(applyAiRunEvent(second, undefined, 'failed')).toBe(second);
    expect(applyAiRunEvent(second, 162698, 'done')).toEqual({ ...second, done: 1 });
    expect(applyAiRunEvent(second, 162698, 'failed')).toEqual({ ...second, failed: 1 });
  });

  it('累计结果交给结算：旧后端报 0/0 的整批互斥跳过能说明原因', () => {
    const counted = applyAiRunEvent(run, 162698, 'skipped', 'DEFECT_AUDIT_IN_FLIGHT');
    expect(describeAiRunSettle(counted, { processed: 0, skippedCount: 0, failedCount: 0, status: 'done' }))
      .toEqual({ level: 'warning', text: 'AI 审计被跳过：1 条正在被另一审计任务处理，请等它结束后重试' });
  });
});
