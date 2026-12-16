import { describe, expect, it } from 'vitest';
import type { FindingActivity } from '../../../types/finding';
import { resolveNextStep } from '../../../utils/nextStep';
import { FALSE_POSITIVE_PRESET_REASONS } from '../dispositionPresets';
import {
  ACTIVITY_ACTION_LABELS,
  DIVERGENT_HINT,
  NEEDS_HUMAN_HINT,
  activityActionLabel,
  activityStatusChange,
  addDaysIsoDate,
  isClosedStatus,
  isConclusionStale,
  isDispositionAvailable,
  isInputSourceClosureReason,
  isKnownActivityAction,
  listAvailableActions,
  listSnapshotTargets,
  maxAuditedTaskId,
  overdueDays,
  pickPrimaryAction,
  planStatusChange,
  previousStatusFromActivity,
  riskAcceptanceDefaultDays,
  secondaryActionsOf,
  sortActivityDesc,
} from './dispositionModel';

const stepOf = (input: Parameters<typeof resolveNextStep>[0]) => resolveNextStep(input);

describe('主按钮随下一步变化', () => {
  it('待处理 + 优先确认：主按钮是「确认并指派」', () => {
    const step = stepOf({ status: 'open', proofStatus: 'PROVEN', aiAuditConclusion: '存在漏洞', aiAuditEnabled: true });
    expect(step.step).toBe('priority_confirm');
    expect(pickPrimaryAction(step)).toEqual({ type: 'disposition', kind: 'confirm_assign' });
  });

  it('疑似误报：主按钮是「误报」', () => {
    const step = stepOf({ status: 'open', proofStatus: 'NOT_REACHABLE', aiAuditConclusion: '不是漏洞' });
    expect(step.step).toBe('suspected_fp');
    expect(pickPrimaryAction(step)).toEqual({ type: 'disposition', kind: 'false_positive' });
  });

  it('有分歧：无主按钮，提示核对证据', () => {
    const step = stepOf({ status: 'open', proofStatus: 'SANITIZED', aiAuditConclusion: '存在漏洞' });
    expect(step.step).toBe('divergent');
    expect(pickPrimaryAction(step)).toEqual({ type: 'none', hint: DIVERGENT_HINT });
  });

  it('需人工判断：无主按钮，提示 AI 未给出终局结论', () => {
    const step = stepOf({ status: 'open', proofStatus: 'PROVEN', aiAuditConclusion: '需要人工复核' });
    expect(step.step).toBe('needs_human');
    expect(pickPrimaryAction(step)).toEqual({ type: 'none', hint: NEEDS_HUMAN_HINT });
  });

  it('待 AI 审计：主按钮是发起 AI 审计；待复核修复：主按钮确认已修复、「仍在」并排', () => {
    expect(pickPrimaryAction(stepOf({ status: 'open', proofStatus: 'CANDIDATE', aiAuditEnabled: true }))).toEqual({
      type: 'start_ai_audit',
    });
    const reverify = stepOf({ status: 'fixed_candidate' });
    expect(pickPrimaryAction(reverify)).toEqual({ type: 'disposition', kind: 'confirm_fixed' });
    expect(secondaryActionsOf(reverify)).toEqual(['still_present']);
    expect(secondaryActionsOf(stepOf({ status: 'open', proofStatus: 'PROVEN' }))).toEqual([]);
  });

  it('已结案：不设主按钮', () => {
    expect(pickPrimaryAction(stepOf({ status: 'fixed', resolutionType: 'manual_closed' }))).toEqual({ type: 'disposed' });
    expect(pickPrimaryAction(stepOf({ status: 'false_positive' }))).toEqual({ type: 'disposed' });
  });

  it('已确认之后按两个站点走：待通报 → 通报；待复测 → 去发起扫描；都没有 → 跟进（主按钮仍是发起复测）', () => {
    const notify = stepOf({ status: 'confirmed', aiAuditConclusion: '存在漏洞', notifyApplicable: true, vulnOpsSyncStatus: 'pending' });
    expect(notify.step).toBe('pending_notify');
    expect(pickPrimaryAction(notify)).toEqual({ type: 'notify' });

    const retest = stepOf({ status: 'confirmed', aiAuditConclusion: '存在漏洞', notifyApplicable: true, vulnOpsSyncStatus: 'synced', retestPending: true });
    expect(retest.step).toBe('pending_retest');
    expect(pickPrimaryAction(retest)).toEqual({ type: 'request_scan' });

    const followUp = stepOf({ status: 'confirmed', aiAuditConclusion: '存在漏洞', notifyApplicable: true, vulnOpsSyncStatus: 'synced' });
    expect(followUp.step).toBe('follow_up');
    expect(pickPrimaryAction(followUp)).toEqual({ type: 'disposition', kind: 'retest' });
  });
});

describe('动作可用性（§9.4 处置动作矩阵）', () => {
  it('只有已修复才有「重开」', () => {
    for (const status of ['open', 'confirmed', 'fixed_candidate', 'false_positive', 'ignored', 'risk_accepted']) {
      expect(isDispositionAvailable('reopen', { status, findingId: 1 })).toBe(false);
    }
    expect(isDispositionAvailable('reopen', { status: 'fixed', findingId: 1 })).toBe(true);
  });

  it('只有疑似已修复才有「仍在」与「确认已修复」', () => {
    expect(listAvailableActions({ status: 'fixed_candidate', findingId: 7 }).actions).toEqual(
      expect.arrayContaining(['confirm_fixed', 'still_present'])
    );
    const confirmed = listAvailableActions({ status: 'confirmed', findingId: 7 }).actions;
    expect(confirmed).not.toContain('still_present');
    expect(confirmed).not.toContain('confirm_fixed');
  });

  it('已确认：误报、已忽略、风险接受、指派、发起复测、标记已修复可用；确认并指派不可用', () => {
    const { actions, snapshotOnly } = listAvailableActions({ status: 'confirmed', findingId: 7 });
    expect(snapshotOnly).toBe(false);
    expect(actions).toEqual(
      expect.arrayContaining(['false_positive', 'ignored', 'risk_accept', 'assign', 'retest', 'manual_close'])
    );
    expect(actions).not.toContain('confirm_assign');
  });

  it('确认并指派：待处理、误报、已忽略、风险接受可用', () => {
    expect(listAvailableActions({ status: 'open', findingId: 1 }).actions).toContain('confirm_assign');
    expect(listAvailableActions({ status: 'false_positive', findingId: 1 }).actions).toContain('confirm_assign');
    expect(listAvailableActions({ status: 'ignored', findingId: 1 }).actions).toContain('confirm_assign');
    expect(listAvailableActions({ status: 'risk_accepted', findingId: 1 }).actions).toContain('confirm_assign');
    expect(listAvailableActions({ status: 'fixed', findingId: 1 }).actions).not.toContain('confirm_assign');
  });

  it('采纳 AI 建议：待处理且有与当前状态不同的建议', () => {
    expect(isDispositionAvailable('accept_suggestion', { status: 'open', findingId: 1, hasAiSuggestion: true })).toBe(true);
    expect(isDispositionAvailable('accept_suggestion', { status: 'open', findingId: 1, hasAiSuggestion: false })).toBe(false);
    expect(isDispositionAvailable('accept_suggestion', { status: 'confirmed', findingId: 1, hasAiSuggestion: true })).toBe(false);
  });

  it('不认同 AI：有 AI 结论才可用，与处理状态无关', () => {
    expect(isDispositionAvailable('ai_dissent', { status: 'fixed', findingId: 1, hasAiConclusion: true })).toBe(true);
    expect(isDispositionAvailable('ai_dissent', { status: 'open', findingId: 1, hasAiConclusion: false })).toBe(false);
  });

  it('没有 findingId 时只有快照处置：台账动作一个都没有', () => {
    expect(listAvailableActions({ status: 'open', findingId: undefined, hasAiSuggestion: true })).toEqual({
      actions: [],
      snapshotOnly: true,
    });
    expect(listAvailableActions({ status: 'confirmed', findingId: null })).toEqual({
      actions: [],
      snapshotOnly: true,
    });
    expect(listAvailableActions({ status: 'confirmed', findingId: 0 }).snapshotOnly).toBe(true);
  });

  it('指派面向未关闭的漏洞', () => {
    expect(isClosedStatus('false_positive')).toBe(true);
    expect(isClosedStatus('fixed_candidate')).toBe(false);
    expect(listAvailableActions({ status: 'fixed_candidate', findingId: 1 }).actions).toContain('assign');
    expect(listAvailableActions({ status: 'ignored', findingId: 1 }).actions).not.toContain('assign');
  });

  it('状态写法容忍大小写与连字符', () => {
    // 已修复且没有 AI 结论：只有「重开」
    expect(listAvailableActions({ status: ' Fixed ', findingId: 1 }).actions).toEqual(['reopen']);
    expect(listAvailableActions({ status: 'fixed-candidate', findingId: 1 }).actions).toContain('still_present');
  });
});

describe('右键改状态的规划', () => {
  it('误报：待处理 / 已确认 / 疑似已修复可达，理由必填', () => {
    expect(planStatusChange('open', 'false_positive')).toEqual({
      action: 'false_positive',
      reason: 'required',
      doubleConfirm: false,
    });
    expect(planStatusChange('confirmed', 'false_positive')?.action).toBe('false_positive');
    expect(planStatusChange('fixed_candidate', 'false_positive')?.action).toBe('false_positive');
    expect(planStatusChange('ignored', 'false_positive')).toBeNull();
  });

  it('已修复：疑似已修复走「确认已修复」；待处理 / 已确认走「标记已修复（未经复测）」并要二次确认；其余不允许', () => {
    expect(planStatusChange('fixed_candidate', 'fixed')).toEqual({
      action: 'confirm_fixed',
      reason: 'optional',
      doubleConfirm: false,
    });
    expect(planStatusChange('open', 'fixed')).toEqual({
      action: 'manual_close',
      reason: 'required',
      doubleConfirm: true,
    });
    expect(planStatusChange('confirmed', 'fixed')?.action).toBe('manual_close');
    expect(planStatusChange('false_positive', 'fixed')).toBeNull();
  });

  it('回到待处理：已修复是重开、疑似已修复是仍在（都要理由）；其余处置状态属于矩阵外转换', () => {
    expect(planStatusChange('fixed', 'open')).toEqual({ action: 'reopen', reason: 'required', doubleConfirm: false });
    expect(planStatusChange('fixed_candidate', 'open')?.action).toBe('still_present');
    expect(planStatusChange('confirmed', 'open')).toEqual({ action: 'direct' });
    expect(planStatusChange('ignored', 'confirmed')?.action).toBe('confirm_assign');
  });

  it('改到当前状态或无法识别的状态：不允许', () => {
    expect(planStatusChange('open', 'open')).toBeNull();
    expect(planStatusChange('confirmed', 'CONFIRMED')).toBeNull();
    expect(planStatusChange('open', 'whatever')).toBeNull();
  });

  it('快照行的可选目标不含风险接受（无处记录到期日与理由）', () => {
    expect(listSnapshotTargets('open')).toEqual(['confirmed', 'false_positive', 'fixed', 'ignored']);
    expect(listSnapshotTargets('fixed')).toEqual(['open']);
    expect(listSnapshotTargets('risk_accepted')).toEqual(['open', 'confirmed']);
  });
});

describe('误报理由守门', () => {
  it('理由含「未发现输入源」或「未发现输入」被拦', () => {
    expect(isInputSourceClosureReason('未发现输入源，判定不可达')).toBe(true);
    expect(isInputSourceClosureReason('该链路未发现输入')).toBe(true);
    expect(isInputSourceClosureReason('污点在到达危险函数前已被有效净化')).toBe(false);
    expect(isInputSourceClosureReason('')).toBe(false);
  });

  it('预设理由里没有任何一条拿「未发现输入源」当依据', () => {
    expect(FALSE_POSITIVE_PRESET_REASONS.length).toBeGreaterThan(0);
    for (const preset of FALSE_POSITIVE_PRESET_REASONS) {
      expect(isInputSourceClosureReason(preset)).toBe(false);
    }
  });
});

describe('流水动作词表', () => {
  it('十四个动作都有中文', () => {
    const expected: Record<string, string> = {
      status_change: '处理状态变更',
      assign: '指派',
      comment: '评论',
      ai_suggest: 'AI 给出建议',
      ai_suggest_accepted: '采纳 AI 建议',
      ai_auto_apply: 'AI 建议自动生效',
      auto_close_confirm: '确认已修复',
      auto_close_reject: '仍在',
      candidate_withdrawn: '撤回疑似已修复',
      engine_switch: '引擎切换',
      scan_merge: '扫描合并',
      severity_change: '调整严重程度',
      retest_request: '发起复测',
      ai_dissent: '不认同 AI',
    };
    for (const [action, label] of Object.entries(expected)) {
      expect(ACTIVITY_ACTION_LABELS[action]).toBe(label);
    }
  });

  it('未知动作返回 null，界面显示原值', () => {
    expect(activityActionLabel('some_future_action')).toBeNull();
    expect(isKnownActivityAction('some_future_action')).toBe(false);
    expect(isKnownActivityAction('status_change')).toBe(true);
    expect(activityActionLabel('')).toBeNull();
  });

  it('前后状态从 beforeJson / afterJson 快照里取', () => {
    expect(
      activityStatusChange({ beforeJson: '{"status":"open"}', afterJson: '{"status":"confirmed"}' })
    ).toEqual({ before: 'open', after: 'confirmed' });
    expect(activityStatusChange({ beforeJson: null, afterJson: 'not json' })).toBeNull();
  });

  it('撤销目标取最近一条 status_change 的 before；没有流水或快照里没有状态都不猜', () => {
    const activities: FindingActivity[] = [
      { id: 1, action: 'status_change', beforeJson: '{"status":"open"}', afterJson: '{"status":"confirmed"}', createdAt: '2026-11-01T10:00:00' },
      { id: 2, action: 'assign', beforeJson: null, afterJson: '{"status":"confirmed"}', createdAt: '2026-11-02T10:00:00' },
      { id: 3, action: 'status_change', beforeJson: '{"status":"confirmed"}', afterJson: '{"status":"false_positive"}', createdAt: '2026-11-03T10:00:00' },
    ];
    expect(previousStatusFromActivity(activities)).toBe('confirmed');
    expect(previousStatusFromActivity([{ id: 9, action: 'assign' }])).toBeNull();
    expect(previousStatusFromActivity([{ id: 9, action: 'status_change', beforeJson: 'oops' }])).toBeNull();
    expect(previousStatusFromActivity([])).toBeNull();
    expect(previousStatusFromActivity(undefined)).toBeNull();
  });

  it('流水倒序：新的在前，无法解析时间的排在最后', () => {
    const sorted = sortActivityDesc([
      { id: 1, action: 'comment', createdAt: '2026-11-01T10:00:00' },
      { id: 5, action: 'assign', createdAt: '2026-11-05T10:00:00' },
      { id: 2, action: 'status_change' },
      { id: 4, action: 'comment', createdAt: '2026-11-04T10:00:00' },
    ]);
    expect(sorted.map((item) => item.id)).toEqual([5, 4, 1, 2]);
  });
});

describe('结论可能过期', () => {
  it('pathResults[].auditTaskId 取最大值', () => {
    expect(maxAuditedTaskId([{ auditTaskId: 488 }, { auditTaskId: 500 }, { auditTaskId: '490' }, {}, null])).toBe(500);
    expect(maxAuditedTaskId([])).toBeNull();
    expect(maxAuditedTaskId(undefined)).toBeNull();
    expect(maxAuditedTaskId([{ auditTaskId: 0 }, { auditTaskId: -1 }])).toBeNull();
  });

  it('结论基于的任务早于漏洞再次报出的任务才算过期；任一侧未知都不判', () => {
    expect(isConclusionStale(488, 500)).toBe(true);
    expect(isConclusionStale(500, 500)).toBe(false);
    expect(isConclusionStale(501, 500)).toBe(false);
    expect(isConclusionStale(null, 500)).toBe(false);
    expect(isConclusionStale(488, null)).toBe(false);
    expect(isConclusionStale(undefined, undefined)).toBe(false);
  });
});

describe('逾期与到期日', () => {
  it('截止日期早于今天且状态是待处理或已确认才算逾期', () => {
    const today = new Date(2026, 10, 30);
    expect(overdueDays('2026-11-27', 'open', today)).toBe(3);
    expect(overdueDays('2026-11-27T00:00:00', 'confirmed', today)).toBe(3);
    expect(overdueDays('2026-11-27', 'fixed', today)).toBeNull();
    expect(overdueDays('2026-11-30', 'open', today)).toBeNull();
    expect(overdueDays('2026-12-01', 'open', today)).toBeNull();
    expect(overdueDays('', 'open', today)).toBeNull();
    expect(overdueDays('not a date', 'open', today)).toBeNull();
  });

  it('风险接受到期默认今天 + 策略天数（缺省 90），跨月进位', () => {
    const today = new Date(2026, 10, 30);
    expect(addDaysIsoDate(90, today)).toBe('2027-02-28');
    expect(addDaysIsoDate(1, new Date(2026, 11, 31))).toBe('2027-01-01');
    expect(riskAcceptanceDefaultDays(undefined)).toBe(90);
    expect(riskAcceptanceDefaultDays({ riskAcceptanceDefaultDays: 30 })).toBe(30);
    expect(riskAcceptanceDefaultDays({ riskAcceptanceDefaultDays: 0 })).toBe(90);
  });
});
