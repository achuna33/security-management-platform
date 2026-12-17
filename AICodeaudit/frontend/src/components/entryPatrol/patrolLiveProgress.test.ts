import { describe, expect, it } from 'vitest';
import {
  buildAiAuditQuickPrompts,
  estimatePatrolTiming,
  humanizePatrolDetail,
  patrolCostHint,
  pickPatrolPromptSourceJob,
  summarizePatrolDetail,
  tallyPatrolRows,
  topPatrolRiskCategory,
} from './patrolLiveProgress';
import type { PatrolJobBrief, PatrolResultRow } from './types';

const row = (over: Partial<PatrolResultRow>): PatrolResultRow => ({
  id: 1, jobId: 184, projectId: 64, logicalId: 'x', verdict: 'rejected', ...over,
});

/** 巡检进行中的实时进度：结果行随批次落库，界面不该等到结束才有数 */
describe('tallyPatrolRows', () => {
  it('按结论分桶统计已落库的入口行', () => {
    const tally = tallyPatrolRows([
      row({ verdict: 'confirmed' }), row({ verdict: 'confirmed' }),
      row({ verdict: 'review' }),
      row({ verdict: 'failed' }),
      row({ verdict: 'rejected' }), row({ verdict: 'rejected' }),
      row({ verdict: 'skipped' }),
    ]);
    expect(tally).toEqual({ total: 7, confirmed: 2, review: 1, rejected: 2, skipped: 1, failed: 1 });
  });

  it('还没有结果行时全部为 0', () => {
    expect(tallyPatrolRows([])).toEqual({ total: 0, confirmed: 0, review: 0, rejected: 0, skipped: 0, failed: 0 });
  });
});

/** 已用时间与预计剩余：按目前已审速度线性外推，估不出就返回 null（不编数字） */
describe('estimatePatrolTiming', () => {
  // 批次 #184 实测：00:07:51 启动，01:07:51 时已审 42/140——60 分钟审 42 个，剩 98 个约 140 分钟
  const createdAt = '2026-12-17T00:07:51';
  const now = Date.parse('2026-12-17T01:07:51');

  it('按已审速度线性估算剩余时间', () => {
    expect(estimatePatrolTiming({ createdAt, now, done: 42, total: 140, percent: 30 }))
      .toEqual({ elapsedMs: 3_600_000, remainingMs: 8_400_000 });
  });

  it('总数未知时按百分比估算', () => {
    expect(estimatePatrolTiming({ createdAt, now, done: 42, total: null, percent: 30 })?.remainingMs)
      .toBe(8_400_000);
  });

  it('还没审完任何入口、缺少起点时间或已经审完时，不给预计剩余', () => {
    expect(estimatePatrolTiming({ createdAt, now, done: 0, total: 140, percent: 0 }))
      .toEqual({ elapsedMs: 3_600_000, remainingMs: null });
    expect(estimatePatrolTiming({ createdAt: null, now, done: 42, total: 140, percent: 30 }))
      .toEqual({ elapsedMs: null, remainingMs: null });
    expect(estimatePatrolTiming({ createdAt: '不是时间', now, done: 42, total: 140, percent: 30 }))
      .toEqual({ elapsedMs: null, remainingMs: null });
    expect(estimatePatrolTiming({ createdAt, now, done: 140, total: 140, percent: 100 })?.remainingMs).toBe(0);
  });
});

/** 结论里的内部码前缀翻成中文（F2）：批次 #178 实测出现过「PATROL_EVIDENCE_GAP: …」 */
describe('humanizePatrolDetail', () => {
  it('把开头的内部码换成中文说法，其余原样', () => {
    expect(humanizePatrolDetail('PATROL_EVIDENCE_GAP: IDOR 要求 object_binding=owner_missing'))
      .toBe('证据缺口：IDOR 要求 object_binding=owner_missing');
    expect(humanizePatrolDetail('不是漏洞')).toBe('不是漏洞');
    expect(humanizePatrolDetail(null)).toBe('');
  });

  it('一句话摘要也经过这层翻译', () => {
    expect(summarizePatrolDetail('PATROL_EVIDENCE_GAP: IDOR 要求 object_binding=owner_missing', 80, 'IDOR'))
      .toBe('证据缺口：IDOR 要求 object_binding=owner_missing');
  });
});

/** 结论摘要：取第一行、限长，去掉与类目重复的前缀码 */
describe('summarizePatrolDetail', () => {
  it('长结论截到限长并加省略号', () => {
    const detail = 'AUTH_BYPASS 该入口无任何鉴权层，唯一门控是锁文件状态检查（Install.php:628-631）';
    // 去掉前缀码后取前 12 个字：该入口无任何鉴权层，唯一
    expect(summarizePatrolDetail(detail, 12, 'AUTH_BYPASS')).toBe('该入口无任何鉴权层，唯一…');
  });

  it('短结论原样返回，空值返回空串', () => {
    expect(summarizePatrolDetail('不是漏洞', 80, 'AUTH_BYPASS')).toBe('不是漏洞');
    expect(summarizePatrolDetail(null, 80)).toBe('');
    expect(summarizePatrolDetail('  ', 80)).toBe('');
  });

  it('只取第一行', () => {
    expect(summarizePatrolDetail('第一行结论\n证据：Backend.php:178', 80)).toBe('第一行结论');
  });
});

/** 快捷问题随项目变化（I1）：有巡检结果时按风险最高的一类生成，没有则用通用项 */
describe('topPatrolRiskCategory / buildAiAuditQuickPrompts', () => {
  it('只统计确认与需复核，取条数最多的类目', () => {
    const rows = [
      row({ verdict: 'confirmed', category: 'SENSITIVE_DATA_EXPOSURE' }),
      row({ verdict: 'review', category: 'SENSITIVE_DATA_EXPOSURE' }),
      row({ verdict: 'confirmed', category: 'AUTH_BYPASS' }),
      row({ verdict: 'rejected', category: 'WEAK_PASSWORD' }),
      row({ verdict: 'rejected', category: 'WEAK_PASSWORD' }),
      row({ verdict: 'rejected', category: 'WEAK_PASSWORD' }),
    ];
    expect(topPatrolRiskCategory(rows)).toBe('SENSITIVE_DATA_EXPOSURE');
  });

  it('没有风险行时返回 null', () => {
    expect(topPatrolRiskCategory([row({ verdict: 'rejected', category: 'AUTH_BYPASS' })])).toBeNull();
    expect(topPatrolRiskCategory([])).toBeNull();
  });

  it('有类目时生成针对该类目的问题；没有时用通用项，且不写死某个项目的接口名', () => {
    const withCategory = buildAiAuditQuickPrompts('AUTH_BYPASS');
    expect(withCategory).toContain('排查鉴权绕过：逐入口检查并给出代码证据');
    expect(withCategory[0]).toBe('梳理认证与鉴权链路');
    expect(withCategory).toHaveLength(4);

    const generic = buildAiAuditQuickPrompts(null);
    expect(generic).toHaveLength(4);
    expect(generic.join('\n')).not.toMatch(/upload/);
  });
});

/** 快捷问题的数据来源批次（I1）：取最近一个进行中或已完成的巡检 */
describe('pickPatrolPromptSourceJob', () => {
  const brief = (over: Partial<PatrolJobBrief>): PatrolJobBrief => ({ jobId: 184, status: 'success', ...over });

  it('取最近一个进行中或已完成的批次，跳过取消/失败/暂停的', () => {
    const picked = pickPatrolPromptSourceJob([
      brief({ jobId: 185, status: 'cancelled' }),
      brief({ jobId: 184, status: 'success' }),
    ]);
    expect(picked?.jobId).toBe(184);
    expect(pickPatrolPromptSourceJob([brief({ jobId: 186, status: 'running' }), brief({})])?.jobId).toBe(186);
  });

  it('没有可用批次时返回 null', () => {
    expect(pickPatrolPromptSourceJob([])).toBeNull();
    expect(pickPatrolPromptSourceJob([brief({ jobId: 185, status: 'failed' })])).toBeNull();
  });
});

/** 发起弹窗里的成本提示（G1）：上次巡检的规模、用时与 token，让「要不要带上巡检」有依据 */
describe('patrolCostHint', () => {
  const done = (over: Partial<PatrolJobBrief>): PatrolJobBrief => ({ jobId: 178, status: 'success', ...over });

  it('给出上次巡检的入口数、用时与 token', () => {
    expect(patrolCostHint(done({
      totalCount: 178, tokenUsed: 9190212,
      createdAt: '2026-12-11T00:46:10', updatedAt: '2026-12-11T02:25:31',
    }))).toBe('上次巡检：178 个入口 · 用时 1 小时 39 分 · token 9,190,212');
  });

  it('没有批次、或缺少用时/token 数据时不编数字', () => {
    expect(patrolCostHint(null)).toBeNull();
    expect(patrolCostHint(done({ totalCount: 140 }))).toBe('上次巡检：140 个入口');
    expect(patrolCostHint(done({ tokenUsed: 0 }))).toBeNull();
  });
});
