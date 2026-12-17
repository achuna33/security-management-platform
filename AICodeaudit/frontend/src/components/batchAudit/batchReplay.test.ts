import { describe, expect, it } from 'vitest';
import { batchDefectCount, collapseSkippedRows, isSkippedReplayText, type SkippedGroupRow } from './batchReplay';

type Row = { kind: string; key: string; text: string };

// 批次 #228（项目 62）的真实回放行：220 条路径里 156 条因预算熔断被跳过
const SKIP = '批次 token 预算耗尽，本轮未审计的缺陷已转人工复核（费用熔断）';
const skip = (id: number, reason = SKIP): Row => ({ kind: 'replay', key: `rp-${id}`, text: `⏭️ 缺陷 #${id} 跳过：${reason}` });
const done = (id: number): Row => ({ kind: 'replay', key: `rp-${id}`, text: `✅ 缺陷 #${id} Install.baseConfig:L502.ARBITRARY_FILE_WRITE：不是漏洞！` });

/** 批量会话回放（2026-12-17 工作台整改 E2 / E3）：跳过行成串时折成一行，单位写清楚 */
describe('isSkippedReplayText', () => {
  it('识别跳过行并取出原因', () => {
    expect(isSkippedReplayText(skip(161699).text)).toEqual({ defectId: '161699', reason: SKIP });
    expect(isSkippedReplayText('⏭️ 缺陷 #161659 跳过：组会话熔断：批次 token 预算耗尽，本轮未审计')).toBeTruthy();
    expect(isSkippedReplayText(done(1).text)).toBeNull();
    expect(isSkippedReplayText('⏭️ 缺陷 #1 跳过')).toBeNull();
  });
});

describe('collapseSkippedRows', () => {
  it('连续 3 条及以上同原因的跳过行折成一组，其余行原样保留', () => {
    const out = collapseSkippedRows([done(1), skip(2), skip(3), skip(4), skip(5), done(6)]);
    expect(out).toHaveLength(3);
    expect(out[0]).toEqual(done(1));
    expect(out[2]).toEqual(done(6));
    const groups = out.filter((r): r is SkippedGroupRow<Row> => r.kind === 'skipped-group');
    expect(groups).toHaveLength(1);
    expect(groups[0].rows.map((r) => r.key)).toEqual(['rp-2', 'rp-3', 'rp-4', 'rp-5']);
    expect(groups[0].reason).toBe(SKIP);
  });

  it('不足 3 条不折叠', () => {
    const items = [skip(1), skip(2)];
    expect(collapseSkippedRows(items)).toEqual(items);
  });

  it('同原因的跳过行即使被结论行隔开也归入同一组（并发时跳过与结论交错出现）；不同原因分开', () => {
    const other = '已有审计结论，跳过重审';
    const out = collapseSkippedRows([skip(1, other), skip(2), skip(3), skip(4), done(5), skip(6, other), skip(7, other), skip(8, other)]);
    expect(out.map((r) => r.kind)).toEqual(['skipped-group', 'skipped-group', 'replay']);
    const groups = out.filter((r): r is SkippedGroupRow<Row> => r.kind === 'skipped-group');
    expect(groups[0].rows.map((r) => r.key)).toEqual(['rp-1', 'rp-6', 'rp-7', 'rp-8']);
    expect(groups[1].rows.map((r) => r.key)).toEqual(['rp-2', 'rp-3', 'rp-4']);
    expect(out[2]).toEqual(done(5));
  });

  it('「组会话熔断：」是同一原因的另一种写法，并成一组', () => {
    const out = collapseSkippedRows([
      skip(1), skip(2), skip(3), skip(4, `组会话熔断：${SKIP}`), skip(5, `组会话熔断：${SKIP}`),
    ]);
    const groups = out.filter((r): r is SkippedGroupRow<Row> => r.kind === 'skipped-group');
    expect(groups).toHaveLength(1);
    expect(groups[0].rows).toHaveLength(5);
    expect(groups[0].reason).toBe(SKIP);
  });

  it('不把实时事件行之类的其他类别当成跳过行', () => {
    const event = { kind: 'event', key: 'ev-1', text: skip(9).text };
    expect(collapseSkippedRows([event, event, event])).toEqual([event, event, event]);
  });
});

describe('batchDefectCount', () => {
  it('从批次状态里的 resultSummary 取涉及的漏洞数；没有或解析不了返回 null', () => {
    expect(batchDefectCount(JSON.stringify({ defects: [{ id: 1 }, { id: 2 }, { id: 3 }], total: 7 }))).toBe(3);
    expect(batchDefectCount(JSON.stringify({ total: 7 }))).toBeNull();
    expect(batchDefectCount('不是 JSON')).toBeNull();
    expect(batchDefectCount(null)).toBeNull();
  });
});
