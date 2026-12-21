import { describe, expect, it } from 'vitest';
import { diffPatrolBatches } from './PatrolSessionView';
import type { PatrolResultRow } from './types';

/** 最小结果行构造（diff 只用 logicalId / verdict / 展示字段） */
const row = (logicalId: string, verdict: PatrolResultRow['verdict']): PatrolResultRow =>
  ({ id: 0, jobId: 0, projectId: 0, logicalId, verdict }) as PatrolResultRow;

const diffOf = (prev: Array<[string, PatrolResultRow['verdict']]>, curr: Array<[string, PatrolResultRow['verdict']]>) =>
  diffPatrolBatches(prev.map(([id, v]) => row(id, v)), curr.map(([id, v]) => row(id, v)))
    .map((d) => `${d.logicalId}:${d.from}->${d.to}`)
    .sort();

describe('批次对比 diff（评审 P1-2）', () => {
  it('新增确认：上一批无此入口 → 确认', () => {
    expect(diffOf([], [['a', 'confirmed']])).toEqual(['a:absent->confirmed']);
  });

  it('回归：控制完备 → 确认', () => {
    expect(diffOf([['a', 'rejected']], [['a', 'confirmed']])).toEqual(['a:rejected->confirmed']);
  });

  it('复核转确认 / 确认转复核都保留', () => {
    expect(diffOf([['a', 'review'], ['b', 'confirmed']], [['a', 'confirmed'], ['b', 'review']]))
      .toEqual(['a:review->confirmed', 'b:confirmed->review']);
  });

  it('持续确认与复核维持保留，控制完备→控制完备跳过', () => {
    expect(diffOf(
      [['a', 'confirmed'], ['b', 'review'], ['c', 'rejected']],
      [['a', 'confirmed'], ['b', 'review'], ['c', 'rejected']],
    )).toEqual(['a:confirmed->confirmed', 'b:review->review']);
  });

  it('好转：确认/复核 → 控制完备', () => {
    expect(diffOf([['a', 'confirmed'], ['b', 'review']], [['a', 'rejected'], ['b', 'rejected']]))
      .toEqual(['a:confirmed->rejected', 'b:review->rejected']);
  });

  it('入口移除：上一批确认/复核的入口本批消失记 absent；上一批控制完备的消失不报', () => {
    expect(diffOf([['a', 'confirmed'], ['b', 'review'], ['c', 'rejected']], []))
      .toEqual(['a:confirmed->absent', 'b:review->absent']);
  });

  it('新增需复核：上一批控制完备 → 复核', () => {
    expect(diffOf([['a', 'rejected']], [['a', 'review']])).toEqual(['a:rejected->review']);
  });

  it('skipped/failed 行不参与对比', () => {
    expect(diffOf([['a', 'skipped']], [['a', 'failed']])).toEqual([]);
  });

  it('两批完全一致且全为控制完备 → 空 diff', () => {
    expect(diffOf([['a', 'rejected']], [['a', 'rejected']])).toEqual([]);
  });

  /**
   * PHP 入口的逻辑键是「类名@方法名」：admin 与 api 模块里的 Order@Delete 是两个入口。
   * 只按逻辑键对齐时，上一批 admin 的「控制完备」会被当成本批 api 那条的来历。
   */
  it('同名入口按文件对齐：不同模块里的同名类各算各的', () => {
    const withFile = (logicalId: string, filePath: string, verdict: PatrolResultRow['verdict']): PatrolResultRow =>
      ({ ...row(logicalId, verdict), filePath }) as PatrolResultRow;
    const diff = diffPatrolBatches(
      [withFile('Order@Delete', 'app/admin/controller/Order.php', 'confirmed')],
      [withFile('Order@Delete', 'app/api/controller/Order.php', 'review')],
    );

    expect(diff.map((d) => `${d.filePath}:${d.from}->${d.to}`).sort()).toEqual([
      'app/admin/controller/Order.php:confirmed->absent',
      'app/api/controller/Order.php:absent->review',
    ]);
    expect(diff.every((d) => d.logicalId === 'Order@Delete')).toBe(true);
    // 两个入口的键不同，列表渲染不会撞 key
    expect(new Set(diff.map((d) => d.key)).size).toBe(2);
  });

  it('项目情报 / 业务流单元不是入口，不参与对比', () => {
    expect(diffOf([['project-intel', 'confirmed']], [['project-intel', 'confirmed']])).toEqual([]);
    expect(diffOf([], [['flow:abc', 'confirmed']])).toEqual([]);
  });
});
