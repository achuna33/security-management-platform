import { describe, expect, it } from 'vitest';
import { humanizeTechnicalText } from './humanizeTechnicalText';

/**
 * 后端原文内部词 → 用户语言的替换表。
 * 任务列表、任务监控、执行步骤条、黑板四处共用；这里锁住词表行为，
 * 防止替换顺序调整（如「兼容分片」先于「分片」）时悄悄改变某处的说法。
 */
describe('humanizeTechnicalText：内部词替换', () => {
  it('分片 → 批次（兼容分片也归一到批次）', () => {
    expect(humanizeTechnicalText('源码分片 3/5 已完成')).toBe('源码批次 3/5 已完成');
    expect(humanizeTechnicalText('兼容分片已遍历，跨分片的调用链仍需工具审计')).toBe(
      '批次已遍历，跨批次的调用链仍需工具审计'
    );
  });

  it('INV-1 两种文案：通过 / 未过 → 必检项说法，不带内部编号', () => {
    expect(humanizeTechnicalText('INV-1 通过')).toBe('必检项已全部处置');
    expect(humanizeTechnicalText('INV-1未过')).toBe('仍有必检项未处置');
    expect(humanizeTechnicalText('INV-1  未过')).toBe('仍有必检项未处置');
  });

  it('其余 INV 编号与 pass x/8 一并去除，不留内部进度记号', () => {
    expect(humanizeTechnicalText('INV-2 忽略')).toBe('忽略');
    expect(humanizeTechnicalText('审计完成 pass 3/8')).toBe('审计完成');
    expect(humanizeTechnicalText('PASS 3 / 8')).toBe('');
  });

  it('sink / worker / CLI / JVM → 用户语言', () => {
    expect(humanizeTechnicalText('发现 2 个 sink')).toBe('发现 2 个 危险操作');
    expect(humanizeTechnicalText('sinks 已确认')).toBe('危险操作 已确认');
    expect(humanizeTechnicalText('worker 数量不足')).toBe('分析进程 数量不足');
    expect(humanizeTechnicalText('CLI 解析失败')).toBe('命令行 解析失败');
    expect(humanizeTechnicalText('JVM 内存不足')).toBe('平台运行时 内存不足');
  });

  it('落库 → 保存', () => {
    expect(humanizeTechnicalText('结果落库 10 条')).toBe('结果保存 10 条');
  });

  it('多余空白折叠为单个空格并去首尾', () => {
    expect(humanizeTechnicalText('A  B   C')).toBe('A B C');
    expect(humanizeTechnicalText('  前后空白  ')).toBe('前后空白');
  });

  it('null / undefined / 空串都返回空串，不抛错', () => {
    expect(humanizeTechnicalText(null)).toBe('');
    expect(humanizeTechnicalText(undefined)).toBe('');
    expect(humanizeTechnicalText('')).toBe('');
  });
});
