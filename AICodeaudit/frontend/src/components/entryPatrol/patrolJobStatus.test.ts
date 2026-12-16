import { describe, expect, it } from 'vitest';
import { PATROL_JOB_STATUS_LABEL, patrolJobStatusLabel } from './patrolJobStatus';

/** 共享状态词表（呈现层四处统一口径）：内部码不直接给用户看 */
describe('patrolJobStatusLabel', () => {
  it('翻译全部已收录状态码', () => {
    expect(patrolJobStatusLabel('running')).toBe('进行中');
    expect(patrolJobStatusLabel('success')).toBe('已完成');
    expect(patrolJobStatusLabel('partial')).toBe('部分完成');
    expect(patrolJobStatusLabel('paused')).toBe('已暂停');
    expect(patrolJobStatusLabel('failed')).toBe('失败');
    expect(patrolJobStatusLabel('cancelled')).toBe('已取消');
    expect(Object.keys(PATROL_JOB_STATUS_LABEL)).toHaveLength(6);
  });

  it('大小写与首尾空白不敏感（摘要带按大写比较、接口偶发大写）', () => {
    expect(patrolJobStatusLabel('SUCCESS')).toBe('已完成');
    expect(patrolJobStatusLabel(' Failed ')).toBe('失败');
  });

  it('空值返回空串，未收录状态原样兜底', () => {
    expect(patrolJobStatusLabel(null)).toBe('');
    expect(patrolJobStatusLabel(undefined)).toBe('');
    expect(patrolJobStatusLabel('')).toBe('');
    expect(patrolJobStatusLabel('   ')).toBe('');
    expect(patrolJobStatusLabel('pending')).toBe('pending');
  });
});
