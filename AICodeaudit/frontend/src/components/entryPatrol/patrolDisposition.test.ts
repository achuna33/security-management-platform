import { describe, expect, it } from 'vitest';
import {
  REJECT_REASON_MAX,
  describePatrolDispositionError,
  dispositionKey,
  effectiveDisposition,
  validateRejectReason,
} from './patrolDisposition';

describe('驳回理由校验', () => {
  it('必填：空白理由不通过', () => {
    expect(validateRejectReason('')).toEqual({ valid: false, error: '请填写驳回理由' });
    expect(validateRejectReason('   \n ')).toEqual({ valid: false, error: '请填写驳回理由' });
  });

  it('上限 500 字，按去首尾空白后的长度计', () => {
    expect(validateRejectReason('a'.repeat(REJECT_REASON_MAX)).valid).toBe(true);
    const over = validateRejectReason(`  ${'a'.repeat(REJECT_REASON_MAX + 1)}  `);
    expect(over.valid).toBe(false);
    expect(over.error).toContain(`${REJECT_REASON_MAX + 1}`);
  });

  it('中文按字符计数：500 个汉字可通过', () => {
    expect(validateRejectReason('驳'.repeat(500)).valid).toBe(true);
    expect(validateRejectReason('驳'.repeat(501)).valid).toBe(false);
  });
});

describe('处置失败文案', () => {
  it('403 → 没有权限', () => {
    expect(describePatrolDispositionError({ status: 403 })).toContain('没有处置权限');
  });

  it('409 → 结论已不可处置', () => {
    expect(describePatrolDispositionError({ status: 409 })).toContain('无需再处置');
  });

  it('404 / 405（接口未上线或结果不存在）→ 可读提示，不把内部状态码当结论', () => {
    expect(describePatrolDispositionError({ status: 404 })).toContain('暂不可用');
    expect(describePatrolDispositionError({ status: 405 })).toContain('暂不可用');
  });

  it('其它错误：优先用服务端消息，没有则兜底', () => {
    expect(describePatrolDispositionError({ status: 500, message: '数据库忙' })).toBe('处置失败：数据库忙');
    expect(describePatrolDispositionError(new Error('网络断了'))).toBe('处置失败：网络断了');
    expect(describePatrolDispositionError(null)).toBe('处置失败：请稍后重试');
  });
});

describe('本地处置记录的键', () => {
  it('按批次 + 结果行区分，没有批次时用 latest', () => {
    expect(dispositionKey(11, 7)).toBe('11:7');
    expect(dispositionKey(null, 7)).toBe('latest:7');
    expect(dispositionKey(12, 7)).not.toBe(dispositionKey(11, 7));
  });
});

describe('本地处置与后端结论取一致', () => {
  it('没有本地记录时不显示徽标', () => {
    expect(effectiveDisposition(null, 'confirmed')).toBeNull();
    expect(effectiveDisposition(undefined, 'review')).toBeNull();
  });

  it('已采信：后端仍是「Agent 确认」才显示', () => {
    expect(effectiveDisposition('adopted', 'confirmed')).toBe('adopted');
    expect(effectiveDisposition('adopted', 'rejected')).toBeNull();
    expect(effectiveDisposition('adopted', 'failed')).toBeNull();
  });

  it('已驳回：后端改判为误报后仍显示；行已失败 / 跳过则不显示', () => {
    expect(effectiveDisposition('rejected', 'rejected')).toBe('rejected');
    expect(effectiveDisposition('rejected', 'review')).toBe('rejected');
    expect(effectiveDisposition('rejected', 'skipped')).toBeNull();
    expect(effectiveDisposition('rejected', 'failed')).toBeNull();
  });
});
