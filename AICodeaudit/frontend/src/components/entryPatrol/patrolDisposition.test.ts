import { describe, expect, it } from 'vitest';
import {
  REJECT_REASON_MAX,
  describePatrolDispositionError,
  dispositionFromServerStatus,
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

describe('服务端处置状态 → 徽标（dispositionStatus 回显，离开页面后徽标不丢）', () => {
  it('confirmed → 已采信，false_positive → 已驳回（大小写与首尾空白不敏感）', () => {
    expect(dispositionFromServerStatus('confirmed')).toBe('adopted');
    expect(dispositionFromServerStatus('CONFIRMED')).toBe('adopted');
    expect(dispositionFromServerStatus(' false_positive ')).toBe('rejected');
    expect(dispositionFromServerStatus('False_Positive')).toBe('rejected');
  });

  it('待处理（open）、空值与其他处置（风险接受 / 忽略 / 修复中）不转成采信/驳回徽标', () => {
    expect(dispositionFromServerStatus('open')).toBeNull();
    expect(dispositionFromServerStatus('')).toBeNull();
    expect(dispositionFromServerStatus(null)).toBeNull();
    expect(dispositionFromServerStatus(undefined)).toBeNull();
    expect(dispositionFromServerStatus('risk_accepted')).toBeNull();
    expect(dispositionFromServerStatus('ignored')).toBeNull();
    expect(dispositionFromServerStatus('fixed')).toBeNull();
    expect(dispositionFromServerStatus('fixed_candidate')).toBeNull();
  });
});
