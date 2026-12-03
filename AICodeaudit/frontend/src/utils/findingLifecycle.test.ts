import { describe, expect, it } from 'vitest';
import { formatAbsenceEvidence, normalizeRejectReason, REJECT_REASON_MAX_LENGTH } from './findingLifecycle';

/**
 * 待复核列表的证据文案（TODO-235）：复核人要能看懂「为什么认为它可能已修复」，
 * 以及这是第几次缺席；没有任何证据时不能渲染出空的分隔符。
 */
describe('formatAbsenceEvidence', () => {
  it('完整证据按「缺席任务 · 证据等级 · 连续次数」拼成一行', () => {
    expect(
      formatAbsenceEvidence({
        lastAbsentTaskId: 300,
        absentCount: 2,
        absenceEvidenceLabel: '落点文件已修改',
      })
    ).toBe('缺席于任务 #300 · 落点文件已修改 · 连续 2 次');
  });

  it('首次缺席不显示「连续 1 次」', () => {
    expect(formatAbsenceEvidence({ lastAbsentTaskId: 300, absentCount: 1, absenceEvidenceLabel: '依赖包已移除' })).toBe(
      '缺席于任务 #300 · 依赖包已移除'
    );
  });

  it('存量条目没有证据时返回空串', () => {
    expect(formatAbsenceEvidence({})).toBe('');
    expect(formatAbsenceEvidence({ lastAbsentTaskId: null, absentCount: null, absenceEvidenceLabel: null })).toBe('');
  });

  it('只有部分证据时不出现多余的分隔符', () => {
    expect(formatAbsenceEvidence({ absenceEvidenceLabel: '证据未知' })).toBe('证据未知');
    expect(formatAbsenceEvidence({ lastAbsentTaskId: 300 })).toBe('缺席于任务 #300');
  });
});

describe('normalizeRejectReason', () => {
  it('空白原因视为未填写', () => {
    expect(normalizeRejectReason('   ')).toBe('');
  });

  it('去掉首尾空白', () => {
    expect(normalizeRejectReason('  扫描器盲区 \n')).toBe('扫描器盲区');
  });

  it('超长原因被截断到上限', () => {
    expect(normalizeRejectReason('x'.repeat(REJECT_REASON_MAX_LENGTH + 50))).toHaveLength(REJECT_REASON_MAX_LENGTH);
  });
});
