/**
 * globalLedgerModel 测试：全局「扫描漏洞」页的纯函数——
 * 五个头数（台账口径）、severity 深链映射、深链 URL、「未展示」句式。
 */
import { describe, expect, it } from 'vitest';
import type { NextStepCounts } from '../../../types/finding';
import {
  buildLedgerCountsParams,
  defectAuditDeepLink,
  globalHeadlineFromRows,
  globalHeadlineNumbers,
  initialLedgerFilters,
  ledgerQueueUrl,
  severityParamToFilters,
  truncationNotice,
} from './globalLedgerModel';
import { clearFilters } from './queueModel';

const countsOf = (partial: Partial<NextStepCounts>): NextStepCounts => partial;

describe('globalLedgerModel › 五个头数（跨项目计数接口口径）', () => {
  it('未关闭 = ΣopenBySeverity；高危及以上 = CRITICAL+HIGH；逾期 / 待通报 / 待复测各自取数', () => {
    const headlines = globalHeadlineNumbers(
      countsOf({
        openBySeverity: { CRITICAL: 2, HIGH: 3, MEDIUM: 4, LOW: 1, UNKNOWN: 0 },
        overdue: 18,
        groups: { pending_notify: 31, pending_retest: 47 },
      })
    );
    expect(headlines).toEqual({ unclosed: 10, highAndAboveUnclosed: 5, overdue: 18, pendingNotify: 31, pendingRetest: 47 });
  });

  it('缺字段就是 null（显示「—」），不补 0 冒充', () => {
    expect(globalHeadlineNumbers(countsOf({ groups: { pending_notify: 3 } }))).toEqual({
      unclosed: null,
      highAndAboveUnclosed: null,
      overdue: null,
      pendingNotify: 3,
      pendingRetest: null,
    });
    expect(globalHeadlineNumbers(null).unclosed).toBeNull();
    expect(globalHeadlineNumbers(undefined).overdue).toBeNull();
  });
});

describe('globalLedgerModel › 五个头数（客户端派生口径）', () => {
  it('未关闭按状态数（待处理 / 已确认 / 疑似已修复），高危及以上按严重程度，待通报 / 待复测取分组计数', () => {
    const headlines = globalHeadlineFromRows(
      { pending_notify: 2, pending_retest: 1 },
      [
        { status: 'open', severity: 'CRITICAL', overdue: true },
        { status: 'confirmed', severity: 'HIGH' },
        { status: 'fixed_candidate', severity: 'MEDIUM' },
        { status: 'ignored', severity: 'CRITICAL' },
        { status: 'open', severity: 'LOW', overdue: true },
      ]
    );
    expect(headlines.unclosed).toBe(4);
    expect(headlines.highAndAboveUnclosed).toBe(2);
    expect(headlines.overdue).toBe(2);
    expect(headlines.pendingNotify).toBe(2);
    expect(headlines.pendingRetest).toBe(1);
  });
});

describe('globalLedgerModel › severity 深链映射', () => {
  it('critical / high 映射成严重程度筛选；未知值不猜', () => {
    expect(severityParamToFilters('critical')).toEqual({ severities: ['CRITICAL'] });
    expect(severityParamToFilters('high')).toEqual({ severities: ['HIGH'] });
    expect(severityParamToFilters('HIGH')).toEqual({ severities: ['HIGH'] });
    expect(severityParamToFilters('medium')).toEqual({ severities: ['MEDIUM'] });
    expect(severityParamToFilters('banana')).toEqual({});
    expect(severityParamToFilters(null)).toEqual({});
    expect(severityParamToFilters(undefined)).toEqual({});
  });

  it('初始筛选 = 空筛选 + severity 深链', () => {
    expect(initialLedgerFilters('high')).toEqual({ ...clearFilters(), severities: ['HIGH'] });
    expect(initialLedgerFilters(null)).toEqual(clearFilters());
  });
});

describe('globalLedgerModel › 计数筛选参数', () => {
  it('只下传接口支持的子集：项目集合、严重程度、处理状态、逾期', () => {
    expect(buildLedgerCountsParams(clearFilters())).toEqual({});
    expect(
      buildLedgerCountsParams({ ...clearFilters(), projectIds: [1, 2], severities: ['HIGH'], statuses: ['open'], overdue: true, stale: true })
    ).toEqual({ projectIds: '1,2', severities: 'HIGH', statuses: 'open', overdue: true });
  });
});

describe('globalLedgerModel › 深链 URL', () => {
  it('去工作队列：projectId + tab=queue + keyword=编号', () => {
    expect(ledgerQueueUrl({ projectId: 7, vulnNo: 'AVUL-SAST-00000001' })).toBe('/defect-audit?tab=queue&projectId=7&keyword=AVUL-SAST-00000001');
    expect(ledgerQueueUrl({ projectId: 7 })).toBe('/defect-audit?tab=queue&projectId=7');
    expect(ledgerQueueUrl({})).toBe('/defect-audit?tab=queue');
  });

  it('看证据：projectId + tab=defect + findingId + snapshotId；缺项目或快照行返回 null', () => {
    expect(defectAuditDeepLink({ projectId: 7, id: 42, snapshotId: 900 })).toBe(
      '/defect-audit?projectId=7&tab=defect&findingId=42&snapshotId=900'
    );
    expect(defectAuditDeepLink({ projectId: null, id: 42, snapshotId: 900 })).toBeNull();
    expect(defectAuditDeepLink({ projectId: 7, id: 42, snapshotId: null })).toBeNull();
  });
});

describe('globalLedgerModel › 「未展示」统一句式', () => {
  it('已展示前 N 条，共 M 条；未展示的 K 条不代表不存在——请缩小筛选范围查看', () => {
    const notice = truncationNotice(3000, 4200);
    expect(notice).toContain('已展示前 3000 条');
    expect(notice).toContain('共 4200 条');
    expect(notice).toContain('未展示的 1200 条不代表不存在');
    expect(notice).toContain('请缩小筛选范围查看');
  });

  it('没截断就没有提示：不拿「未展示 0 条」凑数', () => {
    expect(truncationNotice(100, 100)).toBeNull();
    expect(truncationNotice(120, 100)).toBeNull();
    expect(truncationNotice(0, 0)).toBeNull();
    expect(truncationNotice(10, Number.NaN)).toBeNull();
  });
});
