import { describe, expect, it } from 'vitest';
import { getVulnerabilityTypeLabel } from '../../../utils/vulnerabilityTypeDisplay';
import type { ProjectFindingRow } from '../../../types/finding';
import {
  aiAuditTargets,
  aiConclusionStale,
  batchGuard,
  batchStatusAllowed,
  buildCsv,
  buildCsvRow,
  buildDisplayItems,
  buildServerParams,
  canSelectRow,
  clusterFixPoint,
  clusterSizeById,
  countActiveFilters,
  csvEscape,
  csvLine,
  defaultGroupKey,
  findingNumber,
  groupCount,
  hiddenOpenCount,
  initialQueueScope,
  matchesFilters,
  nextGroupWithCount,
  normalizeQueueSort,
  openCountInScope,
  overdueDays,
  parseGroupKey,
  pendingReverifyFields,
  queueGroupOptions,
  rowHeadline,
  rowsOfGroup,
  rowSearchHaystack,
  sortQueueRows,
  statusGroup,
  stepGroup,
  toScopeRow,
  toggleSelection,
  type QueueDisplayItem,
} from './queueModel';
import { isNoInputSourceReason, explainAbsenceEvidence, MAX_BATCH, QUEUE_GROUP_ORDER } from './queueVocabulary';
import { ACTIVE_STEPS, NEXT_STEP_ORDER } from '../../../utils/nextStep';
import { type QueueFilters } from './queueTypes';

const makeRow = (id: number, patch: Partial<ProjectFindingRow> = {}, aiAuditEnabled = true) => {
  const base: ProjectFindingRow = {
    id,
    status: 'open',
    severity: 'HIGH',
    title: `Foo.bar:L${id}.SQL_INJECTION`,
    lastSeenFile: 'src/Foo.java',
    lastSeenLine: String(id),
    lastSeenMethod: 'bar',
    vulnType: 'SQL_INJECTION',
    ...patch,
  };
  return toScopeRow(base, { aiAuditEnabled });
};

const noFilters = (): QueueFilters => ({
  severities: [],
  kinds: [],
  keyword: '',
  assigneeUserIds: [],
  statuses: [],
  aiVerdicts: [],
  reaches: [],
  stale: false,
  overdue: false,
  projectIds: [],
});

const TODAY = new Date('2026-11-30T10:00:00');
const daysAgo = (days: number): string => new Date(TODAY.getTime() - days * 86_400_000).toISOString();

describe('queueModel › 分组契约（v2：八个待处理分组 + 折叠的已跟进 / 已结案）', () => {
  it('QUEUE_GROUP_ORDER 与 ACTIVE_STEPS 同序（两份顺序表必须一致）', () => {
    expect(QUEUE_GROUP_ORDER).toEqual(ACTIVE_STEPS);
    // 合法分组键覆盖全部 10 个「下一步」
    for (const step of NEXT_STEP_ORDER) {
      expect(parseGroupKey(step)).toEqual({ kind: 'step', step });
    }
  });

  it('按「下一步」分组只保留该组的行；待复核修复按状态派生；已确认的分组按通报 / 复测派生', () => {
    const priority = makeRow(1, { aiAuditConclusion: '存在漏洞', engineVerdict: 'PROVEN' });
    const pending = makeRow(2, { status: 'fixed_candidate' });
    const notify = makeRow(3, { status: 'confirmed', vulnOpsSyncStatus: 'failed', notifyApplicable: true });
    const retest = makeRow(4, { status: 'confirmed', retestPending: true });
    const followUp = makeRow(5, { status: 'confirmed' });
    const disposed = makeRow(6, { status: 'ignored' });
    const rows = [priority, pending, notify, retest, followUp, disposed];

    expect(rowsOfGroup(rows, stepGroup('priority_confirm')).map((row) => row.id)).toEqual([1]);
    expect(rowsOfGroup(rows, stepGroup('pending_reverify')).map((row) => row.id)).toEqual([2]);
    // notifyApplicable 在行上 / 范围层缺省为 false：这里逐行喂入 true 才进「待通报」
    expect(rowsOfGroup(rows, stepGroup('pending_notify')).map((row) => row.id)).toEqual([3]);
    expect(rowsOfGroup(rows, stepGroup('pending_retest')).map((row) => row.id)).toEqual([4]);
    expect(rowsOfGroup(rows, stepGroup('follow_up')).map((row) => row.id)).toEqual([5]);
    expect(rowsOfGroup(rows, stepGroup('disposed')).map((row) => row.id)).toEqual([6]);
    expect(rowsOfGroup(rows, stepGroup('divergent'))).toEqual([]);
  });

  it('toScopeRow：notifyApplicable 行上优先于范围层；retestPending 必须显式为 true；aiAuditEnabled 行上优先', () => {
    // 范围层 notifyApplicable=true：已确认且未通报 → 待通报
    const notify = toScopeRow({ id: 1, status: 'confirmed', vulnOpsSyncStatus: null }, { aiAuditEnabled: true, notifyApplicable: true });
    expect(notify.step.step).toBe('pending_notify');
    expect(notify.step.note).toBe('未通报');
    // 行上 notifyApplicable=false 覆盖范围层 true：不能通报 → 通报后待跟进
    const follow = toScopeRow({ id: 2, status: 'confirmed', notifyApplicable: false }, { aiAuditEnabled: true, notifyApplicable: true });
    expect(follow.step.step).toBe('follow_up');
    // 待复测：已确认 + retestPending（已通报或不能通报时）
    const retest = toScopeRow({ id: 3, status: 'confirmed', retestPending: true, notifyApplicable: false }, { aiAuditEnabled: true });
    expect(retest.step.step).toBe('pending_retest');
    // retestPending 缺省 / null 按没有待复测
    const noRetest = toScopeRow({ id: 4, status: 'confirmed', retestPending: null, notifyApplicable: false }, { aiAuditEnabled: true });
    expect(noRetest.step.step).toBe('follow_up');
    // 通报状态 synced 时不再「待通报」
    const synced = toScopeRow({ id: 5, status: 'confirmed', vulnOpsSyncStatus: 'synced', notifyApplicable: true }, { aiAuditEnabled: true });
    expect(synced.step.step).toBe('follow_up');
    // 项目未开启 AI 审计（行上明确为 false）：未审计不进「待 AI 审计」
    const noAi = toScopeRow({ id: 6, status: 'open', aiAuditEnabled: false }, { aiAuditEnabled: true });
    expect(noAi.step.step).toBe('needs_human');
  });

  it('status:<key> 分组按处理状态过滤，不看下一步', () => {
    const open = makeRow(1);
    const confirmed = makeRow(2, { status: 'confirmed' });
    const confirmedFp = makeRow(3, { status: 'confirmed', aiAuditConclusion: '不是漏洞' });
    expect(rowsOfGroup([open, confirmed, confirmedFp], statusGroup('confirmed')).map((row) => row.id)).toEqual([2, 3]);
  });

  it('parseGroupKey 接受全部 10 个下一步键与 status: 键，拒绝非法值', () => {
    expect(parseGroupKey('pending_notify')).toEqual({ kind: 'step', step: 'pending_notify' });
    expect(parseGroupKey('pending_retest')).toEqual({ kind: 'step', step: 'pending_retest' });
    expect(parseGroupKey('follow_up')).toEqual({ kind: 'step', step: 'follow_up' });
    expect(parseGroupKey('status:fixed_candidate')).toEqual({ kind: 'status', status: 'fixed_candidate' });
    expect(parseGroupKey('status:not_a_status')).toBeNull();
    expect(parseGroupKey('blackboard')).toBeNull();
    expect(parseGroupKey('')).toBeNull();
    expect(parseGroupKey(null)).toBeNull();
  });

  it('分组下拉：task 与 all 都是八个待处理分组；all 另把「通报后待跟进 / 已结案」折叠在展开入口后面', () => {
    const counts = { priority_confirm: 3, pending_notify: 5, pending_reverify: 14, pending_ai: 2, follow_up: 7, disposed: 9 };
    const taskOptions = queueGroupOptions(counts, 'task', true);
    expect(taskOptions.map((option) => option.key)).toEqual([...QUEUE_GROUP_ORDER]);
    expect(taskOptions.every((option) => !option.folded)).toBe(true);

    const allOptions = queueGroupOptions(counts, 'all', true);
    expect(allOptions.filter((option) => !option.folded).map((option) => option.key)).toEqual([...QUEUE_GROUP_ORDER]);
    const folded = allOptions.filter((option) => option.folded);
    expect(folded.map((option) => option.key)).toEqual(['follow_up', 'disposed']);
    expect(folded.map((option) => option.count)).toEqual([7, 9]);

    // 项目未开启 AI 审计时没有「待 AI 审计」组
    const noAi = queueGroupOptions(counts, 'all', false);
    expect(noAi.map((option) => option.key)).not.toContain('pending_ai');
    expect(noAi.find((option) => option.key === 'needs_human')?.description).toContain('项目未开启 AI 审计，引擎无法判定');
    // 折叠组有空组说明（怎么来的）
    expect(allOptions.find((option) => option.key === 'follow_up')?.description).toContain('已确认');
    expect(allOptions.find((option) => option.key === 'disposed')?.description).toContain('终局结论');
  });

  it('默认分组取第一个非空待处理组（不落进折叠组）；下一组跳过当前组', () => {
    expect(defaultGroupKey({ priority_confirm: 0, pending_reverify: 14, suspected_fp: 3 })).toBe('pending_reverify');
    // 只有折叠组非空时，默认仍落在「优先确认」让人看到空组说明，而不是直接落进已结案
    expect(defaultGroupKey({ follow_up: 7, disposed: 9 })).toBe('priority_confirm');
    expect(defaultGroupKey({})).toBe('priority_confirm');
    const next = nextGroupWithCount({ priority_confirm: 38, pending_notify: 6 }, stepGroup('priority_confirm'));
    expect(next).toMatchObject({ key: 'pending_notify', label: '待通报', count: 6 });
    expect(nextGroupWithCount({ priority_confirm: 38 }, stepGroup('priority_confirm'))).toBeNull();
  });

  it('服务端模式下按处理状态分组没有聚合计数，如实返回 null', () => {
    const rows = [makeRow(1), makeRow(2, { status: 'confirmed' })];
    expect(groupCount(statusGroup('confirmed'), { counts: {}, mode: 'client', rows })).toBe(1);
    expect(groupCount(statusGroup('confirmed'), { counts: {}, mode: 'server', rows })).toBeNull();
    expect(groupCount(stepGroup('pending_reverify'), { counts: { pending_reverify: 7 }, mode: 'server', rows })).toBe(7);
  });
});

describe('queueModel › 筛选', () => {
  it('其余筛选：严重程度、类型、位置关键字、负责人、处理状态、AI 结论、可达性', () => {
    const row = makeRow(1, {
      severity: 'critical',
      kind: 'sast',
      inputSourceMark: 'WEB',
      assigneeUserId: 7,
      aiAuditConclusion: '存在漏洞',
      engineVerdict: 'PROVEN',
    });
    expect(matchesFilters(row, { ...noFilters(), severities: ['CRITICAL'] })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), severities: ['HIGH'] })).toBe(false);
    expect(matchesFilters(row, { ...noFilters(), kinds: ['sast'] })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), kinds: ['sca'] })).toBe(false);
    expect(matchesFilters(row, { ...noFilters(), keyword: 'Foo.java' })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), keyword: 'NotFound' })).toBe(false);
    expect(matchesFilters(row, { ...noFilters(), assigneeUserIds: [7] })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), assigneeUserIds: [0] })).toBe(false);
    expect(matchesFilters(row, { ...noFilters(), statuses: ['open'] })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), aiVerdicts: ['vulnerable'] })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), aiVerdicts: ['not_vulnerable'] })).toBe(false);
    expect(matchesFilters(row, { ...noFilters(), reaches: ['WEB'] })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), reaches: ['UNKNOWN'] })).toBe(false);
    // 未指派的行用 0 匹配
    const unassigned = makeRow(2);
    expect(matchesFilters(unassigned, { ...noFilters(), assigneeUserIds: [0] })).toBe(true);
  });

  it('「仅看结论可能过期」与「仅看逾期」：各自生效、可叠加、计入清除筛选', () => {
    const staleRow = makeRow(1, { aiAuditedTaskId: 10, lastSeenTaskId: 12, dueDate: daysAgo(2), projectId: 3 });
    const freshOverdue = makeRow(2, { aiAuditedTaskId: 12, lastSeenTaskId: 12, dueDate: daysAgo(1) });
    const staleFresh = makeRow(3, { aiAuditedTaskId: 10, lastSeenTaskId: 12 });

    expect(matchesFilters(staleRow, { ...noFilters(), stale: true })).toBe(true);
    expect(matchesFilters(freshOverdue, { ...noFilters(), stale: true })).toBe(false);
    expect(matchesFilters(staleFresh, { ...noFilters(), stale: true })).toBe(true);
    expect(matchesFilters(staleRow, { ...noFilters(), overdue: true })).toBe(true);
    expect(matchesFilters(staleFresh, { ...noFilters(), overdue: true })).toBe(false);
    // 叠加：既过期又过期结论
    expect(matchesFilters(staleRow, { ...noFilters(), stale: true, overdue: true })).toBe(true);
    expect(matchesFilters(staleFresh, { ...noFilters(), stale: true, overdue: true })).toBe(false);
    // 项目筛选（跨项目台账）
    expect(matchesFilters(staleRow, { ...noFilters(), projectIds: [3] })).toBe(true);
    expect(matchesFilters(staleRow, { ...noFilters(), projectIds: [4] })).toBe(false);
    // 计数：两个小标签各计 1
    expect(countActiveFilters({ ...noFilters(), stale: true, overdue: true })).toBe(2);
  });

  it('结论可能过期：后端下发 conclusionStale 时以后端为准（同一个代码包不算过期），没下发时按任务号比', () => {
    // 任务号上看是过期（10 < 12）
    expect(aiConclusionStale({ aiAuditedTaskId: 10, lastSeenTaskId: 12 })).toBe(true);
    expect(aiConclusionStale({ aiAuditedTaskId: 10, lastSeenTaskId: 12, conclusionStale: null })).toBe(true);
    expect(aiConclusionStale({ aiAuditedTaskId: 10, lastSeenTaskId: 12, conclusionStale: undefined })).toBe(true);
    // 后端说两个任务是同一个代码包：不过期；说换了代码包：过期
    expect(aiConclusionStale({ aiAuditedTaskId: 10, lastSeenTaskId: 12, conclusionStale: false })).toBe(false);
    expect(aiConclusionStale({ aiAuditedTaskId: 10, lastSeenTaskId: 12, conclusionStale: true })).toBe(true);
    // 任一侧任务号未知：不判
    expect(aiConclusionStale({ lastSeenTaskId: 12 })).toBe(false);
    expect(aiConclusionStale({ aiAuditedTaskId: 12 })).toBe(false);
    // 「仅看结论可能过期」跟着后端的判定走
    const sameArtifact = makeRow(4, { aiAuditedTaskId: 10, lastSeenTaskId: 12, conclusionStale: false });
    const changedArtifact = makeRow(5, { aiAuditedTaskId: 10, lastSeenTaskId: 12, conclusionStale: true });
    expect(matchesFilters(sameArtifact, { ...noFilters(), stale: true })).toBe(false);
    expect(matchesFilters(changedArtifact, { ...noFilters(), stale: true })).toBe(true);
  });
});

describe('queueModel › 关键字搜索（E1：一个框搜编号、文件、CVE、入口）', () => {
  it('编号：统一编号（含片段）与内部数字 id（裸数字与 # 写法）都能命中', () => {
    const row = makeRow(42, { vulnNo: 'AVUL-SAST-00000042' });
    expect(matchesFilters(row, { ...noFilters(), keyword: 'AVUL-SAST-00000042' })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), keyword: '000042' })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), keyword: '#42' })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), keyword: '42' })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), keyword: 'AVUL-SCA' })).toBe(false);
  });

  it('文件与方法大小写不敏感', () => {
    const row = makeRow(1, { lastSeenFile: 'src/payment/OrderService.java', lastSeenMethod: 'queryOrder' });
    expect(matchesFilters(row, { ...noFilters(), keyword: 'orderservice' })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), keyword: 'QueryOrder' })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), keyword: 'src/payment' })).toBe(true);
    expect(matchesFilters(row, { ...noFilters(), keyword: 'BillingService' })).toBe(false);
  });

  it('CVE：台账轻量行没有独立 CVE 字段，SCA 行的 CVE 编号写在标题里（包名 + CVE），搜标题即可命中', () => {
    const sca = makeRow(3, { kind: 'sca', title: 'org.apache.logging.log4j:log4j-core CVE-2021-44228', vulnNo: 'AVUL-SCA-00000003' });
    expect(matchesFilters(sca, { ...noFilters(), keyword: 'CVE-2021-44228' })).toBe(true);
    expect(matchesFilters(sca, { ...noFilters(), keyword: 'cve-2021-44228' })).toBe(true);
    expect(matchesFilters(sca, { ...noFilters(), keyword: 'log4j-core' })).toBe(true);
  });

  it('入口名：入口巡检（llm）行没有独立的入口字段，入口信息在后端写进 title，按入口名能搜到', () => {
    const patrol = makeRow(4, {
      kind: 'llm',
      title: '/api/order/list 存在未鉴权数据导出',
      lastSeenFile: null,
      lastSeenLine: null,
      lastSeenMethod: null,
    });
    expect(matchesFilters(patrol, { ...noFilters(), keyword: '/api/order/list' })).toBe(true);
    expect(matchesFilters(patrol, { ...noFilters(), keyword: '未鉴权' })).toBe(true);
    expect(rowSearchHaystack(patrol)).toContain('/api/order/list');
  });

  it('rowSearchHaystack 覆盖编号、位置文本与 id 兜底', () => {
    const haystack = rowSearchHaystack(makeRow(9, { vulnNo: 'AVUL-SAST-00000009' })).toLowerCase();
    expect(haystack).toContain('avul-sast-00000009');
    expect(haystack).toContain('src/foo.java');
    expect(haystack).toContain('bar');
    expect(haystack).toContain('#9');
  });

  it('照着行上显示的类型名也能搜到（标题被标准化成中文类型名时与原始标题不同）', () => {
    const row = makeRow(9, { title: 'Foo.bar:L9.SOME_INTERNAL_RULE', vulnType: 'SQL_INJECTION' });
    const typeLabel = getVulnerabilityTypeLabel('SQL_INJECTION');
    expect(row.title).not.toContain(typeLabel);
    expect(rowSearchHaystack(row)).toContain(rowHeadline(row));
    expect(rowSearchHaystack(row)).toContain(typeLabel);
    expect(matchesFilters(row, { ...noFilters(), keyword: typeLabel })).toBe(true);
  });
});

describe('queueModel › 选择规则', () => {
  it('有分歧与需人工判断两组不允许批量；已结案不给批量入口；新分组（待通报 / 待复测 / 通报后待跟进）可勾选', () => {
    const row = makeRow(1, { aiAuditConclusion: '存在漏洞', engineVerdict: 'SANITIZED' });
    expect(row.step.step).toBe('divergent');
    expect(canSelectRow(row, stepGroup('divergent'))).toEqual({ ok: false, reason: '需逐条判断' });
    expect(canSelectRow(row, stepGroup('needs_human')).ok).toBe(false);
    expect(canSelectRow(row, stepGroup('disposed')).ok).toBe(false);
    expect(canSelectRow(row, stepGroup('pending_notify')).ok).toBe(true);
    expect(canSelectRow(row, stepGroup('pending_retest')).ok).toBe(true);
    expect(canSelectRow(row, stepGroup('follow_up')).ok).toBe(true);
    expect(canSelectRow(row, stepGroup('priority_confirm')).ok).toBe(true);
    expect(canSelectRow(row, null).ok).toBe(true);
  });

  it('待 AI 审计组里没有快照行的行不可选入；发起 AI 审计只带有快照行的行并报数', () => {
    const withSnapshot = makeRow(1, { snapshotId: 900 });
    const withoutSnapshot = makeRow(2, { snapshotId: null });
    expect(canSelectRow(withoutSnapshot, stepGroup('pending_ai'))).toEqual({
      ok: false,
      reason: '该漏洞在本次扫描中没有快照行，无法发起 AI 审计',
    });
    expect(canSelectRow(withSnapshot, stepGroup('pending_ai')).ok).toBe(true);
    const audit = aiAuditTargets([withSnapshot, withoutSnapshot]);
    expect(audit.targets.map((item) => item.id)).toEqual([1]);
    expect(audit.skipped.map((item) => item.id)).toEqual([2]);
  });

  it('单次上限 200 条；已修复永远不能批量标记', () => {
    expect(batchGuard(MAX_BATCH)).toEqual({ ok: true });
    expect(batchGuard(MAX_BATCH + 1).ok).toBe(false);
    expect(batchStatusAllowed('fixed')).toBe(false);
    expect(batchStatusAllowed('confirmed')).toBe(true);
    expect(batchStatusAllowed('false_positive')).toBe(true);
  });

  it('勾选与取消只改动的那些 id，不碰其余已选', () => {
    const first = toggleSelection(new Set([1, 2]), [3, 4], true);
    expect([...first].sort()).toEqual([1, 2, 3, 4]);
    const second = toggleSelection(first, [2, 9], false);
    expect([...second].sort()).toEqual([1, 3, 4]);
  });
});

describe('queueModel › 排序与修复点折叠', () => {
  const cluster = (file: string, ids: number[]) =>
    ids.map((id) => makeRow(id, { lastSeenFile: file, lastSeenMethod: 'run', title: `Util.run:L${id}.XPATH_INJECTION`, vulnType: 'XPATH_INJECTION' }));

  it('优先确认分组里修复点大的在前', () => {
    const small = cluster('src/Small.java', [11, 12]);
    const large = cluster('src/Large.java', [21, 22, 23]);
    const rows = [...small, ...large];
    const sorted = sortQueueRows(rows, 'suggested', { clusterSizeById: clusterSizeById(rows), today: TODAY });
    expect(sorted.slice(0, 3).map((row) => row.id)).toEqual(expect.arrayContaining([21, 22, 23]));
    expect(sorted.slice(0, 3).every((row) => row.lastSeenFile === 'src/Large.java')).toBe(true);
  });

  it('修复点折叠：2 条及以上成组行，展开后成员紧随其后；其它分组不折叠', () => {
    const rows = cluster('src/A.java', [1, 2, 3]);
    const collapsed = buildDisplayItems(rows, { foldClusters: true, expandedClusterKeys: new Set() });
    expect(collapsed).toHaveLength(1);
    const group = collapsed[0];
    expect(group.kind).toBe('cluster');
    if (group.kind === 'cluster') {
      expect(group.rows).toHaveLength(3);
      expect(group.headline).toBe('XPath注入');
      expect(group.fixPoint).toBe('A.run');
      expect(group.severity).toBe('HIGH');
    }
    const expandedKey = (collapsed[0] as Extract<QueueDisplayItem, { kind: 'cluster' }>).clusterKey;
    const expanded = buildDisplayItems(rows, { foldClusters: true, expandedClusterKeys: new Set([expandedKey]) });
    expect(expanded.map((item) => item.kind)).toEqual(['cluster', 'row', 'row', 'row']);
    expect(expanded.slice(1).every((item) => item.kind === 'row' && item.indent === 1 && item.inCluster)).toBe(true);
    // 不折叠时逐行展示
    expect(buildDisplayItems(rows, { foldClusters: false, expandedClusterKeys: new Set([expandedKey]) })).toHaveLength(3);
  });

  it('同一修复点的方法不同时落点写文件', () => {
    const rows = [
      makeRow(1, { lastSeenFile: 'src/X.java', lastSeenMethod: 'a' }),
      makeRow(2, { lastSeenFile: 'src/X.java', lastSeenMethod: 'b' }),
    ];
    expect(clusterFixPoint(rows)).toBe('src/X.java');
  });

  it('按截止日期排序：逾期在前、日期近的在前，没有截止日期的排最后', () => {
    const notDue = makeRow(1);
    const overdue = makeRow(2, { dueDate: daysAgo(5) });
    const dueSoon = makeRow(3, { dueDate: daysAgo(-3) });
    const dueLater = makeRow(4, { dueDate: daysAgo(-20) });
    const sorted = sortQueueRows([notDue, dueLater, dueSoon, overdue], 'dueDate', { today: TODAY });
    expect(sorted.map((row) => row.id)).toEqual([2, 3, 4, 1]);
    expect(overdueDays(overdue, TODAY)).toBe(5);
    expect(overdueDays(dueSoon, TODAY)).toBe(0);
    expect(overdueDays(notDue, TODAY)).toBe(0);
  });

  it('建议顺序里逾期优先；按严重程度排序时严重在前', () => {
    const overdueHigh = makeRow(1, { severity: 'HIGH', dueDate: daysAgo(2) });
    const critical = makeRow(2, { severity: 'CRITICAL' });
    expect(sortQueueRows([critical, overdueHigh], 'suggested', { today: TODAY }).map((row) => row.id)).toEqual([1, 2]);
    expect(sortQueueRows([overdueHigh, critical], 'severity', { today: TODAY }).map((row) => row.id)).toEqual([2, 1]);
  });
});

describe('queueModel › 排序归一（A7：单项目只留两个排序，旧链接落合法排序）', () => {
  it('合法的新键原样通过', () => {
    expect(normalizeQueueSort('suggested')).toBe('suggested');
    expect(normalizeQueueSort('severity')).toBe('severity');
  });

  it('旧排序键 firstSeen / lastSeen / dueDate 归一为 severity，旧分享链接不落空', () => {
    expect(normalizeQueueSort('firstSeen')).toBe('severity');
    expect(normalizeQueueSort('lastSeen')).toBe('severity');
    expect(normalizeQueueSort('dueDate')).toBe('severity');
    // 全小写的旧键同样识别
    expect(normalizeQueueSort('firstseen')).toBe('severity');
    expect(normalizeQueueSort('duedate')).toBe('severity');
  });

  it('空值与未知值回到默认建议顺序', () => {
    expect(normalizeQueueSort('')).toBe('suggested');
    expect(normalizeQueueSort('  ')).toBe('suggested');
    expect(normalizeQueueSort(null)).toBe('suggested');
    expect(normalizeQueueSort(undefined)).toBe('suggested');
    expect(normalizeQueueSort('blackboard')).toBe('suggested');
  });
});

describe('queueModel › CSV', () => {
  it('严重程度与处理状态用统一词表，列顺序固定（含项目、下一步、通报状态）', () => {
    const row = makeRow(7, {
      vulnNo: 'AVUL-SAST-00000007',
      severity: 'CRITICAL',
      status: 'confirmed',
      vulnOpsSyncStatus: 'partial',
      aiAuditConclusion: '不是漏洞',
      engineVerdict: 'SANITIZED',
      inputSourceMark: 'WEB',
      pathTotal: 5,
      pathCompleted: 2,
      projectName: '订单系统',
      projectId: 3,
    });
    const cells = buildCsvRow(row);
    expect(cells[0]).toBe('AVUL-SAST-00000007');
    expect(cells[1]).toBe('订单系统');
    expect(cells[2]).toBe('严重');
    expect(cells[3]).toBe('SQL注入漏洞');
    expect(cells[4]).toBe('src/Foo.java:L7 · bar');
    expect(cells[5]).toBe('通报后待跟进');
    expect(cells[7]).toBe('已净化');
    expect(cells[8]).toBe('外部可达');
    expect(cells[9]).toBe('已确认');
    expect(cells[10]).toBe('部分通报');
    expect(cells[15]).toBe('2/5');
    expect(cells).toHaveLength(16);
  });

  it('没有项目名时写项目 id；非已确认行不写通报状态', () => {
    const row = makeRow(8, { projectName: null, projectId: 42, status: 'open' });
    const cells = buildCsvRow(row);
    expect(cells[1]).toBe('42');
    expect(cells[11]).toBe('');
    const noProject = makeRow(9, { projectName: null, projectId: null });
    expect(buildCsvRow(noProject)[1]).toBe('');
  });

  it('通报状态只在项目能通报（或真的同步过）时导出：不能通报的项目里缺省的 pending 不写成「待通报」', () => {
    // 不能通报：台账列缺省的 pending 是同步发件箱的排队态，没有通道推、也不会变（实机项目 238 全表如此）
    const cannotNotify = makeRow(10, { status: 'confirmed', vulnOpsSyncStatus: 'pending', notifyApplicable: false });
    expect(cannotNotify.step.step).toBe('follow_up');
    expect(buildCsvRow(cannotNotify)[10]).toBe('');
    expect(buildCsvRow(makeRow(11, { status: 'confirmed', vulnOpsSyncStatus: null, notifyApplicable: false }))[10]).toBe('');
    // 真实发生过的同步结果照常导出
    expect(buildCsvRow(makeRow(12, { status: 'confirmed', vulnOpsSyncStatus: 'failed', notifyApplicable: false }))[10]).toBe('通报失败');
    // 能通报：排队中 / 未通报照常导出
    expect(buildCsvRow(makeRow(13, { status: 'confirmed', vulnOpsSyncStatus: 'pending', notifyApplicable: true }))[10]).toBe('待通报');
    expect(buildCsvRow(makeRow(14, { status: 'confirmed', vulnOpsSyncStatus: null, notifyApplicable: true }))[10]).toBe('未通报');
  });

  it('没有编号时才回退 #id；标题类型码翻译成中文名', () => {
    expect(findingNumber(makeRow(9, { vulnNo: null }))).toBe('#9');
    expect(rowHeadline(makeRow(9, { title: 'OrderDao.query:L214.SQL_INJECTION' }))).toBe('SQL注入漏洞');
    // 同一落点的去重后缀（-2 / -3）不是类型：仍按类型给中文名；陌生的码不硬套
    expect(rowHeadline(makeRow(9, { title: 'code.store:L10.CODE_EXECUTION-2' }))).toBe('代码执行漏洞');
    expect(rowHeadline(makeRow(9, { title: 'A.b:L1.COMMAND_INJECTION-3' }))).toBe('命令注入漏洞');
    expect(rowHeadline(makeRow(9, { title: 'A.b:L1.SOMETHING_NEW-2' }))).toBe('SOMETHING_NEW-2');
    expect(rowHeadline(makeRow(9, { title: null, vulnType: 'XSS' }))).toBe('跨站脚本漏洞');
    expect(rowHeadline(makeRow(9, { title: null, vulnType: null }))).toBe('#9');
  });

  it('CSV 转义：含逗号、引号、换行的值加引号，引号翻倍', () => {
    expect(csvEscape('a,b')).toBe('"a,b"');
    expect(csvEscape('说"好"')).toBe('"说""好"""');
    expect(csvEscape('两\n行')).toBe('"两\n行"');
    expect(csvEscape(null)).toBe('');
    expect(csvLine(['编号', 'a,b', 3])).toBe('编号,"a,b",3');
  });

  it('整份 CSV 首行是表头', () => {
    const text = buildCsv([makeRow(1)]);
    const [header] = text.split('\r\n');
    expect(header.startsWith('编号,项目,严重程度,漏洞,位置,下一步,AI 结论,引擎判定,可达性,处理状态,通报状态')).toBe(true);
    expect(text.split('\r\n')).toHaveLength(2);
  });
});

describe('queueModel › 服务端模式', () => {
  it('拼装分页参数：分组、范围、筛选、排序各归其位；多值筛选只取第一个；逾期下传', () => {
    const params = buildServerParams({
      scope: 'task',
      taskId: 500,
      group: stepGroup('priority_confirm'),
      filters: {
        ...noFilters(),
        severities: ['CRITICAL', 'HIGH'],
        kinds: ['sast'],
        keyword: '  OrderDao ',
        assigneeUserIds: [0, 7],
        aiVerdicts: ['failed', 'vulnerable'],
        statuses: ['open'],
        overdue: true,
        stale: true,
      },
      sort: 'dueDate',
      page: 2,
      size: 100,
    });
    // stale 没有服务端参数：不下传（分页模式在界面如实禁用）
    expect(params).toEqual({
      page: 2,
      size: 100,
      seenInTaskId: 500,
      nextStep: 'priority_confirm',
      severity: 'CRITICAL',
      status: 'open',
      kind: 'sast',
      aiConclusion: 'vulnerable',
      assigneeUserId: 7,
      keyword: 'OrderDao',
      orderBy: 'dueDate',
      overdue: true,
    });
  });

  it('全部台账范围不带 seenInTaskId；status 分组用 status 而不是 nextStep；建议顺序不下传 orderBy', () => {
    const params = buildServerParams({
      scope: 'all',
      taskId: 500,
      group: statusGroup('confirmed'),
      filters: { ...noFilters(), statuses: ['open'] },
      sort: 'suggested',
      page: 0,
      size: 100,
    });
    expect(params).toEqual({ page: 0, size: 100, status: 'confirmed' });
    expect(buildServerParams({ scope: 'all', taskId: null, group: stepGroup('pending_reverify'), filters: noFilters(), sort: 'lastSeen', page: 0, size: 100 }))
      .toEqual({ page: 0, size: 100, nextStep: 'pending_reverify', orderBy: 'lastSeen' });
  });

  it('范围内待处理数：客户端直接数，服务端用五个「待处理」分组之和（不含已确认的三个分组）', () => {
    const rows = [makeRow(1), makeRow(2), makeRow(3, { status: 'confirmed' }), makeRow(4, { status: 'fixed_candidate' })];
    expect(openCountInScope({ mode: 'client', rows, counts: {} })).toBe(2);
    expect(
      openCountInScope({
        mode: 'server',
        rows: [],
        counts: { priority_confirm: 10, needs_human: 4, pending_ai: 2, pending_notify: 8, pending_retest: 3, pending_reverify: 6, disposed: 5 },
      })
    ).toBe(16);
    expect(hiddenOpenCount(30, 16)).toBe(14);
    expect(hiddenOpenCount(10, 16)).toBe(0);
    expect(hiddenOpenCount(undefined, 16)).toBe(0);
  });

  it('服务端返回的轻量行派生出下一步与逾期', () => {
    const row = toScopeRow({ id: 1, status: 'open', aiAuditConclusion: '存在漏洞', engineVerdict: 'PROVEN', dueDate: daysAgo(1) }, { aiAuditEnabled: true });
    expect(row.step.step).toBe('priority_confirm');
    expect(row.overdue).toBe(true);
    expect(row.clusterSize).toBe(1);
  });
});

describe('queueModel › 待复核修复行', () => {
  it('必显字段齐全：严重程度、统一编号、落点、证据等级、连续未报出次数', () => {
    const row = makeRow(12, {
      status: 'fixed_candidate',
      severity: 'CRITICAL',
      vulnNo: 'AVUL-SAST-00000012',
      absenceEvidenceCode: 'FILE_MODIFIED',
      absenceEvidenceLabel: '落点文件已修改',
      absentCount: 2,
    });
    expect(pendingReverifyFields(row)).toEqual({
      severity: '严重',
      vulnNo: 'AVUL-SAST-00000012',
      location: 'src/Foo.java:L12 · bar',
      locationExact: true,
      evidence: '落点文件已修改',
      absentCount: 2,
    });
  });

  it('没有证据与次数时如实写「无法判断」与 0，不编造', () => {
    const fields = pendingReverifyFields(makeRow(13, { status: 'fixed_candidate', lastSeenFile: null, lastSeenLine: null, lastSeenMethod: null }));
    expect(fields.vulnNo).toBeNull();
    expect(fields.evidence).toBe('无法判断');
    expect(fields.absentCount).toBe(0);
    expect(fields.location).toBe('Foo.bar:L13');
    expect(fields.locationExact).toBe(false);
  });
});

describe('queueVocabulary › 诚实原则', () => {
  it('理由含「未发现输入源/未发现输入」时被拦住', () => {
    expect(isNoInputSourceReason('未发现输入源，判定误报')).toBe(true);
    expect(isNoInputSourceReason('未发现 输入')).toBe(true);
    expect(isNoInputSourceReason('净化有效')).toBe(false);
    expect(isNoInputSourceReason('')).toBe(false);
  });

  it('证据等级解释：弱证据写明未变不能判定为检测丢失；未知不替人下结论', () => {
    expect(explainAbsenceEvidence({ absenceEvidenceCode: 'FILE_DELETED', absenceEvidenceLabel: '落点文件已删除' })).toMatchObject({
      level: 'strong',
      text: '上次报出的文件在本次制品中已不存在，修复可能性高',
    });
    const weak = explainAbsenceEvidence({ absenceEvidenceCode: 'FILE_UNCHANGED', absenceEvidenceLabel: '落点文件未变' });
    expect(weak.level).toBe('weak');
    expect(weak.text).toContain('未变不能判定为检测丢失，请人工确认');
    const unknown = explainAbsenceEvidence({ absenceEvidenceCode: null, absenceEvidenceLabel: null });
    expect(unknown.level).toBe('unknown');
    expect(unknown.label).toBe('无法判断');
    expect(unknown.text).toContain('无法判断是否修复，请人工确认');
    expect(explainAbsenceEvidence({ absenceEvidenceCode: null, absenceEvidenceLabel: '落点文件已修改' }).level).toBe('medium');
  });
});

describe('queueModel › 范围初值（直接用地址进来也落在本次扫描检出）', () => {
  // 回归：初值以前看「当前任务号在不在」，而任务号是异步加载来的，挂载时还没到——
  // 应用列表「查看扫描结果」、旧链接 ?tab=defect 都因此落到了全部台账
  it('地址与 props 都没指定：默认本次扫描检出，不看任务号', () => {
    expect(initialQueueScope(undefined, null)).toBe('task');
    expect(initialQueueScope(undefined, '')).toBe('task');
  });

  it('地址里带了范围就用地址的；认不出的值按没带处理', () => {
    expect(initialQueueScope(undefined, 'all')).toBe('all');
    expect(initialQueueScope(undefined, 'task')).toBe('task');
    expect(initialQueueScope(undefined, 'everything')).toBe('task');
  });

  it('props 指定的优先于地址', () => {
    expect(initialQueueScope('all', 'task')).toBe('all');
    expect(initialQueueScope('task', 'all')).toBe('task');
  });
});
