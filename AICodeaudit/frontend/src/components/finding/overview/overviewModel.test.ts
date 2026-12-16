import { describe, expect, it } from 'vitest';
import {
  ABSENCE_LEVEL_LABELS,
  INTEGRITY_MISSING_TEXT,
  describeErrorReason,
  describeLoadError,
  absenceEvidenceExplanation,
  absenceEvidenceLabel,
  absenceEvidenceLevel,
  absenceLine,
  aggregateDiffByType,
  asDiffRows,
  buildComparabilityTags,
  buildDecisionView,
  buildGroupCards,
  buildIntegrity,
  computeLedgerOverflow,
  describeDiffError,
  describeScanChange,
  diffRowLocation,
  diffRowTitle,
  diffRowVulnNo,
  humanizeTechnicalText,
  isSystemAutoConfirmed,
  ledgerOverflowText,
  overdueTooltip,
  parseScanSummary,
  patrolExcludedOf,
  pendingLocation,
  pickBaselineTasks,
  resolveLatestScanTask,
  SCAN_STALE_DAYS,
  scanAgeDays,
  scanFreshnessText,
  severitySplitOf,
  type GroupFactRow,
  type ScanTaskRecord,
} from './overviewModel';

/**
 * 扫描概览 / 版本对比 / 待复核修复的文案规则。守的是诚实原则：
 * 未分析范围不当零漏洞、未展示的条目给计数、取不到的写"取不到"、不替人下终审结论。
 */

const tasks: ScanTaskRecord[] = [
  { id: 500, status: 'success', taskKind: 'SCAN', engine: 'PHP_SAST', endTime: '2026-11-11T00:36:00' },
  { id: 496, status: 'failed', taskKind: 'SCAN', engine: 'PHP_SAST', endTime: '2026-11-10T00:36:00' },
  { id: 493, status: 'success', taskKind: 'CHAT_SNAPSHOT', engine: 'PHP_SAST', endTime: '2026-11-05T00:36:00' },
  { id: 488, status: 'success', taskKind: 'SCAN', engine: 'php-sast', endTime: '2026-10-29T00:36:00' },
  { id: 480, status: 'success', taskKind: 'SCAN', engine: 'JAVA_DEEP', endTime: '2026-10-20T00:36:00' },
  { id: 470, status: 'success', engine: '内置引擎', endTime: '2026-10-01T00:36:00' },
  { id: 520, status: 'success', taskKind: 'SCAN', engine: 'PHP_SAST', endTime: '2026-11-20T00:36:00' },
];

describe('扫描完整性：告警归并', () => {
  it('PARTIAL 归入"分析未完成"，标题给出未完成的类数，每类带计数', () => {
    const model = buildIntegrity({
      summary: {
        completeness: 'PARTIAL',
        warnings: [
          { code: 'TAINT_QUERY_TRUNCATED', severity: 'ERROR', count: 3 },
          { code: 'PHP_PARSE_ERRORS', severity: 'WARNING', count: 23 },
        ],
      },
      guardReasons: [],
      patrolExcluded: null,
    });
    expect(model.status).toBe('partial');
    expect(model.headline).toBe('部分完成 · 2 类问题未完成');
    expect(model.problemKindCount).toBe(2);
    const analysis = model.categories[0];
    expect(analysis.key).toBe('analysis_incomplete');
    expect(analysis.label).toBe('分析未完成');
    expect(analysis.items.map((item) => [item.label, item.count])).toEqual([
      ['调用链查询被截断', 3],
      ['文件解析失败', 23],
    ]);
  });

  it('结果摘要可能是 JSON 字符串（存量任务），同样能解析', () => {
    const summary = parseScanSummary(JSON.stringify({ completeness: 'PARTIAL', warnings: [{ code: 'TAINT_QUERY_TIMEOUT', count: 5 }] }));
    expect(summary?.completeness).toBe('PARTIAL');
    const model = buildIntegrity({ summary, guardReasons: [], patrolExcluded: null });
    expect(model.categories[0].items[0]).toMatchObject({ label: '调用链查询超时', count: 5 });
  });

  it('无告警时显示"本次扫描未报告不完整项"', () => {
    const model = buildIntegrity({ summary: { completeness: 'COMPLETE', warnings: [] }, guardReasons: [], patrolExcluded: null });
    expect(model.status).toBe('complete');
    expect(model.headline).toBe('本次扫描未报告不完整项');
    expect(model.categories).toEqual([]);
  });

  it('PARTIAL 但引擎没给具体告警：不编造原因', () => {
    const model = buildIntegrity({ summary: { completeness: 'PARTIAL', warnings: [] }, guardReasons: [], patrolExcluded: null });
    expect(model.status).toBe('partial');
    expect(model.headline).toBe('部分完成 · 引擎没有给出具体原因');
    expect(model.categories).toEqual([]);
  });

  it('缺 taskId（没有任务）：写"未找到可用的扫描任务"，不显示成完整', () => {
    expect(INTEGRITY_MISSING_TEXT.noTask).toBe('未找到可用的扫描任务');
    const model = buildIntegrity({ summary: null, guardReasons: null, patrolExcluded: null });
    expect(model.status).toBe('unknown');
    expect(model.headline).toBe('完整性信息缺失');
    expect(model.subline).toContain('不能据此认为扫描完整');
  });

  it('INFO 级告警不进警示区，但在参考信息里给计数', () => {
    const model = buildIntegrity({
      summary: {
        completeness: 'COMPLETE',
        warnings: [
          { code: 'PHP_BASELINE_SUPPRESSED', severity: 'INFO', count: 4 },
          { code: 'PHP_HTTP_TO_CLI', severity: 'INFO' },
        ],
      },
      guardReasons: [],
      patrolExcluded: null,
    });
    expect(model.status).toBe('complete');
    expect(model.categories).toEqual([]);
    expect(model.infoWarnings).toHaveLength(2);
  });

  it('引擎降级与引擎回退归入"引擎或规则异常"，说明里不出现内部词', () => {
    const model = buildIntegrity({
      summary: {
        completeness: 'PARTIAL',
        warnings: [
          { code: 'PYTHON_SAST_COMPAT_FALLBACK', severity: 'medium' },
          { code: 'SAST_RULE_QUERY_TIMEOUT', severity: 'ERROR' },
        ],
        analysis: { requestedEngine: 'PHP_SAST', effectiveEngine: '内置引擎', degradedReason: 'HTTP Worker 失败后改走 CLI 完成分析' },
      },
      guardReasons: [],
      patrolExcluded: null,
    });
    expect(model.headline).toBe('部分完成 · 3 类问题未完成');
    const engine = model.categories.find((category) => category.key === 'engine_or_rule');
    expect(engine?.items.map((item) => item.label).sort()).toEqual(['引擎回退', '引擎降级', '规则查询超时'].sort());
    const degraded = engine?.items.find((item) => item.key === 'engine_degraded');
    expect(degraded?.hint).toContain('PHP 内置引擎');
    expect(degraded?.hint).toContain('默认引擎');
    expect(degraded?.hint).not.toMatch(/Worker|CLI/);
  });

  it('未知的告警码不静默丢弃，归入"其他问题"', () => {
    const model = buildIntegrity({
      summary: { completeness: 'COMPLETE', warnings: [{ code: 'SOMETHING_NEW', severity: 'ERROR', message: '新出现的问题' }] },
      guardReasons: [],
      patrolExcluded: null,
    });
    expect(model.status).toBe('partial');
    expect(model.categories[0]).toMatchObject({ key: 'other' });
    expect(model.categories[0].items[0]).toMatchObject({ label: '新出现的问题', count: 1 });
  });

  it('guardReasons → "本次与上次不可比"，写明缺席的漏洞未做修复推断，且不计入未完成', () => {
    const model = buildIntegrity({ summary: { completeness: 'COMPLETE' }, guardReasons: ['no_comparable_baseline'], patrolExcluded: null });
    expect(model.status).toBe('complete');
    expect(model.headline).toBe('本次扫描未报告不完整项');
    expect(model.problemKindCount).toBe(0);
    expect(model.notComparable?.text).toBe(
      '本次与上次不可比：没有可比的上一次扫描。因此缺席的漏洞未做修复推断，不会自动进入待复核修复。'
    );

    const scoped = buildIntegrity({
      summary: { completeness: 'COMPLETE', findingLifecycle: { guardReasons: ['scope_changed', 'artifact_identical'] } },
      guardReasons: undefined,
      patrolExcluded: null,
    });
    expect(scoped.notComparable?.text).toContain('扫描范围与上次不同；与上次是同一份制品');
  });

  it('覆盖缺口：入口巡检未纳入的入口数 > 0 才显示这一类；取不到就不显示', () => {
    const withGap = buildIntegrity({ summary: { completeness: 'COMPLETE' }, guardReasons: [], patrolExcluded: 6 });
    expect(withGap.status).toBe('partial');
    expect(withGap.headline).toBe('部分完成 · 1 类问题未完成');
    expect(withGap.categories[0]).toMatchObject({ key: 'coverage_gap', label: '覆盖缺口' });
    expect(withGap.categories[0].items[0]).toMatchObject({ label: '入口巡检有未覆盖的入口', count: 6, unit: '个入口' });

    const unavailable = buildIntegrity({ summary: { completeness: 'COMPLETE' }, guardReasons: [], patrolExcluded: null });
    expect(unavailable.categories.some((category) => category.key === 'coverage_gap')).toBe(false);
    expect(buildIntegrity({ summary: { completeness: 'COMPLETE' }, guardReasons: [], patrolExcluded: 0 }).categories).toEqual([]);
  });

  it('结果摘要被截断 → 标记"详情不完整"；解析不了 → 标记无法解析而不是当作无告警', () => {
    expect(buildIntegrity({ summary: { completeness: 'COMPLETE', truncated: true }, guardReasons: [], patrolExcluded: null }).truncated).toBe(true);
    expect(parseScanSummary('not json')).toEqual({ error: '结果摘要无法解析' });
    expect(buildIntegrity({ summary: parseScanSummary('not json'), guardReasons: [], patrolExcluded: null }).unparsable).toBe(true);
  });
});

describe('待复核修复：证据与落点', () => {
  it('待复核行缺位置：位置快照 → 标题解析（注明没有文件路径）→ 位置未记录', () => {
    expect(pendingLocation({ lastSeenFile: 'OrderDao.java', lastSeenLine: '214', lastSeenMethod: 'query' })).toEqual({
      text: 'OrderDao.java:L214 · query',
    });
    expect(pendingLocation({ title: 'OrderDao.query:L214' })).toEqual({
      text: 'OrderDao.query:L214',
      tooltip: '位置来自标题解析，没有文件路径',
    });
    const missing = pendingLocation({ title: '硬编码密钥', lastSeenFile: null });
    expect(missing.text).toBe('位置未记录');
    expect(missing.tooltip).toContain('没有保存落点');
  });

  it('证据弱 / 未知：解释必须要求人工确认，且不出现"证据未知"这个内部叫法', () => {
    expect(absenceEvidenceExplanation('FILE_UNCHANGED')).toBe('落点文件未变，无法区分真修复与检测丢失，请人工确认');
    expect(absenceEvidenceExplanation(null)).toBe('无法判断是否修复，请人工确认');
    expect(absenceEvidenceExplanation('SOMETHING_ELSE')).toBe('无法判断是否修复，请人工确认');
    expect(absenceEvidenceLevel(null)).toBe('unknown');
    expect(absenceEvidenceLevel('FILE_UNCHANGED')).toBe('weak');
    expect(absenceEvidenceLabel(null, '证据未知')).toBe('无法判断');
    expect(absenceEvidenceLabel(null, '证据未知')).not.toContain('证据未知');
    expect(ABSENCE_LEVEL_LABELS.unknown).toBe('无法判断');
  });

  it('证据强的解释说"修复可能性高"，但不写成已验证', () => {
    expect(absenceEvidenceExplanation('FILE_DELETED')).toBe('上次报出的文件在本次制品中已不存在，修复可能性高');
    expect(absenceEvidenceLevel('FILE_DELETED')).toBe('strong');
    expect(absenceEvidenceLevel('FILE_MODIFIED')).toBe('medium');
    expect(absenceEvidenceLabel('FILE_DELETED', '落点文件已删除')).toBe('落点文件已删除');
    expect(absenceEvidenceLabel('FILE_DELETED', null)).toBe('落点文件已删除');
  });

  it('"自任务 #N 起未再报出"，连续多次才显示次数', () => {
    expect(absenceLine({ lastAbsentTaskId: 500, absentCount: 1 })).toBe('自任务 #500 起未再报出');
    expect(absenceLine({ lastAbsentTaskId: 500, absentCount: 3 })).toBe('自任务 #500 起未再报出 · 连续 3 次');
    expect(absenceLine({ lastAbsentTaskId: null, absentCount: null })).toBe('');
  });
});

describe('规模与变化', () => {
  it('首扫无可比基线：写"没有可对比的上一次扫描"，不把后端的一组 0 显示出来', () => {
    const change = describeScanChange({ diffFromPrevious: { added: 0, fixed: 0, regressed: 0 }, previousTaskId: null });
    expect(change.kind).toBe('none');
    expect('text' in change ? change.text : '').toBe('没有可对比的上一次扫描');
    expect(JSON.stringify(change)).not.toMatch(/\b0\b/);
  });

  it('指标缺失或无法确认基线时写"已修复数无法计算"，而不是 0', () => {
    expect(describeScanChange({ diffFromPrevious: null, previousTaskId: 488 })).toMatchObject({ kind: 'unavailable', text: '已修复数无法计算' });
    expect(describeScanChange({ diffFromPrevious: { added: 3 }, previousTaskId: 488 })).toMatchObject({ kind: 'unavailable' });
    // 任务列表取不到（undefined）而指标又是一组 0：无法确认是不是首扫
    expect(describeScanChange({ diffFromPrevious: { added: 0, fixed: 0, regressed: 0 }, previousTaskId: undefined })).toMatchObject({
      kind: 'unavailable',
      text: '已修复数无法计算',
    });
    // 任务列表取不到，但指标非 0：照常显示
    expect(describeScanChange({ diffFromPrevious: { added: 37, fixed: 61, regressed: 4 }, previousTaskId: undefined })).toEqual({
      kind: 'ok',
      added: 37,
      fixed: 61,
      regressed: 4,
      previousTaskId: null,
    });
  });

  it('四档严重程度之外的单列"未分级"', () => {
    expect(
      severitySplitOf([{ severity: 'critical' }, { severity: 'HIGH' }, { severity: 'low' }, { severity: 'moderate' }, { severity: 'weird' }, {}])
    ).toEqual([
      { key: 'CRITICAL', label: '严重', count: 1 },
      { key: 'HIGH', label: '高危', count: 1 },
      { key: 'MEDIUM', label: '中危', count: 1 },
      { key: 'LOW', label: '低危', count: 1 },
      { key: 'UNGRADED', label: '未分级', count: 2 },
    ]);
  });

  it('取不到的原因：共享 hook 给的是错误字符串，也要认出状态码，不把 404 说成网络失败', () => {
    expect(describeLoadError('API请求失败: 404', '台账范围')).toBe('台账范围取不到：接口不存在或尚未就绪（404）');
    expect(describeErrorReason('API请求失败: 503')).toBe('服务端暂时不可用（503）');
    expect(describeErrorReason('无权限执行此操作')).toBe('当前账号没有查看权限');
    expect(describeErrorReason('后端给出的具体原因')).toBe('后端给出的具体原因');
    expect(describeErrorReason({ status: 403 })).toBe('当前账号没有查看权限');
    expect(describeErrorReason(new TypeError('Failed to fetch'))).toBe('网络请求失败，请检查连接后重试');
  });

  it('逾期为 0 时：没人设置过截止日期就写"设置截止日期后开始统计"', () => {
    expect(overdueTooltip(0, false)).toBe('目前没有台账设置截止日期；设置截止日期后开始统计');
    expect(overdueTooltip(0, true)).toContain('当前没有超过截止日期');
    expect(overdueTooltip(5, true)).toContain('截止日期早于今天');
  });
});

describe('从这里开始', () => {
  const counts = {
    priority_confirm: 38, suspected_fp: 100, divergent: 6, needs_human: 47, pending_notify: 3, pending_retest: 2,
    pending_ai: 9, pending_reverify: 14, follow_up: 20, disposed: 65,
  };

  it('三张决定卡：待确认 / 需判断（并入"有分歧"）/ 疑似误报；其余分组收成一行状态，计数为 0 的不出现', () => {
    const view = buildDecisionView(buildGroupCards({ counts, rows: [] }));
    expect(view.cards.map((card) => [card.key, card.title, card.count, card.openStep])).toEqual([
      ['confirm', '待确认', 38, 'priority_confirm'],
      // 需人工判断 47 + 有分歧 6
      ['judge', '需判断', 53, 'needs_human'],
      ['reject', '疑似误报', 100, 'suspected_fp'],
    ]);
    expect(view.cards[1].facts).toEqual(['其中 AI 与引擎判断不一致 6']);
    expect(view.status.map((item) => [item.step, item.label, item.count, item.action.label])).toEqual([
      ['pending_retest', '等修复后复测', 2, '去发起扫描 →'],
      ['pending_reverify', '复测后待你确认', 14, '去确认'],
      ['pending_notify', '待同步到漏洞运营', 3, '去通报 →'],
      ['pending_ai', '等 AI 审计', 9, '为本批发起 AI 审计 →'],
    ]);
    // 待处理 = 三张决定卡 + 复测后待你确认（38 + 53 + 100 + 14）；等修复、待同步、等 AI 审计不是人在判断，不计
    expect(view.actionable).toBe(205);
  });

  it('只有"有分歧"时「需判断」落到有分歧；决定卡全为 0 时没有去向，待处理为 0', () => {
    const onlyDivergent = buildDecisionView(buildGroupCards({ counts: { divergent: 4 }, rows: [] }));
    expect(onlyDivergent.cards.find((card) => card.key === 'judge')).toMatchObject({
      count: 4,
      openStep: 'divergent',
      facts: ['其中 AI 与引擎判断不一致 4'],
    });
    const none = buildDecisionView(buildGroupCards({ counts: { pending_notify: 2, follow_up: 3 }, rows: [] }));
    expect(none.cards.every((card) => card.count === 0 && card.openStep === null)).toBe(true);
    expect(none.status.map((item) => item.step)).toEqual(['pending_notify']);
    expect(none.actionable).toBe(0);
  });

  it('分组卡片：计数、副行事实（严重 / 外部可达 / 修复点 / 复核原因 / 证据等级）', () => {
    const row = (step: string, extra: Partial<GroupFactRow> = {}): GroupFactRow => ({
      step: { step, ai: 'vulnerable' },
      ...extra,
    });
    const cards = buildGroupCards({
      counts,
      reasonCounts: { evidence: 21, supply: 12, uncertain: 9, infra: 5 },
      exact: true,
      rows: [
        row('priority_confirm', { severity: 'CRITICAL', inputSourceMark: 'WEB' }),
        row('priority_confirm', { severity: 'HIGH', inputSourceMark: 'WEB', overdue: true }),
        row('priority_confirm', { severity: 'HIGH' }),
        row('suspected_fp', { vulnType: 'XSS', lastSeenFile: 'a.js' }),
        row('suspected_fp', { vulnType: 'XSS', lastSeenFile: 'a.js' }),
        row('suspected_fp', { vulnType: 'SQLI', lastSeenFile: 'b.java' }),
        row('divergent', { severity: 'HIGH' }),
        row('pending_reverify', { absenceEvidenceCode: 'FILE_DELETED' }),
        row('pending_reverify', { absenceEvidenceCode: null }),
      ],
    });
    const byStep = Object.fromEntries(cards.map((card) => [card.step, card]));
    // 卡片顺序 = 工作队列的分组顺序：确认之前的三组 → 确认之后的两站 → 等机器的两组 → 疑似误报
    expect(cards.map((card) => card.step)).toEqual([
      'priority_confirm',
      'divergent',
      'needs_human',
      'pending_notify',
      'pending_retest',
      'pending_ai',
      'pending_reverify',
      'suspected_fp',
    ]);
    expect(byStep.priority_confirm).toMatchObject({ label: '优先确认', count: 38 });
    expect(byStep.priority_confirm.facts).toEqual(['严重 1', '外部可达 2', '逾期 1']);
    expect(byStep.suspected_fp.facts).toEqual(['2 个修复点', '最大一处可覆盖 2 条']);
    expect(byStep.needs_human.facts).toEqual(['证据缺失 21', '送码缺口 12', '模型未决 9', '审计失败 5']);
    expect(byStep.pending_reverify.facts).toEqual(['证据强或中 1 条，可批量确认', '证据弱或无法判断 1 条，需逐条确认']);
    expect(byStep.suspected_fp.actions.map((action) => action.label)).toEqual(['逐条核对', '批量标误报…']);
    expect(byStep.pending_ai.actions.map((action) => action.label)).toEqual(['为本批发起 AI 审计 →']);
    expect(byStep.pending_notify).toMatchObject({ label: '待通报', count: 3 });
    expect(byStep.pending_notify.actions.map((action) => action.label)).toEqual(['去通报 →']);
    expect(byStep.pending_retest).toMatchObject({ label: '待复测', count: 2 });
    expect(byStep.pending_retest.actions.map((action) => action.label)).toEqual(['去发起扫描 →']);
    expect(byStep.pending_notify.facts).toEqual([]);
    expect(byStep.pending_retest.facts).toEqual([]);
    // 已结案与通报后待跟进不是"待你处理"，没有卡片
    expect(cards.map((card) => card.step)).not.toContain('follow_up');
    expect(cards.map((card) => card.step)).not.toContain('disposed');
  });

  it('计数为 0 的分组没有动作；服务端模式（只加载部分行）不给不精确的副行事实', () => {
    const cards = buildGroupCards({
      counts: { priority_confirm: 3, pending_reverify: 0 },
      rows: [{ step: { step: 'priority_confirm' }, severity: 'CRITICAL', inputSourceMark: 'WEB' }],
      exact: false,
    });
    const priority = cards.find((card) => card.step === 'priority_confirm');
    const reverify = cards.find((card) => card.step === 'pending_reverify');
    expect(priority?.facts).toEqual([]);
    expect(reverify?.count).toBe(0);
    expect(reverify?.actions).toEqual([]);
  });

  it('"台账里另有 N 条待处理不在本次检出中"= 台账待处理 − 本次检出里处理状态为待处理的分组（待通报 / 待复测 / 待复核修复不是待处理状态）', () => {
    expect(computeLedgerOverflow({ triageOpen: 265, counts })).toEqual({ openInTask: 200, otherOpen: 65 });
    expect(computeLedgerOverflow({ triageOpen: 100, counts })?.otherOpen).toBe(0);
    expect(computeLedgerOverflow({ triageOpen: null, counts })).toBeNull();
    expect(computeLedgerOverflow({ triageOpen: undefined, counts })).toBeNull();
    expect(ledgerOverflowText(65)).toBe('另有 65 条以前报出、这次没再报出，仍待处理');
  });
});

describe('扫描新鲜度', () => {
  // 2026-12-16 12:00
  const NOW = new Date('2026-12-16T12:00:00').getTime();

  it('距上次扫描按完整天数算；时间取不到或无效时为 null；时钟早于完成时间不出负数', () => {
    expect(scanAgeDays('2026-12-14T09:00:00', NOW)).toBe(2);
    expect(scanAgeDays('2026-12-16T08:00:00', NOW)).toBe(0);
    expect(scanAgeDays('2026-12-20T08:00:00', NOW)).toBe(0);
    expect(scanAgeDays(null, NOW)).toBeNull();
    expect(scanAgeDays(undefined, NOW)).toBeNull();
    expect(scanAgeDays('not-a-date', NOW)).toBeNull();
  });

  it('首屏那句话：今天刚扫 / 昨天扫的 / 距上次扫描 N 天 / 扫描时间取不到', () => {
    expect(scanFreshnessText(0)).toBe('今天刚扫');
    expect(scanFreshnessText(1)).toBe('昨天扫的');
    expect(scanFreshnessText(35)).toBe('距上次扫描 35 天');
    expect(scanFreshnessText(null)).toBe('扫描时间取不到');
  });

  it('超过 30 天算不新鲜；第 30 天还不算', () => {
    expect(SCAN_STALE_DAYS).toBe(30);
    expect(scanAgeDays('2026-11-16T13:00:00', NOW)).toBe(29);
    expect(scanAgeDays('2026-11-15T09:00:00', NOW)).toBe(31);
  });
});

describe('版本对比', () => {
  it('基线：成功、正式扫描、同引擎族、id 小于目标任务，最近的排第一', () => {
    const baselines = pickBaselineTasks(tasks, { id: 500, engine: 'PHP_SAST' });
    expect(baselines.map((task) => task.id)).toEqual([488]);
    // 内置引擎的快慢档是同一族
    expect(pickBaselineTasks(tasks, { id: 470, engine: '内置引擎' })).toEqual([]);
    expect(pickBaselineTasks(tasks, { id: 500, engine: 'JAVA_DEEP' }).map((task) => task.id)).toEqual([480]);
  });

  it('没有传 taskId 时取最近一次成功完成的正式扫描', () => {
    expect(resolveLatestScanTask(tasks, null)?.id).toBe(520);
    expect(resolveLatestScanTask(tasks, 'JAVA_DEEP')?.id).toBe(480);
    expect(resolveLatestScanTask([], null)).toBeNull();
  });

  it('对比接口错误码 → 一句用户语言，并附后端说明', () => {
    expect(describeDiffError({ status: 400, message: '仅支持比较同一分析引擎的扫描任务' })).toEqual({
      title: '两次任务不可比：分析引擎不同、是同一个任务，或其中之一不是正式扫描。',
      detail: '仅支持比较同一分析引擎的扫描任务',
    });
    expect(describeDiffError({ status: 404 }).title).toContain('任务不存在');
    expect(describeDiffError({ status: 409 }).title).toContain('尚未成功完成');
    // 框架兜底文案不算后端说明
    expect(describeDiffError({ status: 400, message: 'API请求失败: 400' }).detail).toBeUndefined();
    expect(describeDiffError(new Error('boom')).title).toContain('取不到');
  });

  it('"新增"按漏洞类型聚合；行标题优先用中文名', () => {
    const rows = asDiffRows([
      { type: 'INSECURE_ENCRYPTION' },
      { type: 'INSECURE_ENCRYPTION' },
      { type: 'XPATH_INJECTION' },
      { type: 'XPATH_INJECTION' },
      { type: 'XPATH_INJECTION' },
      {},
    ]);
    expect(aggregateDiffByType(rows)).toEqual([
      { type: 'XPATH_INJECTION', label: 'XPath注入', count: 3 },
      { type: 'INSECURE_ENCRYPTION', label: '不安全的加密实现', count: 2 },
      { type: '未分类', label: '未分类', count: 1 },
    ]);
    expect(diffRowTitle({ type: 'UNKNOWN_TYPE_X', title: 'Config.java:L88' })).toBe('Config.java:L88');
    expect(diffRowVulnNo({ findingId: 12 }, null)).toBe('#12');
    expect(diffRowVulnNo({ findingId: 12, vulnNo: 'AVUL-SAST-00000012' })).toBe('AVUL-SAST-00000012');
  });

  it('对比行落点：代码 文件:行；组件 包@版本；都没有时写"位置未记录"', () => {
    expect(diffRowLocation({ kind: 'sast', file: 'OrderDao.java', line: 214, methodName: 'query' })).toEqual({ text: 'OrderDao.java:L214 · query', exact: true });
    expect(diffRowLocation({ kind: 'sca', packageName: 'lodash', version: '4.17.19', vulnId: 'CVE-2020-8203' }).text).toBe('lodash@4.17.19 · CVE-2020-8203');
    expect(diffRowLocation({ kind: 'sca' })).toEqual({ text: '位置未记录', exact: false });
  });

  it('由系统凭强证据自动确认：状态已修复且最后一次变更是扫描合并写入的', () => {
    expect(isSystemAutoConfirmed({ status: 'fixed', lastStatusChangedBy: 'scan_merge' })).toBe(true);
    expect(isSystemAutoConfirmed({ status: 'fixed', lastStatusChangedBy: 'zhangsan' })).toBe(false);
    expect(isSystemAutoConfirmed({ status: 'fixed' })).toBe(false);
  });

  it('可比性标签：字段有什么就显示什么，没有的不显示', () => {
    const tags = buildComparabilityTags(
      { engine: 'PHP_SAST', branchName: 'main', artifactSha256: 'aaa' },
      { engine: 'php-sast', branchName: 'main', artifactSha256: 'bbb', scanType: 'full' }
    );
    expect(tags.map((tag) => tag.label)).toEqual(['同引擎 · PHP 内置引擎', '同分支 · main', '制品不同']);
    const same = buildComparabilityTags({ artifactSha256: 'aaa' }, { artifactSha256: 'AAA' });
    expect(same).toEqual([{ key: 'artifact', label: '制品相同', tone: 'warn' }]);
    expect(buildComparabilityTags(null, { engine: 'PHP_SAST' })).toEqual([{ key: 'engine', label: '同引擎 · PHP 内置引擎', tone: 'same' }]);
  });

  it('入口巡检"未纳入"数取最近一批有结果的批次；取不到返回 null', () => {
    const job = {
      jobId: 42,
      status: 'SUCCESS',
      totalCount: 200,
      confirmedCount: 3,
      resultSummary: JSON.stringify({ confirmed: 3, coverage: { inventoryTotal: 209, selected: 200, excluded: [{ reason: 'PRIORITY_FLOOR', count: 9 }] } }),
    };
    expect(patrolExcludedOf(job)).toBe(9);
    expect(patrolExcludedOf({ jobId: 7, status: 'FAILED', totalCount: 0 })).toBeNull();
  });
});

describe('技术细节的用词', () => {
  it('后端原文里的内部词换成用户语言', () => {
    const text = humanizeTechnicalText('仍有 3 项 Sink/路径未分析；兼容分片 pass 3/8；调用图 Worker 走 CLI');
    expect(text).not.toMatch(/Sink|分片|pass|Worker|CLI/);
    expect(text).toContain('危险操作');
    expect(text).toContain('批次');
  });
});
