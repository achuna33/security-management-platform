import { describe, expect, it } from 'vitest';
import {
  EMPTY_DEFECT_FILTERS,
  HUMAN_SCREENING_LABELS,
  INPUT_SOURCE_MARK_OPTIONS,
  SEVERITY_FILTER_OPTIONS,
  STAGED_AI_CONCLUSION_FILTERS,
  countHiddenByScreening,
  describeDefectScope,
  describeScreeningHidden,
  filterDefects,
  passesScreening,
  screeningOf,
  type DefectFilterable,
} from './defectFilters';
import { REACH_LABELS } from '../components/finding/primitives/labels';

type Row = DefectFilterable & Record<string, unknown>;

const row = (overrides: Row = {}): Row => ({ id: 1, status: 'open', ...overrides });

const LLM_OFF = { aiAuditEnabled: false, mode: 'results' } as const;
const LLM_ON_RESULTS = { aiAuditEnabled: true, mode: 'results' } as const;
const LLM_ON_WORKBENCH = { aiAuditEnabled: true, mode: 'workbench' } as const;

describe('LLM 未开启：需 LLM 鉴别的 SAST 候选不展示', () => {
  it('控制缺失型 SAST 候选在结果视图与工作区都被隐藏', () => {
    const idorCandidate = row({ ruleType: 'IDOR', requiresLlmScreening: true });
    expect(passesScreening(idorCandidate, LLM_OFF)).toBe(false);
    expect(passesScreening(idorCandidate, { aiAuditEnabled: false, mode: 'workbench' })).toBe(false);
  });

  it('其他 SAST 行照常展示，标记缺省按否', () => {
    expect(passesScreening(row({ ruleType: 'SQL_INJECTION' }), LLM_OFF)).toBe(true);
    expect(passesScreening(row({ requiresLlmScreening: null }), LLM_OFF)).toBe(true);
    expect(passesScreening(row({ requiresLlmScreening: false }), LLM_OFF)).toBe(true);
  });
});

describe('LLM 开启：结果视图只显示已鉴别（是/不是漏洞）', () => {
  it('存在漏洞与不是漏洞显示，代码豁免按不是漏洞计', () => {
    expect(passesScreening(row({ aiAuditConclusion: '存在漏洞！' }), LLM_ON_RESULTS)).toBe(true);
    expect(passesScreening(row({ aiAuditConclusion: '不是漏洞！' }), LLM_ON_RESULTS)).toBe(true);
    expect(passesScreening(row({ aiAuditConclusion: '不适用（代码豁免）' }), LLM_ON_RESULTS)).toBe(true);
  });

  it('未审查、待人工复核、结论待解析一律不显示', () => {
    expect(passesScreening(row({}), LLM_ON_RESULTS)).toBe(false);
    expect(passesScreening(row({ aiAuditConclusion: '需要人工复核' }), LLM_ON_RESULTS)).toBe(false);
    expect(passesScreening(row({ aiAuditResult: 'answer body without a verdict' }), LLM_ON_RESULTS)).toBe(false);
  });

  it('工作区保留全量，作为重审与人工判定的入口', () => {
    expect(passesScreening(row({}), LLM_ON_WORKBENCH)).toBe(true);
    expect(passesScreening(row({ aiAuditConclusion: '需要人工复核' }), LLM_ON_WORKBENCH)).toBe(true);
    expect(passesScreening(row({ requiresLlmScreening: true }), LLM_ON_WORKBENCH)).toBe(true);
  });

  it('已鉴别的 SAST 候选在结果视图照常显示', () => {
    const adjudicatedCandidate = row({ requiresLlmScreening: true, aiAuditConclusion: '存在漏洞！' });
    expect(passesScreening(adjudicatedCandidate, LLM_ON_RESULTS)).toBe(true);
  });
});

describe('结果视图隐藏的条目必须报数（未展示 ≠ 不存在）', () => {
  it('LLM 开启：数出被口径隐藏且本应满足用户筛选的条目，用户筛选排除的不算', () => {
    const rows = [
      row({ id: 1 }), // 未审查 → 隐藏
      row({ id: 2, aiAuditConclusion: '需要人工复核' }), // 待复核 → 隐藏
      row({ id: 3, aiAuditConclusion: '存在漏洞！' }), // 已鉴别 → 显示
      row({ id: 4 }), // 未审查，但被用户筛选排除 → 不计
    ];
    const passesUserFilters = (item: Row) => item.id !== 4;
    expect(countHiddenByScreening(rows, passesUserFilters, LLM_ON_RESULTS)).toBe(2);
  });

  it('LLM 未开启：数出需 AI 鉴别的候选', () => {
    const rows = [
      row({ id: 1, requiresLlmScreening: true }),
      row({ id: 2, requiresLlmScreening: false }),
    ];
    expect(countHiddenByScreening(rows, () => true, LLM_OFF)).toBe(1);
  });

  it('工作区不隐藏任何条目，计数为 0', () => {
    const rows = [row({}), row({ requiresLlmScreening: true })];
    expect(countHiddenByScreening(rows, () => true, LLM_ON_WORKBENCH)).toBe(0);
  });

  it('提示文案点明数量与原因；没有隐藏条目时不出现提示', () => {
    expect(describeScreeningHidden(0, true)).toBeNull();
    expect(describeScreeningHidden(12, true)).toContain('另有 12 条');
    expect(describeScreeningHidden(12, true)).toContain('不代表不存在');
    expect(describeScreeningHidden(3, false)).toContain('项目未开启 AI 审计');
  });
});

describe('严重度筛选项用统一词表', () => {
  it('四个档位的标签是 严重/高危/中危/低危，不再是 严重/高/中/低', () => {
    expect(SEVERITY_FILTER_OPTIONS.map((option) => option.label)).toEqual(['严重', '高危', '中危', '低危']);
    expect(SEVERITY_FILTER_OPTIONS.map((option) => option.value)).toEqual(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
  });
});

describe('可达性筛选项用统一词表', () => {
  it('筛选选项与工作队列的 REACH_LABELS 同词表（同一个 inputSourceMark 值只有一个叫法）', () => {
    expect(INPUT_SOURCE_MARK_OPTIONS.map((option) => option.value)).toEqual(Object.keys(REACH_LABELS));
    for (const option of INPUT_SOURCE_MARK_OPTIONS) {
      expect(option.label, `${option.value} 的叫法应与队列一致`).toBe(REACH_LABELS[option.value]);
    }
  });

  it('不再是「Web 输入源 / 未发现输入源」的旧措辞', () => {
    const labels = INPUT_SOURCE_MARK_OPTIONS.map((option) => option.label);
    expect(labels).toEqual(['外部可达', '有输入源', '可达性未知', '不适用']);
  });
});

describe('人工处置状态即判定结论', () => {
  it('已确认算是漏洞，误报算不是漏洞', () => {
    expect(screeningOf(row({ status: 'confirmed' }))).toEqual({ verdict: 'vulnerable', by: 'HUMAN' });
    expect(screeningOf(row({ status: 'false_positive' }))).toEqual({ verdict: 'not_vulnerable', by: 'HUMAN' });
    expect(HUMAN_SCREENING_LABELS.vulnerable).toBe('是漏洞（人工确认）');
    expect(HUMAN_SCREENING_LABELS.not_vulnerable).toBe('不是漏洞（人工判定）');
  });

  it('人工判定把「需要人工复核」收敛为是/不是', () => {
    expect(screeningOf(row({ status: 'confirmed', aiAuditConclusion: '需要人工复核' }))).toEqual({
      verdict: 'vulnerable',
      by: 'HUMAN',
    });
    expect(passesScreening(row({ status: 'false_positive', aiAuditConclusion: '需要人工复核' }), LLM_ON_RESULTS)).toBe(
      true
    );
  });

  it('人工判定优先于 AI 结论', () => {
    expect(screeningOf(row({ status: 'false_positive', aiAuditConclusion: '存在漏洞！' }))).toEqual({
      verdict: 'not_vulnerable',
      by: 'HUMAN',
    });
  });

  it('没有人工处置时以 AI 结论为准', () => {
    expect(screeningOf(row({ aiAuditConclusion: '存在漏洞！' }))).toEqual({ verdict: 'vulnerable', by: 'AI' });
    expect(screeningOf(row({ aiAuditConclusion: '需要人工复核' }))).toEqual({ verdict: 'staged', by: null });
    // 待处理/已忽略/风险接受都不是判定结论
    for (const status of ['open', 'ignored', 'risk_accepted', 'fixed_candidate', 'fixed']) {
      expect(screeningOf(row({ status })).verdict, status).toBe('staged');
    }
  });
});

describe('filterDefects 接入甄别口径', () => {
  const rows = [
    row({ id: 1, ruleType: 'IDOR', requiresLlmScreening: true }),
    row({ id: 2, ruleType: 'SQL_INJECTION', aiAuditConclusion: '存在漏洞！' }),
    row({ id: 3, ruleType: 'SQL_INJECTION', aiAuditConclusion: '需要人工复核' }),
    row({ id: 4, ruleType: 'XSS' }),
  ];

  it('甄别口径先于用户筛选：被口径隐藏的条目不参与任何筛选维度', () => {
    const ids = (result: Row[]) => result.map((item) => item.id);

    expect(ids(filterDefects(rows, EMPTY_DEFECT_FILTERS, LLM_OFF))).toEqual([2, 3, 4]);
    expect(ids(filterDefects(rows, EMPTY_DEFECT_FILTERS, LLM_ON_RESULTS))).toEqual([2]);
    expect(ids(filterDefects(rows, EMPTY_DEFECT_FILTERS, LLM_ON_WORKBENCH))).toEqual([1, 2, 3, 4]);

    // 即使用户显式筛选「未审查」，结果视图下也不会把待甄别条目放回来
    const unauditedOnly = { ...EMPTY_DEFECT_FILTERS, aiConclusions: ['unaudited' as const] };
    expect(filterDefects(rows, unauditedOnly, LLM_ON_RESULTS)).toEqual([]);
    expect(ids(filterDefects(rows, unauditedOnly, LLM_ON_WORKBENCH))).toEqual([1, 4]);
  });

  it('不传甄别参数时行为不变', () => {
    expect(filterDefects(rows, EMPTY_DEFECT_FILTERS)).toHaveLength(4);
  });

  it('待甄别筛选项恰为 LLM 开启时结果视图隐藏的三档', () => {
    expect(new Set(STAGED_AI_CONCLUSION_FILTERS)).toEqual(new Set(['uncertain', 'pending', 'unaudited']));
  });
});

/**
 * TODO-226 / W0-3：漏洞列表页的数据范围说明。后端分页视图并入巡检行后
 * （ai.audit.defect-view-union-patrol-enabled），"仅展示当前扫描任务结果"不再准确——
 * 前端不知道开关状态，按已加载行里是否出现 LLM 来源行判断。
 */
describe('describeDefectScope', () => {
  it('只有任务行（或缺省来源）时说明仅含当前扫描任务结果', () => {
    expect(describeDefectScope([])).toBe('仅展示当前扫描任务结果');
    expect(describeDefectScope([{ discoverySource: 'SAST' }, {}])).toBe('仅展示当前扫描任务结果');
  });

  it('出现入口巡检（LLM）行时说明已并入巡检发现；双源合并行不算', () => {
    expect(describeDefectScope([{ discoverySource: 'SAST' }, { discoverySource: 'llm' }]))
      .toBe('当前扫描任务结果 + 入口巡检发现');
    expect(describeDefectScope([{ discoverySource: 'HYBRID' }])).toBe('仅展示当前扫描任务结果');
  });
});
