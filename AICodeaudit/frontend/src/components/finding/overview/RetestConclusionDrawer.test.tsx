import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { RetestSummary, RetestSummaryItem } from '../../../types/finding';
import { buildRetestCsv, retestEvidenceSplit, retestItemTitle, retestItemLocation, retestOverdueDays, vulnerabilityHeadlineText, autoTitleDisplay } from './overviewModel';
import RetestConclusionDrawer from './RetestConclusionDrawer';

/**
 * 复测结论抽屉：一次扫描作为复测的结论单。三态分段、固定一句不折叠、
 * "未再检出"不写成"已修复"、"无法判定"给原因；名单大时分段限量。
 */

vi.mock('../../../hooks/useThemeTokens', async () => {
  const { SKIN_REGISTRY } = await import('../../../themes/skins');
  return { useThemeTokens: () => SKIN_REGISTRY['default-light'].tokens };
});

const item = (overrides: Partial<RetestSummaryItem>): RetestSummaryItem => ({
  findingId: 61,
  vulnNo: 'V-61',
  vulnType: 'SQL_INJECTION',
  severity: 'HIGH',
  status: 'fixed_candidate',
  conclusion: 'not_detected',
  evidenceLevel: 'strong',
  ...overrides,
});

const summaryOf = (items: RetestSummaryItem[], extra: Partial<RetestSummary> = {}): RetestSummary => ({
  projectId: 9,
  taskId: 500,
  baselineTaskId: 488,
  comparable: true,
  comparability: null,
  total: items.length,
  notDetected: items.filter((row) => row.conclusion === 'not_detected').length,
  detected: items.filter((row) => row.conclusion === 'detected').length,
  undetermined: items.filter((row) => row.conclusion === 'undetermined').length,
  items,
  ...extra,
});

beforeEach(() => {
  const computedStyle = window.getComputedStyle.bind(window);
  vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    unobserve() {}
    disconnect() {}
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('复测结论抽屉', () => {
  it('三态分三段：再次检出可催办与看证据；未再检出给证据等级计数并要求逐条确认；无法判定给原因；固定一句不折叠', () => {
    const onUrge = vi.fn();
    const onOpenAudit = vi.fn();
    const onOpenReverify = vi.fn();
    render(
      <RetestConclusionDrawer
        open
        onClose={vi.fn()}
        projectId={9}
        summary={summaryOf([
          item({ findingId: 62, vulnNo: 'V-62', vulnType: 'XSS', conclusion: 'detected', status: 'confirmed', snapshotId: 77, assigneeName: 'alice' }),
          item({ findingId: 61 }),
          item({ findingId: 63, vulnNo: 'V-63', vulnType: 'XXE', severity: 'MEDIUM', conclusion: 'undetermined', status: 'confirmed', evidenceLevel: null, reasonCode: 'not_comparable', reason: '本次扫描与基线不可比' }),
        ])}
        onOpenAudit={onOpenAudit}
        onUrge={onUrge}
        onOpenReverify={onOpenReverify}
      />
    );
    expect(screen.getByText('复测结论 · 任务 #500 · 基线 #488')).toBeInTheDocument();
    expect(screen.getByText('可比')).toBeInTheDocument();

    const detected = screen.getByTestId('retest-detected');
    expect(within(detected).getByText('⚠ 再次检出 1')).toBeInTheDocument();
    // 标题是中文类型名，不是类型码
    expect(within(detected).getByText('跨站脚本漏洞')).toBeInTheDocument();
    expect(within(detected).getByText(/负责人 alice/)).toBeInTheDocument();
    fireEvent.click(within(detected).getByRole('button', { name: '催办…' }));
    expect(onUrge).toHaveBeenCalledWith(expect.objectContaining({ findingId: 62 }));
    fireEvent.click(within(detected).getByRole('button', { name: '看证据 →' }));
    expect(onOpenAudit).toHaveBeenCalledWith({ findingId: 62, snapshotId: 77 });

    const notDetected = screen.getByTestId('retest-not-detected');
    expect(within(notDetected).getByText('未再检出 1')).toBeInTheDocument();
    expect(within(notDetected).getByText(/→ 已进入待复核修复（证据强 1）/)).toBeInTheDocument();
    expect(within(notDetected).getByText('逐条确认后才记为已修复')).toBeInTheDocument();
    fireEvent.click(within(notDetected).getByRole('button', { name: '去确认' }));
    expect(onOpenReverify).toHaveBeenCalledTimes(1);
    // 未再检出的行不写成"已修复"：这一段里只有固定句提到它，且明确说"不等于"
    expect(within(notDetected).queryByText(/^已修复$/)).toBeNull();
    expect(within(notDetected).queryByText(/状态.*已修复/)).toBeNull();

    const undetermined = screen.getByTestId('retest-undetermined');
    expect(within(undetermined).getByText('无法判定 1')).toBeInTheDocument();
    expect(within(undetermined).getByText(/V-63 外部实体攻击-XXE漏洞：本次扫描与基线不可比/)).toBeInTheDocument();
    expect(within(undetermined).getByText('仍在待复测，请核对扫描范围后重扫')).toBeInTheDocument();

    expect(screen.getByText('复测只回答"这次有没有再检出"，不等于已修复。')).toBeInTheDocument();
  });

  it('与基线不可比：标签写"不可比"，固定一句照常给', () => {
    render(
      <RetestConclusionDrawer open onClose={vi.fn()} projectId={9} summary={summaryOf([], { comparable: false })} />
    );
    expect(screen.getByText('不可比')).toBeInTheDocument();
    expect(screen.queryByText('可比')).toBeNull();
    expect(screen.getByText('复测只回答"这次有没有再检出"，不等于已修复。')).toBeInTheDocument();
  });

  it('导出：没有严重程度词表时不出现导出按钮；给了就导出 CSV', () => {
    vi.stubGlobal('URL', { createObjectURL: vi.fn(() => 'blob:retest'), revokeObjectURL: vi.fn() });
    const createObjectURL = vi.fn(() => 'blob:retest');
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    const first = render(<RetestConclusionDrawer open onClose={vi.fn()} projectId={9} summary={summaryOf([item({})])} />);
    expect(screen.queryByRole('button', { name: /导出复测结论/ })).toBeNull();
    first.unmount();

    render(
      <RetestConclusionDrawer open onClose={vi.fn()} projectId={9} summary={summaryOf([item({})])} severityLabelOf={(severity) => (severity === 'HIGH' ? '高危' : String(severity))} />
    );
    fireEvent.click(screen.getByRole('button', { name: '导出复测结论（CSV）' }));
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(click).toHaveBeenCalledTimes(1);
  });

  it('名单大时再次检出只展示前 50 条，可展开', () => {
    const many = Array.from({ length: 60 }, (_, index) =>
      item({ findingId: 1000 + index, vulnNo: `V-${1000 + index}`, conclusion: 'detected', status: 'confirmed' })
    );
    render(<RetestConclusionDrawer open onClose={vi.fn()} projectId={9} summary={summaryOf(many)} />);
    expect(screen.getByText('⚠ 再次检出 60')).toBeInTheDocument();
    expect(document.querySelectorAll('[data-retest-row]').length).toBe(50);
    expect(screen.getByText('另有 10 条未展示')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '显示全部' }));
    expect(document.querySelectorAll('[data-retest-row]').length).toBe(60);
  });

  it('没有结论单时不显示任何一段，也不编造 0', () => {
    render(<RetestConclusionDrawer open onClose={vi.fn()} projectId={9} summary={null} />);
    expect(screen.getByText('复测结论取不到')).toBeInTheDocument();
    expect(screen.queryByTestId('retest-detected')).toBeNull();
    expect(screen.queryByText(/无法判定 0/)).toBeNull();
  });
});

describe('复测结论的纯函数', () => {
  it('标题：中文类型名优先；没有映射用标题；都没有用编号', () => {
    expect(retestItemTitle(item({}))).toBe('SQL注入漏洞');
    expect(retestItemTitle(item({ vulnType: null, title: '自定义标题' }))).toBe('自定义标题');
    expect(retestItemTitle(item({ vulnType: null, title: null, vulnNo: null }))).toBe('#61');
  });

  it('落点：从标题解析「类名:L行」，解析不出写位置未记录，不冒充完整落点', () => {
    expect(retestItemLocation(item({ title: 'com.x.UserController.query:L12.SQL_INJECTION' }))).toEqual({ text: 'com.x.UserController.query:L12', exact: false });
    expect(retestItemLocation(item({ title: 'SQL注入' }))).toEqual({ text: '位置未记录', exact: false });
  });

  it('逾期：只有待处理 / 已确认且有过去的截止日期才算', () => {
    const today = new Date('2026-11-20T10:00:00');
    expect(retestOverdueDays('2026-11-10', 'confirmed', today)).toBe(10);
    expect(retestOverdueDays('2026-11-10', 'open', today)).toBe(10);
    expect(retestOverdueDays('2026-11-10', 'false_positive', today)).toBeNull();
    expect(retestOverdueDays('2026-11-30', 'confirmed', today)).toBeNull();
    expect(retestOverdueDays(null, 'confirmed', today)).toBeNull();
  });

  it('证据等级分档：未知的单列，不混进弱证据', () => {
    expect(
      retestEvidenceSplit([
        item({ evidenceLevel: 'strong' }),
        item({ evidenceLevel: 'medium' }),
        item({ evidenceLevel: 'weak' }),
        item({ evidenceLevel: null }),
        item({ evidenceLevel: 'something_new' }),
      ])
    ).toEqual({ strong: 1, medium: 1, weak: 1, unknown: 2 });
  });

  it('CSV：首行注释给三态计数；结论用中文；含逗号的字段加引号', () => {
    const csv = buildRetestCsv(
      summaryOf([item({ assigneeName: '张三, 李四', retestRequestedAt: '2026-11-01T09:00:00' })]),
      () => '高危'
    );
    const lines = csv.replace(/^\uFEFF/, '').split('\n');
    expect(lines[0]).toBe('# 复测结论 · 共 1 条：未再检出 1 · 再次检出 0 · 无法判定 0');
    expect(lines[2]).toContain('未再检出');
    expect(lines[2]).toContain('SQL注入漏洞');
    expect(lines[2]).toContain('"张三, 李四"');
  });
});

describe('看板 / 待复核行的标题', () => {
  it('裸类型码换成中文名；其他原样；空值给空串', () => {
    expect(vulnerabilityHeadlineText('SQL_INJECTION')).toBe('SQL注入漏洞');
    expect(vulnerabilityHeadlineText(' SQL_INJECTION ')).toBe('SQL注入漏洞');
    expect(vulnerabilityHeadlineText('任意文件上传')).toBe('任意文件上传');
    expect(vulnerabilityHeadlineText('CODE_EXECUTION-2')).toBe('代码执行漏洞');
    expect(vulnerabilityHeadlineText('SOMETHING_NEW-2')).toBe('SOMETHING_NEW-2');
    expect(vulnerabilityHeadlineText(null)).toBe('');
    expect(vulnerabilityHeadlineText(undefined)).toBe('');
  });

  it('自动生成的标题「类.方法:行.类型」与工作队列同一种解析', () => {
    expect(autoTitleDisplay('com.x.UserController.query:L12.SQL_INJECTION')).toEqual({ headline: 'SQL注入漏洞', subtitle: 'com.x.UserController.query:L12' });
    expect(autoTitleDisplay('普通标题')).toBeNull();
    expect(autoTitleDisplay('com.x.A:L3.')).toBeNull();
  });
});
