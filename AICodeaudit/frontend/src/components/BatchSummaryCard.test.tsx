import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import BatchSummaryCard from './BatchSummaryCard';
import type { BatchSummary } from './batchAudit/batchSummary';
import { buildAiAuditTokens } from '../themes/aiAuditStyles';
import { SKIN_REGISTRY } from '../themes/skins';

// 卡片配色取自主题风险色阶：直接用项目内置的浅色皮肤令牌，不手写桩值
vi.mock('../hooks/useThemeTokens', async () => {
  const { SKIN_REGISTRY } = await import('../themes/skins');
  return { useThemeTokens: () => SKIN_REGISTRY['default-light'].tokens };
});

const stat = (key: string) => screen.getByTestId(`batch-summary-stat-${key}`);

const fullSummary = (overrides: Partial<BatchSummary> = {}): BatchSummary => ({
  schema: 'batch_summary/1',
  status: 'done',
  durationMs: 750_000,
  model: { llmModelAudit: 'deepseek-v3', llmModelAuditProvider: 'openai' },
  counts: { defectTotal: 4, confirmed: 2, review: 1, falsePositive: 1, skipped: 0, failed: 0, unprocessed: 0 },
  severity: {
    confirmed: { critical: 1, high: 1, medium: 0, low: 0, other: 0 },
    review: { critical: 0, high: 0, medium: 1, low: 0, other: 0 },
  },
  confirmed: [
    { defectId: 161076, name: 'ToolsController#ping', type: 'AUTH_BYPASS', severity: 'CRITICAL', file: 'src/ToolsController.java', line: '33', conclusion: '管理接口未校验角色' },
    { defectId: 161080, name: 'OrderService#refund', type: '越权', severity: 'HIGH', file: 'src/OrderService.java', line: 118, conclusion: '退款未校验订单归属' },
  ],
  review: [
    { defectId: 161091, name: 'FileUtils#read', severity: 'MEDIUM', file: 'src/FileUtils.java', line: 72, conclusion: '需人工复核路径穿越' },
  ],
  falsePositive: [{ defectId: 161100, name: 'XssFilter#check', severity: 'LOW' }],
  ...overrides,
});

/**
 * 批量审计收尾总结卡片：会话最后一条消息（batch_summary）的渲染。
 * 分桶按缺陷计数；确认清单默认展开，其余清单折叠且展开才挂载（内存整改的惰性挂载约定）。
 */
describe('BatchSummaryCard', () => {
  afterEach(cleanup);

  it('标题行给完成状态、耗时与模型', () => {
    render(<BatchSummaryCard summary={fullSummary()} />);

    expect(screen.getByTestId('batch-summary-title')).toHaveTextContent('批次审计完成');
    expect(screen.getByText('耗时 12 分 30 秒')).toBeInTheDocument();
    expect(screen.getByText('模型 deepseek-v3')).toBeInTheDocument();
  });

  it('分桶统计按缺陷计数，未处理为 0 时不出现', () => {
    render(<BatchSummaryCard summary={fullSummary()} />);

    expect(stat('confirmed')).toHaveTextContent('2');
    expect(stat('confirmed')).toHaveTextContent('确认');
    expect(stat('review')).toHaveTextContent('1');
    expect(stat('falsePositive')).toHaveTextContent('1');
    expect(stat('skipped')).toHaveTextContent('0');
    expect(screen.getByText('共 4 个漏洞')).toBeInTheDocument();
    expect(screen.queryByTestId('batch-summary-stat-unprocessed')).toBeNull();
  });

  it('确认清单默认展开：严重级标签、缺陷、位置与结论摘要；并列出确认漏洞的严重级分布', () => {
    render(<BatchSummaryCard summary={fullSummary()} />);

    expect(screen.getByText('确认漏洞严重级：严重 1 · 高危 1 · 中危 0 · 低危 0')).toBeInTheDocument();
    expect(screen.getByText('▾ 确认漏洞（2）')).toBeInTheDocument();
    expect(screen.getByText('#161076 ToolsController#ping')).toBeInTheDocument();
    expect(screen.getByText('严重')).toBeInTheDocument();
    expect(screen.getByText('src/ToolsController.java:33')).toBeInTheDocument();
    expect(screen.getByText('管理接口未校验角色')).toBeInTheDocument();
    expect(screen.getByText('#161080 OrderService#refund')).toBeInTheDocument();
  });

  it('其余清单折叠且展开前不挂载内容', () => {
    render(<BatchSummaryCard summary={fullSummary()} />);

    expect(screen.getByText('▸ 需人工复核（1）')).toBeInTheDocument();
    expect(screen.getByText('▸ 误报（1）')).toBeInTheDocument();
    // 折叠区首次展开前不挂载 children（LazyDetails）
    expect(screen.queryByText('#161091 FileUtils#read')).toBeNull();
    expect(screen.queryByText('#161100 XssFilter#check')).toBeNull();
  });

  it('清单超出后端条数上限时说明还有多少条未列出', () => {
    render(<BatchSummaryCard summary={fullSummary({ truncated: { confirmed: 18 } })} />);

    expect(screen.getByText('另有 18 条未列出，见漏洞审计页')).toBeInTheDocument();
    expect(screen.getByText('▾ 确认漏洞（2）')).toBeInTheDocument();
  });

  it('取消批次：标题为已取消，并显示未到达的缺陷数', () => {
    render(<BatchSummaryCard summary={fullSummary({
      status: 'cancelled',
      counts: { defectTotal: 5, confirmed: 2, review: 1, falsePositive: 1, skipped: 0, failed: 0, unprocessed: 1 },
    })} />);

    expect(screen.getByTestId('batch-summary-title')).toHaveTextContent('批次审计已取消');
    expect(stat('unprocessed')).toHaveTextContent('1');
  });

  // 2026-12-17 现网：三次点名审计目标全部成功、批次被门禁判 failed，总结卡标题仍是「批次审计完成」
  it('批次以 failed 收尾：标题为未完成、左边条转红，并给出未完成原因；已审出的结论照常列出', () => {
    const T = buildAiAuditTokens(SKIN_REGISTRY['default-light'].tokens);
    render(<BatchSummaryCard summary={fullSummary({
      status: 'failed',
      reason: '本批有 1 个必检项未完成审计（本批没有目标审计失败，它们是计划里尚未审计的单元，如 [vuln:162693]）',
    })} />);

    expect(screen.getByTestId('batch-summary-title')).toHaveTextContent('批次审计未完成');
    expect(screen.getByTestId('batch-summary-incomplete-note')).toHaveTextContent('本批没有目标审计失败');
    expect(screen.getByTestId('batch-summary-card')).toHaveStyle({ borderLeftColor: T.red });
    expect(screen.getByText('共 4 个漏洞')).toBeInTheDocument();
    expect(screen.getByText('#161076 ToolsController#ping')).toBeInTheDocument();
  });

  it('failed 但总结里没有原因（改动前落库的消息）：用通用说明；正常收尾没有这一行', () => {
    const T = buildAiAuditTokens(SKIN_REGISTRY['default-light'].tokens);
    render(<BatchSummaryCard summary={fullSummary({ status: 'failed' })} />);
    expect(screen.getByTestId('batch-summary-incomplete-note')).toHaveTextContent('有必检项未完成审计，批次没有完整收尾');
    cleanup();

    render(<BatchSummaryCard summary={fullSummary()} />);
    expect(screen.queryByTestId('batch-summary-incomplete-note')).toBeNull();
    expect(screen.getByTestId('batch-summary-card')).toHaveStyle({ borderLeftColor: T.green });
  });

  it('候选全部被跳过（如整批被同缺陷互斥跳过）：提示没有生成新结论，原因见跳过清单', () => {
    render(<BatchSummaryCard summary={fullSummary({
      counts: { defectTotal: 2, confirmed: 0, review: 0, falsePositive: 0, skipped: 2, failed: 0, unprocessed: 0 },
      confirmed: [],
      review: [],
      falsePositive: [],
      skipped: [
        { defectId: 162693, name: 'Buildadmin:L466.SQL_INJECTION', code: 'DEFECT_AUDIT_IN_FLIGHT', message: '该漏洞正在被另一审计任务处理（单发/批量互斥），请稍后重试' },
        { defectId: 162698, name: 'Index#boot:L31.XXE', code: 'DEFECT_AUDIT_IN_FLIGHT', message: '该漏洞正在被另一审计任务处理（单发/批量互斥），请稍后重试' },
      ],
    })} />);

    expect(screen.getByTestId('batch-summary-title')).toHaveTextContent('批次审计完成');
    expect(screen.getByTestId('batch-summary-all-skipped-note')).toHaveTextContent('本批 2 条全部被跳过，没有生成新的审计结论');
    expect(screen.getByText('▸ 跳过（2）')).toBeInTheDocument();
    // 部分跳过不出这一行
    cleanup();
    render(<BatchSummaryCard summary={fullSummary({ counts: { defectTotal: 4, confirmed: 2, review: 1, falsePositive: 0, skipped: 1, failed: 0, unprocessed: 0 } })} />);
    expect(screen.queryByTestId('batch-summary-all-skipped-note')).toBeNull();
  });

  it('没有可审计缺陷的空批次：只提示，不出统计与清单', () => {
    render(<BatchSummaryCard summary={fullSummary({
      durationMs: null,
      model: null,
      counts: { defectTotal: 0, confirmed: 0, review: 0, falsePositive: 0, skipped: 0, failed: 0, unprocessed: 0 },
      confirmed: [],
      review: [],
      falsePositive: [],
    })} />);

    expect(screen.getByText(/本批次没有可审计的漏洞/)).toBeInTheDocument();
    expect(screen.queryByTestId('batch-summary-stat-confirmed')).toBeNull();
    expect(screen.queryByText(/耗时/)).toBeNull();
    expect(screen.queryByText(/模型/)).toBeNull();
  });

  it('失败与跳过的条目带原因码', () => {
    render(<BatchSummaryCard summary={fullSummary({
      counts: { defectTotal: 3, confirmed: 0, review: 0, falsePositive: 0, skipped: 1, failed: 1, unprocessed: 1 },
      confirmed: [],
      review: [],
      falsePositive: [],
      skipped: [{ defectId: 7, name: '正在被另一任务处理', code: 'DEFECT_AUDIT_IN_FLIGHT', message: '该漏洞正在被另一审计任务处理' }],
      failed: [{ defectId: 8, name: '模型调用失败', code: 'HTTP_500', message: '上游错误' }],
    })} />);

    // 折叠区：标题计数照常给出
    expect(screen.getByText('▸ 跳过（1）')).toBeInTheDocument();
    expect(screen.getByText('▸ 失败（1）')).toBeInTheDocument();
    expect(stat('failed')).toHaveTextContent('1');
    expect(stat('unprocessed')).toHaveTextContent('1');
  });

  // 线上 conclusion 是归一化标签（误报恒为「不是漏洞！」），不是理由；理由在 reason 里
  const reasonOf = (id: number) => `模型给的误报理由 #${id}`;

  it('误报条目显示理由 reason，不再重复结论标签；展开后标题箭头变成 ▾', async () => {
    // 点标题展开折叠区（原生 <details> 的 toggle 事件是异步派发的，惰性挂载要等一等）
    render(<BatchSummaryCard summary={fullSummary({
      falsePositive: [{ defectId: 162687, name: 'Install.baseConfig:L502.ARBITRARY_FILE_WRITE', severity: 'HIGH', conclusion: '不是漏洞！', reason: reasonOf(162687) }],
    })} />);
    fireEvent.click(screen.getByText('▸ 误报（1）'));

    expect(await screen.findByText(reasonOf(162687))).toBeInTheDocument();
    expect(screen.queryByText('不是漏洞！')).not.toBeInTheDocument();
    expect(await screen.findByText('▾ 误报（1）')).toBeInTheDocument();
    expect(screen.getByTestId('batch-summary-fp-reason')).toHaveAttribute('title', reasonOf(162687));
  });

  it('只有结论标签的旧消息退回显示标签；既没有理由也没有标签则只列名字', async () => {
    render(<BatchSummaryCard summary={fullSummary({
      falsePositive: [{ defectId: 161100, name: 'XssFilter#check', severity: 'LOW', conclusion: '不是漏洞！' }],
    })} />);
    fireEvent.click(screen.getByText('▸ 误报（1）'));
    expect(await screen.findByText('不是漏洞！')).toBeInTheDocument();
    cleanup();

    render(<BatchSummaryCard summary={fullSummary()} />);
    fireEvent.click(screen.getByText('▸ 误报（1）'));
    expect(await screen.findByText('#161100 XssFilter#check')).toBeInTheDocument();
    expect(screen.getByText('低危')).toBeInTheDocument();
    expect(screen.queryByTestId('batch-summary-fp-reason')).not.toBeInTheDocument();
  });

  // 线上 conclusion 是归一化标签（确认恒为「存在漏洞！」），依据在 reason 里；旧消息没有 reason
  it('确认与需复核的条目带理由时在标签下单独一行显示，结论标签保留；没有理由的条目不出这一行', async () => {
    const confirmedReason = '该值被真实用作凭证（加密内部数据）。';
    const reviewReason = 'PoC 请求行与入口权威路由不一致（打不存在接口），已降级复核；模型原判「存在漏洞」：Install.php:465-467 污点值被直接插值进 SQL。';
    render(<BatchSummaryCard summary={fullSummary({
      confirmed: [
        { defectId: 162692, name: 'buildadmin:L45.HARDCODED_SECRET', type: 'HARDCODED_SECRET', severity: 'HIGH', file: 'config/buildadmin.php', line: '45', conclusion: '存在漏洞！', reason: confirmedReason },
        { defectId: 161080, name: 'OrderService#refund', type: '越权', severity: 'HIGH', file: 'src/OrderService.java', line: 118, conclusion: '退款未校验订单归属' },
      ],
      review: [{ defectId: 162686, name: 'Install.baseConfig:L466.SQL_INJECTION', severity: 'MEDIUM', file: 'app/api/controller/Install.php', line: '466', conclusion: '需要人工复核', reason: reviewReason }],
    })} />);

    // 确认清单默认展开：有理由的出理由行，没有理由的（旧消息）照旧只有标签
    expect(screen.getByText(confirmedReason)).toBeInTheDocument();
    expect(screen.getByTestId('batch-summary-finding-reason')).toHaveAttribute('title', confirmedReason);
    expect(screen.getByText('存在漏洞！')).toBeInTheDocument();
    expect(screen.getAllByTestId('batch-summary-finding-reason')).toHaveLength(1);

    // 需复核清单折叠：展开后才挂载理由行
    fireEvent.click(screen.getByText('▸ 需人工复核（1）'));
    expect(await screen.findByText(reviewReason)).toBeInTheDocument();
    expect(screen.getAllByTestId('batch-summary-finding-reason')).toHaveLength(2);
    // 结论标签保留（带 title 的那个 span）
    expect(screen.getByText('需要人工复核', { selector: 'span[title]' })).toBeInTheDocument();
  });
});
