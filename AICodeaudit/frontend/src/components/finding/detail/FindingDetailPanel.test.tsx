import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ComponentProps } from 'react';
import { ThemeProvider } from '../../../contexts/ThemeContext';
import { ApiError } from '../../../utils/api';
import type { DefectAuditRecord } from '../../../types/defectAudit';
import type { AiCalibration, ProjectFindingRow } from '../../../types/finding';
import { getAiCalibration, getFindingDetail, listActivity, listComments } from '../../../api/findings';
import FindingDetailPanel from './FindingDetailPanel';
import DispositionModal from './DispositionModal';
import FindingActionBar from './FindingActionBar';
import type { DispositionRequest } from './useFindingDisposition';
import { resetAiCalibrationCache } from './useAiCalibration';

vi.mock('../../../api/findings', () => ({
  getFindingDetail: vi.fn(),
  listActivity: vi.fn(),
  listComments: vi.fn(),
  addComment: vi.fn(),
  getAssignableUsers: vi.fn(),
  updateFindingStatus: vi.fn(),
  assignFinding: vi.fn(),
  acceptAiSuggestion: vi.fn(),
  dissentAi: vi.fn(),
  requestRetest: vi.fn(),
  getOpsMetrics: vi.fn(),
  getAiCalibration: vi.fn(),
}));

const httpError = (status: number, message = `API请求失败: ${status}`) => new ApiError(message, { status });

const notFound = () => Promise.reject(httpError(404));

const record = (overrides: Partial<DefectAuditRecord>): DefectAuditRecord => ({ id: 501, ...overrides });

const renderPanel = (target: DefectAuditRecord, overrides: Partial<ComponentProps<typeof FindingDetailPanel>> = {}) => {
  const props: ComponentProps<typeof FindingDetailPanel> = {
    record: target,
    projectId: '7',
    taskId: 500,
    aiAuditEnabled: true,
    canUpdate: true,
    codeViewer: <div data-testid="code-viewer">源码区</div>,
    requestPanel: <div data-testid="request-panel">请求示例区</div>,
    chainDispositions: null,
    selectedPathKey: null,
    repairAdvice: null,
    ledgerRevision: 0,
    onLedgerChanged: vi.fn(),
    onOpenDisposition: vi.fn(),
    onAcceptSuggestion: vi.fn().mockResolvedValue(undefined),
    onUndo: vi.fn().mockResolvedValue(undefined),
    onSnapshotStatusChange: vi.fn(),
    onSelectPath: vi.fn(),
    onLocateEvidence: vi.fn(),
    ...overrides,
  };
  const view = render(
    <ThemeProvider>
      <FindingDetailPanel {...props} />
    </ThemeProvider>
  );
  return { ...view, props };
};

const aggregateResult = JSON.stringify({
  is_vulnerable: '存在漏洞',
  decision: 'ANY_PATH_VULNERABLE',
  representativePathId: 21,
  pathResults: [
    { pathId: 20, status: 'success', auditTaskId: 488, updatedAt: '2026-11-11T00:41:00', aiAuditResult: JSON.stringify({ is_vulnerable: '不是漏洞', reason: '路径 20 已被净化' }) },
    { pathId: 21, status: 'success', auditTaskId: 488, updatedAt: '2026-11-11T00:41:00', aiAuditResult: JSON.stringify({ is_vulnerable: '存在漏洞', reason: '文件名未校验即进入摘要', evidence: ['MD5Util.java L16 使用 MD5'], uncertainties: ['未找到上游白名单'], confidence: 0.86, call_stack_details: [{ file_path: 'com/x/MD5Util.java', function_name: 'digest', code_snippet: 'MessageDigest.getInstance("MD5")' }] }) },
  ],
});

// jsdom 没有 ResizeObserver，也不实现带伪元素参数的 getComputedStyle：antd 的弹窗 / 选择器 / 计数文本域会用到
const nativeGetComputedStyle = window.getComputedStyle.bind(window);
vi.spyOn(window, 'getComputedStyle').mockImplementation(
  ((elt: Element) => nativeGetComputedStyle(elt)) as typeof window.getComputedStyle
);
vi.stubGlobal('ResizeObserver', class {
  observe() {}
  unobserve() {}
  disconnect() {}
});

beforeEach(() => {
  vi.mocked(getFindingDetail).mockReset().mockImplementation(notFound);
  vi.mocked(listActivity).mockReset().mockImplementation(notFound);
  vi.mocked(listComments).mockReset().mockImplementation(notFound);
  // 一致率默认取不到：卡片不显示这一行；需要显示的用例单独给数据
  vi.mocked(getAiCalibration).mockReset().mockImplementation(() => Promise.reject(httpError(404)));
  resetAiCalibrationCache();
});

afterEach(() => cleanup());

describe('AI 结论卡', () => {
  it('未审计：写明「未审计」并给发起按钮', async () => {
    renderPanel(record({ findingId: 9, status: 'open', proofStatus: 'PROVEN' }), { onStartAiAudit: vi.fn() });
    // 卡片与下一步标签都写「未审计」
    expect(screen.getAllByText('未审计').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole('button', { name: '发起 AI 审计' })).toBeTruthy();
    expect(screen.getAllByText('AI 结论辅助判断，高危需人工终审。').length).toBeGreaterThan(0);
  });

  it('有结论：结论标签、置信、三段与逐路径审计结论都在，固定文案不折叠', async () => {
    const located = renderPanel(record({ findingId: 9, status: 'open', proofStatus: 'PROVEN', aiAuditResult: aggregateResult, aiAuditConclusion: '存在漏洞' }));
    // 窄屏（jsdom 无 matchMedia）下 AI 卡先折叠成三行：第二行优先提示「结论可能过期」，固定文案可见
    expect(await screen.findByText('置信 86%')).toBeTruthy();
    expect(screen.getByText('此结论基于任务 #488 的代码，该漏洞在任务 #500 再次报出')).toBeTruthy();
    expect(screen.getByText('AI 结论辅助判断，高危需人工终审。')).toBeTruthy();
    fireEvent.click(screen.getByTitle('点击展开 AI 结论卡'));
    expect(await screen.findByText('MD5Util.java L16 使用 MD5')).toBeTruthy();
    expect(screen.getByText('未找到上游白名单')).toBeTruthy();
    expect(screen.getByText('2 条路径中 1 条确认、1 条已否决')).toBeTruthy();
    expect(screen.getByText('已否决')).toBeTruthy();
    expect(screen.queryByText(/净化截断/)).toBeNull();
    // 证据定位：带上文件、函数与片段
    fireEvent.click(screen.getByRole('button', { name: /定 ?位/ }));
    expect(located.props.onLocateEvidence).toHaveBeenCalledWith(
      expect.objectContaining({ file: 'com/x/MD5Util.java', functionName: 'digest', snippet: 'MessageDigest.getInstance("MD5")' })
    );
  });

  it('需人工复核但全文未加载：「查看模型原答案」禁用并说明原因，不再是无反馈死按钮', async () => {
    renderPanel(record({
      findingId: 9,
      status: 'open',
      proofStatus: 'PROVEN',
      aiAuditConclusion: '还不确定',
      reviewReasonCode: 'MODEL_UNCERTAIN',
    }));
    // jsdom 窄屏先折叠，展开成完整 AI 卡后才有复核动作区
    fireEvent.click(screen.getByTitle('点击展开 AI 结论卡'));
    const rawButton = (await screen.findByRole('button', { name: '查看模型原答案' })) as HTMLButtonElement;
    expect(rawButton.disabled).toBe(true);
    // 卡片下方如实写明全文缺失与恢复途径
    expect(screen.getByText('行上只有 AI 结论短字段，审计全文尚未加载；重新选中该漏洞或刷新页面可重试拉取全文。')).toBeTruthy();
  });

  it('需人工复核且有全文：点击「查看模型原答案」展开原文', async () => {
    renderPanel(record({
      findingId: 9,
      status: 'open',
      proofStatus: 'PROVEN',
      aiAuditConclusion: '还不确定',
      reviewReasonCode: 'MODEL_UNCERTAIN',
      aiAuditResult: JSON.stringify({ is_vulnerable: '还不确定', reason: '缺少上游调用上下文，无法判定' }),
    }));
    fireEvent.click(screen.getByTitle('点击展开 AI 结论卡'));
    const rawButton = (await screen.findByRole('button', { name: '查看模型原答案' })) as HTMLButtonElement;
    expect(rawButton.disabled).toBe(false);
    fireEvent.click(rawButton);
    const pre = document.querySelector('pre');
    expect(pre?.textContent).toContain('缺少上游调用上下文，无法判定');
  });

  it('与引擎相反 / 与人工相反 / 结论可能过期 各有卡头标记', async () => {
    const { unmount } = renderPanel(record({ findingId: 9, status: 'open', proofStatus: 'SANITIZED', aiAuditResult: aggregateResult }));
    expect(await screen.findByText('与引擎判定不一致')).toBeTruthy();
    expect(screen.getByText('此结论基于任务 #488 的代码，该漏洞在任务 #500 再次报出')).toBeTruthy();
    unmount();
    renderPanel(record({ findingId: 9, status: 'confirmed', proofStatus: 'PROVEN', aiAuditConclusion: '不是漏洞' }));
    expect(await screen.findByText('与人工结论不一致')).toBeTruthy();
  });

  it('接口 404 给明确错误态，不拿假数据顶替', async () => {
    renderPanel(record({ findingId: 9, status: 'open', proofStatus: 'PROVEN' }));
    expect(await screen.findByText('台账字段暂不可用')).toBeTruthy();
    // 台账字段、流水、评论各自给错误态
    expect(screen.getAllByText(/台账接口暂不可用（404）/).length).toBeGreaterThanOrEqual(2);
  });

  it('未关联台账：只提供快照行处置（不论下一步是什么，都有「改状态」）', async () => {
    const { props } = renderPanel(record({ status: 'open', proofStatus: 'PROVEN' }), { onStartAiAudit: vi.fn() });
    expect(screen.getAllByText('未关联台账').length).toBeGreaterThan(0);
    // 下一步是「待 AI 审计」：主按钮是发起 AI 审计，快照行处置仍然可见
    expect(screen.getByRole('button', { name: '发起 AI 审计' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /改状态/ }));
    fireEvent.click(await screen.findByRole('menuitem', { name: /标记为「已确认」/ }));
    expect(props.onSnapshotStatusChange).toHaveBeenCalledWith('confirmed');
    // 流水与评论两块都写「未关联台账，没有处置记录」
    expect(screen.getAllByText('未关联台账，没有处置记录')).toHaveLength(2);
    expect(props.onLedgerChanged).not.toHaveBeenCalled();
  });

  it('已处置：显示状态与撤销；撤销回到流水里的上一状态', async () => {
    vi.mocked(getFindingDetail).mockResolvedValue({
      id: 9, status: 'fixed', resolutionType: 'manual_closed', lastStatusChangedBy: 'alice', lastStatusChangedAt: '2026-11-12T09:00:00',
    } as ProjectFindingRow);
    vi.mocked(listActivity).mockResolvedValue([
      { id: 1, action: 'status_change', beforeJson: '{"status":"open"}', afterJson: '{"status":"fixed"}', createdAt: '2026-11-12T09:00:00' },
    ]);
    const { props } = renderPanel(record({ findingId: 9, status: 'fixed', aiAuditConclusion: '存在漏洞' }));
    expect(await screen.findByText('未经复测')).toBeTruthy();
    fireEvent.click(await screen.findByRole('button', { name: '撤 销' }));
    await waitFor(() => expect(props.onUndo).toHaveBeenCalledWith('open'));
  });

  describe('一致率', () => {
    const calibrationOf = (overrides: Partial<AiCalibration>): AiCalibration => ({
      projectId: 7,
      windowDays: 30,
      minSamples: 30,
      overall: { samples: 120, agree: 66, rate: 0.55 },
      byVerdict: {
        vulnerable: { samples: 58, agree: 36, rate: 0.62 },
        not_vulnerable: { samples: 12, agree: 6, rate: null },
      },
      byType: [{ type: 'SQL_INJECTION', label: null, samples: 40, agree: 28, rate: 0.7 }],
      ...overrides,
    });
    const expand = async () => fireEvent.click(await screen.findByTitle('点击展开 AI 结论卡'));
    const conclusionRecord = (aiAuditConclusion: string) =>
      record({ findingId: 9, status: 'open', proofStatus: 'PROVEN', aiAuditConclusion, ruleType: 'SQL_INJECTION' });

    it('有比例：同方向样本够就用同方向，给方向、比例、样本量；放在固定文案正上方', async () => {
      vi.mocked(getAiCalibration).mockResolvedValue(calibrationOf({}));
      renderPanel(conclusionRecord('存在漏洞'));
      await expand();
      const line = await screen.findByTestId('ai-calibration-line');
      expect(line.textContent).toBe('一致率 · 近 30 天 · 全部类型：AI 判「存在漏洞」后人工确认 62%（n=58）');
      expect(line.nextElementSibling?.textContent).toBe('AI 结论辅助判断，高危需人工终审。');
    });

    it('同方向样本不够：退到同类型并写明不分结论方向；类型名用统一词表', async () => {
      vi.mocked(getAiCalibration).mockResolvedValue(calibrationOf({}));
      renderPanel(conclusionRecord('不是漏洞'));
      await expand();
      expect((await screen.findByTestId('ai-calibration-line')).textContent)
        .toBe('一致率 · 近 30 天 · SQL注入漏洞（不分结论方向）：AI 与人工一致 70%（n=40）');
    });

    it('同方向与同类型都不够：退到总体', async () => {
      vi.mocked(getAiCalibration).mockResolvedValue(
        calibrationOf({ byVerdict: { not_vulnerable: { samples: 12, agree: 6, rate: null } }, byType: [] })
      );
      renderPanel(conclusionRecord('不是漏洞'));
      await expand();
      expect((await screen.findByTestId('ai-calibration-line')).textContent)
        .toBe('一致率 · 近 30 天 · 全部类型（不分结论方向）：AI 与人工一致 55%（n=120）');
    });

    it('样本不足：如实写样本量，不给比例', async () => {
      vi.mocked(getAiCalibration).mockResolvedValue(
        calibrationOf({
          overall: { samples: 12, agree: 5, rate: null },
          byVerdict: { not_vulnerable: { samples: 8, agree: 3, rate: null } },
          byType: [],
        })
      );
      renderPanel(conclusionRecord('不是漏洞'));
      await expand();
      expect((await screen.findByTestId('ai-calibration-line')).textContent).toBe('一致率 · 近 30 天 · 样本不足（n=12），暂无一致率');
    });

    it('没有任何样本、或取不到：不显示这一行', async () => {
      vi.mocked(getAiCalibration).mockResolvedValue(
        calibrationOf({ overall: { samples: 0, agree: 0, rate: null }, byVerdict: {}, byType: [] })
      );
      const first = renderPanel(conclusionRecord('存在漏洞'));
      await expand();
      expect(await screen.findByText('AI 结论辅助判断，高危需人工终审。')).toBeTruthy();
      expect(screen.queryByTestId('ai-calibration-line')).toBeNull();
      first.unmount();

      vi.mocked(getAiCalibration).mockRejectedValue(httpError(500));
      renderPanel(conclusionRecord('存在漏洞'));
      await expand();
      expect(await screen.findByText('MD5Util.java L16 使用 MD5').catch(() => null)).toBeNull();
      expect(screen.queryByTestId('ai-calibration-line')).toBeNull();
    });

    it('紧凑形态不加；没有终局结论（未审计）不请求', async () => {
      vi.mocked(getAiCalibration).mockClear();
      renderPanel(record({ findingId: 9, status: 'open', proofStatus: 'PROVEN' }));
      expect(await screen.findByTitle('点击展开 AI 结论卡')).toBeTruthy();
      expect(screen.queryByTestId('ai-calibration-line')).toBeNull();
      await waitFor(() => expect(screen.getAllByText('未审计').length).toBeGreaterThanOrEqual(1));
      expect(getAiCalibration).not.toHaveBeenCalled();
    });
  });

  it('没有处置权限时动作区只读', () => {
    renderPanel(record({ findingId: 9, status: 'open', proofStatus: 'PROVEN', aiAuditConclusion: '存在漏洞' }), { canUpdate: false });
    expect(screen.getByText('没有处置权限')).toBeTruthy();
    expect(screen.queryByRole('button', { name: /确认并指派/ })).toBeNull();
  });
});

describe('派生分组的主按钮与回显', () => {
  const confirmed = () => record({ findingId: 9, status: 'confirmed', aiAuditConclusion: '存在漏洞' });

  it('待通报：主按钮是「通报到漏洞运营…」，二次确认说清是项目级动作后才调用', async () => {
    vi.mocked(getFindingDetail).mockResolvedValue({ id: 9, status: 'confirmed', vulnOpsSyncStatus: 'pending' } as ProjectFindingRow);
    const onNotify = vi.fn().mockResolvedValue(undefined);
    renderPanel(confirmed(), { notifyApplicable: true, onNotify });
    fireEvent.click(await screen.findByRole('button', { name: /通报到漏洞运营/ }));
    expect(onNotify).not.toHaveBeenCalled();
    // 摘要里的通报状态照常回显（排队中）
    expect(await screen.findByText('通报')).toBeTruthy();
    expect(screen.getAllByText('待通报').length).toBeGreaterThan(0);
    expect(await screen.findByText(/会把本项目里已确认的漏洞通报到漏洞运营/)).toBeTruthy();
    fireEvent.click(await screen.findByRole('button', { name: '通 报' }));
    await waitFor(() => expect(onNotify).toHaveBeenCalledTimes(1));
  });

  it('待复测：主按钮是「去发起扫描」；没有入口时禁用并说明原因', async () => {
    vi.mocked(getFindingDetail).mockResolvedValue({
      id: 9, status: 'confirmed', vulnOpsSyncStatus: 'synced', retestPending: true,
    } as ProjectFindingRow);
    const onRequestScan = vi.fn();
    const first = renderPanel(confirmed(), { notifyApplicable: true, onRequestScan });
    fireEvent.click(await screen.findByRole('button', { name: '去发起扫描' }));
    expect(onRequestScan).toHaveBeenCalledTimes(1);
    first.unmount();

    const second = renderPanel(confirmed(), { notifyApplicable: true });
    await waitFor(() => expect((screen.getByRole('button', { name: '去发起扫描' }) as HTMLButtonElement).disabled).toBe(true));
    second.unmount();
  });

  it('项目不能通报时，已确认的条目不进「待通报」（不显示通报主按钮），摘要里也不挂「待通报」', async () => {
    vi.mocked(getFindingDetail).mockResolvedValue({ id: 9, status: 'confirmed', vulnOpsSyncStatus: 'pending' } as ProjectFindingRow);
    const onNotify = vi.fn();
    renderPanel(confirmed(), { notifyApplicable: false, onNotify });
    await screen.findByText('AI 结论辅助判断，高危需人工终审。');
    expect(screen.queryByRole('button', { name: /通报到漏洞运营/ })).toBeNull();
    // 台账列缺省的 pending 是同步发件箱的排队态：项目没有通报通道，不会变，不能渲染成一个永远清不掉的「待通报」
    expect(screen.queryByText('待通报')).toBeNull();
    expect(screen.queryByText('通报')).toBeNull();

    // 项目后来关掉通报时，真实发生过的同步结果仍如实显示
    cleanup();
    vi.mocked(getFindingDetail).mockResolvedValue({ id: 9, status: 'confirmed', vulnOpsSyncStatus: 'synced' } as ProjectFindingRow);
    renderPanel(confirmed(), { notifyApplicable: false, onNotify });
    // 摘要标签与处置信息里的「通报状态」两处都如实显示
    expect((await screen.findAllByText('已通报')).length).toBe(2);
  });

  it('风险接受：回显到期日与自动重开的去向；已过期的写等待自动重开', async () => {
    vi.mocked(getFindingDetail).mockResolvedValue({
      id: 9, status: 'risk_accepted', lastStatusChangedBy: 'alice', lastStatusChangedAt: '2026-11-12T09:00:00',
      statusExpiresAt: '2099-01-15T00:00:00',
    } as ProjectFindingRow);
    const first = renderPanel(record({ findingId: 9, status: 'risk_accepted' }));
    const meta = await first.findByTestId('disposed-meta');
    expect(meta.textContent).toContain('已结案 · 风险接受');
    expect(meta.textContent).toContain('风险接受至 2099-01-15（到期后自动重开为待处理）');
    first.unmount();

    vi.mocked(getFindingDetail).mockResolvedValue({
      id: 9, status: 'risk_accepted', statusExpiresAt: '2000-01-01T00:00:00',
    } as ProjectFindingRow);
    renderPanel(record({ findingId: 9, status: 'risk_accepted' }));
    expect((await screen.findByTestId('disposed-meta')).textContent).toContain('已于 2000-01-01 到期，等待自动重开为待处理');
  });
});

describe('动作栏与布局', () => {
  it('优先确认：主按钮是「确认并指派」，点击打开处置弹窗（确认 2 击）', () => {
    const onOpenDisposition = vi.fn();
    render(
      <ThemeProvider>
        <FindingActionBar
          step={{ step: 'priority_confirm', engine: 'PROVEN', ai: 'vulnerable', reasonBucket: 'none', divergent: false, unverifiedFix: false }}
          status="open"
          findingId={9}
          canUpdate
          aiAuditEnabled
          onOpenDisposition={onOpenDisposition}
          onAcceptSuggestion={vi.fn()}
          onSnapshotStatusChange={vi.fn()}
        />
      </ThemeProvider>
    );
    fireEvent.click(screen.getByRole('button', { name: /确认并指派/ }));
    expect(onOpenDisposition).toHaveBeenCalledWith('confirm_assign');
  });

  it('有 AI 建议且与当前状态不同：显示「AI 建议处置为已确认 [采纳]」，1 击采纳', () => {
    const onAcceptSuggestion = vi.fn();
    render(
      <ThemeProvider>
        <FindingActionBar
          step={{ step: 'needs_human', engine: 'PROVEN', ai: 'uncertain', reasonBucket: 'uncertain', divergent: false, unverifiedFix: false }}
          status="open"
          findingId={9}
          aiSuggestedStatus="confirmed"
          canUpdate
          aiAuditEnabled
          onOpenDisposition={vi.fn()}
          onAcceptSuggestion={onAcceptSuggestion}
          onSnapshotStatusChange={vi.fn()}
        />
      </ThemeProvider>
    );
    expect(screen.getByText('AI 建议处置为已确认')).toBeTruthy();
    expect(screen.getByText('AI 未能给出终局结论')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '采 纳' }));
    expect(onAcceptSuggestion).toHaveBeenCalledTimes(1);
  });

  it('宽屏（≥1440px）走两栏并可收起左栏；窄屏单栏且 AI 卡折叠成三行放在源码上方', async () => {
    const wide = vi.fn().mockImplementation((query: string) => ({
      matches: query.includes('1440'), media: query, addEventListener: vi.fn(), removeEventListener: vi.fn(),
    }));
    vi.stubGlobal('matchMedia', wide);
    try {
      const view = renderPanel(record({ findingId: 9, status: 'open', proofStatus: 'PROVEN' }), { onStartAiAudit: vi.fn() });
      fireEvent.click(screen.getByRole('button', { name: /收起左栏/ }));
      expect(screen.queryByTestId('code-viewer')).toBeNull();
      // 收起后右栏给一个「展开左栏」的入口，吸顶摘要里也有一个
      fireEvent.click(screen.getAllByRole('button', { name: /展开左栏/ })[0]);
      expect(screen.getByTestId('code-viewer')).toBeTruthy();
      view.unmount();

      vi.stubGlobal('matchMedia', vi.fn().mockImplementation((query: string) => ({
        matches: false, media: query, addEventListener: vi.fn(), removeEventListener: vi.fn(),
      })));
      renderPanel(record({ findingId: 9, status: 'open', proofStatus: 'PROVEN', aiAuditResult: aggregateResult }));
      // 紧凑卡在源码区上方，展开后才出现完整三段
      const compact = screen.getByTitle('点击展开 AI 结论卡');
      const code = screen.getByTestId('code-viewer');
      expect(compact.compareDocumentPosition(code) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(screen.queryByText('证据', { selector: 'span' })).toBeNull();
      fireEvent.click(compact);
      expect(await screen.findByText('置信 86%')).toBeTruthy();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('处置弹窗', () => {
  const renderModal = (request: DispositionRequest, onSubmit: ReturnType<typeof vi.fn>) =>
    render(
      <ThemeProvider>
        <DispositionModal request={request} projectId="7" canUpdate riskAcceptanceDefaultDays={90} onSubmit={onSubmit} onClose={vi.fn()} />
      </ThemeProvider>
    );

  it('误报：守门文案固定显示；理由含「未发现输入源」被拦，不改成合法理由就提交不了', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    renderModal({ kind: 'false_positive', record: record({ findingId: 9, status: 'open' }), nonce: 1 }, onSubmit);
    expect(screen.getByText(/如理由是「未发现输入源」/)).toBeTruthy();
    fireEvent.change(screen.getByPlaceholderText(/写明可核对的依据/), { target: { value: '未发现输入源，判定不可达' } });
    fireEvent.click(screen.getByRole('button', { name: '标为误报' }));
    expect(await screen.findByText(/不能作为误报理由/)).toBeTruthy();
    expect(onSubmit).not.toHaveBeenCalled();
    fireEvent.change(screen.getByPlaceholderText(/写明可核对的依据/), { target: { value: '污点在到达危险函数前已被有效净化' } });
    fireEvent.click(screen.getByRole('button', { name: '标为误报' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][1]).toMatchObject({ remark: '污点在到达危险函数前已被有效净化' });
  });

  it('已忽略：标题与确认按钮都是「标为已忽略」（与工作队列弹窗同名），备注可选并带到期日', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    renderModal({ kind: 'ignored', record: record({ findingId: 9, status: 'open' }), nonce: 1 }, onSubmit);
    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent('标为已忽略');
    expect(dialog).toHaveTextContent('处理状态 → 已忽略');
    fireEvent.change(dialog.querySelector('textarea') as HTMLTextAreaElement, {
      target: { value: '仅在离线环境使用的工具类，暂不处理' },
    });
    fireEvent.click(screen.getByRole('button', { name: '标为已忽略' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][1]).toMatchObject({ remark: '仅在离线环境使用的工具类，暂不处理' });
  });

  it('后端 403：弹窗保留并显示「没有处置权限」', async () => {
    const onSubmit = vi.fn().mockRejectedValue(httpError(403, '无权限执行此操作'));
    renderModal({ kind: 'reopen', record: record({ findingId: 9, status: 'fixed' }), nonce: 1 }, onSubmit);
    fireEvent.change(screen.getByPlaceholderText(/写明重开的依据/), { target: { value: '修复代码已回滚' } });
    fireEvent.click(screen.getByRole('button', { name: /重 开/ }));
    expect(await screen.findByText('没有处置权限')).toBeTruthy();
    expect(screen.getByPlaceholderText(/写明重开的依据/)).toBeTruthy();
  });

  it('标记已修复（未经复测）：理由必填 + 二次确认，写明「未经扫描验证，建议改为发起复测」', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    renderModal({ kind: 'manual_close', record: record({ findingId: 9, status: 'open' }), nonce: 1 }, onSubmit);
    expect(screen.getByText('未经扫描验证，建议改为发起复测。')).toBeTruthy();
    const submit = screen.getByRole('button', { name: '标记已修复' });
    expect((submit as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.change(screen.getByPlaceholderText('写明关闭依据'), { target: { value: '已在生产环境验证不再触发' } });
    await waitFor(() => expect((screen.getByRole('button', { name: '标记已修复' }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole('button', { name: '标记已修复' }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
  });

  it('风险接受：到期日默认今天 + 策略天数，理由必填', async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    renderModal({ kind: 'risk_accept', record: record({ findingId: 9, status: 'open' }), nonce: 1 }, onSubmit);
    expect(screen.getByText(/默认今天 \+ 90 天/)).toBeTruthy();
    fireEvent.change(screen.getByPlaceholderText(/审批单号/), { target: { value: '审批单 OA-2026-001' } });
    fireEvent.click(screen.getByRole('button', { name: /接受风险/ }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit.mock.calls[0][1].statusExpiresAt).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(onSubmit.mock.calls[0][1].remark).toBe('审批单 OA-2026-001');
  });
});
