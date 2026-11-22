import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import AuditPlanV2Panel, { nullableRate } from './AuditPlanV2Panel';
import { get } from '../../utils/api';

vi.mock('../../utils/api', () => ({ get: vi.fn() }));

describe('v2 audit coverage', () => {
  it('shows omitted authorization operations from the frozen inventory', async () => {
    vi.mocked(get).mockImplementation(async (url) => url.includes('/coverage') ? {
      snapshotId: 3, totalUnits: 1, executionDispositionRate: 0, semanticClosureRate: 0,
      confirmedFindings: 0, openDebts: 1, unassessedUnits: 1, pendingPublications: 0,
      reviewCompletionRate: null,
      inventory: { state: 'PARTIAL', entryVariants: 1, limitations: [], artifactSha256: 'sha' },
      authorizationInventories: [{ inventoryDigest: 'inventory', identifiedCount: 10, processedCount: 8,
        unprocessedCount: 2, debts: ['AUTHZ_INVENTORY_UNPROCESSED:2'] }],
    } : { units: [], total: 0 });
    render(<AuditPlanV2Panel planId={1} />);
    expect(await screen.findByText('对象授权操作：已识别 10 项，已规划 8 项，未处理 2 项')).toBeInTheDocument();
    expect(screen.getByText('AUTHZ_INVENTORY_UNPROCESSED:2')).toBeInTheDocument();
  });
  beforeEach(() => {
    vi.clearAllMocks();
    const computedStyle = window.getComputedStyle.bind(window);
    vi.spyOn(window, 'getComputedStyle').mockImplementation((element) => computedStyle(element));
  });
  afterEach(() => { cleanup(); vi.restoreAllMocks(); });

  it('does not turn undefined denominators into full coverage', () => {
    expect(nullableRate(null)).toBe('未定义 / 未测量');
    expect(nullableRate(undefined)).toBe('未定义 / 未测量');
    expect(nullableRate(0)).toBe('0.0%');
    expect(nullableRate(1)).toBe('100.0%');
  });

  it('shows execution and semantic rates separately with unmeasured review', async () => {
    vi.mocked(get).mockImplementation(async (url) => url.includes('/coverage') ? {
      snapshotId: 3, totalUnits: 2, executionDispositionRate: 1, semanticClosureRate: 0,
      confirmedFindings: 2, openDebts: 1, unassessedUnits: 1, pendingPublications: 1,
      reviewCompletionRate: null,
      inventory: { state: 'PARTIAL', entryVariants: 2, limitations: ['UNRESOLVED_LOCATION'], artifactSha256: 'sha' },
    } : { units: [], total: 0 });
    render(<AuditPlanV2Panel planId={1} />);
    await waitFor(() => expect(screen.getByText('100.0%')).toBeInTheDocument());
    expect(screen.getByText('0.0%')).toBeInTheDocument();
    expect(screen.getByText('未定义 / 未测量')).toBeInTheDocument();
    expect(screen.getByText('清单有 1 项限制，不能宣称全项目覆盖')).toBeInTheDocument();
    expect(screen.queryByText('全部覆盖')).not.toBeInTheDocument();
  });

  it('distinguishes candidate flows and discovery debt from single-entry coverage', async () => {
    vi.mocked(get).mockImplementation(async (url) => url.includes('/coverage') ? {
      snapshotId: 3, totalUnits: 2, executionDispositionRate: 0, semanticClosureRate: 0,
      confirmedFindings: 0, openDebts: 2, unassessedUnits: 2, pendingPublications: 0, reviewCompletionRate: 0,
      inventory: { state: 'PARTIAL', entryVariants: 2, limitations: [], artifactSha256: 'sha' },
    } : { units: [
      { id: 21, unitKey: 'flow:orders', executionState: 'PENDING', semanticCoverage: 'OPEN', attemptNo: 0,
        currentAssessmentId: null, scope: { scopeDefinition: { kind: 'FLOW', resourceCandidate: 'candidate:orders',
          entryKeys: ['entry-one', 'entry-two'], discoveryDebts: ['FLOW_RELATIONSHIP_AND_ORDER_UNRESOLVED'] } } },
      { id: 22, unitKey: 'flow:discovery', executionState: 'BLOCKED', semanticCoverage: 'OPEN', attemptNo: 1,
        currentAssessmentId: null, scope: { scopeDefinition: { kind: 'FLOW_DISCOVERY', entryKeys: [],
          discoveryDebts: ['NO_RESOURCE_FACTS_OBSERVED'] } } },
    ], total: 2 });
    render(<AuditPlanV2Panel planId={17} />);
    expect(await screen.findByText('跨入口业务流 · 2 个入口')).toBeInTheDocument();
    expect(screen.getByText('业务流发现债务')).toBeInTheDocument();
    expect(screen.getByText('candidate:orders')).toBeInTheDocument();
    expect(screen.getByText('资源关系尚未枚举完整')).toBeInTheDocument();
    expect(screen.getAllByText('候选关系不等于已证明的执行顺序；发现限制 1 项')).toHaveLength(2);
    expect(screen.queryByText('本范围已闭合')).not.toBeInTheDocument();
  });

  it('reports read errors rather than pretending there are no debts', async () => {
    vi.mocked(get).mockRejectedValue(new Error('unavailable'));
    render(<AuditPlanV2Panel planId={1} />);
    await waitFor(() => expect(screen.getByText('覆盖数据读取失败，未将失败记为零债务或已闭合')).toBeInTheDocument());
    expect(screen.getByText('单元读取失败，请重试；这不是空清单')).toBeInTheDocument();
  });

  it('shows a single-entry resource investigation without calling it cross-entry proof or pure inventory debt', async () => {
    vi.mocked(get).mockImplementation(async (url) => url.includes('/coverage') ? {
      snapshotId: 3, totalUnits: 1, executionDispositionRate: 1, semanticClosureRate: 0,
      confirmedFindings: 0, openDebts: 1, unassessedUnits: 0, pendingPublications: 0, reviewCompletionRate: 0,
      inventory: { state: 'PARTIAL', entryVariants: 1, limitations: [], artifactSha256: 'sha' },
    } : { units: [{ id: 23, unitKey: 'flow:single', executionState: 'COMPLETED', semanticCoverage: 'OPEN', attemptNo: 1,
      currentAssessmentId: null, scope: { scopeDefinition: { kind: 'FLOW_DISCOVERY', resourceCandidate: 'entity-candidate:orders',
        entryKeys: ['entry-one'], discoveryDebts: ['BUSINESS_RESOURCE_CONNECTION_KEY_AND_POLICY_UNRESOLVED'] } } }], total: 1 });
    render(<AuditPlanV2Panel planId={17} />);
    expect(await screen.findByText('单入口业务调查 · 保留未决')).toBeInTheDocument();
    expect(screen.getByText('entity-candidate:orders')).toBeInTheDocument();
    expect(screen.queryByText('业务流发现债务')).not.toBeInTheDocument();
    expect(screen.queryByText('跨入口业务流 · 1 个入口')).not.toBeInTheDocument();
    expect(screen.queryByText('本范围已闭合')).not.toBeInTheDocument();
  });

  it('shows bounded continuation without interpreting no progress as closure', async () => {
    vi.mocked(get).mockImplementation(async (url) => url.includes('/coverage') ? {
      snapshotId: 3, totalUnits: 1, executionDispositionRate: 1, semanticClosureRate: 0,
      confirmedFindings: 1, openDebts: 1, unassessedUnits: 0, pendingPublications: 0, reviewCompletionRate: null,
      inventory: { state: 'PARTIAL', entryVariants: 1, limitations: [], artifactSha256: 'sha' },
    } : url.includes('/assessments/') ? {
      assessment: {
        executionState: 'COMPLETED', semanticCoverage: 'OPEN', claims: [], findings: [], debts: [], receipts: [],
        review: { state: 'EVIDENCE_GAP', selected: true, inclusionProbability: 1, selectionReason: 'EVIDENCE_GAP_REVIEW',
          inheritedFindingReviews: { 'existing-finding': {} } },
        continuation: { policyVersion: 'targeted-evidence-continuation/2.0', previousAssessmentId: 54, roundsUsed: 1,
          disposition: 'NO_PROGRESS', inheritedReceiptIds: ['receipt-before'],
          steps: [{ round: 1, targetClaimIds: ['field'], newEvidenceRanges: 0, resolvedClaims: 0 }] },
      }, publication: {},
    } : { units: [{ id: 21, unitKey: 'entry-one', executionState: 'COMPLETED', semanticCoverage: 'OPEN',
      attemptNo: 2, currentAssessmentId: 55 }], total: 1 });
    render(<AuditPlanV2Panel planId={17} />);
    fireEvent.click(await screen.findByRole('button', { name: /Expand row|展开行/ }));
    expect(await screen.findByText('定向补证 1 轮 · 未获得新的证据或闭合进展')).toBeInTheDocument();
    expect(screen.getByText('前序评估：54；继承回执 1 项；沿用已独立复核发现 1 项。停止补证不等于语义闭合。')).toBeInTheDocument();
    expect(screen.getByText('第 1 轮：定向 1 个 claim，新增证据范围 0 项，闭合目标 0 项。')).toBeInTheDocument();
    expect(screen.queryByText('本范围已闭合')).not.toBeInTheDocument();
  });

  it('distinguishes delivered source targets from unresolved semantics', async () => {
    vi.mocked(get).mockImplementation(async (url) => url.includes('/coverage') ? {
      snapshotId: 3, totalUnits: 1, executionDispositionRate: 1, semanticClosureRate: 0,
      confirmedFindings: 0, openDebts: 2, unassessedUnits: 0, pendingPublications: 0,
      inventory: { state: 'PARTIAL', entryVariants: 1, limitations: [], artifactSha256: 'sha' },
    } : url.includes('/assessments/') ? {
      assessment: {
        executionState: 'COMPLETED', semanticCoverage: 'OPEN', claims: [], findings: [], debts: [], receipts: [],
        evidenceGapTargets: [
          { targetId: 'helper', sourceRef: 'Orders#helper', reasonCode: 'RELATION_SOURCE_REQUIRED', disposition: 'DELIVERED', attempts: 2, receiptIds: ['actual'] },
          { targetId: 'policy', sourceRef: 'unknown-policy', reasonCode: 'POLICY_SOURCE_REQUIRED', disposition: 'BLOCKED',
            blockedBy: 'FROZEN_SOURCE_REFERENCE_UNRESOLVED', attempts: 1, receiptIds: [] },
        ],
        continuation: { policyVersion: 'targeted-evidence-continuation/3.0', roundsUsed: 1, disposition: 'NO_PROGRESS',
          inheritedReceiptIds: [], steps: [{ round: 1, targetClaimIds: ['object'], targetGapIds: ['helper', 'policy'],
            deliveredGapTargets: 1, newEvidenceRanges: 1, resolvedClaims: 0 }] },
      }, publication: {},
    } : { units: [{ id: 21, unitKey: 'entry-one', executionState: 'COMPLETED', semanticCoverage: 'OPEN',
      attemptNo: 1, currentAssessmentId: 55 }], total: 1 });
    render(<AuditPlanV2Panel planId={17} />);
    fireEvent.click(await screen.findByRole('button', { name: /Expand row|展开行/ }));
    expect(await screen.findByText('冻结源码补证目标（源码已送达不等于语义闭合；独立复核须自行读取）')).toBeInTheDocument();
    expect(screen.getByText(/Orders#helper.*源码已送达/)).toBeInTheDocument();
    expect(screen.getByText(/unknown-policy.*无法定位或不允许执行.*FROZEN_SOURCE_REFERENCE_UNRESOLVED/)).toBeInTheDocument();
    expect(screen.getByText(/源码缺口 2 项，本轮新送达 1 项/)).toBeInTheDocument();
    expect(screen.queryByText('本范围已闭合')).not.toBeInTheDocument();
  });
});
