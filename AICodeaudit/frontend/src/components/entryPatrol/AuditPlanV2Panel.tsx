import { useEffect, useState } from 'react';
import { Alert, Card, Descriptions, List, Space, Spin, Table, Tag, Typography } from 'antd';
import { get } from '../../utils/api';
import AuditEvidenceSourceButton from './AuditEvidenceSourceButton';

export type AuditDimension = 'IDENTITY' | 'ACTION' | 'OBJECT' | 'TENANT' | 'FIELD' | 'STATE';
export type ClaimResultV2 = 'SATISFIED' | 'VIOLATED' | 'UNKNOWN' | 'NOT_APPLICABLE';
type SourceRangeV2 = { startLine: number; startColumn: number; endLine: number; endColumnExclusive: number };
type EvidenceMetadataV2 = {
  file: string; snapshotId: number; extent: string; resolution: string; truncated: boolean;
  extractedRange?: SourceRangeV2; resolvedMethodRange?: SourceRangeV2; deliveredRange?: SourceRangeV2;
  sourceSha256: string; deliveredSha256: string; extractorVersion: string; reasonCode?: string;
};

export type AssessmentV2 = {
  executionState: string;
  semanticCoverage: 'OPEN' | 'CLOSED';
  claims: Array<{ claimId: string; dimension: AuditDimension; result: ClaimResultV2; reason?: string }>;
  findings: Array<{ findingKey: string; category: string; conclusion: string; affectedScopes: string[]; evidenceRefs: string[] }>;
  debts: Array<{ debtId: string; kind: string; targetRef?: string; requestedAction?: string }>;
  receipts: string[];
  evidenceMetadata?: Record<string, EvidenceMetadataV2>;
  evidenceGapTargets?: Array<{
    targetId: string; sourceRef: string; reasonCode: string; disposition: string; blockedBy?: string;
    attempts: number; receiptIds: string[];
  }>;
  review?: {
    state: string; selected: boolean; stratum: string; inclusionProbability: number; selectionReason: string;
    inheritedFindingReviews?: Record<string, unknown>;
  };
  continuation?: {
    policyVersion: string; previousAssessmentId?: number | null; roundsUsed: number; disposition: string;
    inheritedReceiptIds: string[];
    steps: Array<{ round: number; kind?: string; targetClaimIds: string[]; targetGapIds?: string[];
      deliveredGapTargets?: number; newEvidenceRanges: number; resolvedClaims: number }>;
  };
};

type AssessmentResponseV2 = {
  assessment: AssessmentV2;
  publication: Record<string, { state: string; vulnerabilityId?: number }>;
};

type UnitV2 = {
  id: number;
  unitKey: string;
  executionState: string;
  semanticCoverage: 'OPEN' | 'CLOSED';
  attemptNo: number;
  currentAssessmentId: number | null;
  scopeKind?: string;
  scope?: { scopeDefinition?: {
    kind: string; resourceCandidate?: string; entryKeys: string[]; discoveryDebts: string[];
    authorizationOperation?: {
      action?: string; resourceType?: string; policyContextDigest?: string | null;
    };
  } };
};

type UnitsResponseV2 = { units: UnitV2[]; total: number };
type CoverageV2 = {
  snapshotId: number;
  totalUnits: number;
  executionDispositionRate: number | null;
  semanticClosureRate: number | null;
  confirmedFindings: number;
  openDebts: number;
  unassessedUnits: number;
  pendingPublications: number;
  reviewCompletionRate: number | null;
  reviewRequired?: number;
  reviewExecuted?: number;
  reviewCoverageState?: string;
  budget?: {
    reportedTokens: number; unknownUsageCalls: number; mainCharged: number; reviewCharged: number;
    mainReserved: number; reviewReserved: number; dispatchedCalls: number; maxCalls: number;
    providerUsageExceededEstimate: boolean;
  } | null;
  inventory: { state: string; entryVariants: number; limitations: string[]; artifactSha256: string };
  authorizationInventories?: { inventoryDigest: string; identifiedCount: number; processedCount: number;
    unprocessedCount: number; debts: string[] }[];
};

const DIMENSIONS: Record<AuditDimension, string> = {
  IDENTITY: '身份', ACTION: '动作', OBJECT: '对象', TENANT: '租户', FIELD: '字段', STATE: '状态',
};
const CLAIM_RESULTS: Record<ClaimResultV2, string> = {
  SATISFIED: '本范围约束成立', VIOLATED: '存在约束反例', UNKNOWN: '尚缺证据', NOT_APPLICABLE: '有据不适用',
};
const CONTINUATION_RESULTS: Record<string, string> = {
  CLOSED: '本范围已闭合', NO_PROGRESS: '未获得新的证据或闭合进展',
  SUPPLEMENT_LIMIT_REACHED: '补证轮次已用尽', DEADLINE_REACHED: '执行时限已到',
  CANCELLED: '已取消', NO_TARGETABLE_CLAIMS: '仍有不能自动定向的债务',
  EXECUTION_NOT_CONTINUABLE: '执行状态不满足自动续审条件', ATTEMPT_LIMIT_REACHED: '租约尝试已用尽',
};

export function nullableRate(value: number | null | undefined): string {
  return value == null || !Number.isFinite(value) ? '未定义 / 未测量' : `${(value * 100).toFixed(1)}%`;
}

function sourceRange(range: SourceRangeV2 | undefined): string {
  return range == null ? '未取得可验证范围'
    : `${range.startLine}:${range.startColumn} → ${range.endLine}:${range.endColumnExclusive}（末列不含）`;
}

function AssessmentDetails({ planId, assessmentId }: { planId: number; assessmentId: number }) {
  const [data, setData] = useState<AssessmentResponseV2 | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    let active = true;
    setData(null);
    setError(false);
    void get<AssessmentResponseV2>(`/api/ai-audit/plans/${planId}/assessments/${assessmentId}?view=v2`)
      .then((response) => { if (active) setData(response); })
      .catch(() => { if (active) setError(true); });
    return () => { active = false; };
  }, [planId, assessmentId]);
  if (error) return <Alert type="error" showIcon title="评估读取失败，不解释为无问题" />;
  if (!data) return <Spin />;
  const { assessment, publication } = data;
  return (
    <Space orientation="vertical" style={{ width: '100%' }}>
      <Typography.Text>
        独立复核：{assessment.review?.state ?? '未登记'}
        {assessment.review?.selected ? ` · 入样概率 ${nullableRate(assessment.review.inclusionProbability)} · ${assessment.review.selectionReason}` : ''}
        （独立指结论隔离，不代表模型统计独立）
      </Typography.Text>
      {assessment.continuation && (
        <Alert type={assessment.semanticCoverage === 'OPEN' ? 'warning' : 'info'}
          title={`定向补证 ${assessment.continuation.roundsUsed} 轮 · ${CONTINUATION_RESULTS[assessment.continuation.disposition] ?? assessment.continuation.disposition}`}
          description={<Space orientation="vertical">
            <Typography.Text>前序评估：{assessment.continuation.previousAssessmentId ?? '本次首次评估'}；继承回执 {assessment.continuation.inheritedReceiptIds.length} 项；沿用已独立复核发现 {Object.keys(assessment.review?.inheritedFindingReviews ?? {}).length} 项。停止补证不等于语义闭合。</Typography.Text>
            {assessment.continuation.steps.map((step) => <Typography.Text key={step.round}>
              第 {step.round} 轮{step.kind === 'INDEPENDENT_REVIEW' ? '（仅独立复核）' : ''}：定向 {step.targetClaimIds.length} 个 claim，新增证据范围 {step.newEvidenceRanges} 项，闭合目标 {step.resolvedClaims} 项。
              {step.targetGapIds?.length ? ` 源码缺口 ${step.targetGapIds.length} 项，本轮新送达 ${step.deliveredGapTargets ?? 0} 项。` : ''}
            </Typography.Text>)}
          </Space>} />
      )}
      {Boolean(assessment.evidenceGapTargets?.length) && (
        <List size="small" header="冻结源码补证目标（源码已送达不等于语义闭合；独立复核须自行读取）"
          dataSource={assessment.evidenceGapTargets}
          renderItem={(target) => <List.Item key={target.targetId}>
            <Typography.Text>{target.sourceRef} · {target.reasonCode} · {target.disposition === 'DELIVERED' ? '源码已送达'
              : target.disposition === 'BLOCKED' ? '无法定位或不允许执行' : '待送达'}
              {target.blockedBy ? ` · ${target.blockedBy}` : ''} · 已尝试 {target.attempts} 次</Typography.Text>
          </List.Item>} />
      )}
      <Space wrap>
        {assessment.claims.map((claim) => (
          <Tag key={claim.claimId} color={claim.result === 'UNKNOWN' ? 'orange' : claim.result === 'VIOLATED' ? 'red' : 'default'}>
            {DIMENSIONS[claim.dimension]}：{CLAIM_RESULTS[claim.result]}
          </Tag>
        ))}
      </Space>
      <List
        size="small"
        header={`独立发现（${assessment.findings.length}）`}
        dataSource={assessment.findings}
        locale={{ emptyText: '当前范围未记录成立发现；仍需核对未知维度和证据债务' }}
        renderItem={(finding) => (
          <List.Item key={finding.findingKey}>
            <Space orientation="vertical">
              <Typography.Text strong>{finding.category}：{finding.conclusion}</Typography.Text>
              <Typography.Text>发布：{publication[finding.findingKey]?.state ?? 'UNKNOWN'}</Typography.Text>
              <Typography.Text type="secondary">受影响范围：{finding.affectedScopes.join('、')}</Typography.Text>
              <Typography.Text code>证据回执：{finding.evidenceRefs.join('、')}</Typography.Text>
            </Space>
          </List.Item>
        )}
      />
      <List
        size="small"
        header="源码送达证据"
        dataSource={Object.entries(assessment.evidenceMetadata ?? {})}
        locale={{ emptyText: '未登记可核验源码回执；不据此推定无问题' }}
        renderItem={([receipt, source]) => (
          <List.Item key={receipt}>
            <Space orientation="vertical">
              <Typography.Text code>{source.file} · 快照 {source.snapshotId}</Typography.Text>
              <AuditEvidenceSourceButton planId={planId} assessmentId={assessmentId} receiptId={receipt}
                file={source.file} snapshotId={source.snapshotId} />
              <Typography.Text>提取：{sourceRange(source.extractedRange)}；实际送达：{sourceRange(source.deliveredRange)}</Typography.Text>
              <Typography.Text>方法边界：{sourceRange(source.resolvedMethodRange)} · {source.extent} · {source.truncated ? '送达截断' : '未发生送达截断'}</Typography.Text>
              <Typography.Text type="secondary">来源：{source.extractorVersion} · {source.resolution} · {source.reasonCode}</Typography.Text>
              <Typography.Text code>源 SHA256：{source.sourceSha256}；送达 SHA256：{source.deliveredSha256}</Typography.Text>
            </Space>
          </List.Item>
        )}
      />
      <List
        size="small"
        header={`尚未闭合的证据债务（${assessment.debts.length}）`}
        dataSource={assessment.debts}
        locale={{ emptyText: '本次评估无登记债务，不代表整个项目无问题' }}
        renderItem={(debt) => <List.Item key={debt.debtId}>{debt.kind} · {debt.targetRef} · {debt.requestedAction}</List.Item>}
      />
    </Space>
  );
}

export default function AuditPlanV2Panel({ planId }: { planId: number }) {
  const [page, setPage] = useState(1);
  const [units, setUnits] = useState<UnitsResponseV2 | null>(null);
  const [coverage, setCoverage] = useState<CoverageV2 | null>(null);
  const [unitsError, setUnitsError] = useState(false);
  const [coverageError, setCoverageError] = useState(false);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    let active = true;
    setCoverage(null);
    setCoverageError(false);
    void get<CoverageV2>(`/api/ai-audit/plans/${planId}/coverage?view=v2`)
      .then((response) => { if (active) setCoverage(response); })
      .catch(() => { if (active) setCoverageError(true); });
    return () => { active = false; };
  }, [planId]);
  useEffect(() => {
    let active = true;
    setLoading(true);
    setUnits(null);
    void get<UnitsResponseV2>(`/api/ai-audit/plans/${planId}/units?view=v2&page=${page - 1}&size=20`)
      .then((response) => { if (active) { setUnits(response); setUnitsError(false); } })
      .catch(() => { if (active) setUnitsError(true); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [planId, page]);
  return (
    <Space orientation="vertical" style={{ width: '100%' }}>
      <Alert type="info" showIcon title="v2：执行结束、语义闭合、发现成立和发布成功分别记账；不使用全局“安全”标签。" />
      {coverageError && <Alert type="error" title="覆盖数据读取失败，未将失败记为零债务或已闭合" />}
      {coverage && (
        <Card size="small" title={`快照 ${coverage.snapshotId} · ${coverage.totalUnits} 个单元`}>
          <Descriptions size="small" column={3}>
            <Descriptions.Item label="清单完整度">{coverage.inventory.state}</Descriptions.Item>
            <Descriptions.Item label="执行处置率">{nullableRate(coverage.executionDispositionRate)}</Descriptions.Item>
            <Descriptions.Item label="语义闭合率">{nullableRate(coverage.semanticClosureRate)}</Descriptions.Item>
            <Descriptions.Item label="复核完成率">{nullableRate(coverage.reviewCompletionRate)}</Descriptions.Item>
            <Descriptions.Item label="已执行 / 应复核">{coverage.reviewExecuted ?? '未测量'} / {coverage.reviewRequired ?? '未测量'}</Descriptions.Item>
            <Descriptions.Item label="复核口径">{coverage.reviewCoverageState ?? '未测量'}（不是一致率）</Descriptions.Item>
            <Descriptions.Item label="尚未评估">{coverage.unassessedUnits}</Descriptions.Item>
            <Descriptions.Item label="尚缺证据">{coverage.openDebts}</Descriptions.Item>
            <Descriptions.Item label="成立发现">{coverage.confirmedFindings}</Descriptions.Item>
            <Descriptions.Item label="发布未完成">{coverage.pendingPublications}</Descriptions.Item>
            <Descriptions.Item label="入口变体">{coverage.inventory.entryVariants}</Descriptions.Item>
          </Descriptions>
          {coverage.budget && (
            <Alert
              type={coverage.budget.providerUsageExceededEstimate || coverage.budget.unknownUsageCalls > 0 ? 'warning' : 'info'}
              title={`已派发 ${coverage.budget.dispatchedCalls}/${coverage.budget.maxCalls} 次；Provider 已报告 ${coverage.budget.reportedTokens} Tokens`}
              description={`主审计费 ${coverage.budget.mainCharged}，复核计费 ${coverage.budget.reviewCharged}；仍预留 ${coverage.budget.mainReserved + coverage.budget.reviewReserved}；用量未知 ${coverage.budget.unknownUsageCalls} 次（按预留估算计费，不按零）。派发门限不是实际账单绝无超额的保证。`}
            />
          )}
          {coverage.inventory.limitations.length > 0 && (
            <Alert type="warning" title={`清单有 ${coverage.inventory.limitations.length} 项限制，不能宣称全项目覆盖`}
              description={coverage.inventory.limitations.slice(0, 5).join('；')} />
          )}
          {coverage.authorizationInventories?.map((inventory) => (
            <Alert key={inventory.inventoryDigest} type="warning"
              title={`对象授权操作：已识别 ${inventory.identifiedCount} 项，已规划 ${inventory.processedCount} 项，未处理 ${inventory.unprocessedCount} 项`}
              description={inventory.debts.join('；')} />
          ))}
        </Card>
      )}
      {unitsError && <Alert type="error" title="单元读取失败，请重试；这不是空清单" />}
      <Table<UnitV2>
        size="small"
        rowKey="id"
        loading={loading}
        dataSource={units?.units ?? []}
        pagination={{ current: page, pageSize: 20, total: units?.total ?? 0, showSizeChanger: false,
          onChange: (next) => { setLoading(true); setPage(next); } }}
        columns={[
          { title: '单元范围', dataIndex: 'unitKey', render: (key: string, unit: UnitV2) => {
            const scope = unit.scope?.scopeDefinition;
            if (!scope) return <Typography.Text code>{key}</Typography.Text>;
            // 后端已归一化 scopeKind；未知 kind 不冒充跨入口业务流（§13 UI 兜底）。
            const normalizedKind = unit.scopeKind ?? scope.kind;
            const knownKind = ['FLOW', 'FLOW_DISCOVERY', 'AUTHORIZATION_OPERATION'].includes(normalizedKind)
              ? normalizedKind : 'UNKNOWN_UNIT_KIND';
            const authz = scope.authorizationOperation as { action?: string; resourceType?: string; policyContextDigest?: string | null } | undefined;
            const scopeLabel = knownKind === 'AUTHORIZATION_OPERATION'
              ? `对象授权操作 · ${authz?.action ?? 'UNKNOWN'}`
              : knownKind === 'UNKNOWN_UNIT_KIND'
                ? '未识别单元类型'
                : knownKind === 'FLOW_DISCOVERY'
                  ? scope.entryKeys.length === 1 && scope.resourceCandidate ? '单入口业务调查 · 保留未决' : '业务流发现债务'
                  : `跨入口业务流 · ${scope.entryKeys.length} 个入口`;
            return <Space orientation="vertical" size={0}>
              <Tag>{scopeLabel}</Tag>
              <Typography.Text>{knownKind === 'AUTHORIZATION_OPERATION'
                ? `${authz?.resourceType ?? '对象类型未声明'}${authz?.policyContextDigest ? ' · 已绑定政策上下文' : ' · 无政策上下文（政策类义务保持未决）'}`
                : scope.resourceCandidate ?? '资源关系尚未枚举完整'}</Typography.Text>
              <Typography.Text type="secondary">{knownKind === 'AUTHORIZATION_OPERATION'
                ? '关系状态不等于漏洞或安全结论；授权单元闭合不代表入口、FLOW 或项目闭合'
                : `候选关系不等于已证明的执行顺序；发现限制 ${scope.discoveryDebts.length} 项`}</Typography.Text>
              <Typography.Text code>{key}</Typography.Text>
            </Space>;
          } },
          { title: '执行状态', dataIndex: 'executionState' },
          { title: '语义覆盖', dataIndex: 'semanticCoverage', render: (value: string) => value === 'CLOSED' ? '本范围已闭合' : '尚未闭合' },
          { title: '尝试次数', dataIndex: 'attemptNo' },
        ]}
        expandable={{
          rowExpandable: (unit) => unit.currentAssessmentId != null,
          expandedRowRender: (unit) => unit.currentAssessmentId != null
            ? <AssessmentDetails key={unit.currentAssessmentId} planId={planId} assessmentId={unit.currentAssessmentId} />
            : <Typography.Text>尚未执行评估</Typography.Text>,
        }}
      />
    </Space>
  );
}
