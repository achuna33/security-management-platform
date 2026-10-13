/**
 * TODO-095 增强：黑板链视角独立页（复杂功能整页承载，替代弹窗形态）。
 * 路由：/blackboard-chain?defectId=X&projectId=Y；数据自取（/chains 端点），
 * 漏洞标题经路由 state 透传（刷新缺失时以缺陷 #id 兜底）。
 * 布局：面包屑 + 漏洞头（判定徽标/入口/模型）｜左链列表 + 右大画布（自动缩放）+ 叙事/证据面板。
 */
import React from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { Breadcrumb, Button, Card, Checkbox, Col, Empty, Radio, Row, Spin, Tag, Typography } from 'antd';
import {
  ArrowLeftOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  HomeOutlined,
  LinkOutlined,
  PartitionOutlined,
  QuestionCircleOutlined,
} from '@ant-design/icons';
import {
  CHAIN_VERDICT_META,
  type ChainDispositionView,
} from '../utils/chainDispositions';
import { toTaintChainModel } from '../utils/taintChain';
import TaintChainCanvas from '../components/TaintChainCanvas';
import BlackboardSummaryBadge from '../components/BlackboardSummaryBadge';
import { get } from '../utils/api';

/** TODO-130：chain-context 端点视图（实时邻域 + 审计轨迹）。 */
interface ChainContextNeighbor {
  fromKey: string;
  kind?: string;
  origin?: string;
  heuristic?: boolean;
}
interface ChainContextTraceEntry {
  id?: number;
  turn?: number;
  tool?: string;
  nodeKey: string;
  direction?: string;
  total?: number;
  fromKeys?: string[];
  toolKind?: string;
  zeroHit?: boolean;
  scannedFiles?: number;
}
interface ChainContextView {
  nodeKeys?: string[];
  neighborhood?: { nodeKey: string; callers?: ChainContextNeighbor[]; externalCount?: number }[];
  trace?: ChainContextTraceEntry[];
}

/** TODO-131：长链发现（入口 → … → Sink，BFS 实时图）。 */
interface DiscoveredChainView {
  nodeKeys?: string[];
  hops?: number;
  entryKey?: string;
}

const { Text, Title } = Typography;

interface DefectStateHint {
  label?: string;
  severity?: string;
  file?: string;
  line?: string | number;
}

const VERDICT_ICON: Record<string, React.ReactNode> = {
  CONFIRMED: <CheckCircleOutlined />,
  REFUTED: <CloseCircleOutlined />,
  INCONCLUSIVE: <QuestionCircleOutlined />,
};

const BlackboardChainPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const location = useLocation();
  const defectId = searchParams.get('defectId');
  const projectId = searchParams.get('projectId');
  const defectHint = ((location.state as { defect?: DefectStateHint } | null)?.defect ?? {}) as DefectStateHint;

  const [chains, setChains] = React.useState<ChainDispositionView[] | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [activeChainId, setActiveChainId] = React.useState<string | null>(null);
  /** TODO-131：长链发现（入口→Sink 完整路径）。 */
  const [discovered, setDiscovered] = React.useState<DiscoveredChainView[] | null>(null);
  const [activeView, setActiveView] = React.useState<string>('reported');

  React.useEffect(() => {
    if (!defectId || !projectId) return;
    let cancelled = false;
    get<{ chains?: DiscoveredChainView[] | null }>(`/api/ai-audit/defects/${defectId}/discovered-chains?projectId=${projectId}`)
      .then((data) => {
        if (!cancelled) setDiscovered((data?.chains ?? []).filter((c) => (c.nodeKeys?.length ?? 0) > 1));
      })
      .catch(() => {
        if (!cancelled) setDiscovered([]);
      });
    return () => {
      cancelled = true;
    };
  }, [defectId, projectId]);

  /** TODO-130：链图统一——实时邻域与审计轨迹叠加层。 */
  const [showNeighbors, setShowNeighbors] = React.useState(true);
  const [showTrace, setShowTrace] = React.useState(true);
  const [context, setContext] = React.useState<ChainContextView | null>(null);

  React.useEffect(() => {
    if (!defectId) return;
    let cancelled = false;
    get<ChainContextView>(`/api/ai-audit/defects/${defectId}/chain-context${projectId ? `?projectId=${projectId}` : ''}`)
      .then((data) => {
        if (!cancelled) setContext(data ?? null);
      })
      .catch(() => {
        if (!cancelled) setContext(null);
      });
    return () => {
      cancelled = true;
    };
  }, [defectId]);

  /** 叠加层组装：邻域边 + 轨迹边（含 verify_no_callers 的 zeroHit 目标）。 */
  const overlay = React.useMemo(() => {
    if (!context) return undefined;
    const neighbors = showNeighbors
      ? (context.neighborhood ?? []).flatMap((nb) =>
          (nb.callers ?? []).map((c) => ({
            nodeKey: nb.nodeKey,
            fromKey: c.fromKey,
            kind: c.kind,
            origin: c.origin,
            heuristic: c.heuristic,
          })),
        )
      : [];
    const trace = showTrace
      ? (context.trace ?? []).flatMap((t) =>
          (t.fromKeys ?? []).map((fromKey) => ({
            nodeKey: t.nodeKey,
            fromKey,
            tool: t.tool ?? '',
            turn: t.turn ?? undefined,
            total: t.total ?? undefined,
          })),
        )
      : [];
    return (neighbors.length > 0 || trace.length > 0 || (context.trace ?? []).length > 0)
      ? {
          neighbors,
          trace: [
            ...trace,
            ...(showTrace
              ? (context.trace ?? [])
                  .filter((t) => t.zeroHit)
                  .map((t) => ({ nodeKey: t.nodeKey, tool: t.tool ?? '', turn: t.turn ?? undefined, zeroHit: true as const }))
              : []),
          ],
        }
      : undefined;
  }, [context, showNeighbors, showTrace]);

  React.useEffect(() => {
    if (!defectId) return;
    let cancelled = false;
    setLoading(true);
    get<{ chains?: ChainDispositionView[] | null }>(`/api/ai-audit/defects/${defectId}/chains`)
      .then((data) => {
        if (cancelled) return;
        const list = (data?.chains ?? []).filter((c) => (c.nodeKeys?.length ?? 0) > 1);
        setChains(list);
        setActiveChainId(list[0]?.chainId ?? null);
      })
      .catch(() => {
        if (!cancelled) setChains([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [defectId]);

  if (!defectId) {
    return (
      <div style={{ padding: 24 }}>
        <Empty description="缺少 defectId 参数" />
      </div>
    );
  }

  const active = (chains ?? []).find((c) => c.chainId === activeChainId) ?? (chains ?? [])[0] ?? null;
  const backUrl = projectId ? `/defect-audit?projectId=${projectId}` : '/defect-audit';

  return (
    <div style={{ padding: '16px 20px' }}>
      <Breadcrumb
        style={{ marginBottom: 12 }}
        items={[
          { icon: <HomeOutlined />, title: <a onClick={() => navigate(backUrl)}>缺陷复核</a> },
          { title: '黑板链视角' },
        ]}
      />

      <Card
        styles={{ body: { padding: '12px 16px' } }}
        style={{ marginBottom: 12 }}
      >
        <Row justify="space-between" align="middle" style={{ flexWrap: 'wrap', gap: 8 }}>
          <Col style={{ display: 'inline-flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
            <Button
              size="small"
              icon={<ArrowLeftOutlined />}
              onClick={() => navigate(backUrl)}
            />
            <LinkOutlined style={{ color: '#1677ff' }} />
            <Title level={5} style={{ margin: 0, ellipsis: true }}>
              {defectHint.label || `缺陷 #${defectId}`}
            </Title>
            {defectHint.severity && <Tag color={defectHint.severity === 'HIGH' ? 'red' : 'orange'}>{defectHint.severity}</Tag>}
            {defectHint.file && (
              <Text type="secondary" style={{ fontSize: 12 }} ellipsis>
                {defectHint.file}{defectHint.line ? `:${defectHint.line}` : ''}
              </Text>
            )}
          </Col>
          <Col>
            <BlackboardSummaryBadge />
          </Col>
        </Row>
      </Card>

      {loading ? (
        <div style={{ textAlign: 'center', padding: 64 }}>
          <Spin tip="加载链数据…" />
        </div>
      ) : (chains ?? []).length === 0 ? (
        <Empty description="该缺陷暂无可视化链（链节点不足或未做链级处置）" style={{ padding: 48 }} />
      ) : (
        <Row gutter={12}>
          {(chains ?? []).length > 1 && (
            <Col xs={24} md={5} lg={4}>
              <Card size="small" title={<span style={{ fontSize: 13 }}><PartitionOutlined /> 链（{chains!.length}）</span>} styles={{ body: { padding: 4 } }}>
                {(chains ?? []).map((c, i) => {
                  const meta = CHAIN_VERDICT_META[c.verdict as keyof typeof CHAIN_VERDICT_META];
                  const selected = c.chainId === active?.chainId;
                  return (
                    <div
                      key={c.chainId}
                      onClick={() => setActiveChainId(c.chainId)}
                      style={{
                        padding: '8px 10px',
                        borderRadius: 6,
                        cursor: 'pointer',
                        marginBottom: 4,
                        background: selected ? '#e6f4ff' : 'transparent',
                        border: `1px solid ${selected ? '#91caff' : 'transparent'}`,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <Text strong={selected} style={{ fontSize: 13 }}>链 {i + 1}</Text>
                        {meta && (
                          <Tag color={meta.color} style={{ margin: 0, fontSize: 11 }}>
                            {meta.label}
                          </Tag>
                        )}
                      </div>
                      <Text type="secondary" style={{ fontSize: 11 }} ellipsis>
                        {(c.nodeKeys ?? []).length} 节点{c.entryType && c.entryType !== 'UNKNOWN' ? ` · ${c.entryType}` : ''}
                      </Text>
                    </div>
                  );
                })}
              </Card>
            </Col>
          )}
          <Col xs={24} md={(chains ?? []).length > 1 ? 19 : 24} lg={(chains ?? []).length > 1 ? 20 : 24}>
            {active && (
              <>
                <Card
                  size="small"
                  title={
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                      <span style={{ fontSize: 13 }}>链画布</span>
                      {active.verdict && CHAIN_VERDICT_META[active.verdict as keyof typeof CHAIN_VERDICT_META] && (
                        <Tag
                          color={CHAIN_VERDICT_META[active.verdict as keyof typeof CHAIN_VERDICT_META].color}
                          icon={VERDICT_ICON[active.verdict] ?? <QuestionCircleOutlined />}
                          style={{ margin: 0 }}
                        >
                          {CHAIN_VERDICT_META[active.verdict as keyof typeof CHAIN_VERDICT_META].label}
                        </Tag>
                      )}
                      {active.entryType && active.entryType !== 'UNKNOWN' && <Tag style={{ margin: 0 }}>入口 {active.entryType}</Tag>}
                      {active.model && <Text type="secondary" style={{ fontSize: 12 }}>模型 {active.model}</Text>}
                    </span>
                  }
                  extra={
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12, fontSize: 12 }}>
                      <Checkbox
                        checked={showNeighbors}
                        onChange={(e) => setShowNeighbors(e.target.checked)}
                      >
                        邻域（实时图）
                      </Checkbox>
                      <Checkbox
                        checked={showTrace}
                        onChange={(e) => setShowTrace(e.target.checked)}
                      >
                        审计轨迹
                      </Checkbox>
                    </span>
                  }
                  styles={{ body: { padding: 12 } }}
                >
                  {(discovered ?? []).length > 0 && (
                    <div style={{ marginBottom: 8 }}>
                      <Radio.Group size="small" value={activeView} onChange={(e) => setActiveView(e.target.value)}>
                        <Radio.Button value="reported">上报链</Radio.Button>
                        {(discovered ?? []).slice(0, 3).map((c, i) => (
                          <Radio.Button key={i} value={`dc-${i}`}>长链{i + 1} · {(c.hops ?? 0)}跳</Radio.Button>
                        ))}
                      </Radio.Group>
                    </div>
                  )}
                  {activeView === 'reported' ? (
                    <TaintChainCanvas chain={toTaintChainModel(active)} overlay={overlay} />
                  ) : (() => {
                    const idx = Number(activeView.slice(3));
                    const dc = (discovered ?? [])[idx];
                    if (!dc) return <TaintChainCanvas chain={toTaintChainModel(active)} overlay={overlay} />;
                    return (
                      <>
                        <TaintChainCanvas chain={toTaintChainModel({
                          nodeKeys: dc.nodeKeys,
                          verdict: null,
                          refuteReason: null,
                          evidenceRefs: null,
                          entryType: 'HTTP_ROUTE',
                        })} />
                        <Text type="secondary" style={{ fontSize: 11, display: 'block', marginTop: 6 }}>
                          长链由实时图 BFS 发现（项目内类、HTTP Controller 终止）；污点语义以上报链判定为准
                          {dc.entryKey ? `；入口 ${dc.entryKey}` : ''}。
                        </Text>
                      </>
                    );
                  })()}
                  {(overlay?.neighbors?.length ?? 0) > 0 && (() => {
                    const extTotal = (context?.neighborhood ?? []).reduce((m, nb) => m + (nb.externalCount ?? 0), 0);
                    return (
                      <Text type="secondary" style={{ fontSize: 11, display: 'block', marginTop: 6 }}>
                        灰=实时图一跳调用者；<span style={{ color: '#d46b08' }}>橙虚线=LLM 提案边（机械复验后入图）</span>；
                        <span style={{ color: '#1677ff' }}>蓝点=审计中查询过的调用者（悬停见轮次）</span>；主链为检测时快照（证据层）
                        {extTotal > 0 ? `；另 ${extTotal} 个依赖库内调用者已折叠（与本项目入口无关）` : ''}。
                      </Text>
                    );
                  })()}
                </Card>
                {(active.refuteReason || (active.evidenceRefs?.length ?? 0) > 0 || active.note) && (
                  <Card size="small" title={<span style={{ fontSize: 13 }}>判定依据</span>} style={{ marginTop: 12 }} styles={{ body: { padding: '8px 16px' } }}>
                    {active.refuteReason && (
                      <Text style={{ fontSize: 12, display: 'block', marginBottom: 6 }}>否决依据：{active.refuteReason}</Text>
                    )}
                    {(active.evidenceRefs ?? []).map((ref, i) => (
                      <Text key={i} code style={{ fontSize: 11, marginRight: 10 }}>
                        {ref.file}:L{ref.lineStart ?? '?'}
                      </Text>
                    ))}
                    {active.note && <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 6 }}>{active.note}</Text>}
                  </Card>
                )}
              </>
            )}
          </Col>
        </Row>
      )}
    </div>
  );
};

export default BlackboardChainPage;
