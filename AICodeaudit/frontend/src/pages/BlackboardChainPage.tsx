/**
 * TODO-095 增强：黑板链视角独立页（复杂功能整页承载，替代弹窗形态）。
 * 路由：/blackboard-chain?defectId=X&projectId=Y；数据自取（/chains 端点），
 * 漏洞标题经路由 state 透传（刷新缺失时以缺陷 #id 兜底）。
 * 布局：面包屑 + 漏洞头（判定徽标/入口/模型）｜左链列表 + 右大画布（自动缩放）+ 叙事/证据面板。
 * TODO-151：画布双形态——蛇形（TaintChainCanvas，默认）/ 力导向（TaintChainForceCanvas，
 * ARTEX 资产覆盖图模式：邻域真实节点 + 折叠 + 浮动面板 + 缩放平移），选择记忆 localStorage。
 */
import React from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { Breadcrumb, Button, Card, Checkbox, Col, Descriptions, Drawer, Empty, Radio, Row, Segmented, Select, Spin, Tag, Typography } from 'antd';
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
import { nodeLabelOf, toTaintChainModel, type TaintChainModel } from '../utils/taintChain';
import TaintChainCanvas from '../components/TaintChainCanvas';
import TaintChainForceCanvas from '../components/TaintChainForceCanvas';
import BlackboardSummaryBadge from '../components/BlackboardSummaryBadge';
import { get } from '../utils/api';
import { severityLabel } from '../utils/severityDisplay';
import {
  extractMethodBlock,
  findMethodDefinitionLine,
  jvmParamTypesOf,
  parseNodeKey,
} from '../utils/methodLocation';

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
  /** CALLERS 方向返回的对端（调用者） */
  fromKeys?: string[];
  /** CALLEES 方向（query_callees / expand_frontier direction=CALLEES）返回的对端（被调用者） */
  toKeys?: string[];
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
  entryType?: string;
  entryConfidence?: string;
  viaInterface?: string | null;
}

/** TODO-135：入口类型徽标（色板与 Canvas SOURCE 标注一致）。 */
const ENTRY_TYPE_META: Record<string, { label: string; color: string }> = {
  HTTP_ROUTE: { label: 'HTTP', color: 'blue' },
  CRON: { label: '定时', color: 'orange' },
  MQ_LISTENER: { label: 'MQ', color: 'purple' },
  RPC: { label: 'RPC', color: 'cyan' },
  CLI: { label: 'CLI', color: 'green' },
  UNKNOWN: { label: '未知', color: 'default' },
};

/** TODO-132：节点源码定位（node-source 端点；内容库没有时回退到制品反编译源码）。 */
interface NodeSourceView {
  found?: boolean;
  path?: string;
  classFqn?: string;
  signature?: string;
  startLine?: number;
  endLine?: number;
  methodSource?: string;
  message?: string;
  /** true = 内容库里找到了类文件，但其中没有该方法的声明（名称 / 参数类型对不上） */
  methodLocated?: boolean;
  /** true = 来自上传制品的 .class 反编译（非项目原始源码），行号是反编译文本行 */
  decompiled?: boolean;
}

/**
 * 内容库里没有该类时（依赖包里的一类类只以 .class 形式存在），从上传的制品取反编译源码并定位方法块。
 * 与漏洞审计页代码面板走同一个接口，保证两个视图展示的是同一份文本。
 */
const locateNodeInArtifact = async (
  projectId: string,
  nodeKey: string
): Promise<{ status: 'found' | 'not-found' | 'error'; view?: NodeSourceView }> => {
  const parsed = parseNodeKey(nodeKey);
  if (!parsed) return { status: 'not-found' };
  try {
    const data = await get<{ content?: string; filename?: string; decompiled?: boolean }>(
      `/api/code-inspect/file-content?projectId=${encodeURIComponent(projectId)}&className=${encodeURIComponent(parsed.className)}`
    );
    const content = typeof data?.content === 'string' && data.content !== '暂无代码内容' ? data.content : '';
    if (!content) return { status: 'not-found' };
    const paramTypes = jvmParamTypesOf(nodeKey);
    const definitionLine = parsed.methodName
      ? findMethodDefinitionLine(content, { methodName: parsed.methodName, paramTypes })
      : 0;
    const block = definitionLine > 0 ? extractMethodBlock(content, definitionLine) : null;
    return {
      status: 'found',
      view: {
        found: true,
        decompiled: data?.decompiled === true,
        path: data?.filename || parsed.className,
        classFqn: parsed.className,
        signature: block?.text.split('\n')[0]?.trim(),
        startLine: block?.startLine,
        endLine: block?.endLine,
        methodSource: block?.text,
        methodLocated: Boolean(block),
      },
    };
  } catch {
    return { status: 'error' };
  }
};

const { Text, Title } = Typography;

interface DefectStateHint {
  label?: string;
  severity?: string;
  file?: string;
  line?: string | number;
  /** 漏洞台账 id：返回审计页时按它恢复选中 */
  findingId?: number;
}

/** /api/vulnerabilities/{id} 里页头用到的字段（直接用地址打开时没有路由 state，按快照行 id 取） */
interface DefectMetaView {
  vulnNo?: string | null;
  findingId?: number | null;
  severity?: string | null;
  file?: string | null;
  line?: string | number | null;
  methodName?: string | null;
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
  const systemId = searchParams.get('systemId');
  const findingIdParam = searchParams.get('findingId');
  const defectHint = ((location.state as { defect?: DefectStateHint } | null)?.defect ?? {}) as DefectStateHint;
  /** 直接用地址打开（刷新 / 分享链接）时没有路由 state：按快照行 id 取漏洞编号、严重度、文件 */
  const [defectMeta, setDefectMeta] = React.useState<DefectMetaView | null>(null);

  const [chains, setChains] = React.useState<ChainDispositionView[] | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [activeChainId, setActiveChainId] = React.useState<string | null>(null);
  /** TODO-131：长链发现（入口→Sink 完整路径）。 */
  const [discovered, setDiscovered] = React.useState<DiscoveredChainView[] | null>(null);
  const [activeView, setActiveView] = React.useState<string>('reported');
  /** TODO-132：节点详情右侧展开（对齐单漏洞 AI 审计抽屉交互）。 */
  const [selectedNode, setSelectedNode] = React.useState<{ key: string; source: 'chain' | 'neighbor' } | null>(null);
  const [nodeSource, setNodeSource] = React.useState<NodeSourceView | null>(null);
  const [nodeSourceLoading, setNodeSourceLoading] = React.useState(false);

  React.useEffect(() => {
    if (!selectedNode || !projectId) {
      setNodeSource(null);
      return;
    }
    let cancelled = false;
    setNodeSourceLoading(true);
    get<NodeSourceView>(`/api/ai-audit/projects/${projectId}/node-source?key=${encodeURIComponent(selectedNode.key)}`)
      .then((data) => {
        if (cancelled) return null;
        const primary = data ?? null;
        if (primary?.found) {
          setNodeSource(primary);
          return null;
        }
        // 内容库源码里没有（依赖包里的一类类只以 .class 形式存在）：回退到上传制品的反编译源码，
        // 与漏洞审计页代码面板同一个接口——同一节点在两个视图里看到同一份文本
        return locateNodeInArtifact(projectId, selectedNode.key).then((fallback) => {
          if (cancelled) return;
          if (fallback.status === 'found' && fallback.view) {
            setNodeSource(fallback.view);
            return;
          }
          const base = primary?.message ?? '项目源码中未定位到该类（可能为依赖库或第三方方法）。';
          setNodeSource({
            found: false,
            message:
              fallback.status === 'not-found' ? `${base} 上传的制品中也没有找到该类。` : base,
          });
        });
      })
      .catch(() => {
        if (!cancelled) setNodeSource(null);
      })
      .finally(() => {
        if (!cancelled) setNodeSourceLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedNode, projectId]);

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
  /** TODO-151：画布视图（蛇形=原有 / 力导向=ARTEX 资产覆盖图模式），选择记忆 localStorage。 */
  const [viewMode, setViewMode] = React.useState<'snake' | 'force'>(() => {
    try {
      return window.localStorage.getItem('bbchain-view-v1') === 'force' ? 'force' : 'snake';
    } catch {
      return 'snake';
    }
  });
  const switchViewMode = (v: 'snake' | 'force') => {
    setViewMode(v);
    try {
      window.localStorage.setItem('bbchain-view-v1', v);
    } catch { /* 存储不可用时静默 */ }
  };

  /** TODO-151：实时图刷新（力导向浮动面板/蛇形视图共用取数；seq 防缺陷切换竞态）。 */
  const [contextRefreshing, setContextRefreshing] = React.useState(false);
  const contextSeqRef = React.useRef(0);
  const refreshContext = React.useCallback(() => {
    if (!defectId) return;
    const seq = ++contextSeqRef.current;
    setContextRefreshing(true);
    get<ChainContextView>(`/api/ai-audit/defects/${defectId}/chain-context${projectId ? `?projectId=${projectId}` : ''}`)
      .then((data) => {
        if (contextSeqRef.current === seq) setContext(data ?? null);
      })
      .catch(() => {
        if (contextSeqRef.current === seq) setContext(null);
      })
      .finally(() => {
        if (contextSeqRef.current === seq) setContextRefreshing(false);
      });
  }, [defectId, projectId]);

  React.useEffect(() => {
    refreshContext();
  }, [refreshContext]);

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
    // 调用者方向的对端在 fromKeys，被调用者方向（query_callees）的对端在 toKeys；两者都是
    // 「模型查到过的那个邻居」，统一落在 fromKey 字段上，邻居 chip 的蓝框标记才能命中它们
    const trace = showTrace
      ? (context.trace ?? []).flatMap((t) =>
          [...(t.fromKeys ?? []), ...(t.toKeys ?? [])].map((peerKey) => ({
            nodeKey: t.nodeKey,
            fromKey: peerKey,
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

  React.useEffect(() => {
    if (!defectId || defectHint.label) return;
    let cancelled = false;
    get<DefectMetaView>(`/api/vulnerabilities/${defectId}`)
      .then((data) => {
        if (!cancelled && data) setDefectMeta(data);
      })
      .catch(() => {
        // 取不到就保留「漏洞 #id」兜底，不编造标题
      });
    return () => {
      cancelled = true;
    };
  }, [defectId, defectHint.label]);

  if (!defectId) {
    return (
      <div style={{ padding: 24 }}>
        <Empty description="缺少漏洞参数，请从漏洞审计页进入" />
      </div>
    );
  }

  const active = (chains ?? []).find((c) => c.chainId === activeChainId) ?? (chains ?? [])[0] ?? null;
  // 页头：路由 state（从审计页进入）优先；直接打开时用按快照行 id 取到的漏洞编号 / 严重度 / 文件；都没有才退回「漏洞 #id」
  const header: DefectStateHint = defectHint.label
    ? defectHint
    : defectMeta
      ? {
          label: `${defectMeta.methodName ?? ''} ${defectMeta.vulnNo ?? ''}`.trim() || undefined,
          severity: defectMeta.severity ?? undefined,
          file: defectMeta.file ?? undefined,
          line: defectMeta.line ?? undefined,
          findingId: defectMeta.findingId ?? undefined,
        }
      : {};
  // 返回审计页：原样带回进入时的 systemId，并带上漏洞台账 id——审计页按 findingId 恢复选中。
  // 集成方把 /defect-audit 的默认落点改成了「扫描概览」页签：这里指向漏洞审计工作台，需显式带 tab=defect
  const backQuery = new URLSearchParams();
  if (projectId) backQuery.set('projectId', projectId);
  if (systemId) backQuery.set('systemId', systemId);
  backQuery.set('tab', 'defect');
  const backFindingId = defectHint.findingId
    ?? defectMeta?.findingId
    ?? (findingIdParam && /^\d+$/.test(findingIdParam) ? Number(findingIdParam) : null);
  if (backFindingId != null) backQuery.set('findingId', String(backFindingId));
  const backUrl = `/defect-audit?${backQuery.toString()}`;

  return (
    <div style={{ padding: '16px 20px' }}>
      <Breadcrumb
        style={{ marginBottom: 12 }}
        items={[
          { icon: <HomeOutlined />, title: <a onClick={() => navigate(backUrl)}>漏洞复核</a> },
          { title: '调用链视角' },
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
              {header.label || `漏洞 #${defectId}`}
            </Title>
            {/* 严重程度用统一词表：此前直接显示 HIGH / MEDIUM 等英文枚举 */}
            {header.severity && (
              <Tag color={['CRITICAL', 'HIGH'].includes(String(header.severity).toUpperCase()) ? 'red' : 'orange'}>
                {severityLabel(header.severity)}
              </Tag>
            )}
            {header.file && (
              <Text type="secondary" style={{ fontSize: 12 }} ellipsis>
                {header.file}{header.line ? `:${header.line}` : ''}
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
        <Empty description="该漏洞暂无可视化调用链（链节点不足，或尚未做链级处置）" style={{ padding: 48 }} />
      ) : (
        <Row gutter={12}>
          {(chains ?? []).length > 1 && viewMode === 'snake' && (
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
          {/* TODO-151 v6：力导向模式全幅画布（ARTEX 大画布口径）——链列表收进画布卡头部切换器 */}
          <Col xs={24} md={viewMode === 'snake' && (chains ?? []).length > 1 ? 19 : 24} lg={viewMode === 'snake' && (chains ?? []).length > 1 ? 20 : 24}>
            {active && (
              <>
                <Card
                  size="small"
                  title={
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <span style={{ fontSize: 13 }}>链画布</span>
                      {viewMode === 'force' && (chains ?? []).length > 1 && (
                        <Select
                          size="small"
                          style={{ minWidth: 200 }}
                          value={active.chainId}
                          onChange={(v) => setActiveChainId(v)}
                          options={(chains ?? []).map((c, i) => ({
                            value: c.chainId,
                            label: `链 ${i + 1} · ${(c.nodeKeys ?? []).length} 节点${CHAIN_VERDICT_META[c.verdict as keyof typeof CHAIN_VERDICT_META] ? ` · ${CHAIN_VERDICT_META[c.verdict as keyof typeof CHAIN_VERDICT_META].label}` : ''}`,
                          }))}
                        />
                      )}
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
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 12, fontSize: 12, flexWrap: 'wrap' }}>
                      <Segmented
                        size="small"
                        value={viewMode}
                        onChange={(v) => switchViewMode(v as 'snake' | 'force')}
                        options={[
                          { label: '蛇形', value: 'snake' },
                          { label: '力导向', value: 'force' },
                        ]}
                      />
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
                    <div style={{ marginBottom: 8, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      {(discovered ?? []).length <= 3 ? (
                        <Radio.Group size="small" value={activeView} onChange={(e) => setActiveView(e.target.value)}>
                          <Radio.Button value="reported">上报链</Radio.Button>
                          {(discovered ?? []).map((c, i) => (
                            <Radio.Button key={i} value={`dc-${i}`}>
                              长链{i + 1} · {(c.hops ?? 0)}跳{c.entryType && c.entryType !== 'UNKNOWN' ? ` · ${(ENTRY_TYPE_META[c.entryType] ?? {}).label ?? ''}` : ''}
                            </Radio.Button>
                          ))}
                        </Radio.Group>
                      ) : (
                        <>
                          <Radio.Group size="small" value={activeView} onChange={(e) => setActiveView(e.target.value)}>
                            <Radio.Button value="reported">上报链</Radio.Button>
                          </Radio.Group>
                          <Select
                            size="small"
                            style={{ minWidth: 300 }}
                            value={activeView}
                            onChange={(v) => setActiveView(v)}
                            options={[
                              ...(discovered ?? []).map((c, i) => {
                                const meta = c.entryType ? ENTRY_TYPE_META[c.entryType] : undefined;
                                return {
                                  value: `dc-${i}`,
                                  label: (
                                    <span>
                                      长链{i + 1} · {(c.hops ?? 0)}跳
                                      {meta && <Tag color={meta.color} style={{ marginLeft: 6, marginRight: 0, fontSize: 10 }}>{meta.label}</Tag>}
                                      {c.viaInterface ? <Tag style={{ marginLeft: 4, marginRight: 0, fontSize: 10 }}>经 {c.viaInterface}</Tag> : null}
                                    </span>
                                  ),
                                };
                              }),
                            ]}
                          />
                        </>
                      )}
                    </div>
                  )}
                  {(() => {
                    const selectNode = (k: string, src: 'chain' | 'neighbor') => setSelectedNode({ key: k, source: src });
                    /** TODO-151：蛇形（原有）/力导向（ARTEX 模式）双形态统一渲染。 */
                    const renderCanvas = (model: TaintChainModel, layoutKey: string) => (
                      viewMode === 'force' ? (
                        <TaintChainForceCanvas
                          chain={model}
                          overlay={overlay}
                          onSelectNode={selectNode}
                          selectedKey={selectedNode?.key ?? null}
                          onRefresh={refreshContext}
                          refreshing={contextRefreshing}
                        />
                      ) : (
                        <TaintChainCanvas
                          chain={model}
                          overlay={overlay}
                          onSelectNode={selectNode}
                          selectedKey={selectedNode?.key ?? null}
                          layoutKey={layoutKey}
                        />
                      )
                    );
                    if (activeView === 'reported') {
                      return renderCanvas(toTaintChainModel(active), `${defectId}:${active?.chainId ?? 'chain'}`);
                    }
                    const idx = Number(activeView.slice(3));
                    const dc = (discovered ?? [])[idx];
                    if (!dc) return renderCanvas(toTaintChainModel(active), `${defectId}:${active?.chainId ?? 'chain'}`);
                    return (
                      <>
                        {renderCanvas(toTaintChainModel({
                          nodeKeys: dc.nodeKeys,
                          verdict: null,
                          refuteReason: null,
                          evidenceRefs: null,
                          entryType: 'HTTP_ROUTE',
                        }), `${defectId}:dc-${idx}`)}
                        <Text type="secondary" style={{ fontSize: 11, display: 'block', marginTop: 6 }}>
                          长链由实时图 BFS 发现（项目内类，多入口类型：HTTP/定时/MQ/RPC/CLI/自然终点）；污点语义以上报链判定为准
                          {dc.entryKey ? `；入口 ${dc.entryKey}` : ''}
                          {dc.entryType ? ` · 类型 ${dc.entryType}` : ''}{dc.entryConfidence === 'NATURAL' ? '（自然终点推断）' : ''}。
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
                      <Text style={{ fontSize: 12, display: 'block', marginBottom: 6 }}>已否决依据：{active.refuteReason}</Text>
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

      {/* TODO-132：节点详情右侧展开（对齐单漏洞 AI 审计抽屉：placement right / ~640） */}
      <Drawer
        title={<span style={{ fontSize: 14 }}>{selectedNode ? nodeLabelOf(selectedNode.key) : '节点详情'}</span>}
        placement="right"
        size={Math.min(640, typeof window !== 'undefined' ? window.innerWidth * 0.92 : 640)}
        open={!!selectedNode}
        onClose={() => setSelectedNode(null)}
        styles={{ body: { padding: '12px 16px' } }}
      >
        {selectedNode && (() => {
          const isChain = selectedNode.source === 'chain';
          const traceHits = (context?.trace ?? []).filter(
            (t) =>
              t.nodeKey === selectedNode.key ||
              (t.fromKeys ?? []).includes(selectedNode.key) ||
              (t.toKeys ?? []).includes(selectedNode.key),
          );
          const nb = (context?.neighborhood ?? []).find((n) => n.nodeKey === selectedNode.key);
          return (
            <div>
              <Descriptions size="small" column={1} bordered style={{ marginBottom: 12 }}>
                <Descriptions.Item label="完整签名">
                  <span style={{ fontFamily: 'monospace', fontSize: 11, wordBreak: 'break-all' }}>{selectedNode.key}</span>
                </Descriptions.Item>
                <Descriptions.Item label="节点来源">
                  {isChain ? <Tag color="blue">主链节点（检测快照）</Tag> : <Tag>实时图调用者</Tag>}
                  {traceHits.length > 0 && <Tag color="geekblue">审计轨迹 {traceHits.length} 条</Tag>}
                </Descriptions.Item>
                {!isChain && nb && (
                  <Descriptions.Item label="调用对象">{nodeLabelOf(nb.nodeKey)}</Descriptions.Item>
                )}
                {isChain && nb && (
                  <Descriptions.Item label="上游调用者">
                    {(nb.callers ?? []).map((c) => nodeLabelOf(c.fromKey)).join('、') || '无'}
                    {(nb.externalCount ?? 0) > 0 ? `（另 ${nb.externalCount} 个依赖库内）` : ''}
                  </Descriptions.Item>
                )}
              </Descriptions>
              {traceHits.length > 0 && (
                <div style={{ marginBottom: 12 }}>
                  <Text strong style={{ fontSize: 12 }}>审计轨迹</Text>
                  {traceHits.slice(0, 6).map((t, i) => (
                    <div key={i} style={{ fontSize: 11, color: '#5b6472', marginTop: 2 }}>
                      第 {t.turn ?? '?'} 轮 · {t.tool}
                      {t.direction === 'CALLEES' ? ' · 查被调用者' : ''}
                      {t.total != null ? ` · 共 ${t.total} 条` : ''}
                      {t.zeroHit ? ' · 零调用者' : ''}
                    </div>
                  ))}
                </div>
              )}
              <Text strong style={{ fontSize: 12 }}>源码定位</Text>
              {nodeSourceLoading ? (
                <div style={{ padding: 16, textAlign: 'center' }}><Spin /></div>
              ) : nodeSource?.found ? (
                <div style={{ marginTop: 6 }}>
                  <Text code style={{ fontSize: 11 }}>
                    {nodeSource.path}{nodeSource.startLine != null ? `:L${nodeSource.startLine}-${nodeSource.endLine ?? '?'}` : ''}
                  </Text>
                  {nodeSource.decompiled && (
                    <div>
                      <Text type="secondary" style={{ fontSize: 11 }}>
                        制品反编译源码（与漏洞审计页代码面板是同一份文本；行号为反编译文本行，与扫描记录的原始源码行号不逐行对应）
                      </Text>
                    </div>
                  )}
                  {nodeSource.methodSource ? (
                    <pre style={{
                      marginTop: 6, maxHeight: 420, overflow: 'auto', fontSize: 11.5, lineHeight: 1.55,
                      background: '#f7f9fb', border: '1px solid #e9edf2', borderRadius: 8, padding: '10px 12px',
                    }}>{nodeSource.methodSource}</pre>
                  ) : (
                    <Text type="secondary" style={{ fontSize: 11 }}>
                      {nodeSource.methodLocated === false
                        ? '已定位到类文件，但其中没有该方法的声明（名称或参数类型与链节点不一致）。'
                        : '已定位文件，方法体块未入内容库（可整类补码后重试）。'}
                    </Text>
                  )}
                </div>
              ) : (
                <div style={{ marginTop: 6 }}>
                  <Text type="secondary" style={{ fontSize: 11 }}>
                    {nodeSource?.message ?? '项目源码中未定位到该类（可能为依赖库或第三方方法）。'}
                  </Text>
                </div>
              )}
            </div>
          );
        })()}
      </Drawer>
    </div>
  );
};

export default BlackboardChainPage;
