import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
  Typography,
  Input,
  Button,
  message,
  Tabs,
  Tooltip,
  Divider,
  Badge,
  Select,
  InputNumber,
  Switch,
  Space,
  Alert,
  Tag,
  Table,
} from 'antd';
import {
  PlayCircleOutlined,
  ClearOutlined,
  DatabaseOutlined,
  HistoryOutlined,
  CopyOutlined,
  ClockCircleOutlined,
  ApartmentOutlined,
  NodeIndexOutlined,
  BranchesOutlined,
} from '@ant-design/icons';
import { get, post } from '../utils/api';
import Neo4jRelationGraphView from '../components/Neo4jRelationGraphView';
import { useThemeTokens } from '../hooks/useThemeTokens';
import {
  buildPhpGraphResults,
  type PhpGraphQueryMode,
} from '../utils/neo4jRelationGraphUtils';

const { useMessage } = message;
const { Title, Text } = Typography;
const { TextArea } = Input;

type PhpGraphResponse = {
  status?: string;
  message?: string;
  results?: any[];
  meta?: Record<string, unknown>;
};

type PhpGraphStats = {
  totalNodes?: number;
  totalEdges?: number;
  hotspotLimit?: number;
  nodesByLabel?: Array<Record<string, unknown>>;
  edgesByType?: Array<Record<string, unknown>>;
  hotspots?: Array<Record<string, unknown>>;
};

type PhpGraphFormState = {
  projectId: string;
  method: string;
  from: string;
  to: string;
  node: string;
  fromBuild: string;
  toBuild: string;
  nodeType: 'Method' | 'PhpClass' | 'PhpRoute' | 'PhpFile';
  maxHops: number;
  direction: 'both' | 'out' | 'in';
  includePolymorphic: boolean;
};

type PhpGraphMode = PhpGraphQueryMode | 'graph-diff' | 'graph-stats';

const phpGraphModeLabels: Record<PhpGraphMode, string> = {
  'entry-chains': '入口链',
  paths: '最短路径',
  neighborhood: '方法邻域',
  'semantic-neighborhood': '语义邻域',
  'graph-diff': '图变更',
  'graph-stats': '图统计',
};

const RelationGraphQuery: React.FC = () => {
  const tokens = useThemeTokens();
  const [cypherQuery, setCypherQuery] = useState<string>(`MATCH (m:Method)-[r:CALLS]->(n:Method) RETURN m, r, n LIMIT 10`);
  const [loading, setLoading] = useState<boolean>(false);
  const [results, setResults] = useState<any[]>([]);
  const [phpGraphResults, setPhpGraphResults] = useState<any[]>([]);
  const [phpGraphStats, setPhpGraphStats] = useState<PhpGraphStats | null>(null);
  const [resultSource, setResultSource] = useState<'cypher' | 'php'>('cypher');
  const [error, setError] = useState<string | null>(null);
  const [displayMode, setDisplayMode] = useState<'graph' | 'table'>('graph');
  const [messageApi, messageHolder] = useMessage();
  const [queryHistory, setQueryHistory] = useState<{query: string, timestamp: number}[]>([]);
  const [activeTab, setActiveTab] = useState<string>('query');
  const [phpGraphMode, setPhpGraphMode] = useState<PhpGraphMode>('entry-chains');
  const [phpGraphForm, setPhpGraphForm] = useState<PhpGraphFormState>(() => ({
    projectId: new URLSearchParams(window.location.search).get('projectId') ?? '',
    method: '',
    from: '',
    to: '',
    node: '',
    fromBuild: '',
    toBuild: '',
    nodeType: 'Method',
    maxHops: 3,
    direction: 'both',
    includePolymorphic: true,
  }));
  const queryInputRef = useRef<HTMLTextAreaElement>(null);

  const listItemStyle = useMemo((): React.CSSProperties => ({
    padding: '10px 12px',
    border: `1px solid ${tokens.color.border.default}`,
    borderRadius: tokens.radius.sm,
    marginBottom: 8,
    cursor: 'pointer',
    transition: 'all 0.2s',
    backgroundColor: tokens.color.bg.muted,
  }), [tokens]);

  const applyListHover = useCallback((el: HTMLElement, hover: boolean) => {
    el.style.backgroundColor = hover ? tokens.color.interactive.hoverBg : tokens.color.bg.muted;
    el.style.borderColor = hover ? tokens.color.interactive.selectedBorder : tokens.color.border.default;
  }, [tokens]);

  useEffect(() => {
    const savedHistory = localStorage.getItem('cypherQueryHistory');
    if (savedHistory) {
      try {
        setQueryHistory(JSON.parse(savedHistory));
      } catch (e) {
        console.error('Failed to parse query history:', e);
      }
    }
  }, []);

  const saveQueryToHistory = (query: string) => {
    if (!query.trim()) return;

    const newHistory = [
      { query, timestamp: Date.now() },
      ...queryHistory.filter(item => item.query !== query)
    ].slice(0, 20);

    setQueryHistory(newHistory);
    localStorage.setItem('cypherQueryHistory', JSON.stringify(newHistory));
  };

  const handleExecuteQuery = async () => {
    try {
      setLoading(true);
      setError(null);
      saveQueryToHistory(cypherQuery);

      const data = await post<{ status?: string; message?: string; results?: any[] }>(
        '/api/neo4j/execute-query',
        { cypher: cypherQuery }
      );

      if (data.status === 'ok') {
        setResults(data.results ?? []);
        setPhpGraphResults([]);
        setResultSource('cypher');
        messageApi.success(`查询执行成功，返回 ${(data.results ?? []).length} 条结果`);
      } else {
        const errorMessage = data.message || '查询执行失败';
        setError(errorMessage);
        messageApi.error(errorMessage);
      }
    } catch (err: any) {
      const errorMessage = err.message || '网络错误，请稍后重试';
      setError(errorMessage);
      messageApi.error(errorMessage);
    } finally {
      setLoading(false);
    }
  };

  const handleClearResults = () => {
    setResults([]);
    setPhpGraphResults([]);
    setPhpGraphStats(null);
    setResultSource('cypher');
    setError(null);
  };

  const updatePhpGraphForm = <K extends keyof PhpGraphFormState>(
    key: K,
    value: PhpGraphFormState[K],
  ) => {
    setPhpGraphForm((current) => ({ ...current, [key]: value }));
  };

  const phpGraphValue = (key: keyof PhpGraphFormState): string => {
    const value = phpGraphForm[key];
    return typeof value === 'string' ? value.trim() : '';
  };

  const buildPhpGraphUrl = (): string => {
    const params = new URLSearchParams();
    params.set('projectId', phpGraphValue('projectId'));

    if (phpGraphMode === 'entry-chains') {
      params.set('method', phpGraphValue('method'));
      params.set('maxHops', String(phpGraphForm.maxHops));
      params.set('polymorphic', String(phpGraphForm.includePolymorphic));
      return `/api/neo4j/php/entry-chains?${params.toString()}`;
    }
    if (phpGraphMode === 'paths') {
      params.set('from', phpGraphValue('from'));
      params.set('to', phpGraphValue('to'));
      params.set('maxHops', String(phpGraphForm.maxHops));
      params.set('polymorphic', String(phpGraphForm.includePolymorphic));
      return `/api/neo4j/php/paths?${params.toString()}`;
    }
    if (phpGraphMode === 'neighborhood') {
      params.set('method', phpGraphValue('method'));
      params.set('hops', String(phpGraphForm.maxHops));
      params.set('direction', phpGraphForm.direction);
      params.set('polymorphic', String(phpGraphForm.includePolymorphic));
      return `/api/neo4j/php/neighborhood?${params.toString()}`;
    }
    if (phpGraphMode === 'semantic-neighborhood') {
      params.set('nodeType', phpGraphForm.nodeType);
      params.set('node', phpGraphValue('node'));
      return `/api/neo4j/php/semantic-neighborhood?${params.toString()}`;
    }
    if (phpGraphMode === 'graph-stats') {
      params.set('limit', String(phpGraphForm.maxHops));
      return `/api/neo4j/php/graph-stats?${params.toString()}`;
    }
    params.set('fromBuild', phpGraphValue('fromBuild'));
    params.set('toBuild', phpGraphValue('toBuild'));
    return `/api/neo4j/php/graph-diff?${params.toString()}`;
  };

  const phpGraphInputMissing = (): string | null => {
    if (!phpGraphValue('projectId')) return '请输入项目 ID';
    if (phpGraphMode === 'entry-chains' || phpGraphMode === 'neighborhood') {
      return phpGraphValue('method') ? null : '请输入方法 logicalId';
    }
    if (phpGraphMode === 'paths') {
      if (!phpGraphValue('from') || !phpGraphValue('to')) return '请输入起点和终点 logicalId';
      return null;
    }
    if (phpGraphMode === 'semantic-neighborhood') {
      return phpGraphValue('node') ? null : `请输入 ${phpGraphForm.nodeType} 节点 ID`;
    }
    if (phpGraphMode === 'graph-stats') return null;
    if (!phpGraphValue('fromBuild') || !phpGraphValue('toBuild')) return '请输入两个 graph build ID';
    return null;
  };

  const handleExecutePhpGraphQuery = async () => {
    const missing = phpGraphInputMissing();
    if (missing) {
      setError(missing);
      messageApi.warning(missing);
      return;
    }
    try {
      setLoading(true);
      setError(null);
      const data = await get<PhpGraphResponse>(buildPhpGraphUrl());
      if (data.status !== 'ok') {
        const errorMessage = data.message || 'PHP 图查询失败';
        setResults([]);
        setPhpGraphResults([]);
        setError(errorMessage);
        messageApi.error(errorMessage);
        return;
      }
      const nextResults = data.results ?? [];
      setResults(nextResults);
      setResultSource('php');
      setPhpGraphStats(phpGraphMode === 'graph-stats'
        ? (data.meta as PhpGraphStats | undefined) ?? null
        : null);
      setPhpGraphResults(
        phpGraphMode === 'graph-diff' || phpGraphMode === 'graph-stats'
          ? []
          : buildPhpGraphResults(nextResults, phpGraphMode),
      );
      if (phpGraphMode === 'graph-diff' || phpGraphMode === 'graph-stats') {
        setDisplayMode('table');
      }
      // T-07 诚实回显：请求跳数被钳制到服务端帽时提示（入口链可能在更深处）
      const meta = data.meta;
      if (meta && meta.truncated === true && typeof meta.hopsCap === 'number') {
        messageApi.warning(`请求跳数已超出服务端上限，已按 ${meta.hopsCap} 跳执行——入口链可能存在于更深处`);
      }
      messageApi.success(`PHP 图查询成功，返回 ${nextResults.length} 条结果`);
    } catch (err: any) {
      const errorMessage = err.message || 'PHP 图请求失败';
      setResults([]);
      setPhpGraphResults([]);
      setPhpGraphStats(null);
      setError(errorMessage);
      messageApi.error(errorMessage);
    } finally {
      setLoading(false);
    }
  };

  const phpGraphModeDescription: Record<PhpGraphMode, string> = {
    'entry-chains': '从 sink 方法反向追踪可达入口；结果包含 route 元数据与完整节点链。',
    paths: '查询两个 PHP 方法之间的 allShortestPaths，支持过滤多态调用边。',
    neighborhood: '按方法展开 CALLS 邻域，支持调用方、被调用方或双向。',
    'semantic-neighborhood': '查看 Method、Class、Route、File 之间的语义关系。',
    'graph-diff': '比较两个 PHP graph build 的节点与边变化，结果以表格审计为主。',
    'graph-stats': '查看当前有效图的节点/边规模，以及 fan-in/fan-out 热点方法。',
  };

  const renderPhpGraphControls = () => (
    <div style={{ padding: 16, overflowY: 'auto' }}>
      <div style={{ marginBottom: 12 }}>
        <Text strong style={{ display: 'block', marginBottom: 8 }}>
          PHP 图查询
        </Text>
        <Text type="secondary" style={{ fontSize: 12, lineHeight: 1.5 }}>
          {phpGraphModeDescription[phpGraphMode]}
        </Text>
      </div>
      <Alert
        type="info"
        showIcon
        message="图只提供结构可达性，不替代 Worker 的值流判定。"
        style={{ marginBottom: 12 }}
      />
      <Space direction="vertical" size={10} style={{ width: '100%' }}>
        <Select
          value={phpGraphMode}
          onChange={(value) => {
            setPhpGraphMode(value);
            setDisplayMode(value === 'graph-diff' ? 'table' : 'graph');
            setError(null);
          }}
          options={[
            { value: 'entry-chains', label: '入口链：sink → entry' },
            { value: 'paths', label: '最短路径：Method → Method' },
            { value: 'neighborhood', label: '方法邻域：CALLS' },
            { value: 'semantic-neighborhood', label: '语义邻域：Class / Route / File' },
            { value: 'graph-diff', label: '图变更：build diff' },
            { value: 'graph-stats', label: '图统计：规模 / 热点' },
          ]}
          style={{ width: '100%' }}
        />
        <Input
          value={phpGraphForm.projectId}
          onChange={(event) => updatePhpGraphForm('projectId', event.target.value)}
          placeholder="项目 ID，例如 34"
          addonBefore="Project"
        />

        {(phpGraphMode === 'entry-chains' || phpGraphMode === 'neighborhood') && (
          <Input
            value={phpGraphForm.method}
            onChange={(event) => updatePhpGraphForm('method', event.target.value)}
            placeholder="php:app/Http/Controllers/UserController.php#UserController::show"
            addonBefore="Method"
          />
        )}

        {phpGraphMode === 'paths' && (
          <>
            <Input
              value={phpGraphForm.from}
              onChange={(event) => updatePhpGraphForm('from', event.target.value)}
              placeholder="起点方法 logicalId"
              addonBefore="From"
            />
            <Input
              value={phpGraphForm.to}
              onChange={(event) => updatePhpGraphForm('to', event.target.value)}
              placeholder="终点方法 logicalId"
              addonBefore="To"
            />
          </>
        )}

        {phpGraphMode === 'semantic-neighborhood' && (
          <>
            <Select
              value={phpGraphForm.nodeType}
              onChange={(value) => updatePhpGraphForm('nodeType', value)}
              options={[
                { value: 'Method', label: 'Method 方法' },
                { value: 'PhpClass', label: 'PhpClass 类' },
                { value: 'PhpRoute', label: 'PhpRoute 路由' },
                { value: 'PhpFile', label: 'PhpFile 文件' },
              ]}
              style={{ width: '100%' }}
            />
            <Input
              value={phpGraphForm.node}
              onChange={(event) => updatePhpGraphForm('node', event.target.value)}
              placeholder="输入节点 id / logicalId"
              addonBefore={phpGraphForm.nodeType}
            />
          </>
        )}

        {phpGraphMode === 'graph-diff' && (
          <>
            <Input
              value={phpGraphForm.fromBuild}
              onChange={(event) => updatePhpGraphForm('fromBuild', event.target.value)}
              placeholder="例如 php-sast:run-before"
              addonBefore="From build"
            />
            <Input
              value={phpGraphForm.toBuild}
              onChange={(event) => updatePhpGraphForm('toBuild', event.target.value)}
              placeholder="例如 php-sast:run-after"
              addonBefore="To build"
            />
          </>
        )}

        {phpGraphMode !== 'semantic-neighborhood' && phpGraphMode !== 'graph-diff' && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Text style={{ whiteSpace: 'nowrap' }}>
              {phpGraphMode === 'graph-stats' ? '热点数量' : '最大跳数'}
            </Text>
            <InputNumber
              min={1}
              max={phpGraphMode === 'graph-stats' ? 50 : 8}
              value={phpGraphForm.maxHops}
              onChange={(value) => updatePhpGraphForm('maxHops', value ?? 1)}
              style={{ flex: 1 }}
            />
          </div>
        )}

        {phpGraphMode === 'neighborhood' && (
          <Select
            value={phpGraphForm.direction}
            onChange={(value) => updatePhpGraphForm('direction', value)}
            options={[
              { value: 'both', label: '双向调用' },
              { value: 'out', label: '被调用方' },
              { value: 'in', label: '调用方' },
            ]}
            style={{ width: '100%' }}
          />
        )}

        {(phpGraphMode === 'entry-chains' ||
          phpGraphMode === 'paths' ||
          phpGraphMode === 'neighborhood') && (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <Text>包含 polymorphic 边</Text>
            <Switch
              checked={phpGraphForm.includePolymorphic}
              onChange={(checked) => updatePhpGraphForm('includePolymorphic', checked)}
            />
          </div>
        )}

        <Button
          type="primary"
          icon={<NodeIndexOutlined />}
          onClick={handleExecutePhpGraphQuery}
          loading={loading}
          block
        >
          执行 PHP 图查询
        </Button>
      </Space>
    </div>
  );

  const presetQueries = [
    { name: '查看所有方法节点', query: 'MATCH (m:Method) RETURN m LIMIT 10', description: '查询数据库中的方法节点' },
    { name: '查看方法调用关系', query: 'MATCH (m:Method)-[r:CALLS]->(n:Method) RETURN m, r, n LIMIT 10', description: '查询方法之间的调用关系' },
    { name: '按项目ID查询', query: 'MATCH (m:Method) WHERE m.projectId = 1 RETURN m LIMIT 10', description: '查询指定项目的方法' },
    { name: '统计方法数量', query: 'MATCH (m:Method) RETURN count(m) AS methodCount', description: '统计数据库中的方法总数' },
  ];

  const handleLoadPresetQuery = (query: string) => {
    setCypherQuery(query);
    setActiveTab('query');
  };

  const handleLoadHistoryQuery = (query: string) => {
    setCypherQuery(query);
    setActiveTab('query');
  };

  const handleCopyQuery = () => {
    if (queryInputRef.current) {
      queryInputRef.current.select();
      document.execCommand('copy');
      messageApi.success('查询语句已复制到剪贴板');
    }
  };

  const formatTimestamp = (timestamp: number): string => {
    const date = new Date(timestamp);
    return date.toLocaleString('zh-CN', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  };

  return (
    <div style={{ height: '100vh', display: 'flex', flexDirection: 'column', backgroundColor: tokens.color.bg.page }}>
      {messageHolder}

      <div style={{
        backgroundColor: tokens.color.bg.surface,
        borderBottom: `1px solid ${tokens.color.border.default}`,
        padding: '12px 24px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        boxShadow: tokens.effect.shadowSm,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <DatabaseOutlined style={{ fontSize: 24, color: tokens.color.secondary }} />
            <Title level={3} style={{ margin: 0, fontWeight: 700, color: tokens.color.text.primary }}>
              Neo4j Browser
            </Title>
          </div>
          <Badge status="success" text="已连接" style={{ marginLeft: 8 }} />
        </div>
      </div>

      <div style={{ flex: 1, display: 'flex', overflow: 'hidden' }}>
        <div style={{
          width: 320,
          backgroundColor: tokens.color.bg.surface,
          borderRight: `1px solid ${tokens.color.border.default}`,
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden',
        }}>
          <Tabs
            activeKey={activeTab}
            onChange={setActiveTab}
            style={{ flex: 1, display: 'flex', flexDirection: 'column' }}
            tabBarStyle={{ padding: '12px 16px 0' }}
            items={[
              {
                key: 'query',
                label: (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    <DatabaseOutlined />
                    <span>查询</span>
                  </div>
                ),
                children: (
                  <div style={{ padding: 16, flex: 1, display: 'flex', flexDirection: 'column' }}>
                    <TextArea
                      ref={queryInputRef}
                      value={cypherQuery}
                      onChange={(e) => setCypherQuery(e.target.value)}
                      placeholder="输入 Cypher 查询语句，例如：MATCH (m:Method)-[r:CALLS]->(n:Method) RETURN m, r, n LIMIT 10"
                      rows={8}
                      style={{
                        marginBottom: 16,
                        fontFamily: 'monospace',
                        fontSize: 13,
                        lineHeight: 1.5,
                        borderRadius: tokens.radius.sm,
                      }}
                    />

                    <div style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
                      <Button type="primary" icon={<PlayCircleOutlined />} onClick={handleExecuteQuery} loading={loading} style={{ flex: 1 }} size="middle">
                        执行查询
                      </Button>
                      <Tooltip title="复制查询">
                        <Button icon={<CopyOutlined />} onClick={handleCopyQuery} size="middle" />
                      </Tooltip>
                      <Tooltip title="清空">
                        <Button icon={<ClearOutlined />} onClick={() => setCypherQuery('')} size="middle" />
                      </Tooltip>
                    </div>

                    <Divider style={{ margin: '16px 0' }} />

                    <div>
                      <Text strong style={{ display: 'block', marginBottom: 12, color: tokens.color.text.primary }}>
                        预设查询
                      </Text>
                      <div style={{ maxHeight: 300, overflowY: 'auto' }}>
                        {presetQueries.map((preset, index) => (
                          <Tooltip key={index} title={preset.description} placement="right">
                            <div
                              style={listItemStyle}
                              onMouseEnter={(e) => applyListHover(e.currentTarget, true)}
                              onMouseLeave={(e) => applyListHover(e.currentTarget, false)}
                              onClick={() => handleLoadPresetQuery(preset.query)}
                            >
                              <Text style={{ fontSize: 13, display: 'block', marginBottom: 4, color: tokens.color.text.primary }}>
                                {preset.name}
                              </Text>
                              <Text type="secondary" style={{ fontSize: 11, lineHeight: 1.3 }}>
                                {preset.query.length > 50 ? preset.query.substring(0, 50) + '...' : preset.query}
                              </Text>
                            </div>
                          </Tooltip>
                        ))}
                      </div>
                    </div>
                  </div>
                )
              },
              {
                key: 'history',
                label: (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    <HistoryOutlined />
                    <span>历史</span>
                    <Badge count={queryHistory.length} size="small" style={{ backgroundColor: tokens.color.text.tertiary }} />
                  </div>
                ),
                children: (
                  <div style={{ padding: 16, flex: 1, overflowY: 'auto' }}>
                    {queryHistory.length > 0 ? (
                      <div>
                        {queryHistory.map((item, index) => (
                          <div
                            key={index}
                            style={{ ...listItemStyle, padding: 12 }}
                            onMouseEnter={(e) => applyListHover(e.currentTarget, true)}
                            onMouseLeave={(e) => applyListHover(e.currentTarget, false)}
                            onClick={() => handleLoadHistoryQuery(item.query)}
                          >
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                              <Text style={{ fontSize: 12, color: tokens.color.text.secondary }}>
                                <ClockCircleOutlined style={{ marginRight: 4, fontSize: 11 }} />
                                {formatTimestamp(item.timestamp)}
                              </Text>
                              <Tooltip title="加载查询">
                                <Button type="link" size="small">加载</Button>
                              </Tooltip>
                            </div>
                            <Text style={{ fontSize: 12, lineHeight: 1.4, fontFamily: 'monospace', color: tokens.color.text.primary }}>
                              {item.query.length > 100 ? item.query.substring(0, 100) + '...' : item.query}
                            </Text>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <div style={{ textAlign: 'center', padding: '40px 20px', color: tokens.color.text.tertiary }}>
                        <HistoryOutlined style={{ fontSize: 24, marginBottom: 8 }} />
                        <div>暂无查询历史</div>
                      </div>
                    )}
                  </div>
                )
              },
              {
                key: 'php-graph',
                label: (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
                    <ApartmentOutlined />
                    <span>PHP 图</span>
                  </div>
                ),
                children: renderPhpGraphControls(),
              },
            ]}
          />
        </div>

        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden', backgroundColor: tokens.color.bg.surface }}>
          <div style={{ flex: 1, overflow: 'hidden', padding: '16px 24px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
              <Tag color="blue">
                {phpGraphModeLabels[phpGraphMode]}
              </Tag>
              {phpGraphMode !== 'graph-diff' && phpGraphMode !== 'graph-stats' && (
                <Text type="secondary" style={{ fontSize: 12 }}>
                  polymorphic: {phpGraphForm.includePolymorphic ? 'on' : 'off'}
                </Text>
              )}
              <BranchesOutlined style={{ color: tokens.color.text.tertiary }} />
            </div>
            {phpGraphMode === 'graph-stats' ? (
              <div style={{ minHeight: 'calc(100vh - 220px)', overflow: 'auto' }}>
                {error && <Alert type="error" showIcon message={error} closable onClose={() => setError(null)} />}
                {loading ? (
                  <div style={{ padding: 48, textAlign: 'center' }}>正在读取 PHP 图统计...</div>
                ) : phpGraphStats ? (
                  <>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 12, marginBottom: 16 }}>
                      {[
                        ['节点总数', phpGraphStats.totalNodes ?? 0],
                        ['边总数', phpGraphStats.totalEdges ?? 0],
                      ].map(([label, value]) => (
                        <div key={String(label)} style={{ padding: 16, border: `1px solid ${tokens.color.border.default}`, background: tokens.color.bg.elevated }}>
                          <Text type="secondary">{label}</Text>
                          <div style={{ marginTop: 6, fontSize: 26, fontWeight: 650, color: tokens.color.text.primary }}>{String(value)}</div>
                        </div>
                      ))}
                    </div>
                    <Table
                      size="small"
                      rowKey={(row) => String(row.logicalId)}
                      dataSource={phpGraphStats.hotspots ?? []}
                      pagination={{ pageSize: phpGraphStats.hotspotLimit ?? 10 }}
                      columns={[
                        { title: '方法', dataIndex: 'logicalId', ellipsis: true },
                        { title: '类', dataIndex: 'className', ellipsis: true },
                        { title: '文件', dataIndex: 'file', ellipsis: true },
                        { title: 'Fan-in', dataIndex: 'fanIn', width: 90 },
                        { title: 'Fan-out', dataIndex: 'fanOut', width: 90 },
                        { title: '总热度', dataIndex: 'total', width: 90 },
                      ]}
                    />
                  </>
                ) : (
                  <div style={{ padding: 48, textAlign: 'center', color: tokens.color.text.tertiary }}>
                    输入项目 ID 后执行图统计。
                  </div>
                )}
              </div>
            ) : (
              <Neo4jRelationGraphView
                results={results}
                graphResults={resultSource === 'php' ? phpGraphResults : undefined}
                loading={loading}
                error={error}
                onErrorClose={() => setError(null)}
                displayMode={displayMode}
                onDisplayModeChange={setDisplayMode}
                onClear={handleClearResults}
                minHeight="calc(100vh - 220px)"
                title={
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                    查询结果
                    {results.length > 0 && (
                      <Badge count={results.length} size="small" style={{ backgroundColor: tokens.color.secondary }} />
                    )}
                  </span>
                }
                emptyDescription='输入 Cypher 查询语句并点击左侧「执行查询」。'
                footer={
                  results.length === 0 && !loading ? (
                    <div style={{ textAlign: 'center', marginTop: 12 }}>
                      <Button type="primary" icon={<PlayCircleOutlined />} onClick={() => setActiveTab('query')}>
                        编写查询
                      </Button>
                    </div>
                  ) : undefined
                }
              />
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

export default RelationGraphQuery;
