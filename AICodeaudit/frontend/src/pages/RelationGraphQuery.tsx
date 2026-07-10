import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import { Typography, Input, Button, message, Tabs, Tooltip, Divider, Badge } from 'antd';
import {
  PlayCircleOutlined,
  ClearOutlined,
  DatabaseOutlined,
  HistoryOutlined,
  CopyOutlined,
  ClockCircleOutlined,
} from '@ant-design/icons';
import { post } from '../utils/api';
import Neo4jRelationGraphView from '../components/Neo4jRelationGraphView';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { useMessage } = message;
const { Title, Text } = Typography;
const { TextArea } = Input;

const RelationGraphQuery: React.FC = () => {
  const tokens = useThemeTokens();
  const [cypherQuery, setCypherQuery] = useState<string>(`MATCH (m:Method)-[r:CALLS]->(n:Method) RETURN m, r, n LIMIT 10`);
  const [loading, setLoading] = useState<boolean>(false);
  const [results, setResults] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [displayMode, setDisplayMode] = useState<'graph' | 'table'>('graph');
  const [messageApi, messageHolder] = useMessage();
  const [queryHistory, setQueryHistory] = useState<{query: string, timestamp: number}[]>([]);
  const [activeTab, setActiveTab] = useState<string>('query');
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

      const data = await post('/api/neo4j/execute-query', { cypher: cypherQuery });

      if (data.status === 'ok') {
        setResults(data.results);
        messageApi.success(`查询执行成功，返回 ${data.results.length} 条结果`);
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
    setError(null);
  };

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
              }
            ]}
          />
        </div>

        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden', backgroundColor: tokens.color.bg.surface }}>
          <div style={{ flex: 1, overflow: 'hidden', padding: '16px 24px' }}>
            <Neo4jRelationGraphView
              results={results}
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
          </div>
        </div>
      </div>
    </div>
  );
};

export default RelationGraphQuery;
