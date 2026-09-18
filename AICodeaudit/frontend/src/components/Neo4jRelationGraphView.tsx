import React, { useEffect, useMemo, useCallback } from 'react';
import { Typography, Button, Table, Spin, Alert, Tag, Radio, Tooltip } from 'antd';
import { TeamOutlined, TableOutlined, ClearOutlined, ZoomInOutlined, InfoCircleOutlined } from '@ant-design/icons';
import ReactFlow, {
  addEdge,
  MiniMap,
  Controls,
  Background,
  useNodesState,
  useEdgesState,
  useReactFlow,
  ReactFlowProvider,
} from 'reactflow';
import type { Node, Edge, Connection } from 'reactflow';
import 'reactflow/dist/style.css';
import { buildGraphFromNeo4jResults, getNodeColor } from '../utils/neo4jRelationGraphUtils';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Title, Text } = Typography;

function buildTableColumns(firstRow: Record<string, unknown>): any[] {
  return Object.keys(firstRow).map((key) => ({
    title: key,
    dataIndex: key,
    key,
    render: (text: any) => {
      if (typeof text === 'object' && text !== null) {
        if (text.id && text.labels) {
          return (
            <div style={{ fontSize: '12px', lineHeight: '1.4' }}>
              <div>
                <Tag color="blue" style={{ marginBottom: '4px' }}>
                  Node
                </Tag>
              </div>
              <div>ID: {text.id}</div>
              <div>Labels: {text.labels.join(', ')}</div>
              <div>Properties: {JSON.stringify(text.properties)}</div>
            </div>
          );
        }
        if (text.id && text.type) {
          return (
            <div style={{ fontSize: '12px', lineHeight: '1.4' }}>
              <div>
                <Tag color="green" style={{ marginBottom: '4px' }}>
                  Relationship
                </Tag>
              </div>
              <div>ID: {text.id}</div>
              <div>Type: {text.type}</div>
              <div>Start: {text.startNodeId}</div>
              <div>End: {text.endNodeId}</div>
              <div>Properties: {JSON.stringify(text.properties)}</div>
            </div>
          );
        }
        return JSON.stringify(text);
      }
      return text;
    },
  }));
}

export type Neo4jRelationGraphViewProps = {
  results: any[];
  /** 图形模式使用的标准化结果；表格仍展示原始 results。 */
  graphResults?: any[] | null;
  loading?: boolean;
  error?: string | null;
  onErrorClose?: () => void;
  displayMode?: 'graph' | 'table';
  onDisplayModeChange?: (mode: 'graph' | 'table') => void;
  showModeToggle?: boolean;
  showClearButton?: boolean;
  onClear?: () => void;
  /** 紧凑布局：用于嵌入 CPG 等面板 */
  compact?: boolean;
  emptyDescription?: string;
  /** 结果区最小高度 */
  minHeight?: number | string;
  title?: React.ReactNode;
  footer?: React.ReactNode;
};

const Neo4jRelationGraphViewInner: React.FC<
  Omit<Neo4jRelationGraphViewProps, 'displayMode' | 'onDisplayModeChange'> & {
    displayMode: 'graph' | 'table';
    onDisplayModeChange?: (mode: 'graph' | 'table') => void;
  }
> = ({
  results,
  graphResults,
  loading = false,
  error = null,
  onErrorClose,
  displayMode,
  onDisplayModeChange,
  showModeToggle = true,
  showClearButton = true,
  onClear,
  compact = false,
  emptyDescription = '暂无查询结果',
  minHeight = compact ? 280 : 400,
  title,
  footer,
}) => {
  const tokens = useThemeTokens();
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [selectedNode, setSelectedNode] = React.useState<Node | null>(null);
  const [selectedEdge, setSelectedEdge] = React.useState<Edge | null>(null);
  const reactFlowInstance = useReactFlow();

  const columns = useMemo(() => {
    if (results.length === 0) return [];
    return buildTableColumns(results[0]);
  }, [results]);

  useEffect(() => {
    if (!results.length) {
      setNodes([]);
      setEdges([]);
      setSelectedNode(null);
      setSelectedEdge(null);
      return;
    }
    const graphRows = graphResults === undefined ? results : (graphResults ?? []);
    const { nodes: nextNodes, edges: nextEdges } = buildGraphFromNeo4jResults(graphRows);
    setNodes(nextNodes);
    setEdges(nextEdges);
    setSelectedNode(null);
    setSelectedEdge(null);
  }, [results, graphResults, setNodes, setEdges]);

  const handleNodeClick = useCallback((_: React.MouseEvent, node: Node) => {
    setSelectedNode(node);
    setSelectedEdge(null);
  }, []);

  const handleEdgeClick = useCallback((_: React.MouseEvent, edge: Edge) => {
    setSelectedEdge(edge);
    setSelectedNode(null);
  }, []);

  const handleConnect = useCallback(
    (connection: Connection) => {
      setEdges((eds) => addEdge(connection, eds));
    },
    [setEdges]
  );

  const renderDetailsPanel = () => {
    if (selectedNode) {
      const { data } = selectedNode;
      return (
        <div style={{ padding: compact ? 8 : 16 }}>
          <Title level={5} style={{ marginBottom: 8 }}>
            <InfoCircleOutlined style={{ marginRight: 8 }} />
            节点详情
          </Title>
          <div style={{ fontSize: 12 }}>
            <div style={{ marginBottom: 6 }}>
              <Text strong>ID:</Text> {data.neo4jId}
            </div>
            <div style={{ marginBottom: 6 }}>
              <Text strong>标签:</Text>
              {(data.labels as string[]).map((label: string, index: number) => (
                <Tag key={index} color="blue" style={{ marginLeft: 4 }}>
                  {label}
                </Tag>
              ))}
            </div>
            <div style={{ marginBottom: 6 }}>
              <Text strong>名称:</Text> {data.fullLabel}
            </div>
          </div>
        </div>
      );
    }
    if (selectedEdge && selectedEdge.data) {
      const d = selectedEdge.data as any;
      return (
        <div style={{ padding: compact ? 8 : 16 }}>
          <Title level={5} style={{ marginBottom: 8 }}>
            <InfoCircleOutlined style={{ marginRight: 8 }} />
            关系详情
          </Title>
          <div style={{ fontSize: 12 }}>
            <div style={{ marginBottom: 6 }}>
              <Text strong>类型:</Text> <Tag color="green">{d.type}</Tag>
            </div>
            <div style={{ marginBottom: 6 }}>
              <Text strong>起始:</Text> {d.startNodeId}
            </div>
            <div style={{ marginBottom: 6 }}>
              <Text strong>目标:</Text> {d.endNodeId}
            </div>
          </div>
        </div>
      );
    }
    return (
      <div style={{ padding: 16, textAlign: 'center', color: tokens.color.text.secondary, fontSize: 12 }}>
        点击节点或关系查看详情
      </div>
    );
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', minHeight, overflow: 'hidden' }}>
      {!compact && (
        <div
          style={{
            padding: '8px 0',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 8,
          }}
        >
          <Text strong>{title != null ? title : '查询结果'}</Text>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {results.length > 0 && showModeToggle && onDisplayModeChange && (
              <Radio.Group value={displayMode} onChange={(e) => onDisplayModeChange(e.target.value)} size="small">
                <Radio.Button value="graph">
                  <TeamOutlined /> 图形
                </Radio.Button>
                <Radio.Button value="table">
                  <TableOutlined /> 表格
                </Radio.Button>
              </Radio.Group>
            )}
            {results.length > 0 && showClearButton && onClear && (
              <Tooltip title="清空结果">
                <Button icon={<ClearOutlined />} onClick={onClear} size="small" />
              </Tooltip>
            )}
            {results.length > 0 && displayMode === 'graph' && (
              <Tooltip title="适应视图">
                <Button
                  icon={<ZoomInOutlined />}
                  onClick={() => reactFlowInstance?.fitView({ padding: 40 })}
                  size="small"
                  disabled={nodes.length === 0}
                />
              </Tooltip>
            )}
          </div>
        </div>
      )}

      {compact && results.length > 0 && showModeToggle && onDisplayModeChange && (
        <div style={{ marginBottom: 8 }}>
          <Radio.Group value={displayMode} onChange={(e) => onDisplayModeChange(e.target.value)} size="small">
            <Radio.Button value="graph">图形</Radio.Button>
            <Radio.Button value="table">表格</Radio.Button>
          </Radio.Group>
        </div>
      )}

      {error && (
        <Alert
          message="查询错误"
          description={error}
          type="error"
          showIcon
          closable={!!onErrorClose}
          onClose={onErrorClose}
          style={{ marginBottom: 8 }}
        />
      )}

      {loading ? (
        <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', minHeight: 200 }}>
          <Spin tip="加载中..." />
        </div>
      ) : results.length > 0 ? (
        <div style={{ flex: 1, overflow: 'hidden', display: 'flex', flexDirection: 'column', minHeight: 0 }}>
          {displayMode === 'graph' ? (
            <div style={{ flex: 1, display: 'flex', minHeight: 0 }}>
              <div style={{ flex: 1, position: 'relative', minHeight: compact ? 220 : 320 }}>
                <ReactFlow
                  nodes={nodes}
                  edges={edges}
                  onNodesChange={onNodesChange}
                  onEdgesChange={onEdgesChange}
                  onConnect={handleConnect}
                  onNodeClick={handleNodeClick}
                  onEdgeClick={handleEdgeClick}
                  fitView
                  attributionPosition="bottom-right"
                  minZoom={0.1}
                  maxZoom={4}
                  style={{ backgroundColor: tokens.graph.panelBg }}
                >
                  <Controls />
                  <MiniMap
                    nodeColor={(n) => {
                      const label = (n.data as any)?.labels?.[0] || 'Method';
                      return getNodeColor(label);
                    }}
                    style={{
                      backgroundColor: tokens.graph.nodeBg,
                      border: `1px solid ${tokens.graph.border}`,
                      borderRadius: 4,
                    }}
                  />
                  <Background gap={16} size={1} color={tokens.graph.gridColor} />
                </ReactFlow>
              </div>
              {!compact && (
                <div
                  style={{
                    width: 220,
                    backgroundColor: tokens.graph.panelBg,
                    borderLeft: `1px solid ${tokens.graph.border}`,
                    overflowY: 'auto',
                  }}
                >
                  {renderDetailsPanel()}
                </div>
              )}
            </div>
          ) : (
            <div style={{ flex: 1, overflow: 'auto' }}>
              <Table
                columns={columns}
                dataSource={results.map((item, index) => ({ ...item, key: index }))}
                pagination={{ pageSize: compact ? 10 : 20, showSizeChanger: !compact }}
                size="small"
                scroll={{ x: 'max-content' }}
              />
            </div>
          )}
        </div>
      ) : (
        <div
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: tokens.color.text.secondary,
            fontSize: 13,
            minHeight: 120,
          }}
        >
          {emptyDescription}
        </div>
      )}
      {footer}
    </div>
  );
};

export const Neo4jRelationGraphView: React.FC<Neo4jRelationGraphViewProps> = (props) => {
  const displayMode = props.displayMode ?? 'graph';
  return (
    <ReactFlowProvider>
      <Neo4jRelationGraphViewInner {...props} displayMode={displayMode} />
    </ReactFlowProvider>
  );
};

export default Neo4jRelationGraphView;
