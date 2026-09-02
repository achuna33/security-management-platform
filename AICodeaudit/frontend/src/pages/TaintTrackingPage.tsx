import React, { useState, useEffect } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import {
  Alert,
  Button,
  Card,
  Divider,
  Modal,
  Progress,
  Select,
  Table,
  Tabs,
  Tag,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import ReactFlow, {
  MiniMap,
  Controls,
  Background,
  useNodesState,
  useEdgesState,
  addEdge,
} from 'reactflow';
import 'reactflow/dist/style.css';
import { get, post, del } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { withReactFlowProvider } from '../components/ReactFlowShell';
import { formatVulnerabilityType } from '../utils/vulnerabilityTypeDisplay';

const { Title, Text } = Typography;

interface TaintSource {
  id: string;
  type: string;
  name: string;
  description: string;
  location: {
    line: number;
    column: number;
  };
}

interface TaintPath {
  id: string;
  startLocation: {
    line: number;
    column: number;
  };
  endLocation: {
    line: number;
    column: number;
  };
  steps: Array<{
    type: string;
    variableName: string;
    operation: string;
    location: {
      line: number;
      column: number;
    };
  }>;
  length: number;
}

interface TaintVulnerability {
  id: string;
  type: string;
  description: string;
  severity: string;
  status: string;
  detectedTime: string;
  recommendation: string;
  source: TaintSource;
  paths: TaintPath[];
  location: {
    line: number;
    column: number;
  };
  impact: string;
}

const TaintTrackingPage: React.FC = () => {
  const tokens = useThemeTokens();
  // 获取URL参数
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();

  // 状态管理
  const [projectId, setProjectId] = useState<number | null>(null);
  const [entryPoint, setEntryPoint] = useState<string>('');
  const [vulnerabilities, setVulnerabilities] = useState<TaintVulnerability[]>([]);
  const [sources, setSources] = useState<TaintSource[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<number>(0);
  const [selectedVulnerability, setSelectedVulnerability] = useState<TaintVulnerability | null>(null);
  const [pathDetailOpen, setPathDetailOpen] = useState<boolean>(false);
  const [selectedPath, setSelectedPath] = useState<TaintPath | null>(null);
  const [analysisProgress, setAnalysisProgress] = useState<number>(0);
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);

  // React Flow状态
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);

  // 处理节点连接
  const onConnect = (params: any) => {
    setEdges((eds) => addEdge(params, eds));
  };

  // 监听URL参数变化，更新projectId
  useEffect(() => {
    const projectIdParam = searchParams.get('projectId');
    if (projectIdParam) {
      const parsedProjectId = parseInt(projectIdParam);
      if (!isNaN(parsedProjectId)) {
        setProjectId(parsedProjectId);
      }
    }
  }, [searchParams]);

  // 执行污点追踪分析
  const handleAnalyze = async () => {
    if (!projectId) {
      setError('请先选择项目');
      return;
    }

    setLoading(true);
    setError(null);
    setSuccessMessage(null);
    setIsAnalyzing(true);
    setAnalysisProgress(0);

    try {
      // 模拟分析进度
      const progressInterval = setInterval(() => {
        setAnalysisProgress((prev) => {
          if (prev >= 90) {
            clearInterval(progressInterval);
            return prev;
          }
          return prev + 10;
        });
      }, 500);

      // 构建请求URL
      let url = `/api/taint/analyze?projectId=${projectId}`;
      if (entryPoint) {
        url += `&entryPoint=${encodeURIComponent(entryPoint)}`;
      }

      const data = await post(url, {});

      clearInterval(progressInterval);
      setAnalysisProgress(100);

      if (data.success) {
        setVulnerabilities(data.vulnerabilities || []);
        setSuccessMessage(`分析完成，发现 ${data.count || 0} 个漏洞`);
      } else {
        setError(data.message || '分析失败');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '分析失败');
    } finally {
      setLoading(false);
      setIsAnalyzing(false);
      // 延迟清空进度条
      setTimeout(() => {
        setAnalysisProgress(0);
      }, 1000);
    }
  };

  // 获取污点来源
  const handleGetSources = async () => {
    if (!projectId) {
      setError('请先选择项目');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const data = await get(`/api/taint/sources?projectId=${projectId}`);
      if (data.success) {
        setSources(data.sources || []);
        setSuccessMessage(`获取到 ${data.count || 0} 个污点来源`);
      } else {
        setError(data.message || '获取失败');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取失败');
    } finally {
      setLoading(false);
    }
  };

  // 清除分析结果
  const handleClear = async () => {
    if (!projectId) {
      setError('请先选择项目');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const data = await del(`/api/taint/clear?projectId=${projectId}`);
      if (data.success) {
        setVulnerabilities([]);
        setSources([]);
        setSuccessMessage('清除成功');
      } else {
        setError(data.message || '清除失败');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '清除失败');
    } finally {
      setLoading(false);
    }
  };

  // 查看漏洞详情
  const handleViewDetails = (vulnerability: TaintVulnerability) => {
    setSelectedVulnerability(vulnerability);
    setActiveTab(1);
  };

  // 查看路径详情
  const handleViewPath = (vulnerability: TaintVulnerability) => {
    if (vulnerability.paths && vulnerability.paths.length > 0) {
      setSelectedPath(vulnerability.paths[0]);
      setPathDetailOpen(true);
    }
  };

  // 加载污点传播图
  const handleLoadGraph = async () => {
    if (!projectId) {
      setError('请先选择项目');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const data = await get(`/api/taint/graph?projectId=${projectId}`);
      if (data.success) {
        const graphData = data.graph;
        if (graphData) {
          // 转换为React Flow格式
          const flowNodes = (graphData.nodes || []).map((node: any, index: number) => ({
            id: node.id,
            position: {
              x: 100 + (index % 5) * 200,
              y: 100 + Math.floor(index / 5) * 150,
            },
            data: {
              label: `${node.label}\n(${node.className})`,
            },
            type: 'default',
          }));

          const flowEdges = (graphData.edges || []).map((edge: any) => ({
            id: edge.id,
            source: edge.source,
            target: edge.target,
            label: edge.label,
          }));

          setNodes(flowNodes);
          setEdges(flowEdges);
          setSuccessMessage(`加载成功，共 ${graphData.nodeCount || 0} 个节点，${graphData.edgeCount || 0} 条边`);
        }
      } else {
        setError(data.message || '获取失败');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取失败');
    } finally {
      setLoading(false);
    }
  };

  // 获取严重性颜色
  const getSeverityColor = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'high':
        return 'red';
      case 'medium':
        return 'orange';
      case 'low':
        return 'blue';
      default:
        return 'default';
    }
  };

  const vulnerabilityColumns: ColumnsType<TaintVulnerability> = [
    {
      title: '漏洞类型',
      dataIndex: 'type',
      key: 'type',
      render: (type: string) => (
        <Tag color="blue" style={{ marginRight: 4 }}>
          {formatVulnerabilityType(type, { includeCategory: true })}
        </Tag>
      ),
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
    },
    {
      title: '严重性',
      dataIndex: 'severity',
      key: 'severity',
      render: (severity: string) => <Tag color={getSeverityColor(severity)}>{severity}</Tag>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (status: string) => <Tag>{status}</Tag>,
    },
    {
      title: '检测时间',
      dataIndex: 'detectedTime',
      key: 'detectedTime',
      render: (detectedTime: string) => new Date(detectedTime).toLocaleString(),
    },
    {
      title: '操作',
      key: 'actions',
      render: (_, vuln) => (
        <div style={{ display: 'flex', gap: 8 }}>
          <Button type="link" size="small" onClick={() => handleViewDetails(vuln)}>
            详情
          </Button>
          <Button type="link" size="small" onClick={() => handleViewPath(vuln)}>
            路径
          </Button>
        </div>
      ),
    },
  ];

  const sourceColumns: ColumnsType<TaintSource> = [
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      render: (type: string) => <Tag color="orange">{type}</Tag>,
    },
    {
      title: '名称',
      dataIndex: 'name',
      key: 'name',
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
    },
    {
      title: '位置',
      key: 'location',
      render: (_, source) => `行: ${source.location?.line}, 列: ${source.location?.column}`,
    },
  ];

  const pathStepColumns: ColumnsType<TaintPath['steps'][number]> = [
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
    },
    {
      title: '变量名',
      dataIndex: 'variableName',
      key: 'variableName',
    },
    {
      title: '操作',
      dataIndex: 'operation',
      key: 'operation',
    },
    {
      title: '位置',
      key: 'location',
      render: (_, step) => `行: ${step.location?.line}, 列: ${step.location?.column}`,
    },
  ];

  return (
    <div style={{ padding: 24, maxWidth: '100%' }}>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 16,
        }}
      >
        <Title level={2} style={{ margin: 0 }}>
          污点追踪分析
        </Title>
        <div style={{ display: 'flex', gap: 16, alignItems: 'center' }}>
          <Select
            style={{ minWidth: 200 }}
            value={entryPoint}
            disabled={loading}
            placeholder="入口点（可选）"
            onChange={(value) => setEntryPoint(value)}
            options={[
              { value: '', label: '默认入口点' },
              { value: 'controller', label: '控制器方法' },
              { value: 'service', label: '服务方法' },
              { value: 'repository', label: '数据访问方法' },
            ]}
          />
          <Button
            type="primary"
            onClick={handleAnalyze}
            disabled={!projectId || loading || isAnalyzing}
          >
            {isAnalyzing ? '分析中...' : loading ? '加载中...' : '开始分析'}
          </Button>
          <Button onClick={handleClear} disabled={!projectId || loading}>
            清除结果
          </Button>
        </div>
      </div>

      {/* 分析进度条 */}
      {isAnalyzing && (
        <div style={{ marginBottom: 24 }}>
          <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
            正在分析...
          </Text>
          <Progress percent={analysisProgress} showInfo strokeLinecap="round" />
        </div>
      )}

      {/* 消息提示 */}
      {error && (
        <Alert type="error" message={error} style={{ marginBottom: 24 }} showIcon />
      )}
      {successMessage && (
        <Alert type="success" message={successMessage} style={{ marginBottom: 24 }} showIcon />
      )}

      {/* 项目信息 */}
      <Card style={{ marginBottom: 24 }}>
        <Title level={5} style={{ marginTop: 0 }}>
          项目信息
        </Title>
        <Text>项目ID: {projectId || '未选择'}</Text>
        <br />
        <Text type="secondary">入口点: {entryPoint || '默认'}</Text>
      </Card>

      {/* 标签页内容 */}
      <Tabs
        activeKey={String(activeTab)}
        onChange={(key) => setActiveTab(Number(key))}
        style={{ marginBottom: 16 }}
        items={[
          { key: '0', label: '漏洞列表' },
          { key: '1', label: '漏洞详情' },
          { key: '2', label: '污点来源' },
          { key: '3', label: '传播路径图' },
        ]}
      />

      {/* 漏洞列表标签页 */}
      {activeTab === 0 && (
        <div style={{ padding: 16, marginBottom: 24, background: tokens.color.bg.surface, borderRadius: 8 }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 16,
            }}
          >
            <Title level={5} style={{ margin: 0 }}>
              检测到的漏洞
            </Title>
            <Button onClick={handleGetSources} disabled={!projectId || loading}>
              查看污点来源
            </Button>
          </div>

          {vulnerabilities.length === 0 ? (
            <Text type="secondary">
              {loading ? '正在加载...' : '暂无漏洞数据，请点击开始分析'}
            </Text>
          ) : (
            <Table
              columns={vulnerabilityColumns}
              dataSource={vulnerabilities}
              rowKey="id"
              pagination={false}
            />
          )}
        </div>
      )}

      {/* 漏洞详情标签页 */}
      {activeTab === 1 && (
        <div style={{ padding: 16, marginBottom: 24, background: tokens.color.bg.surface, borderRadius: 8 }}>
          <Title level={5}>漏洞详情</Title>

          {selectedVulnerability ? (
            <div>
              <Text strong>类型: </Text>
              <Text>{formatVulnerabilityType(selectedVulnerability.type, { includeCategory: true })}</Text>
              <br />
              <Text strong>描述: </Text>
              <Text>{selectedVulnerability.description}</Text>
              <br />
              <Text strong>严重性: </Text>
              <Tag color={getSeverityColor(selectedVulnerability.severity)} style={{ marginLeft: 4 }}>
                {selectedVulnerability.severity}
              </Tag>
              <br />
              <Text strong>状态: </Text>
              <Text>{selectedVulnerability.status}</Text>
              <br />
              <Text strong>检测时间: </Text>
              <Text>{new Date(selectedVulnerability.detectedTime).toLocaleString()}</Text>
              <br />
              <Text strong>影响: </Text>
              <Text>{selectedVulnerability.impact}</Text>
              <br />
              <Text strong>建议: </Text>
              <Text>{selectedVulnerability.recommendation}</Text>
              <Divider style={{ margin: '16px 0' }} />
              <Title level={5}>污点来源</Title>
              <Text type="secondary" style={{ display: 'block' }}>
                类型: {selectedVulnerability.source?.type}
              </Text>
              <Text type="secondary" style={{ display: 'block' }}>
                名称: {selectedVulnerability.source?.name}
              </Text>
              <Text type="secondary" style={{ display: 'block' }}>
                描述: {selectedVulnerability.source?.description}
              </Text>
              <Divider style={{ margin: '16px 0' }} />
              <Title level={5}>传播路径</Title>
              <Text type="secondary" style={{ display: 'block' }}>
                路径数量: {selectedVulnerability.paths?.length || 0}
              </Text>
              {selectedVulnerability.paths && selectedVulnerability.paths.length > 0 && (
                <Button
                  size="small"
                  style={{ marginTop: 8 }}
                  onClick={() => {
                    setSelectedPath(selectedVulnerability.paths![0]);
                    setPathDetailOpen(true);
                  }}
                >
                  查看第一条路径
                </Button>
              )}
            </div>
          ) : (
            <Text type="secondary">请从漏洞列表中选择一个漏洞查看详情</Text>
          )}
        </div>
      )}

      {/* 污点来源标签页 */}
      {activeTab === 2 && (
        <div style={{ padding: 16, marginBottom: 24, background: tokens.color.bg.surface, borderRadius: 8 }}>
          <Title level={5}>污点来源</Title>

          {sources.length === 0 ? (
            <Text type="secondary">
              {loading ? '正在加载...' : '暂无污点来源数据，请点击查看污点来源'}
            </Text>
          ) : (
            <Table
              columns={sourceColumns}
              dataSource={sources}
              rowKey="id"
              pagination={false}
            />
          )}
        </div>
      )}

      {/* 传播路径图标签页 */}
      {activeTab === 3 && (
        <div style={{ padding: 16, marginBottom: 24, height: 600, background: tokens.color.bg.surface, borderRadius: 8 }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              marginBottom: 16,
            }}
          >
            <Title level={5} style={{ margin: 0 }}>
              污点传播路径图
            </Title>
            <Button onClick={handleLoadGraph} disabled={!projectId || loading}>
              加载图数据
            </Button>
          </div>

          <div
            style={{
              height: 500,
              border: `1px solid ${tokens.graph.border}`,
              borderRadius: 4,
              background: tokens.graph.bg,
            }}
          >
            {nodes.length === 0 ? (
              <Text
                type="secondary"
                style={{ display: 'block', padding: 32, textAlign: 'center' }}
              >
                {loading ? '正在加载...' : '暂无图数据，请点击加载图数据'}
              </Text>
            ) : (
              <ReactFlow
                nodes={nodes}
                edges={edges}
                onNodesChange={onNodesChange}
                onEdgesChange={onEdgesChange}
                onConnect={onConnect}
                fitView
                attributionPosition="bottom-right"
              >
                <Controls />
                <MiniMap />
                <Background variant="dots" gap={12} size={1} />
              </ReactFlow>
            )}
          </div>
        </div>
      )}

      {/* 路径详情模态框 */}
      <Modal
        open={pathDetailOpen}
        onCancel={() => setPathDetailOpen(false)}
        title="污点传播路径详情"
        width={800}
        styles={{ body: { maxHeight: 600, overflow: 'auto' } }}
        footer={
          <div style={{ textAlign: 'right' }}>
            <Button onClick={() => setPathDetailOpen(false)}>关闭</Button>
          </div>
        }
      >
        {selectedPath ? (
          <div>
            <Text strong>路径长度: </Text>
            <Text>{selectedPath.length}</Text>
            <br />
            <Text strong>起始位置: </Text>
            <Text>
              行 {selectedPath.startLocation?.line}, 列 {selectedPath.startLocation?.column}
            </Text>
            <br />
            <Text strong>结束位置: </Text>
            <Text>
              行 {selectedPath.endLocation?.line}, 列 {selectedPath.endLocation?.column}
            </Text>
            <Divider style={{ margin: '16px 0' }} />
            <Title level={5}>传播步骤</Title>
            {selectedPath.steps && selectedPath.steps.length > 0 ? (
              <Table
                size="small"
                columns={pathStepColumns}
                dataSource={selectedPath.steps}
                rowKey={(_, index) => String(index)}
                pagination={false}
              />
            ) : (
              <Text type="secondary">暂无传播步骤数据</Text>
            )}
          </div>
        ) : (
          <Text type="secondary">暂无路径数据</Text>
        )}
      </Modal>
    </div>
  );
};

export default withReactFlowProvider(TaintTrackingPage);
