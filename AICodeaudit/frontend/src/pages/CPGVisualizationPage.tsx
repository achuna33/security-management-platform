import React, { useState, useEffect } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import {
  Button,
  Card,
  Typography,
  Tabs,
  Progress,
  Alert,
  Table,
  Tag,
  Modal,
  Select,
  Input,
  Space,
} from 'antd';
import {
  PlayCircleOutlined,
  DeleteOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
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
import { getCpgNodeColor } from '../themes/graphNodeStyles';
import { withReactFlowProvider } from '../components/ReactFlowShell';

const { Title, Text } = Typography;

interface CPGNode {
  id: string;
  type: string;
  name: string;
  className: string;
  signature?: string;
  typeName?: string;
  line: number;
  column: number;
  body?: string;
  isTainted: boolean;
  sourceType?: string;
}

interface CPGEdge {
  id: string;
  type: string;
  sourceId: string;
  targetId: string;
  label: string;
  description: string;
  line: number;
}

interface CPGParseResult {
  success: boolean;
  message: string;
  cpgGraph?: {
    nodes: CPGNode[];
    edges: CPGEdge[];
    projectName?: string;
    projectId?: number;
  };
  nodeCount: number;
  edgeCount: number;
  parsingTime: number;
}

interface CPGStats {
  projectId: number;
  nodeCount: number;
  edgeCount: number;
  classCount: number;
  methodCount: number;
  variableCount: number;
  callCount: number;
  dataFlowCount: number;
  controlFlowCount: number;
  parsingTime: number;
  lastUpdated: string;
}

const CPGVisualizationPage: React.FC = () => {
  const tokens = useThemeTokens();
  // 获取URL参数
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();

  // 状态管理
  const [projectId, setProjectId] = useState<number | null>(null);
  const [fileType, setFileType] = useState<string>('java');
  const [className, setClassName] = useState<string>('');
  const [parseResult, setParseResult] = useState<CPGParseResult | null>(null);
  const [stats, setStats] = useState<CPGStats | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<number>(0);
  const [selectedNode, setSelectedNode] = useState<CPGNode | null>(null);
  const [nodeDetailOpen, setNodeDetailOpen] = useState<boolean>(false);
  const [analysisProgress, setAnalysisProgress] = useState<number>(0);
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);
  const [projectFiles, setProjectFiles] = useState<Array<{ id: number; originalFilename: string; filePath: string; fileSize: number }>>([]);
  const [selectedProjectFile, setSelectedProjectFile] = useState<string | null>(null);

  // React Flow状态
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);

  // 处理节点连接
  const onConnect = (params: any) => {
    setEdges((eds) => addEdge(params, eds));
  };

  // 获取项目文件列表
  const fetchProjectFiles = async () => {
    if (!projectId) {
      return;
    }

    setLoading(true);
    setError(null);

    try {
      // 获取项目配置信息
      const configData = await get<{ fileUuid?: string | null }>(`/api/project-configs/project/${projectId}`);

      // 如果有fileUuid，获取文件信息
      if (configData?.fileUuid) {
        const fileInfo = await get<{
          originalFilename?: string;
          filePath?: string;
          fileSize?: number;
        }>(`/api/files/info?fileUuid=${configData.fileUuid}`);

        // 构建文件列表
        const files = [{
          id: 1,
          originalFilename: fileInfo.originalFilename,
          filePath: fileInfo.filePath,
          fileSize: fileInfo.fileSize,
        }];

        setProjectFiles(files);

        // 自动选择第一个文件
        if (files.length > 0) {
          setSelectedProjectFile(files[0].filePath);
        }
      } else {
        // 没有文件信息
        setProjectFiles([]);
        setSelectedProjectFile(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取项目文件失败');
    } finally {
      setLoading(false);
    }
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

  // 监听projectId变化，获取项目文件列表
  useEffect(() => {
    if (projectId) {
      fetchProjectFiles();
    }
  }, [projectId]);

  // 监听selectedProjectFile变化，自动进行解析
  useEffect(() => {
    if (projectId && selectedProjectFile) {
      handleParse();
    }
  }, [selectedProjectFile]);

  // 执行CPG解析
  const handleParse = async () => {
    if (!projectId) {
      setError('请先选择项目');
      return;
    }

    if (!selectedProjectFile) {
      setError('请选择文件');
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

      // 使用项目文件
      const url = '/api/cpg/parse/project-file';
      const formData = new FormData();
      formData.append('projectId', projectId.toString());
      formData.append('filePath', selectedProjectFile);

      // 由于使用了FormData，我们需要手动构建请求
      const response = await fetch(url, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('token') || ''}`,
        },
        body: formData,
      });

      clearInterval(progressInterval);
      setAnalysisProgress(100);

      if (!response.ok) {
        throw new Error('解析失败');
      }

      const data = await response.json();
      setParseResult(data);

      if (data.success && data.cpgGraph) {
        // 转换为React Flow格式
        const flowNodes = data.cpgGraph.nodes.map((node: CPGNode, index: number) => ({
          id: node.id,
          position: {
            x: 100 + (index % 5) * 200,
            y: 100 + Math.floor(index / 5) * 150,
          },
          data: {
            label: `${node.name}\n(${node.type})`,
            nodeData: node,
          },
          type: 'default',
        }));

        const flowEdges = data.cpgGraph.edges.map((edge: CPGEdge) => ({
          id: edge.id,
          source: edge.sourceId,
          target: edge.targetId,
          label: edge.label,
        }));

        setNodes(flowNodes);
        setEdges(flowEdges);
        setSuccessMessage(`解析完成，发现 ${data.nodeCount} 个节点，${data.edgeCount} 条边`);
      } else {
        setError(data.message || '解析失败');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '解析失败');
    } finally {
      setLoading(false);
      setIsAnalyzing(false);
      // 延迟清空进度条
      setTimeout(() => {
        setAnalysisProgress(0);
      }, 1000);
    }
  };

  // 获取CPG统计信息
  const handleGetStats = async () => {
    if (!projectId) {
      setError('请先选择项目');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const data = await get<CPGStats | null>(`/api/cpg/stats?projectId=${projectId}`);
      setStats(data);
      setSuccessMessage('获取统计信息成功');
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取失败');
    } finally {
      setLoading(false);
    }
  };

  // 清理CPG数据
  const handleClear = async () => {
    if (!projectId) {
      setError('请先选择项目');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      await del(`/api/cpg/clear?projectId=${projectId}`);
      setSuccessMessage('清理成功');
      setParseResult(null);
      setStats(null);
      setNodes([]);
      setEdges([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : '清理失败');
    } finally {
      setLoading(false);
    }
  };

  // 查看节点详情
  const handleViewNodeDetail = (node: any) => {
    setSelectedNode(node.data.nodeData);
    setNodeDetailOpen(true);
  };

  // 获取节点类型颜色
  const getNodeTypeColor = (type: string) => getCpgNodeColor(tokens, type);

  const nodeTableColumns = [
    { title: 'ID', dataIndex: 'id', key: 'id' },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      render: (type: string) => (
        <Tag style={{ backgroundColor: getNodeTypeColor(type), color: 'white', border: 'none' }}>
          {type}
        </Tag>
      ),
    },
    { title: '名称', dataIndex: 'name', key: 'name' },
    { title: '类名', dataIndex: 'className', key: 'className' },
    { title: '行号', dataIndex: 'line', key: 'line' },
    {
      title: '是否污点',
      dataIndex: 'isTainted',
      key: 'isTainted',
      render: (isTainted: boolean) => (
        <Tag color={isTainted ? 'error' : 'success'}>
          {isTainted ? '是' : '否'}
        </Tag>
      ),
    },
  ];

  const tabItems = [
    {
      key: '0',
      label: 'CPG可视化',
      children: (
        <Card style={{ marginBottom: 24, height: 600 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
            <Title level={5} style={{ margin: 0 }}>
              CPG 图可视化
            </Title>
            <Button
              icon={<ReloadOutlined />}
              onClick={handleGetStats}
              disabled={!projectId || loading}
            >
              刷新统计
            </Button>
          </div>

          <div
            style={{
              height: 500,
              border: `1px solid ${tokens.graph.border}`,
              borderRadius: 4,
              backgroundColor: tokens.graph.bg,
            }}
          >
            {nodes.length === 0 ? (
              <Text type="secondary" style={{ display: 'block', padding: 32, textAlign: 'center' }}>
                {loading ? '正在加载...' : '暂无图数据，请上传文件并解析'}
              </Text>
            ) : (
              <ReactFlow
                nodes={nodes}
                edges={edges}
                onNodesChange={onNodesChange}
                onEdgesChange={onEdgesChange}
                onConnect={onConnect}
                onNodeClick={handleViewNodeDetail}
                fitView
                attributionPosition="bottom-right"
              >
                <Controls />
                <MiniMap />
                <Background gap={12} size={1} />
              </ReactFlow>
            )}
          </div>
        </Card>
      ),
    },
    {
      key: '1',
      label: '解析结果',
      children: (
        <Card style={{ marginBottom: 24 }}>
          <Title level={5} style={{ marginTop: 0, marginBottom: 16 }}>
            解析结果
          </Title>

          {parseResult ? (
            <div>
              <Text style={{ display: 'block', marginBottom: 8 }}>
                解析状态: {parseResult.success ? '成功' : '失败'}
              </Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>
                解析消息: {parseResult.message}
              </Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>
                节点数量: {parseResult.nodeCount}
              </Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>
                边数量: {parseResult.edgeCount}
              </Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>
                解析时间: {parseResult.parsingTime} ms
              </Text>

              {parseResult.cpgGraph && (
                <div style={{ marginTop: 24 }}>
                  <Text strong style={{ display: 'block', marginBottom: 8 }}>
                    节点详情
                  </Text>
                  <Table
                    size="small"
                    columns={nodeTableColumns}
                    dataSource={parseResult.cpgGraph.nodes.slice(0, 20)}
                    rowKey="id"
                    pagination={false}
                    style={{ marginTop: 16 }}
                  />
                  {parseResult.cpgGraph.nodes.length > 20 && (
                    <Text type="secondary" style={{ display: 'block', marginTop: 16 }}>
                      仅显示前20个节点，共 {parseResult.cpgGraph.nodes.length} 个节点
                    </Text>
                  )}
                </div>
              )}
            </div>
          ) : (
            <Text type="secondary">
              {loading ? '正在加载...' : '暂无解析结果，请上传文件并解析'}
            </Text>
          )}
        </Card>
      ),
    },
    {
      key: '2',
      label: '统计信息',
      children: (
        <Card style={{ marginBottom: 24 }}>
          <Title level={5} style={{ marginTop: 0, marginBottom: 16 }}>
            统计信息
          </Title>

          {stats ? (
            <div>
              <Text style={{ display: 'block', marginBottom: 8 }}>项目ID: {stats.projectId}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>总节点数: {stats.nodeCount}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>总边数: {stats.edgeCount}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>类节点数: {stats.classCount}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>方法节点数: {stats.methodCount}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>变量节点数: {stats.variableCount}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>调用边数: {stats.callCount}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>数据流边数: {stats.dataFlowCount}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>控制流边数: {stats.controlFlowCount}</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>解析时间: {stats.parsingTime} ms</Text>
              <Text style={{ display: 'block', marginBottom: 8 }}>最后更新: {stats.lastUpdated}</Text>
            </div>
          ) : (
            <Text type="secondary">
              {loading ? '正在加载...' : '暂无统计信息，请点击刷新统计'}
            </Text>
          )}
        </Card>
      ),
    },
  ];

  return (
    <div style={{ padding: 24, maxWidth: '100%' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <Title level={2} style={{ margin: 0 }}>
          CPG 可视化分析
        </Title>
        <Space wrap align="end">
          <div>
            <Text type="secondary" style={{ display: 'block', marginBottom: 4, fontSize: 12 }}>
              文件类型
            </Text>
            <Select
              value={fileType}
              disabled={loading}
              style={{ minWidth: 120 }}
              onChange={(value) => setFileType(value)}
              options={[
                { value: 'java', label: 'Java文件' },
                { value: 'jar', label: 'JAR文件' },
                { value: 'class', label: '字节码文件' },
              ]}
            />
          </div>
          {fileType === 'class' && (
            <div>
              <Text type="secondary" style={{ display: 'block', marginBottom: 4, fontSize: 12 }}>
                类名
              </Text>
              <Input
                value={className}
                onChange={(e) => setClassName(e.target.value)}
                disabled={loading}
                style={{ minWidth: 200 }}
              />
            </div>
          )}
          <Button
            type="primary"
            icon={<PlayCircleOutlined />}
            onClick={handleParse}
            disabled={!projectId || !selectedProjectFile || loading || isAnalyzing}
          >
            {isAnalyzing ? '解析中...' : loading ? '加载中...' : '开始解析'}
          </Button>
          <Button
            danger
            icon={<DeleteOutlined />}
            onClick={handleClear}
            disabled={!projectId || loading}
          >
            清理数据
          </Button>
        </Space>
      </div>

      {/* 项目文件列表 */}
      <Card title="项目文件列表" style={{ marginBottom: 24 }}>
        {projectId && projectFiles.length > 0 ? (
          <div>
            <Text type="secondary" style={{ display: 'block', marginBottom: 4, fontSize: 12 }}>
              选择项目文件
            </Text>
            <Select
              value={selectedProjectFile || ''}
              disabled={loading}
              style={{ width: '100%' }}
              onChange={(value) => setSelectedProjectFile(value)}
              options={[
                { value: '', label: '请选择文件' },
                ...projectFiles.map((file) => ({
                  value: file.filePath,
                  label: `${file.originalFilename} (${(file.fileSize / 1024).toFixed(2)} KB)`,
                })),
              ]}
            />
          </div>
        ) : (
          <Text type="secondary">
            {loading ? '正在加载文件列表...' : '暂无项目文件'}
          </Text>
        )}
      </Card>

      {/* 分析进度条 */}
      {isAnalyzing && (
        <div style={{ marginBottom: 24 }}>
          <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
            正在解析...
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
      <Card title="项目信息" style={{ marginBottom: 24 }}>
        <Text style={{ display: 'block', marginBottom: 8 }}>
          项目ID: {projectId || '未选择'}
        </Text>
        <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
          文件类型: {fileType === 'java' ? 'Java文件' : fileType === 'jar' ? 'JAR文件' : '字节码文件'}
        </Text>
        {fileType === 'class' && (
          <Text type="secondary" style={{ display: 'block' }}>
            类名: {className || '未输入'}
          </Text>
        )}
      </Card>

      {/* 标签页内容 */}
      <Tabs
        activeKey={String(activeTab)}
        onChange={(key) => setActiveTab(Number(key))}
        items={tabItems}
        style={{ marginBottom: 16 }}
      />

      {/* 节点详情模态框 */}
      <Modal
        open={nodeDetailOpen}
        onCancel={() => setNodeDetailOpen(false)}
        title="节点详情"
        width={800}
        footer={[
          <Button key="close" onClick={() => setNodeDetailOpen(false)}>
            关闭
          </Button>,
        ]}
        styles={{ body: { maxHeight: 600, overflow: 'auto' } }}
      >
        {selectedNode ? (
          <div>
            <Text style={{ display: 'block', marginBottom: 8 }}>
              ID: {selectedNode.id}
            </Text>
            <Text style={{ display: 'block', marginBottom: 8 }}>
              类型:{' '}
              <Tag
                style={{
                  backgroundColor: getNodeTypeColor(selectedNode.type),
                  color: 'white',
                  border: 'none',
                  marginLeft: 4,
                }}
              >
                {selectedNode.type}
              </Tag>
            </Text>
            <Text style={{ display: 'block', marginBottom: 8 }}>
              名称: {selectedNode.name}
            </Text>
            <Text style={{ display: 'block', marginBottom: 8 }}>
              类名: {selectedNode.className}
            </Text>
            {selectedNode.signature && (
              <Text style={{ display: 'block', marginBottom: 8 }}>
                签名: {selectedNode.signature}
              </Text>
            )}
            {selectedNode.typeName && (
              <Text style={{ display: 'block', marginBottom: 8 }}>
                类型名称: {selectedNode.typeName}
              </Text>
            )}
            <Text style={{ display: 'block', marginBottom: 8 }}>
              位置: 行 {selectedNode.line}, 列 {selectedNode.column}
            </Text>
            <Text style={{ display: 'block', marginBottom: 8 }}>
              是否污点:{' '}
              <Tag color={selectedNode.isTainted ? 'error' : 'success'} style={{ marginLeft: 4 }}>
                {selectedNode.isTainted ? '是' : '否'}
              </Tag>
            </Text>
            {selectedNode.sourceType && (
              <Text style={{ display: 'block', marginBottom: 8 }}>
                污点来源: {selectedNode.sourceType}
              </Text>
            )}
            {selectedNode.body && (
              <div style={{ marginTop: 16 }}>
                <Text strong style={{ display: 'block', marginBottom: 8 }}>
                  内容
                </Text>
                <Card
                  size="small"
                  style={{ backgroundColor: tokens.color.bg.muted }}
                  styles={{ body: { padding: 16 } }}
                >
                  <Text style={{ fontFamily: 'monospace', whiteSpace: 'pre-wrap' }}>
                    {selectedNode.body}
                  </Text>
                </Card>
              </div>
            )}
          </div>
        ) : (
          <Text type="secondary">暂无节点数据</Text>
        )}
      </Modal>
    </div>
  );
};

export default withReactFlowProvider(CPGVisualizationPage);
