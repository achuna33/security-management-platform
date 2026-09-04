import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Card, Typography, Table, Select, Button, Space, Tag, Collapse, message, Modal, Spin, Input, Form, Popconfirm, Tooltip } from 'antd';
import { FilterOutlined, SearchOutlined, ExclamationCircleOutlined, InfoCircleOutlined, PlusOutlined, DeleteOutlined, ReloadOutlined, FileProtectOutlined } from '@ant-design/icons';
import { del, get, post, put } from '../utils/api';
import { getAiConclusionTagPropsFromRecord } from '../hooks/useHitDefectsAudit';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { buildVulnOpsUrl } from '../utils/vulnOpsNavigation';
import { hasMenu } from '../utils/authz';
import { formatVulnerabilityType, getVulnerabilityTypeLabel } from '../utils/vulnerabilityTypeDisplay';

const { Title, Text } = Typography;
const { Option } = Select;
const { Panel } = Collapse;

// 漏洞数据类型定义
interface VulnerabilityDTO {
  id: number;
  taskId: number;
  projectId: number;
  file: string;
  line: number;
  columnNumber: number;
  type: string;
  severity: string;
  name?: string;
  description: string;
  recommendation: string;
  status: string;
  detectedTime: string;
  sourceLink: string;
  slink: string;
  vulnNo?: string;
  aiAuditResult?: string;
  aiAuditConclusion?: string;
  hit?: boolean;
}

interface ProjectOption {
  id: number;
  name: string;
}

interface CreateVulnerabilityForm {
  projectId?: number;
  file: string;
  line?: number;
  columnNumber?: number;
  type: string;
  severity: string;
  status: string;
  description: string;
  recommendation: string;
}

interface FilterState {
  projectId: number | undefined;
  severity: string | undefined;
  status: string | undefined;
  type: string | undefined;
  keyword: string;
}

interface SavedFilterTemplate {
  id: string;
  name: string;
  filters: FilterState;
}

const FILTER_TEMPLATE_STORAGE_KEY = 'vulnerability_filter_templates_v1';

// 漏洞管理页面组件
const Vulnerabilities: React.FC = () => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const navigate = useNavigate();
  const canOpenVulnOps = hasMenu('vuln_ops') || hasMenu('vuln_ops_vulnerabilities');
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityDTO[]>([]);
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [filters, setFilters] = useState<FilterState>({
    projectId: undefined as number | undefined,
    severity: undefined as string | undefined,
    status: undefined as string | undefined,
    type: undefined as string | undefined,
    keyword: ''
  });
  const [savedTemplates, setSavedTemplates] = useState<SavedFilterTemplate[]>([]);
  const [newTemplateName, setNewTemplateName] = useState('');
  const [isCreateModalVisible, setIsCreateModalVisible] = useState(false);
  const [isCreating, setIsCreating] = useState(false);
  const [form] = Form.useForm<CreateVulnerabilityForm>();
  const [pagination, setPagination] = useState({
    current: 1,
    pageSize: 10,
    total: 0
  });
  // 源码模态框状态
  const [isSourceCodeModalVisible, setIsSourceCodeModalVisible] = useState<boolean>(false);
  const [sourceCode, setSourceCode] = useState<string>('');
  const [isLoadingSourceCode, setIsLoadingSourceCode] = useState<boolean>(false);
  const [sourceCodeFileName, setSourceCodeFileName] = useState<string>('');
  const [sourceCodeLineNumber, setSourceCodeLineNumber] = useState<number>(0);

  // 加载漏洞列表
  const loadVulnerabilities = async () => {
    setIsLoading(true);
    try {
      // 构建查询参数
      const params = new URLSearchParams();
      if (filters.projectId !== undefined) params.append('projectId', String(filters.projectId));
      if (filters.severity) params.append('severity', filters.severity);
      if (filters.status) params.append('status', filters.status);
      if (filters.type) params.append('type', filters.type);
      if (filters.keyword.trim()) params.append('keyword', filters.keyword.trim());

      const query = params.toString();
      const data = await get<VulnerabilityDTO[]>(`/api/vulnerabilities${query ? `?${query}` : ''}`);
      setVulnerabilities(data);
      setPagination(prev => ({ ...prev, total: data.length }));
    } catch (error) {
      console.error('Error loading vulnerabilities:', error);
      message.error('加载漏洞列表失败');
    } finally {
      setIsLoading(false);
    }
  };

  const loadProjects = async () => {
    try {
      const data = await get<ProjectOption[]>('/api/projects');
      setProjects(data || []);
    } catch (error) {
      console.error('Error loading projects:', error);
      message.error('加载项目列表失败');
    }
  };

  const loadSavedTemplates = () => {
    try {
      const raw = localStorage.getItem(FILTER_TEMPLATE_STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw) as SavedFilterTemplate[];
      if (Array.isArray(parsed)) {
        setSavedTemplates(parsed);
      }
    } catch (error) {
      console.error('Error parsing saved filter templates:', error);
    }
  };

  const persistTemplates = (templates: SavedFilterTemplate[]) => {
    setSavedTemplates(templates);
    localStorage.setItem(FILTER_TEMPLATE_STORAGE_KEY, JSON.stringify(templates));
  };

  const createVulnerability = async () => {
    try {
      const values = await form.validateFields();
      if (values.projectId === undefined) {
        message.warning('请选择所属项目');
        return;
      }

      setIsCreating(true);
      const payload: Partial<VulnerabilityDTO> = {
        projectId: values.projectId,
        file: values.file,
        line: values.line || 1,
        columnNumber: values.columnNumber || 1,
        type: values.type,
        severity: values.severity,
        status: values.status,
        description: values.description,
        recommendation: values.recommendation
      };
      await post<VulnerabilityDTO>('/api/vulnerabilities', payload);
      message.success('漏洞添加成功');
      setIsCreateModalVisible(false);
      form.resetFields();
      await loadVulnerabilities();
    } catch (error) {
      if ((error as Error)?.message?.includes('API请求失败')) {
        message.error('漏洞添加失败');
      }
    } finally {
      setIsCreating(false);
    }
  };

  const deleteVulnerability = async (id: number) => {
    try {
      await del(`/api/vulnerabilities/${id}`);
      message.success('漏洞删除成功');
      await loadVulnerabilities();
    } catch (error) {
      console.error('Error deleting vulnerability:', error);
      message.error('漏洞删除失败');
    }
  };

  // 更新漏洞状态
  const updateVulnerabilityStatus = async (id: number, status: string) => {
    try {
      const updatedVulnerability = await put(`/api/vulnerabilities/${id}/status`, { status });
      // 更新本地状态
      setVulnerabilities(prev =>
        prev.map(vuln =>
          vuln.id === id ? updatedVulnerability : vuln
        )
      );
      message.success('漏洞状态更新成功');
    } catch (error) {
      console.error('Error updating vulnerability status:', error);
      message.error('更新漏洞状态失败');
    }
  };

  // 查看源码
  const viewSourceCode = async (sourceLink: string) => {
    setIsLoadingSourceCode(true);
    try {
      const data = await get(`/api/files/source-code?sourceLink=${encodeURIComponent(sourceLink)}`);
      setSourceCode(data.sourceCode);
      setSourceCodeFileName(data.fileName);
      setSourceCodeLineNumber(data.lineNumber);
      setIsSourceCodeModalVisible(true);
    } catch (error) {
      console.error('Error loading source code:', error);
      message.error('加载源码失败');
    } finally {
      setIsLoadingSourceCode(false);
    }
  };

  // 关闭源码模态框
  const handleCloseModal = () => {
    setIsSourceCodeModalVisible(false);
    setSourceCode('');
    setSourceCodeFileName('');
    setSourceCodeLineNumber(0);
  };

  // 页面加载时获取所有漏洞
  useEffect(() => {
    loadVulnerabilities();
  }, [filters]);

  useEffect(() => {
    loadProjects();
    loadSavedTemplates();
  }, []);

  // 处理筛选条件变化
  const handleFilterChange = (filterName: keyof typeof filters, value: string | number | undefined) => {
    setFilters(prev => ({
      ...prev,
      [filterName]: value
    }));
    setPagination(prev => ({ ...prev, current: 1 })); // 重置页码
  };

  const clearFilters = () => {
    setFilters({
      projectId: undefined,
      severity: undefined,
      status: undefined,
      type: undefined,
      keyword: ''
    });
  };

  const applyQuickFilter = (partial: Partial<FilterState>) => {
    setFilters({
      projectId: undefined,
      severity: undefined,
      status: undefined,
      type: undefined,
      keyword: '',
      ...partial
    });
  };

  const saveCurrentFilterTemplate = () => {
    const name = newTemplateName.trim();
    if (!name) {
      message.warning('请输入模板名称');
      return;
    }

    const exists = savedTemplates.some(t => t.name === name);
    if (exists) {
      message.warning('模板名称已存在，请更换名称');
      return;
    }

    const newTemplate: SavedFilterTemplate = {
      id: `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      name,
      filters: { ...filters }
    };
    persistTemplates([newTemplate, ...savedTemplates]);
    setNewTemplateName('');
    message.success('筛选模板保存成功');
  };

  const applySavedTemplate = (templateId: string) => {
    const template = savedTemplates.find(t => t.id === templateId);
    if (!template) return;
    setFilters(template.filters);
    message.success(`已应用模板：${template.name}`);
  };

  const deleteSavedTemplate = (templateId: string) => {
    const template = savedTemplates.find(t => t.id === templateId);
    persistTemplates(savedTemplates.filter(t => t.id !== templateId));
    if (template) {
      message.success(`已删除模板：${template.name}`);
    }
  };

  const isTemplateActive = (template: SavedFilterTemplate) =>
    JSON.stringify(template.filters) === JSON.stringify(filters);

  const typeOptions = useMemo(() => {
    const types = vulnerabilities.map(v => v.type).filter(Boolean);
    return Array.from(new Set(types));
  }, [vulnerabilities]);

  // 根据严重程度获取标签颜色
  const getSeverityColor = (severity: string) => {
    switch (severity) {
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

  // 根据状态获取标签颜色
  const getStatusColor = (status: string) => {
    switch (status) {
      case 'open':
        return 'red';
      case 'fixed':
        return 'green';
      case 'ignored':
        return 'gray';
      default:
        return 'default';
    }
  };

  // 根据严重程度获取图标
  const getSeverityIcon = (severity: string) => {
    switch (severity) {
      case 'high':
        return <ExclamationCircleOutlined style={{ color: tokens.color.risk.high.fg }} />;
      case 'medium':
        return <ExclamationCircleOutlined style={{ color: tokens.color.risk.medium.fg }} />;
      case 'low':
        return <InfoCircleOutlined style={{ color: tokens.color.risk.low.fg }} />;
      default:
        return <InfoCircleOutlined />;
    }
  };

  // 表格列定义
  const columns = [
    {
      title: '漏洞编号',
      dataIndex: 'vulnNo',
      key: 'vulnNo',
      width: 170,
      render: (vulnNo?: string) => (
        <Text
          copyable={vulnNo ? { text: vulnNo } : undefined}
          style={{ fontFamily: 'monospace' }}
        >
          {vulnNo || '-'}
        </Text>
      ),
    },
    {
      title: '漏洞类型',
      dataIndex: 'type',
      key: 'type',
      render: (text: string) => (
        <Text strong>{formatVulnerabilityType(text, { includeCategory: true })}</Text>
      )
    },
    {
      title: '漏洞名称',
      dataIndex: 'name',
      key: 'name',
      render: (text?: string) => (
        <Text ellipsis={{ tooltip: text }} style={{ maxWidth: 200 }}>
          {text || '-'}
        </Text>
      ),
    },
    {
      title: '文件',
      dataIndex: 'file',
      key: 'file',
      render: (text: string) => (
        <Text ellipsis={{ tooltip: text }} style={{ maxWidth: 200 }}>
          {text}
        </Text>
      )
    },
    {
      title: '位置',
      key: 'location',
      render: (_, record: VulnerabilityDTO) => (
        <Text>
          行: {record.line}, 列: {record.columnNumber}
        </Text>
      )
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      render: (text: string) => (
        <Tag color={getSeverityColor(text)} icon={getSeverityIcon(text)}>
          {text === 'high' ? '高' : text === 'medium' ? '中' : '低'}
        </Tag>
      )
    },
    {
      title: '检测规则',
      dataIndex: 'slink',
      key: 'slink',
      render: (text: string) => (
        <Text ellipsis={{ tooltip: text }} style={{ maxWidth: 200 }}>
          {text}
        </Text>
      )
    },
    {
      title: 'AI结论',
      key: 'aiAudit',
      render: (_, record: VulnerabilityDTO) => {
        const { color, label } = getAiConclusionTagPropsFromRecord(record.aiAuditResult, record.aiAuditConclusion);
        return (
          <Tag color={color}>
            {label}
          </Tag>
        );
      }
    },
    {
      title: '污点追踪',
      key: 'hit',
      render: (_, record: VulnerabilityDTO) => {
        const hit = record.hit === true || record.hit === 1 || record.hit === '1' || record.hit === 'true'
          ? true
          : record.hit === false || record.hit === 0 || record.hit === '0' || record.hit === 'false'
            ? false
            : undefined;
        return (
          <Tag color={hit === true ? 'green' : hit === false ? 'red' : 'default'}>
            {hit === true ? '成功' : hit === false ? '失败' : '未执行'}
          </Tag>
        );
      }
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (text: string) => (
        <Tag color={getStatusColor(text)}>
          {text === 'open' ? '未处理' : text === 'fixed' ? '已修复' : '已忽略'}
        </Tag>
      )
    },
    {
      title: '检测时间',
      dataIndex: 'detectedTime',
      key: 'detectedTime',
      render: (text: string) => (
        <Text type="secondary">
          {new Date(text).toLocaleString()}
        </Text>
      )
    },
    {
      title: '操作',
      key: 'action',
      width: 420,
      fixed: 'right' as const,
      render: (_, record: VulnerabilityDTO) => (
        <Space size="small" wrap>
          <Popconfirm
            title="确认删除该漏洞？"
            description="删除后不可恢复"
            onConfirm={() => deleteVulnerability(record.id)}
            okText="删除"
            cancelText="取消"
          >
            <Button danger size="small" icon={<DeleteOutlined />}>
              删除
            </Button>
          </Popconfirm>
          <Button
            type="primary"
            size="small"
            disabled={record.status === 'fixed'}
            onClick={() => updateVulnerabilityStatus(record.id, 'fixed')}
          >
            标记已修复
          </Button>
          <Button
            type="default"
            size="small"
            disabled={record.status === 'ignored'}
            onClick={() => updateVulnerabilityStatus(record.id, 'ignored')}
          >
            标记已忽略
          </Button>
          <Button
            type="default"
            size="small"
            disabled={record.status === 'open'}
            onClick={() => updateVulnerabilityStatus(record.id, 'open')}
          >
            标记未处理
          </Button>
        </Space>
      )
    }
  ];

  // 分页变化处理
  const handlePaginationChange = (page: number, pageSize: number) => {
    setPagination(prev => ({
      ...prev,
      current: page,
      pageSize
    }));
  };

  return (
    <div style={{ padding: '20px', display: 'flex', flexDirection: 'column', minHeight: '100vh' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap', marginBottom: 8 }}>
        <div>
          <Title level={2} style={{ ...ps.pageTitle, marginBottom: 8 }}>
            扫描漏洞
          </Title>
          <Text type="secondary">
            SAST / SCA 扫描检出的原始漏洞记录；确认分诊后请前往「漏洞运营」台账跟踪修复闭环。
          </Text>
        </div>
        {canOpenVulnOps && (
          <Button
            type="primary"
            icon={<FileProtectOutlined />}
            onClick={() => navigate(buildVulnOpsUrl({ targetPath: '/vulnerabilities' }))}
          >
            漏洞运营台账
          </Button>
        )}
      </div>

      {/* 筛选条件卡片 */}
      <Card hoverable style={{ ...ps.card, marginBottom: '24px' }}>
        <Space direction="vertical" style={{ width: '100%' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Title level={4} style={{ fontWeight: 600, marginBottom: 0 }}>
              <FilterOutlined style={{ marginRight: '8px' }} /> 筛选条件
            </Title>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px' }}>
            <Select
              placeholder="按项目筛选"
              style={{ width: 200 }}
              allowClear
              value={filters.projectId}
              onChange={(value) => handleFilterChange('projectId', value)}
            >
              {projects.map(project => (
                <Option key={project.id} value={project.id}>{project.name}</Option>
              ))}
            </Select>

            <Select
              placeholder="按严重程度筛选"
              style={{ width: 150 }}
              allowClear
              value={filters.severity}
              onChange={(value) => handleFilterChange('severity', value)}
            >
              <Option value="high">高</Option>
              <Option value="medium">中</Option>
              <Option value="low">低</Option>
            </Select>

            <Select
              placeholder="按状态筛选"
              style={{ width: 150 }}
              allowClear
              value={filters.status}
              onChange={(value) => handleFilterChange('status', value)}
            >
              <Option value="open">未处理</Option>
              <Option value="fixed">已修复</Option>
              <Option value="ignored">已忽略</Option>
            </Select>
            <Select
              placeholder="按漏洞类型筛选"
              style={{ width: 220 }}
              allowClear
              value={filters.type}
              onChange={(value) => handleFilterChange('type', value)}
            >
              {typeOptions.map(type => (
                <Option key={type} value={type}>{getVulnerabilityTypeLabel(type)}</Option>
              ))}
            </Select>
            <Input
              placeholder="关键字（文件/描述/建议）"
              value={filters.keyword}
              onChange={(e) => handleFilterChange('keyword', e.target.value)}
              allowClear
              style={{ width: 260 }}
              prefix={<SearchOutlined />}
            />
            <Button icon={<ReloadOutlined />} onClick={clearFilters}>
              重置筛选
            </Button>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
            <Button size="small" onClick={() => applyQuickFilter({ severity: 'high', status: 'open' })}>
              高危未处理
            </Button>
            <Button size="small" onClick={() => applyQuickFilter({ status: 'open' })}>
              全部未处理
            </Button>
            <Button size="small" onClick={() => applyQuickFilter({ severity: 'high' })}>
              全部高危
            </Button>
            <Button size="small" onClick={() => applyQuickFilter({ status: 'fixed' })}>
              已修复
            </Button>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px', alignItems: 'center' }}>
            <Input
              placeholder="模板名称（如：高危排查）"
              style={{ width: 220 }}
              value={newTemplateName}
              onChange={(e) => setNewTemplateName(e.target.value)}
            />
            <Button onClick={saveCurrentFilterTemplate}>保存当前筛选</Button>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', alignItems: 'center' }}>
            {savedTemplates.length === 0 ? (
              <Text type="secondary">暂无已保存模板，先设置筛选条件后点击“保存当前筛选”</Text>
            ) : (
              savedTemplates.map((template) => (
                <Tag
                  key={template.id}
                  color={isTemplateActive(template) ? 'processing' : 'default'}
                  closable
                  onClose={(e) => {
                    e.preventDefault();
                    deleteSavedTemplate(template.id);
                  }}
                  style={{ cursor: 'pointer', paddingInline: 10, lineHeight: '26px' }}
                >
                  <Tooltip title="点击应用模板，点击右侧 x 删除模板">
                    <span onClick={() => applySavedTemplate(template.id)}>
                      {template.name}
                    </span>
                  </Tooltip>
                </Tag>
              ))
            )}
          </div>
        </Space>
      </Card>

      {/* 漏洞统计卡片 */}
      <Card hoverable style={{ ...ps.card, marginBottom: '24px' }}>
        <Space direction="horizontal" size="large" style={{ width: '100%', justifyContent: 'space-around' }}>
          <div style={{ textAlign: 'center' }}>
            <Text type="secondary" style={{ display: 'block', marginBottom: '8px' }}>总漏洞数</Text>
            <Text style={{ fontSize: '24px', fontWeight: 'bold' }}>{vulnerabilities.length}</Text>
          </div>

          <div style={{ textAlign: 'center' }}>
            <Text type="secondary" style={{ display: 'block', marginBottom: '8px' }}>高危漏洞</Text>
            <Text style={{ fontSize: '24px', fontWeight: 'bold', color: tokens.color.risk.high.fg }}>
              {vulnerabilities.filter(v => v.severity === 'high').length}
            </Text>
          </div>

          <div style={{ textAlign: 'center' }}>
            <Text type="secondary" style={{ display: 'block', marginBottom: '8px' }}>中危漏洞</Text>
            <Text style={{ fontSize: '24px', fontWeight: 'bold', color: tokens.color.risk.medium.fg }}>
              {vulnerabilities.filter(v => v.severity === 'medium').length}
            </Text>
          </div>

          <div style={{ textAlign: 'center' }}>
            <Text type="secondary" style={{ display: 'block', marginBottom: '8px' }}>低危漏洞</Text>
            <Text style={{ fontSize: '24px', fontWeight: 'bold', color: tokens.color.risk.low.fg }}>
              {vulnerabilities.filter(v => v.severity === 'low').length}
            </Text>
          </div>

          <div style={{ textAlign: 'center' }}>
            <Text type="secondary" style={{ display: 'block', marginBottom: '8px' }}>未处理漏洞</Text>
            <Text style={{ fontSize: '24px', fontWeight: 'bold', color: tokens.color.status.error }}>
              {vulnerabilities.filter(v => v.status === 'open').length}
            </Text>
          </div>
        </Space>
      </Card>

      {/* 漏洞列表表格 */}
      <Card hoverable style={{ ...ps.card, flex: 1, overflow: 'auto' }}>
        <Title level={4} style={{ fontWeight: 600, marginBottom: '24px', color: tokens.color.text.primary }}>
          漏洞列表
        </Title>
        <Space style={{ marginBottom: 16 }}>
          <Button type="primary" icon={<PlusOutlined />} onClick={() => setIsCreateModalVisible(true)}>
            添加漏洞
          </Button>
          <Button icon={<ReloadOutlined />} onClick={loadVulnerabilities}>
            刷新
          </Button>
        </Space>

        <Collapse defaultActiveKey={['0']} style={{ marginBottom: '24px' }}>
          <Panel header="漏洞列表配置" key="0">
            <Space wrap>
              <Button icon={<FilterOutlined />} type="default">
                高级筛选
              </Button>
              <Button icon={<SearchOutlined />} type="default">
                搜索漏洞
              </Button>
              <Button type="default">
                导出漏洞报表
              </Button>
            </Space>
          </Panel>
        </Collapse>

        {isLoading ? (
          <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: 300 }}>
            <Text type="secondary">加载中...</Text>
          </div>
        ) : vulnerabilities.length === 0 ? (
          <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: 300 }}>
            <Text type="secondary">暂无漏洞数据</Text>
          </div>
        ) : (
          <Table
            columns={columns}
            dataSource={vulnerabilities.slice(
              (pagination.current - 1) * pagination.pageSize,
              pagination.current * pagination.pageSize
            )}
            rowKey="id"
            pagination={{
              ...pagination,
              onChange: handlePaginationChange,
              showSizeChanger: true,
              showTotal: (total, range) => `第 ${range[0]}-${range[1]} 条，共 ${total} 条`
            }}
            expandable={{
              expandedRowRender: (record: VulnerabilityDTO) => (
                <div style={{ padding: '16px', background: tokens.color.bg.muted, borderRadius: '4px' }}>
                  <Space direction="vertical" size="large" style={{ width: '100%' }}>
                    <div>
                      <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                        漏洞描述
                      </Title>
                      <Text>{record.description}</Text>
                    </div>

                    <div>
                      <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                        修复建议
                      </Title>
                      <Text type="success">{record.recommendation}</Text>
                    </div>

                    {record.aiAuditResult && (
                      <div>
                        <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                          AI审查结果
                        </Title>
                        <Text>{record.aiAuditResult}</Text>
                      </div>
                    )}

                    {record.aiAuditConclusion && (
                      <div>
                        <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                          AI审查结论
                        </Title>
                        <Text type="info">{record.aiAuditConclusion}</Text>
                      </div>
                    )}

                    <div>
                      <Title level={5} style={{ fontWeight: 600, marginBottom: '8px' }}>
                        漏洞详情
                      </Title>
                      <Space direction="vertical" size="small">
                        <Text>任务ID: {record.taskId}</Text>
                        <Text>项目ID: {record.projectId}</Text>
                        <Text>检测时间: {new Date(record.detectedTime).toLocaleString()}</Text>
                        {record.sourceLink && (
                          <Text>
                            源代码链接: <a href="#" onClick={(e) => { e.preventDefault(); viewSourceCode(record.sourceLink); }} style={ps.link}>
                              查看源码
                            </a>
                          </Text>
                        )}
                      </Space>
                    </div>
                  </Space>
                </div>
              )
            }}
            scroll={{ x: 'max-content' }}
          />
        )}
      </Card>

      <Modal
        title="添加漏洞"
        open={isCreateModalVisible}
        onCancel={() => setIsCreateModalVisible(false)}
        onOk={createVulnerability}
        confirmLoading={isCreating}
        okText="保存"
        cancelText="取消"
        width={760}
      >
        <Form form={form} layout="vertical" initialValues={{ severity: 'medium', status: 'open', line: 1, columnNumber: 1 }}>
          <Form.Item name="projectId" label="所属项目" rules={[{ required: true, message: '请选择所属项目' }]}>
            <Select placeholder="请选择项目">
              {projects.map(project => (
                <Option key={project.id} value={project.id}>{project.name}</Option>
              ))}
            </Select>
          </Form.Item>
          <Form.Item name="type" label="漏洞类型" rules={[{ required: true, message: '请输入漏洞类型' }]}>
            <Input placeholder="例如：SQL Injection" />
          </Form.Item>
          <Form.Item name="file" label="文件路径" rules={[{ required: true, message: '请输入文件路径' }]}>
            <Input placeholder="src/main/java/..." />
          </Form.Item>
          <Space style={{ width: '100%' }} size="middle">
            <Form.Item name="line" label="行号" style={{ flex: 1 }}>
              <Input type="number" min={1} />
            </Form.Item>
            <Form.Item name="columnNumber" label="列号" style={{ flex: 1 }}>
              <Input type="number" min={1} />
            </Form.Item>
            <Form.Item name="severity" label="严重程度" style={{ flex: 1 }} rules={[{ required: true }]}>
              <Select>
                <Option value="high">高</Option>
                <Option value="medium">中</Option>
                <Option value="low">低</Option>
              </Select>
            </Form.Item>
            <Form.Item name="status" label="状态" style={{ flex: 1 }} rules={[{ required: true }]}>
              <Select>
                <Option value="open">未处理</Option>
                <Option value="fixed">已修复</Option>
                <Option value="ignored">已忽略</Option>
              </Select>
            </Form.Item>
          </Space>
          <Form.Item name="description" label="漏洞描述" rules={[{ required: true, message: '请输入漏洞描述' }]}>
            <Input.TextArea rows={3} />
          </Form.Item>
          <Form.Item name="recommendation" label="修复建议" rules={[{ required: true, message: '请输入修复建议' }]}>
            <Input.TextArea rows={3} />
          </Form.Item>
        </Form>
      </Modal>

      {/* 源码查看模态框 */}
      <Modal
        title={`查看源码 - ${sourceCodeFileName} (第${sourceCodeLineNumber}行)`}
        open={isSourceCodeModalVisible}
        onCancel={handleCloseModal}
        footer={null}
        width={800}
      >
        <div style={{ padding: '16px' }}>
          {isLoadingSourceCode ? (
            <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: 200 }}>
              <Spin size="large" />
            </div>
          ) : (
            <pre style={{
              background: tokens.code.bg,
              color: tokens.color.text.primary,
              padding: '16px',
              borderRadius: '4px',
              maxHeight: '500px',
              overflowY: 'auto',
              fontSize: '14px',
              lineHeight: '1.5',
              border: `1px solid ${tokens.color.border.default}`,
            }}>
              <code>{sourceCode}</code>
            </pre>
          )}
        </div>
      </Modal>
    </div>
  );
};

export default Vulnerabilities;
