import React, { useState, useEffect, useMemo, useRef } from 'react';
import { 
  Card, 
  Table, 
  Button, 
  Modal, 
  Form, 
  Input, 
  Select, 
  Switch, 
  message, 
  Typography, 
  Space, 
  Popconfirm, 
  Tag,
  Divider,
  Tooltip,
  Collapse,
  Spin,
  Empty,
  Upload
} from 'antd';
import { 
  PlusOutlined, 
  EditOutlined, 
  DeleteOutlined, 
  ReloadOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  UploadOutlined,
  DownloadOutlined
} from '@ant-design/icons';
import type { UploadProps } from 'antd';
import { get, post, put, del, getToken } from '../utils/api';

const { Title, Text, Paragraph } = Typography;
const { Option } = Select;
const { TextArea } = Input;

// SAST规则类型选项
const RULE_TYPES = [
  { value: 'injection', label: '注入攻击' },
  { value: 'xss', label: '跨站脚本' },
  { value: 'csrf', label: '跨站请求伪造' },
  { value: 'auth', label: '认证漏洞' },
  { value: 'file_upload', label: '文件上传' },
  { value: 'command_injection', label: '命令注入' },
  { value: 'other', label: '其他' }
];

// 严重程度选项
const SEVERITY_LEVELS = [
  { value: 'CRITICAL', label: '严重', color: 'red' },
  { value: 'HIGH', label: '高危', color: 'orange' },
  { value: 'MEDIUM', label: '中危', color: 'yellow' },
  { value: 'LOW', label: '低危', color: 'blue' }
];

// SAST规则页面组件
const SastRules: React.FC = () => {
  const [rules, setRules] = useState<any[]>([]);
  const [codeQlRules, setCodeQlRules] = useState<any[]>([]);
  const [vulnerabilityTypes, setVulnerabilityTypes] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalVisible, setModalVisible] = useState(false);
  const [typeModalVisible, setTypeModalVisible] = useState(false);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [currentRule, setCurrentRule] = useState<any>(null);
  const [currentCodeQlRule, setCurrentCodeQlRule] = useState<any>(null);
  const [currentType, setCurrentType] = useState<any>(null);
  const [form] = Form.useForm();
  const [typeForm] = Form.useForm();
  const [messageApi, messageHolder] = message.useMessage();
  const [activeTab, setActiveTab] = useState('rules');
  const [patternInput, setPatternInput] = useState('');
  const [patternCandidates, setPatternCandidates] = useState<any[]>([]);
  const [candidateModalVisible, setCandidateModalVisible] = useState(false);
  const [patternLoading, setPatternLoading] = useState(false);
  const [codeqlPreviewVisible, setCodeqlPreviewVisible] = useState(false);
  const [codeqlPreviewText, setCodeqlPreviewText] = useState('');
  /** builtin：规则管理；codeql：仅 CodeQL 规则标签页展示 CodeQL 编辑 */
  const [ruleModalScope, setRuleModalScope] = useState<'builtin' | 'codeql'>('builtin');
  const [importMode, setImportMode] = useState<'overwrite' | 'add'>('overwrite');
  const importModeRef = useRef<'overwrite' | 'add'>('overwrite');
  const uploadTriggerRef = useRef<HTMLButtonElement | null>(null);

  // 获取规则列表
  const fetchRules = async () => {
    try {
      setLoading(true);
      const data = await get('/api/sast-rules');
      setRules(Array.isArray(data) ? data : []);
    } catch (error) {
      messageApi.error('获取规则列表失败');
    } finally {
      setLoading(false);
    }
  };

  // 获取CodeQL规则列表
  const fetchCodeQlRules = async () => {
    try {
      setLoading(true);
      const data = await get('/api/codeql-rules');
      setCodeQlRules(Array.isArray(data) ? data : []);
    } catch (error) {
      messageApi.error('获取CodeQL规则列表失败');
    } finally {
      setLoading(false);
    }
  };

  // 初始化默认规则
  const initializeDefaultRules = async () => {
    try {
      setLoading(true);
      const data = await post('/api/sast-rules/initialize', {});
      if (data.success) {
        messageApi.success('默认规则初始化成功');
        fetchRules();
      } else {
        messageApi.error('默认规则初始化失败');
      }
    } catch (error) {
      messageApi.error('默认规则初始化失败');
    } finally {
      setLoading(false);
    }
  };

  // 初始化默认CodeQL规则
  const initializeDefaultCodeQlRules = async () => {
    try {
      setLoading(true);
      const data = await post('/api/codeql-rules/initialize', {});
      if (data.success) {
        messageApi.success('默认CodeQL规则初始化成功');
        fetchCodeQlRules();
      } else {
        messageApi.error('默认CodeQL规则初始化失败');
      }
    } catch (error) {
      messageApi.error('默认CodeQL规则初始化失败');
    } finally {
      setLoading(false);
    }
  };

  // 初始化默认漏洞类型
  const initializeDefaultTypes = async () => {
    try {
      setLoading(true);
      const data = await post('/api/sast-rules/types/initialize', {});
      if (data.success) {
        messageApi.success('默认漏洞类型初始化成功');
        fetchVulnerabilityTypes();
      } else {
        messageApi.error(data.message || '默认漏洞类型初始化失败');
      }
    } catch (error) {
      messageApi.error('默认漏洞类型初始化失败');
    } finally {
      setLoading(false);
    }
  };

  // 打开添加规则模态框（规则管理）
  const showAddModal = () => {
    form.resetFields();
    setCurrentRule(null);
    setRuleModalScope('builtin');
    setModalVisible(true);
  };

  // 打开添加规则模态框（CodeQL 规则标签页）
  const showAddCodeqlModal = () => {
    form.resetFields();
    setCurrentCodeQlRule(null);
    setRuleModalScope('codeql');
    setModalVisible(true);
  };

  // 打开编辑规则模态框
  const showEditModal = (rule: any) => {
    if (activeTab === 'codeql') {
      setCurrentCodeQlRule(rule);
    } else {
      setCurrentRule(rule);
    }
    form.setFieldsValue(rule);
    setRuleModalScope(activeTab === 'codeql' ? 'codeql' : 'builtin');
    setModalVisible(true);
  };

  // 保存规则
  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      const payload = { ...values } as Record<string, any>;
      // 规则模式：去除字符串中的所有空格
      if (typeof payload.pattern === 'string') {
        payload.pattern = payload.pattern.replace(/\s+/g, '');
      }
      setConfirmLoading(true);
      
      let data;
      if (ruleModalScope === 'codeql') {
        // 处理CodeQL规则
        if (currentCodeQlRule) {
          // 更新CodeQL规则
          data = await put(`/api/codeql-rules/${currentCodeQlRule.id}`, payload);
        } else {
          // 新增CodeQL规则
          data = await post('/api/codeql-rules', payload);
        }
        messageApi.success(currentCodeQlRule ? 'CodeQL规则更新成功' : 'CodeQL规则创建成功');
        setModalVisible(false);
        fetchCodeQlRules();
      } else {
        // 处理普通SAST规则
        if (currentRule) {
          // 更新规则
          data = await put(`/api/sast-rules/${currentRule.id}`, payload);
        } else {
          // 新增规则
          data = await post('/api/sast-rules', payload);
        }
        messageApi.success(currentRule ? '规则更新成功' : '规则创建成功');
        setModalVisible(false);
        fetchRules();
      }
    } catch (error) {
      messageApi.error('保存失败，请检查表单数据');
    } finally {
      setConfirmLoading(false);
    }
  };

  const handleGeneratePattern = async (mode: 'code' | 'ai') => {
    const functionInput = form.getFieldValue('functionInput') || patternInput;
    if (!functionInput || !String(functionInput).trim()) {
      messageApi.warning('请先输入函数/调用代码');
      return;
    }
    try {
      setPatternLoading(true);
      const data = await post('/api/sast-rules/pattern/generate', { mode, functionInput });
      if (data.success) {
        const candidates = Array.isArray(data.candidates) ? data.candidates : [];
        setPatternCandidates(candidates);
        setCandidateModalVisible(true);
      } else {
        messageApi.error(data.message || '生成失败');
      }
    } catch (e) {
      messageApi.error('pattern 生成失败');
    } finally {
      setPatternLoading(false);
    }
  };

  const handleConfirmCandidate = (candidate: any) => {
    form.setFieldsValue({ pattern: candidate.pattern });
    messageApi.success('已应用候选 pattern');
    setCandidateModalVisible(false);
  };

  // 删除规则
  const handleDelete = async (id: number) => {
    try {
      setLoading(true);
      await del(`/api/sast-rules/${id}`);
      messageApi.success('规则删除成功');
      fetchRules();
    } catch (error) {
      messageApi.error('规则删除失败');
    } finally {
      setLoading(false);
    }
  };

  /** SAST「规则管理」列表行开关：始终走 /api/sast-rules，与 CodeQL 无关 */
  const handleToggleSastRuleStatus = async (id: number, enabled: boolean) => {
    try {
      setLoading(true);
      await put(`/api/sast-rules/${id}/status`, { enabled });
      messageApi.success(enabled ? '规则已启用' : '规则已禁用');
      await fetchRules();
    } catch (error) {
      messageApi.error('状态更新失败');
    } finally {
      setLoading(false);
    }
  };

  /** CodeQL 规则列表行开关：始终走 /api/codeql-rules，与 SAST 无关 */
  const handleToggleCodeQlRuleStatus = async (id: number, enabled: boolean) => {
    try {
      setLoading(true);
      await put(`/api/codeql-rules/${id}/status`, { enabled });
      messageApi.success(enabled ? 'CodeQL规则已启用' : 'CodeQL规则已禁用');
      await fetchCodeQlRules();
    } catch (error) {
      messageApi.error('状态更新失败');
    } finally {
      setLoading(false);
    }
  };

  /** 仅批量更新 SAST 内置规则（规则管理标签页），不修改 CodeQL 规则 */
  const handleBulkToggleSastRules = async (enabled: boolean) => {
    const targets = rules.filter((r) => r.enabled !== enabled);
    if (targets.length === 0) {
      messageApi.info(enabled ? '所有 SAST 规则已处于开启状态' : '所有 SAST 规则已处于关闭状态');
      return;
    }
    try {
      setLoading(true);
      await Promise.all(
        targets.map((r) => put(`/api/sast-rules/${r.id}/status`, { enabled }))
      );
      messageApi.success(enabled ? '已全部开启 SAST 规则' : '已全部关闭 SAST 规则');
      await fetchRules();
    } catch (error) {
      messageApi.error('批量更新规则状态失败');
    } finally {
      setLoading(false);
    }
  };

  const handleExportRules = async () => {
    try {
      const token = getToken();
      const response = await fetch('/api/sast-rules/export', {
        method: 'GET',
        headers: {
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
      });
      if (!response.ok) {
        throw new Error(`导出失败: ${response.status}`);
      }
      const data = await response.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: 'application/json;charset=utf-8',
      });
      const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
      const fileName = `sast-rules-${timestamp}.json`;
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = fileName;
      link.click();
      window.URL.revokeObjectURL(url);
      messageApi.success('规则导出成功');
    } catch (error) {
      messageApi.error('规则导出失败');
    }
  };

  const importUploadProps: UploadProps = {
    maxCount: 1,
    showUploadList: false,
    accept: '.json,application/json',
    customRequest: async (options) => {
      const { file, onSuccess, onError } = options;
      const token = getToken();
      const formData = new FormData();
      formData.append('file', file as File);
      formData.append('mode', importModeRef.current);
      try {
        const response = await fetch('/api/sast-rules/import', {
          method: 'POST',
          headers: {
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: formData,
        });
        const data = await response.json();
        if (!response.ok || !data.success) {
          throw new Error(data.message || '导入失败');
        }
        const modeLabel = importModeRef.current === 'add' ? '跳过已存在' : '覆盖';
        const summary = `新增 ${data.created || 0}，更新 ${data.updated || 0}，跳过 ${data.skipped || 0}`;
        messageApi.success(`规则导入成功（策略：${modeLabel}，${summary}）`);
        if (Array.isArray(data.errors) && data.errors.length > 0) {
          messageApi.warning(`部分记录导入失败：${data.errors[0]}`);
        }
        await fetchRules();
        onSuccess?.(data as any);
      } catch (err) {
        messageApi.error((err as Error).message || '规则导入失败');
        onError?.(err as Error);
      }
    },
  };

  // 删除CodeQL规则
  const handleDeleteCodeQlRule = async (id: number) => {
    try {
      setLoading(true);
      await del(`/api/codeql-rules/${id}`);
      messageApi.success('CodeQL规则删除成功');
      fetchCodeQlRules();
    } catch (error) {
      messageApi.error('CodeQL规则删除失败');
    } finally {
      setLoading(false);
    }
  };

  // 获取漏洞类型列表
  const fetchVulnerabilityTypes = async () => {
    try {
      setLoading(true);
      const data = await get('/api/sast-rules/types');
      if (data.success) {
        setVulnerabilityTypes(data.data || []);
      } else {
        messageApi.error('获取漏洞类型失败');
      }
    } catch (error) {
      messageApi.error('获取漏洞类型失败');
    } finally {
      setLoading(false);
    }
  };

  // 打开添加漏洞类型模态框
  const showAddTypeModal = () => {
    typeForm.resetFields();
    setCurrentType(null);
    setTypeModalVisible(true);
  };

  // 打开编辑漏洞类型模态框
  const showEditTypeModal = (type: any) => {
    setCurrentType(type);
    typeForm.setFieldsValue(type);
    setTypeModalVisible(true);
  };

  // 保存漏洞类型
  const handleSaveType = async () => {
    try {
      const values = await typeForm.validateFields();
      setConfirmLoading(true);
      
      let data;
      if (currentType) {
        // 更新漏洞类型
        data = await put(`/api/sast-rules/types/${currentType.id}`, values);
      } else {
        // 新增漏洞类型
        data = await post('/api/sast-rules/types', values);
      }
      messageApi.success(currentType ? '漏洞类型更新成功' : '漏洞类型创建成功');
      setTypeModalVisible(false);
      fetchVulnerabilityTypes();
    } catch (error) {
      messageApi.error('保存失败，请检查表单数据');
    } finally {
      setConfirmLoading(false);
    }
  };

  // 删除漏洞类型
  const handleDeleteType = async (id: number) => {
    try {
      setLoading(true);
      await del(`/api/sast-rules/types/${id}`);
      messageApi.success('漏洞类型删除成功');
      fetchVulnerabilityTypes();
    } catch (error) {
      messageApi.error('漏洞类型删除失败');
    } finally {
      setLoading(false);
    }
  };

  // 切换漏洞类型状态
  const handleToggleTypeStatus = async (id: number, enabled: boolean) => {
    try {
      setLoading(true);
      await put(`/api/sast-rules/types/${id}/status`, { enabled });
      messageApi.success(enabled ? '漏洞类型已启用' : '漏洞类型已禁用');
      fetchVulnerabilityTypes();
    } catch (error) {
      messageApi.error('状态更新失败');
    } finally {
      setLoading(false);
    }
  };

  // 获取严重程度标签
  const getSeverityTag = (severity: string) => {
    const level = SEVERITY_LEVELS.find(l => l.value === severity);
    if (level) {
      return <Tag color={level.color}>{level.label}</Tag>;
    }
    return <Tag>{severity}</Tag>;
  };

  // 获取规则类型标签
  const getRuleTypeTag = (ruleType: string) => {
    const type = vulnerabilityTypes.find(t => t.typeName === ruleType);
    if (type) {
      return <Tag color="blue">{type.typeName}</Tag>;
    }
    return <Tag>{ruleType}</Tag>;
  };

  // 获取启用状态标签
  const getStatusTag = (enabled: boolean) => {
    if (enabled) {
      return <Tag color="green"><CheckCircleOutlined /> 启用</Tag>;
    }
    return <Tag color="gray"><CloseCircleOutlined /> 禁用</Tag>;
  };

  /** 按规则类型分组（规则管理列表），顺序与 RULE_TYPES 一致，未知类型按名称排序，未设置类型置底 */
  const groupedSastRules = useMemo(() => {
    const UNCATEGORIZED = '__uncategorized__';
    const map = new Map<string, any[]>();
    for (const r of rules) {
      const raw = r?.ruleType;
      const key =
        raw != null && String(raw).trim() !== '' ? String(raw) : UNCATEGORIZED;
      if (!map.has(key)) map.set(key, []);
      map.get(key)!.push(r);
    }
    const typeOrder = RULE_TYPES.map((t) => t.value);
    const keys = Array.from(map.keys());
    keys.sort((a, b) => {
      if (a === UNCATEGORIZED) return 1;
      if (b === UNCATEGORIZED) return -1;
      const ai = typeOrder.indexOf(a);
      const bi = typeOrder.indexOf(b);
      const aKnown = ai !== -1;
      const bKnown = bi !== -1;
      if (aKnown && bKnown) return ai - bi;
      if (aKnown) return -1;
      if (bKnown) return 1;
      return a.localeCompare(b);
    });
    return keys.map((key) => ({
      key,
      ruleTypeRaw: key === UNCATEGORIZED ? '' : key,
      items: map.get(key)!,
    }));
  }, [rules]);

  // 表格列配置
  const columns = [
    {
      title: '规则名称',
      dataIndex: 'ruleName',
      key: 'ruleName',
      width: 200,
      render: (text: string) => <Text strong>{text}</Text>
    },
    {
      title: '规则类型',
      dataIndex: 'ruleType',
      key: 'ruleType',
      width: 120,
      render: (text: string) => getRuleTypeTag(text)
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      render: (text: string) => getSeverityTag(text)
    },
    {
      title: '规则模式',
      dataIndex: 'pattern',
      key: 'pattern',
      ellipsis: true,
      render: (text: string, record: any) => {
        const hasCodeql =
          typeof record?.codeqlQuery === 'string' && record.codeqlQuery.trim().length > 0;
        const placeholder = text === '^$' || text === '.*';
        if (hasCodeql && placeholder) {
          return (
            <Tooltip title="CodeQL 查询请在「CodeQL 规则」标签页查看与编辑">
              <Text type="secondary">（已迁至 CodeQL 规则）</Text>
            </Tooltip>
          );
        }
        return (
          <Tooltip title={text}>
            <Text code>{text}</Text>
          </Tooltip>
        );
      }
    },
    {
      title: '描述',
      dataIndex: 'ruleDescription',
      key: 'ruleDescription',
      ellipsis: true,
      render: (text: string) => (
        <Tooltip title={text}>
          <Text type="secondary">{text}</Text>
        </Tooltip>
      )
    },
    {
      title: '状态',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 100,
      render: (enabled: boolean, record: any) => (
        <Switch 
          checked={enabled} 
          onChange={(checked) => handleToggleSastRuleStatus(record.id, checked)} 
        />
      )
    },
    {
      title: '操作',
      key: 'action',
      width: 150,
      render: (_: any, record: any) => (
        <Space size="middle">
          <Button 
            type="primary" 
            icon={<EditOutlined />} 
            size="small" 
            onClick={() => showEditModal(record)} 
          />
          <Popconfirm
            title="确认删除"
            description="确定要删除此规则吗？"
            onConfirm={() => handleDelete(record.id)}
            okText="确认"
            cancelText="取消"
          >
            <Button 
              danger 
              icon={<DeleteOutlined />} 
              size="small" 
            />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  const columnsWithoutRuleType = columns.filter((c) => c.key !== 'ruleType');

  const showCodeqlPreview = (query: string) => {
    setCodeqlPreviewText(query || '');
    setCodeqlPreviewVisible(true);
  };

  const codeqlColumns = [
    {
      title: '规则名称',
      dataIndex: 'ruleName',
      key: 'ruleName',
      width: 220,
      render: (text: string) => <Text strong>{text}</Text>
    },
    {
      title: '规则类型',
      dataIndex: 'ruleType',
      key: 'ruleType',
      width: 120,
      render: (text: string) => getRuleTypeTag(text)
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 120,
      render: (text: string) => getSeverityTag(text)
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 90,
      render: (enabled: boolean, record: any) => (
        <Switch
          checked={enabled}
          onChange={(checked) => handleToggleCodeQlRuleStatus(record.id, checked)}
        />
      )
    },
    {
      title: 'CodeQL 语句',
      dataIndex: 'codeqlQuery',
      key: 'codeqlQuery',
      render: (text: string) => (
        <Space>
          <Tooltip title={text}>
            <Text code ellipsis style={{ maxWidth: 420, display: 'inline-block' }}>
              {text || '未配置'}
            </Text>
          </Tooltip>
          <Button size="small" onClick={() => showCodeqlPreview(text || '')}>
            查看全文
          </Button>
        </Space>
      )
    },
    {
      title: '操作',
      key: 'action',
      width: 150,
      render: (_: any, record: any) => (
        <Space size="middle">
          <Button
            type="primary"
            icon={<EditOutlined />}
            size="small"
            onClick={() => showEditModal(record)}
          >
            编辑
          </Button>
          <Popconfirm
            title="确认删除"
            description="确定要删除此CodeQL规则吗？"
            onConfirm={() => handleDeleteCodeQlRule(record.id)}
            okText="确认"
            cancelText="取消"
          >
            <Button
              danger
              icon={<DeleteOutlined />}
              size="small"
            />
          </Popconfirm>
        </Space>
      )
    },
  ];

  // 初始化
  useEffect(() => {
    fetchRules();
    fetchCodeQlRules();
    fetchVulnerabilityTypes();
  }, []);

  // 标签页切换时重新获取数据
  useEffect(() => {
    if (activeTab === 'codeql') {
      fetchCodeQlRules();
    } else if (activeTab === 'rules') {
      fetchRules();
    } else if (activeTab === 'types') {
      fetchVulnerabilityTypes();
    }
  }, [activeTab]);

  // 漏洞类型表格列配置
  const typeColumns = [
    {
      title: '类型名称',
      dataIndex: 'typeName',
      key: 'typeName',
      width: 200,
      render: (text: string) => <Text strong>{text}</Text>
    },
    {
      title: '类型描述',
      dataIndex: 'typeDescription',
      key: 'typeDescription',
      ellipsis: true,
      render: (text: string) => (
        <Tooltip title={text}>
          <Text type="secondary">{text}</Text>
        </Tooltip>
      )
    },
    {
      title: '状态',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 100,
      render: (enabled: boolean, record: any) => (
        <Switch 
          checked={enabled} 
          onChange={(checked) => handleToggleTypeStatus(record.id, checked)} 
        />
      )
    },
    {
      title: '操作',
      key: 'action',
      width: 150,
      render: (_: any, record: any) => (
        <Space size="middle">
          <Button 
            type="primary" 
            icon={<EditOutlined />} 
            size="small" 
            onClick={() => showEditTypeModal(record)} 
          />
          <Popconfirm
            title="确认删除"
            description="确定要删除此漏洞类型吗？"
            onConfirm={() => handleDeleteType(record.id)}
            okText="确认"
            cancelText="取消"
          >
            <Button 
              danger 
              icon={<DeleteOutlined />} 
              size="small" 
            />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: '20px' }}>
      {messageHolder}
      <Title level={2} style={{ fontWeight: 700, marginBottom: '32px' }}>
        SAST规则配置
      </Title>
      
      {/* 标签页 */}
      <div style={{ marginBottom: '24px' }}>
        <Space size="middle" style={{ marginBottom: '16px' }}>
          <Button 
            type={activeTab === 'rules' ? 'primary' : 'default'}
            onClick={() => setActiveTab('rules')}
          >
            规则管理
          </Button>
          <Button 
            type={activeTab === 'types' ? 'primary' : 'default'}
            onClick={() => setActiveTab('types')}
          >
            漏洞类型管理
          </Button>
          <Button
            type={activeTab === 'codeql' ? 'primary' : 'default'}
            onClick={() => setActiveTab('codeql')}
          >
            CodeQL 规则
          </Button>
        </Space>
      </div>
      
      {/* 规则管理 */}
      {activeTab === 'rules' && (
        <>
          {/* 规则管理卡片 */}
          <Card 
            hoverable 
            style={{ borderRadius: '8px', marginBottom: '24px' }}
            title={<Text strong>规则管理</Text>}
            extra={
              <Space wrap>
                <Button 
                  icon={<ReloadOutlined />} 
                  onClick={fetchRules}
                  loading={loading}
                >
                  刷新
                </Button>
                <Button
                  onClick={() => handleBulkToggleSastRules(true)}
                  loading={loading}
                >
                  全部开启
                </Button>
                <Popconfirm
                  title="确认全部关闭？"
                  description="将关闭当前列表中所有 SAST 规则，不影响 CodeQL 规则。"
                  onConfirm={() => handleBulkToggleSastRules(false)}
                  okText="确认"
                  cancelText="取消"
                >
                  <Button loading={loading}>全部关闭</Button>
                </Popconfirm>
                <Button 
                  type="primary" 
                  icon={<PlusOutlined />} 
                  onClick={showAddModal}
                >
                  添加规则
                </Button>
                <Button 
                  icon={<PlusOutlined />} 
                  onClick={initializeDefaultRules}
                >
                  初始化默认规则
                </Button>
                <Button
                  icon={<DownloadOutlined />}
                  onClick={handleExportRules}
                >
                  导出规则
                </Button>
                <Space.Compact>
                  <Select
                    value={importMode}
                    style={{ width: 120 }}
                    onChange={(value) => {
                      const selected = value as 'overwrite' | 'add';
                      setImportMode(selected);
                      importModeRef.current = selected;
                      // 选中策略后立即弹出文件选择器
                      setTimeout(() => uploadTriggerRef.current?.click(), 0);
                    }}
                    options={[
                      { value: 'overwrite', label: '覆盖' },
                      { value: 'add', label: '跳过已存在' },
                    ]}
                  />
                  <Upload {...importUploadProps}>
                    <Button ref={uploadTriggerRef} icon={<UploadOutlined />}>导入规则</Button>
                  </Upload>
                </Space.Compact>
                <Tooltip title="覆盖：同名规则会更新；跳过已存在：同名规则会跳过，仅新增不存在规则。">
                  <Text type="secondary">覆盖策略</Text>
                </Tooltip>
              </Space>
            }
          >
            <Paragraph type="secondary" style={{ marginBottom: '24px' }}>
              这里可以配置SAST静态代码分析规则，包括添加、编辑、删除和启用/禁用规则。
            </Paragraph>
            
            <Divider titlePlacement="left">规则列表</Divider>
            
            <Spin spinning={loading}>
              {rules.length === 0 && !loading ? (
                <Empty description="暂无规则" />
              ) : rules.length > 0 ? (
                <Collapse
                  bordered={false}
                  defaultActiveKey={groupedSastRules.map((g) => g.key)}
                  style={{ background: 'transparent' }}
                  items={groupedSastRules.map((g) => ({
                    key: g.key,
                    label: (
                      <Space wrap>
                        {g.ruleTypeRaw ? (
                          getRuleTypeTag(g.ruleTypeRaw)
                        ) : (
                          <Tag color="default">未设置类型</Tag>
                        )}
                        <Text type="secondary">（{g.items.length} 条）</Text>
                      </Space>
                    ),
                    children: (
                      <Table
                        columns={columnsWithoutRuleType}
                        dataSource={g.items}
                        rowKey="id"
                        pagination={{
                          pageSize: 10,
                          showSizeChanger: true,
                          showTotal: (total) => `本组共 ${total} 条规则`,
                        }}
                        locale={{ emptyText: '暂无规则' }}
                      />
                    ),
                  }))}
                />
              ) : null}
            </Spin>
          </Card>
          
          {/* 规则配置说明卡片 */}
          <Card 
            hoverable 
            style={{ borderRadius: '8px' }}
            title={<Text strong>规则配置说明</Text>}
          >
            <Title level={5}>规则字段说明</Title>
            <ul style={{ marginBottom: '24px' }}>
              <li>规则名称：规则的唯一标识符，用于区分不同的规则</li>
              <li>规则类型：规则所属的类别，如注入攻击、XSS等</li>
              <li>严重程度：漏洞的严重程度，分为严重、高危、中危、低危</li>
              <li>规则模式：用于匹配代码中漏洞的正则表达式或模式</li>
              <li>描述：规则的详细说明，包括漏洞原理和修复建议</li>
              <li>启用状态：控制规则是否在审计时生效</li>
            </ul>
            
            <Title level={5}>默认规则</Title>
            <Paragraph>
              系统提供了一些默认的规则，包括SQL注入检测、XSS攻击检测、命令注入检测等。
              点击"初始化默认规则"按钮可以添加这些默认规则。
            </Paragraph>
          </Card>
        </>
      )}
      
      {/* 漏洞类型管理 */}
      {activeTab === 'types' && (
        <>
          {/* 漏洞类型管理卡片 */}
          <Card 
            hoverable 
            style={{ borderRadius: '8px', marginBottom: '24px' }}
            title={<Text strong>漏洞类型管理</Text>}
            extra={
              <Space>
                <Button 
                  icon={<ReloadOutlined />} 
                  onClick={fetchVulnerabilityTypes}
                  loading={loading}
                >
                  刷新
                </Button>
                <Button 
                  type="primary" 
                  icon={<PlusOutlined />} 
                  onClick={showAddTypeModal}
                >
                  添加漏洞类型
                </Button>
                <Button 
                  icon={<PlusOutlined />} 
                  onClick={initializeDefaultTypes}
                >
                  初始化默认漏洞类型
                </Button>
              </Space>
            }
          >
            <Paragraph type="secondary" style={{ marginBottom: '24px' }}>
              这里可以管理SAST静态代码分析中使用的漏洞类型，包括添加、编辑、删除和启用/禁用漏洞类型。
            </Paragraph>
            
            <Divider titlePlacement="left">漏洞类型列表</Divider>
            
            <Table 
              columns={typeColumns} 
              dataSource={vulnerabilityTypes} 
              rowKey="id" 
              loading={loading}
              pagination={{
                pageSize: 10,
                showSizeChanger: true,
                showTotal: (total) => `共 ${total} 条漏洞类型`
              }}
            />
          </Card>
          
          {/* 漏洞类型配置说明卡片 */}
          <Card 
            hoverable 
            style={{ borderRadius: '8px' }}
            title={<Text strong>漏洞类型配置说明</Text>}
          >
            <Title level={5}>漏洞类型字段说明</Title>
            <ul style={{ marginBottom: '24px' }}>
              <li>类型名称：漏洞类型的唯一标识符，用于区分不同的漏洞类型</li>
              <li>类型描述：漏洞类型的详细说明，包括漏洞原理和特征</li>
              <li>启用状态：控制漏洞类型是否在审计时生效</li>
            </ul>
            
            <Title level={5}>使用建议</Title>
            <Paragraph>
              漏洞类型是SAST规则分类的基础，建议根据常见的安全漏洞类型进行分类，
              如注入攻击、跨站脚本、认证漏洞等。合理的漏洞类型分类有助于更好地组织和管理SAST规则。
            </Paragraph>
          </Card>
        </>
      )}

      {/* CodeQL 规则 */}
      {activeTab === 'codeql' && (
        <>
          {/* CodeQL规则管理卡片 */}
          <Card
            hoverable
            style={{ borderRadius: '8px', marginBottom: '24px' }}
            title={<Text strong>CodeQL 规则</Text>}
            extra={
              <Space>
                <Button
                  icon={<ReloadOutlined />}
                  onClick={fetchCodeQlRules}
                  loading={loading}
                >
                  刷新
                </Button>
                <Button
                  type="primary"
                  icon={<PlusOutlined />}
                  onClick={showAddCodeqlModal}
                >
                  添加 CodeQL 规则
                </Button>
                <Button
                  icon={<PlusOutlined />}
                  onClick={initializeDefaultCodeQlRules}
                >
                  初始化默认规则
                </Button>
              </Space>
            }
          >
            <Paragraph type="secondary" style={{ marginBottom: '24px' }}>
              在此管理 CodeQL 查询语句（QL/QLS）。点击「编辑」或「添加 CodeQL 规则」在弹窗中维护完整文本。
            </Paragraph>

            <Divider titlePlacement="left">CodeQL 规则列表</Divider>

            <Table
              columns={codeqlColumns}
              dataSource={codeQlRules}
              rowKey="id"
              loading={loading}
              locale={{ emptyText: '暂无 CodeQL 规则' }}
              pagination={{
                pageSize: 10,
                showSizeChanger: true,
                showTotal: (total) => `共 ${total} 条 CodeQL 规则`
              }}
            />
          </Card>
          
          {/* CodeQL规则配置说明卡片 */}
          <Card
            hoverable
            style={{ borderRadius: '8px' }}
            title={<Text strong>CodeQL规则配置说明</Text>}
          >
            <Title level={5}>规则字段说明</Title>
            <ul style={{ marginBottom: '24px' }}>
              <li>规则名称：规则的唯一标识符，用于区分不同的规则</li>
              <li>规则类型：规则所属的类别，如注入攻击、XSS等</li>
              <li>严重程度：漏洞的严重程度，分为严重、高危、中危、低危</li>
              <li>CodeQL查询语句：用于检测漏洞的CodeQL查询语句</li>
              <li>描述：规则的详细说明，包括漏洞原理和修复建议</li>
              <li>启用状态：控制规则是否在审计时生效</li>
            </ul>
            
            <Title level={5}>默认规则</Title>
            <Paragraph>
              系统提供了一些默认的CodeQL规则，包括SQL注入检测、XSS攻击检测等。
              点击"初始化默认规则"按钮可以添加这些默认规则。
            </Paragraph>
          </Card>
        </>
      )}
      
      {/* 添加/编辑规则模态框 */}
      <Modal
        title={
          ruleModalScope === 'codeql'
            ? currentCodeQlRule
              ? '编辑 CodeQL 规则'
              : '添加 CodeQL 规则'
            : currentRule
              ? '编辑规则'
              : '添加规则'
        }
        open={modalVisible}
        onOk={handleSave}
        onCancel={() => setModalVisible(false)}
        confirmLoading={confirmLoading}
        width={ruleModalScope === 'codeql' ? 720 : 600}
      >
        <Form
          form={form}
          layout="vertical"
        >
          <Form.Item
            name="ruleName"
            label="规则名称"
            rules={[{ required: true, message: '请输入规则名称' }]}
          >
            <Input placeholder="请输入规则名称" />
          </Form.Item>
          
          <Form.Item
            name="ruleType"
            label="规则类型"
            rules={[{ required: true, message: '请选择规则类型' }]}
          >
            <Select placeholder="请选择规则类型">
              {vulnerabilityTypes.map(type => (
                <Option key={type.id} value={type.typeName}>{type.typeName}</Option>
              ))}
            </Select>
          </Form.Item>
          
          <Form.Item
            name="severity"
            label="严重程度"
            rules={[{ required: true, message: '请选择严重程度' }]}
          >
            <Select placeholder="请选择严重程度">
              {SEVERITY_LEVELS.map(level => (
                <Option key={level.value} value={level.value}>{level.label}</Option>
              ))}
            </Select>
          </Form.Item>

          {ruleModalScope === 'codeql' && (
            <Form.Item
              name="codeqlQuery"
              label="CodeQL 查询语句"
              rules={[
                {
                  required: !currentCodeQlRule,
                  message: '请输入 CodeQL 查询语句',
                },
              ]}
              extra="完整 QL 或 QLS 文本；保存后将出现在下方 CodeQL 规则列表中。"
            >
              <TextArea
                rows={10}
                placeholder="请输入完整 CodeQL 查询语句（QL/QLS 文本）"
              />
            </Form.Item>
          )}

          {ruleModalScope === 'builtin' && (
            <>
              <Form.Item
                name="pattern"
                label="规则模式"
                rules={[
                  {
                    required: true,
                    message: '请输入规则模式',
                  },
                ]}
              >
                <Input placeholder="请输入规则模式（正则表达式）" />
              </Form.Item>
              <Form.Item
                name="functionInput"
                label="函数输入（用于生成pattern）"
              >
                <TextArea
                  rows={3}
                  placeholder="例如：java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process; 或 Runtime.getRuntime().exec(cmd)"
                  onChange={(e) => setPatternInput(e.target.value)}
                />
              </Form.Item>
              <Form.Item>
                <Space>
                  <Button loading={patternLoading} onClick={() => handleGeneratePattern('code')}>
                    代码方式生成
                  </Button>
                  <Button loading={patternLoading} type="primary" onClick={() => handleGeneratePattern('ai')}>
                    AI方式生成
                  </Button>
                </Space>
              </Form.Item>
            </>
          )}
          
          <Form.Item
            name="ruleDescription"
            label="规则描述"
          >
            <TextArea 
              rows={4} 
              placeholder="请输入规则描述，包括漏洞原理和修复建议" 
            />
          </Form.Item>
          
          <Form.Item
            name="enabled"
            label="启用状态"
            valuePropName="checked"
          >
            <Switch defaultChecked />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="确认生成结果"
        open={candidateModalVisible}
        onCancel={() => setCandidateModalVisible(false)}
        footer={null}
        width={760}
      >
        <Paragraph type="secondary">
          请选择一个候选结果作为最终 pattern：
        </Paragraph>
        <Table
          rowKey={(record, idx) => `${record.pattern}-${idx}`}
          size="small"
          pagination={false}
          dataSource={patternCandidates}
          columns={[
            {
              title: 'Pattern',
              dataIndex: 'pattern',
              key: 'pattern',
              render: (text: string) => <Text code>{text}</Text>,
            },
            {
              title: '来源',
              dataIndex: 'source',
              key: 'source',
              width: 90,
              render: (text: string) => <Tag color={text === 'ai' ? 'purple' : 'blue'}>{text}</Tag>,
            },
            {
              title: '置信度',
              dataIndex: 'confidence',
              key: 'confidence',
              width: 90,
              render: (v: number) => `${v}%`,
            },
            {
              title: '说明',
              dataIndex: 'reason',
              key: 'reason',
            },
            {
              title: '操作',
              key: 'action',
              width: 100,
              render: (_: any, record: any) => (
                <Button type="link" onClick={() => handleConfirmCandidate(record)}>
                  使用
                </Button>
              ),
            },
          ]}
        />
      </Modal>

      <Modal
        title="CodeQL 语句全文"
        open={codeqlPreviewVisible}
        onCancel={() => setCodeqlPreviewVisible(false)}
        footer={null}
        width={900}
      >
        <TextArea value={codeqlPreviewText} autoSize={{ minRows: 14, maxRows: 24 }} readOnly />
      </Modal>
      
      {/* 添加/编辑漏洞类型模态框 */}
      <Modal
        title={currentType ? '编辑漏洞类型' : '添加漏洞类型'}
        open={typeModalVisible}
        onOk={handleSaveType}
        onCancel={() => setTypeModalVisible(false)}
        confirmLoading={confirmLoading}
        width={600}
      >
        <Form
          form={typeForm}
          layout="vertical"
        >
          <Form.Item
            name="typeName"
            label="类型名称"
            rules={[{ required: true, message: '请输入类型名称' }]}
          >
            <Input placeholder="请输入类型名称" />
          </Form.Item>
          
          <Form.Item
            name="typeDescription"
            label="类型描述"
          >
            <TextArea 
              rows={4} 
              placeholder="请输入类型描述，包括漏洞原理和特征" 
            />
          </Form.Item>
          
          <Form.Item
            name="enabled"
            label="启用状态"
            valuePropName="checked"
          >
            <Switch defaultChecked />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default SastRules;