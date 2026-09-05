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
import { VERDICT_META, resolveFindingVerdict } from '../utils/verdictDisplay';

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

const GO_RULE_KEYS = [
  {
    value: 'go-sql-injection',
    label: 'go-sql-injection',
    ruleName: 'Go SQL注入检测',
    ruleType: 'SQL_INJECTION',
    typeLabel: 'SQL注入',
    severity: 'CRITICAL',
    description: '检测用户输入拼接进入 database/sql Query/Exec 的 SQL 注入风险',
  },
  {
    value: 'go-command-injection',
    label: 'go-command-injection',
    ruleName: 'Go 命令注入检测',
    ruleType: 'COMMAND_INJECTION',
    typeLabel: '命令注入',
    severity: 'CRITICAL',
    description: '检测用户输入进入 os/exec 命令或 shell -c 的命令注入风险',
  },
  {
    value: 'go-path-traversal',
    label: 'go-path-traversal',
    ruleName: 'Go 路径遍历检测',
    ruleType: 'PATH_TRAVERSAL',
    typeLabel: '路径遍历',
    severity: 'HIGH',
    description: '检测用户输入进入 os.ReadFile/Open/Stat 或 http.ServeFile 的路径遍历风险',
  },
  {
    value: 'go-ssrf',
    label: 'go-ssrf',
    ruleName: 'Go SSRF检测',
    ruleType: 'SSRF',
    typeLabel: 'SSRF',
    severity: 'HIGH',
    description: '检测 HTTP 输入进入服务端出站请求 URL 的 SSRF 风险',
  },
  {
    value: 'go-insecure-tls',
    label: 'go-insecure-tls',
    ruleName: 'Go 不安全TLS配置',
    ruleType: 'INSECURE_TLS_CONFIG',
    typeLabel: '不安全TLS配置',
    severity: 'HIGH',
    description: '检测 tls.Config.InsecureSkipVerify=true 导致的证书校验绕过风险',
  },
  {
    value: 'go-hardcoded-credential',
    label: 'go-hardcoded-credential',
    ruleName: 'Go 硬编码凭证检测',
    ruleType: 'HARDCODED_CREDENTIALS',
    typeLabel: '硬编码凭证',
    severity: 'HIGH',
    description: '检测 Go 源码中的硬编码口令、令牌、密钥和典型云访问密钥',
  },
  {
    value: 'go-weak-crypto',
    label: 'go-weak-crypto',
    ruleName: 'Go 弱加密检测',
    ruleType: 'INSECURE_ENCRYPTION',
    typeLabel: '不安全加密',
    severity: 'MEDIUM',
    description: '检测 MD5、SHA-1、DES、RC4 等弱加密或弱哈希使用',
  },
  {
    value: 'go-weak-random',
    label: 'go-weak-random',
    ruleName: 'Go 弱随机数检测',
    ruleType: 'WEAK_RANDOMNESS',
    typeLabel: '弱随机数',
    severity: 'HIGH',
    description: '检测 math/rand 被用于 token、session、nonce 等安全敏感值',
  },
  {
    value: 'go-jwt-auth-bypass',
    label: 'go-jwt-auth-bypass',
    ruleName: 'Go JWT鉴权绕过检测',
    ruleType: 'JWT_AUTH_BYPASS',
    typeLabel: 'JWT鉴权绕过',
    severity: 'HIGH',
    description: '检测 JWT 解析缺少签名算法白名单或显式接受 none 签名算法',
  },
  {
    value: 'go-auth-middleware-bypass',
    label: 'go-auth-middleware-bypass',
    ruleName: 'Go 鉴权中间件绕过检测',
    ruleType: 'AUTH_BYPASS',
    typeLabel: '鉴权绕过',
    severity: 'HIGH',
    description: '检测认证失败后写入 401/403 响应但仍继续执行后续 handler 的风险',
  }
];

const GO_RULE_TYPES = GO_RULE_KEYS.map(rule => ({
  value: rule.ruleType,
  label: rule.typeLabel,
}));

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
  const [goRules, setGoRules] = useState<any[]>([]);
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
  const [javaDeepPreviewVisible, setJavaDeepPreviewVisible] = useState(false);
  const [javaDeepPreviewLoading, setJavaDeepPreviewLoading] = useState(false);
  const [javaDeepPreviewResult, setJavaDeepPreviewResult] = useState<any>(null);
  /** builtin：规则管理；codeql：仅 CodeQL 规则标签页展示 CodeQL 编辑 */
  const [ruleModalScope, setRuleModalScope] = useState<'builtin' | 'codeql'>('builtin');
  const [ruleFormLanguage, setRuleFormLanguage] = useState<'java' | 'go'>('java');
  const [importMode, setImportMode] = useState<'overwrite' | 'add'>('overwrite');
  const importModeRef = useRef<'overwrite' | 'add'>('overwrite');
  const uploadTriggerRef = useRef<HTMLButtonElement | null>(null);

  // 获取规则列表
  const fetchRules = async () => {
    try {
      setLoading(true);
      const data = await get('/api/sast-rules?language=java');
      setRules(Array.isArray(data) ? data : []);
    } catch (error) {
      messageApi.error('获取规则列表失败');
    } finally {
      setLoading(false);
    }
  };

  const fetchGoRules = async () => {
    try {
      setLoading(true);
      const data = await get('/api/sast-rules?language=go');
      setGoRules(Array.isArray(data) ? data : []);
    } catch (error) {
      messageApi.error('获取Go规则列表失败');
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

  const initializeDefaultGoRules = async () => {
    try {
      setLoading(true);
      const data = await post('/api/sast-rules/initialize-go', {});
      if (data.success) {
        messageApi.success('默认Go规则初始化成功');
        fetchGoRules();
      } else {
        messageApi.error('默认Go规则初始化失败');
      }
    } catch (error) {
      messageApi.error('默认Go规则初始化失败');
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
    form.setFieldsValue({ language: 'java', enabled: true });
    setRuleFormLanguage('java');
    setCurrentRule(null);
    setRuleModalScope('builtin');
    setModalVisible(true);
  };

  const showAddGoModal = () => {
    const firstGoRule = GO_RULE_KEYS[0];
    form.resetFields();
    form.setFieldsValue({
      language: 'go',
      enabled: true,
      pattern: firstGoRule.value,
      ruleName: firstGoRule.ruleName,
      ruleType: firstGoRule.ruleType,
      severity: firstGoRule.severity,
      ruleDescription: firstGoRule.description,
    });
    setRuleFormLanguage('go');
    setCurrentRule(null);
    setRuleModalScope('builtin');
    setModalVisible(true);
  };

  // 打开添加规则模态框（CodeQL 规则标签页）
  const showAddCodeqlModal = () => {
    form.resetFields();
    setRuleFormLanguage('java');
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
    const editingGoRule = String(rule?.language || '').toLowerCase() === 'go';
    if (editingGoRule) {
      const selected =
        GO_RULE_KEYS.find(item => item.value === rule?.pattern)
        || GO_RULE_KEYS.find(item => item.ruleType === rule?.ruleType);
      form.setFieldsValue(selected ? {
        ...rule,
        pattern: selected.value,
        ruleType: selected.ruleType,
        severity: rule?.severity || selected.severity,
        ruleDescription: rule?.ruleDescription || selected.description,
      } : rule);
    } else {
      form.setFieldsValue({
        ...rule,
        methodSinkPattern: rule?.methodSinkPattern || rule?.pattern,
      });
    }
    setRuleFormLanguage(editingGoRule ? 'go' : 'java');
    setRuleModalScope(activeTab === 'codeql' ? 'codeql' : 'builtin');
    setModalVisible(true);
  };

  const handleGoRuleKeyChange = (value: string) => {
    const selected = GO_RULE_KEYS.find(rule => rule.value === value);
    if (!selected) {
      return;
    }
    const currentName = form.getFieldValue('ruleName');
    const currentDescription = form.getFieldValue('ruleDescription');
    form.setFieldsValue({
      pattern: selected.value,
      ruleType: selected.ruleType,
      severity: selected.severity,
      ruleName: currentName || selected.ruleName,
      ruleDescription: currentDescription || selected.description,
    });
  };

  const handleGoRuleTypeChange = (value: string) => {
    const selected = GO_RULE_KEYS.find(rule => rule.ruleType === value);
    if (selected) {
      handleGoRuleKeyChange(selected.value);
    }
  };

  // 保存规则
  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      const payload = { ...values } as Record<string, any>;
      if (typeof payload.pattern === 'string') {
        payload.pattern = payload.pattern.trim();
      }
      ['methodSinkPattern', 'sourcePattern', 'sanitizerPattern', 'sourceCodePattern'].forEach((field) => {
        if (typeof payload[field] === 'string') {
          payload[field] = payload[field].trim();
        }
      });
      if (payload.language !== 'go' && payload.methodSinkPattern && !payload.pattern) {
        payload.pattern = payload.methodSinkPattern;
      }
      delete payload.functionInput;
      delete payload.javaDeepPreviewSamplePath;
      delete payload.javaDeepPreviewSampleCode;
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
        if (payload.language === 'go') {
          fetchGoRules();
        } else {
          fetchRules();
        }
      }
    } catch (error) {
      messageApi.error((error as Error).message || '保存失败，请检查表单数据');
    } finally {
      setConfirmLoading(false);
    }
  };

  const handleJavaDeepPreview = async () => {
    try {
      const values = await form.validateFields();
      if (!values.javaDeepPreviewSampleCode || !String(values.javaDeepPreviewSampleCode).trim()) {
        messageApi.warning('请先填写 JavaDeep 试跑样例代码');
        return;
      }
      setJavaDeepPreviewLoading(true);
      const payload = {
        ...values,
        pattern: typeof values.methodSinkPattern === 'string'
          ? values.methodSinkPattern.trim()
          : values.pattern,
        samplePath: values.javaDeepPreviewSamplePath,
        sampleCode: values.javaDeepPreviewSampleCode,
      };
      delete payload.functionInput;
      delete payload.javaDeepPreviewSamplePath;
      delete payload.javaDeepPreviewSampleCode;
      const data = await post('/api/sast-rules/java-deep/preview', payload);
      setJavaDeepPreviewResult(data);
      setJavaDeepPreviewVisible(true);
      if (data?.success) {
        messageApi.success(data.message || 'JavaDeep 规则试跑完成');
      } else {
        messageApi.error(data?.message || 'JavaDeep 规则试跑失败');
      }
    } catch (error) {
      messageApi.error((error as Error).message || 'JavaDeep 规则试跑失败');
    } finally {
      setJavaDeepPreviewLoading(false);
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
    form.setFieldsValue({ methodSinkPattern: candidate.pattern });
    messageApi.success('已应用候选 pattern');
    setCandidateModalVisible(false);
  };

  // 删除规则
  const handleDelete = async (id: number) => {
    try {
      setLoading(true);
      await del(`/api/sast-rules/${id}`);
      messageApi.success('规则删除成功');
      if (activeTab === 'go') {
        fetchGoRules();
      } else {
        fetchRules();
      }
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
      if (activeTab === 'go') {
        await fetchGoRules();
      } else {
        await fetchRules();
      }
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
      title: 'Method Sink / 规则键',
      dataIndex: 'methodSinkPattern',
      key: 'methodSinkPattern',
      ellipsis: true,
      render: (text: string, record: any) => {
        const displayPattern = text || record?.pattern;
        const hasCodeql =
          typeof record?.codeqlQuery === 'string' && record.codeqlQuery.trim().length > 0;
        const placeholder = displayPattern === '^$' || displayPattern === '.*';
        if (hasCodeql && placeholder) {
          return (
            <Tooltip title="CodeQL 查询请在「CodeQL 规则」标签页查看与编辑">
              <Text type="secondary">（已迁至 CodeQL 规则）</Text>
            </Tooltip>
          );
        }
        if (String(record?.language || '').toLowerCase() === 'go') {
          return (
            <Tooltip title="Go 检测器规则键">
            <Tag color="geekblue">{displayPattern || '未配置'}</Tag>
            </Tooltip>
          );
        }
        return (
          <Tooltip title={displayPattern}>
            <Text code>{displayPattern}</Text>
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
  const goColumns = columns.map((column) =>
    column.key === 'methodSinkPattern'
      ? { ...column, title: 'Go规则键', width: 190 }
      : column
  );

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
    fetchGoRules();
    fetchCodeQlRules();
    fetchVulnerabilityTypes();
  }, []);

  // 标签页切换时重新获取数据
  useEffect(() => {
    if (activeTab === 'codeql') {
      fetchCodeQlRules();
    } else if (activeTab === 'rules') {
      fetchRules();
    } else if (activeTab === 'go') {
      fetchGoRules();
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
            type={activeTab === 'go' ? 'primary' : 'default'}
            onClick={() => setActiveTab('go')}
          >
            Go 规则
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

      {activeTab === 'go' && (
        <>
          <Card
            hoverable
            style={{ borderRadius: '8px', marginBottom: '24px' }}
            title={<Text strong>Go SAST 规则</Text>}
            extra={
              <Space wrap>
                <Button
                  icon={<ReloadOutlined />}
                  onClick={fetchGoRules}
                  loading={loading}
                >
                  刷新
                </Button>
                <Button
                  type="primary"
                  icon={<PlusOutlined />}
                  onClick={showAddGoModal}
                >
                  添加 Go 规则
                </Button>
                <Button
                  icon={<PlusOutlined />}
                  onClick={initializeDefaultGoRules}
                >
                  初始化默认Go规则
                </Button>
              </Space>
            }
          >
            <Paragraph type="secondary" style={{ marginBottom: '24px' }}>
              维护 Go 语言轻量 SAST 规则元数据，规则键与后端 Go 检测器 slink 对应，可用于启停、严重级别、漏洞类型和规则说明管理。
            </Paragraph>

            <Divider titlePlacement="left">Go 规则列表</Divider>

            <Table
              columns={goColumns}
              dataSource={goRules}
              rowKey="id"
              loading={loading}
              locale={{ emptyText: '暂无Go规则' }}
              pagination={{
                pageSize: 10,
                showSizeChanger: true,
                showTotal: (total) => `共 ${total} 条Go规则`,
              }}
            />
          </Card>

          <Card
            hoverable
            style={{ borderRadius: '8px' }}
            title={<Text strong>Go规则维护说明</Text>}
          >
            <Title level={5}>维护建议</Title>
            <ul style={{ marginBottom: '24px' }}>
              <li>Go规则键填写后端检测器的规则键，例如 go-ssrf、go-jwt-auth-bypass。</li>
              <li>规则类型使用 Go 检测结果类型，例如 SSRF、JWT_AUTH_BYPASS、AUTH_BYPASS。</li>
              <li>启用状态用于规则运营维护；后续可继续接入扫描时的动态启停策略。</li>
            </ul>
            <Paragraph>
              Go 规则维护复用 SAST 规则表，但通过 language=go 与 Java 规则隔离，便于统一导入导出和台账分类。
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
        width={ruleModalScope === 'codeql' ? 720 : 820}
      >
        <Form
          form={form}
          layout="vertical"
        >
          <Form.Item
            name="language"
            hidden
          >
            <Input />
          </Form.Item>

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
            extra={ruleFormLanguage === 'go' ? '由 Go 规则键自动带出。' : undefined}
            rules={[{ required: true, message: '请选择规则类型' }]}
          >
            <Select
              placeholder="请选择规则类型"
              disabled={ruleFormLanguage === 'go'}
              onChange={ruleFormLanguage === 'go' ? handleGoRuleTypeChange : undefined}
            >
              {ruleFormLanguage === 'go'
                ? GO_RULE_TYPES.map(type => (
                    <Option key={type.value} value={type.value}>{type.label}</Option>
                  ))
                : vulnerabilityTypes.map(type => (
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

          {ruleModalScope === 'builtin' && ruleFormLanguage === 'go' && (
            <Form.Item
              name="pattern"
              label="Go规则键"
              extra="该值对应后端 Go 检测器 slink，用于控制扫描结果启停。"
              rules={[
                {
                  required: true,
                  message: '请选择 Go 规则键',
                },
              ]}
            >
              <Select
                placeholder="请选择 Go 检测器规则键"
                showSearch
                optionFilterProp="label"
                onChange={handleGoRuleKeyChange}
                options={GO_RULE_KEYS.map(rule => ({
                  value: rule.value,
                  label: `${rule.label}（${rule.typeLabel}）`,
                }))}
              />
            </Form.Item>
          )}

          {ruleModalScope === 'builtin' && ruleFormLanguage !== 'go' && (
            <>
              <Form.Item
                name="methodSinkPattern"
                label="Method Sink 正则"
                rules={[
                  {
                    required: true,
                    message: '请输入 Method Sink 正则',
                  },
                ]}
              >
                <Input placeholder="匹配 Method.logicalId，例如 java\\.lang\\.Runtime\\.exec.*" />
              </Form.Item>
              <Form.Item
                name="sourcePattern"
                label="Source 正则"
                extra="仅表达污点入口语义，不会被当作 Sink 查询。"
              >
                <Input placeholder="例如 getParameter|getHeader|@RequestParam" />
              </Form.Item>
              <Form.Item
                name="sanitizerPattern"
                label="Sanitizer 正则"
                extra="仅表达净化/校验语义，不会与 Sink pattern 混用。"
              >
                <Input placeholder="例如 escapeHtml|PreparedStatement" />
              </Form.Item>
              <Form.Item
                name="sourceCodePattern"
                label="源码文本正则"
                extra="仅供源码文本检测器使用；不能替代 Method Sink。"
              >
                <Input placeholder="可选，例如 SELECT.*FROM 或 <script>" />
              </Form.Item>
              <Form.Item
                name="functionInput"
                label="函数输入（用于生成 Method Sink）"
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
              <Collapse
                size="small"
                ghost
                items={[
                  {
                    key: 'javaDeep',
                    label: 'JavaDeep 高级配置',
                    children: (
                      <>
                        <Form.Item
                          name="javaDeepSourcePatterns"
                          label="Source patterns"
                          extra="可填写 JSON 数组、逗号分隔或换行分隔；为空时使用默认 Web 输入源。"
                        >
                          <TextArea
                            rows={3}
                            placeholder={'["\\\\.getParameter\\\\s*\\\\(", "@RequestParam\\\\b"]'}
                          />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepSinkPatterns"
                          label="Sink patterns"
                          extra="为空时回退到上方规则模式；可填写多个 sink pattern。"
                        >
                          <TextArea
                            rows={3}
                            placeholder={'Runtime\\\\.getRuntime\\\\(\\\\)\\\\.exec\\nProcessBuilder'}
                          />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepSanitizerPatterns"
                          label="Sanitizer patterns"
                          extra="可填写净化、白名单校验或参数化 API；为空时使用默认 sanitizer。"
                        >
                          <TextArea
                            rows={3}
                            placeholder={'escapeHtml\\nPreparedStatement\\nsetString\\\\s*\\\\('}
                          />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepOptionsJson"
                          label="Options JSON"
                          extra='例如 {"maxHits": 20, "callChainLimit": 10}，会合并进 JavaDeep rulePack options。'
                          rules={[
                            {
                              validator: async (_, value) => {
                                if (!value || !String(value).trim()) return;
                                try {
                                  const parsed = JSON.parse(String(value));
                                  if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') {
                                    throw new Error('not object');
                                  }
                                } catch (e) {
                                  throw new Error('请输入合法 JSON 对象');
                                }
                              },
                            },
                          ]}
                        >
                          <TextArea rows={3} placeholder='{"maxHits": 20}' />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepPreviewSamplePath"
                          label="试跑文件名"
                          initialValue="Preview.java"
                        >
                          <Input placeholder="Preview.java" />
                        </Form.Item>
                        <Form.Item
                          name="javaDeepPreviewSampleCode"
                          label="试跑样例代码"
                        >
                          <TextArea
                            rows={8}
                            placeholder={'class Preview {\n  void run(javax.servlet.http.HttpServletRequest request) throws Exception {\n    String cmd = request.getParameter("cmd");\n    Runtime.getRuntime().exec(cmd);\n  }\n}'}
                          />
                        </Form.Item>
                        <Form.Item>
                          <Button loading={javaDeepPreviewLoading} onClick={handleJavaDeepPreview}>
                            JavaDeep 试跑
                          </Button>
                        </Form.Item>
                      </>
                    ),
                  },
                ]}
              />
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

      <Modal
        title="JavaDeep 规则试跑结果"
        open={javaDeepPreviewVisible}
        onCancel={() => setJavaDeepPreviewVisible(false)}
        footer={null}
        width={900}
      >
        {javaDeepPreviewResult ? (
          <>
            <Space wrap style={{ marginBottom: 16 }}>
              <Tag color={javaDeepPreviewResult.success ? 'green' : 'red'}>
                {javaDeepPreviewResult.success ? '完成' : '失败'}
              </Tag>
              <Tag color="blue">命中 {javaDeepPreviewResult.findingCount || 0}</Tag>
              <Tag color={VERDICT_META.PROVEN.color}>已证明 {javaDeepPreviewResult.provenFindingCount || 0}</Tag>
              <Tag color={VERDICT_META.CANDIDATE.color}>候选 {javaDeepPreviewResult.candidateFindingCount || 0}</Tag>
              {javaDeepPreviewResult.rulePackVersion && <Text code>{javaDeepPreviewResult.rulePackVersion}</Text>}
            </Space>
            {javaDeepPreviewResult.message && (
              <Paragraph type={javaDeepPreviewResult.success ? undefined : 'danger'}>
                {javaDeepPreviewResult.message}
              </Paragraph>
            )}
            <Table
              rowKey={(record, idx) => `${record.file}-${record.line}-${idx}`}
              size="small"
              pagination={{ pageSize: 5 }}
              dataSource={Array.isArray(javaDeepPreviewResult.findings) ? javaDeepPreviewResult.findings : []}
              columns={[
                {
                  title: '状态',
                  dataIndex: 'proofStatus',
                  key: 'proofStatus',
                  width: 90,
                  render: (value: string) => {
                    const meta = VERDICT_META[resolveFindingVerdict(value || 'CANDIDATE')];
                    return (
                      <Tag color={meta.color} title={meta.description}>
                        {meta.label}
                      </Tag>
                    );
                  },
                },
                {
                  title: '位置',
                  key: 'location',
                  width: 180,
                  render: (_: any, record: any) => `${record.file || '-'}:${record.line || '-'}`,
                },
                {
                  title: '方法',
                  dataIndex: 'methodName',
                  key: 'methodName',
                  width: 140,
                },
                {
                  title: '代码片段',
                  dataIndex: 'snippet',
                  key: 'snippet',
                  render: (text: string) => <Text code>{text}</Text>,
                },
              ]}
              expandable={{
                expandedRowRender: (record: any) => (
                  <div>
                    {record.sourceContext && <Paragraph>Source: {record.sourceContext}</Paragraph>}
                    {record.relationship && <Paragraph>Flow: <Text code>{record.relationship}</Text></Paragraph>}
                    {Array.isArray(record.dataFlowEvidence) && record.dataFlowEvidence.length > 0 && (
                      <TextArea
                        value={JSON.stringify(record.dataFlowEvidence, null, 2)}
                        autoSize={{ minRows: 4, maxRows: 12 }}
                        readOnly
                      />
                    )}
                  </div>
                ),
              }}
            />
          </>
        ) : (
          <Empty description="暂无试跑结果" />
        )}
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
