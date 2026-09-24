import React, { useState, useEffect, useRef } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { Form, Input, Button, Typography, List, Modal, Select, message, Upload, Row, Col, DatePicker, Collapse, Tag, Badge, Alert } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, ArrowLeftOutlined, SaveOutlined, SearchOutlined, CheckCircleOutlined, FolderOutlined, FolderOpenOutlined, PlayCircleOutlined } from '@ant-design/icons';
import 'antd/dist/reset.css';
import { owaspTop10Api, vulnerabilityApi, reportApi, fileApi } from '../services/api';
import dayjs from 'dayjs';
import {
  hasRetestData,
  RETEST_RESULT_LABELS,
  RETEST_RESULT_OPTIONS,
  splitVulContent,
} from '../utils/vulnerabilityRetest';
import VulnerabilityRichContent from './common/VulnerabilityRichContent';
import LazyMDEditor from './common/LazyMDEditor';
import WordDocumentPreviewModal, { type WordPreviewTarget } from './common/WordDocumentPreviewModal';
import VulnerabilityWordAttachmentPanel from './common/VulnerabilityWordAttachmentPanel';
import { validateWordAttachment } from '../utils/wordDocument';
import { DEFAULT_DISCOVERY_TYPE, DISCOVERY_TYPES } from '../config/discoveryTypes';
import { withAccessToken } from '../utils/authenticatedImageUrl';
import { useActionPermissions } from '../hooks/useActionPermissions';

// 定义漏洞类型接口
interface VulnerabilityType {
  id: string;
  name: string;
  description: string;
  fixSuggestion: string;
  defaultSeverity: number;
  severity: string; // 添加漏洞库中的severity字段
}

// 定义漏洞数据类型
interface Vulnerability {
  id: string;
  name: string;
  type: string;
  typeName?: string; // 改为可选字段
  typeDescription?: string; // 改为可选字段
  severity: string; // 改为字符串类型，使用漏洞库中的severity字段
  description?: string; // 改为可选字段
  fixSuggestion?: string;
  systemName: string;
  systemVersion: string;
  vulContent?: string; // 改为可选字段
  retestContent?: string;
  retestResult?: string;
  retestDate?: string;
  discoveryType?: string;
  status?: string;
  assigneeId?: number;
  systemOwnerUserId?: number;
  fixDate?: string;
}

const STATUS_LABELS: Record<string, string> = {
  open: '待修复',
  in_progress: '修复中',
  pending_verify: '待验证',
  closed: '已关闭',
  ignored: '已忽略',
};

interface AttachmentItem {
  id: number;
  fileName: string;
  fileSize?: number;
  fileType?: string;
  createdAt?: string;
}

const ReportEditor: React.FC = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const { canExportReports, isSecurityRoleOrAdmin } = useActionPermissions();
  const [form] = Form.useForm();
  const [saving, setSaving] = useState(false);
  const [markdownContent, setMarkdownContent] = useState<string>('开始编写漏洞详情...');
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [isModalVisible, setIsModalVisible] = useState(false);
  const [modalVulnName, setModalVulnName] = useState<string>('');
  const [selectedVulnType, setSelectedVulnType] = useState<string>('');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('');
  const [selectedDiscoveryType, setSelectedDiscoveryType] = useState<string>(DEFAULT_DISCOVERY_TYPE);
  const [selectedDiscoveryDate, setSelectedDiscoveryDate] = useState<string>(dayjs().format('YYYY年MM月DD日')); // 添加发现时间选择状态
  const [vulnTypes, setVulnTypes] = useState<VulnerabilityType[]>([]);
  const [currentVulnDescription, setCurrentVulnDescription] = useState<string>('');
  const [currentFixSuggestion, setCurrentFixSuggestion] = useState<string>('');

  const [editingVulnId, setEditingVulnId] = useState<string | null>(null);
  const [isRetestMode, setIsRetestMode] = useState(false);
  const [originalVulContent, setOriginalVulContent] = useState<string>('');
  const [retestResult, setRetestResult] = useState<string>('');
  const [retestDate, setRetestDate] = useState<string>(dayjs().format('YYYY年MM月DD日'));
  const [persistedRetestContent, setPersistedRetestContent] = useState<string>('');
  const [persistedRetestResult, setPersistedRetestResult] = useState<string>('');
  const [persistedRetestDate, setPersistedRetestDate] = useState<string>('');
  const [flowLoadingId, setFlowLoadingId] = useState<string | null>(null);

  // 图片上传相关状态
  const [uploadedImages, setUploadedImages] = useState<string[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const dragRef = useRef<HTMLDivElement>(null);
  const editorRef = useRef<HTMLDivElement>(null);

  // 文档附件相关状态
  const [attachments, setAttachments] = useState<AttachmentItem[]>([]);
  const [pendingAttachments, setPendingAttachments] = useState<File[]>([]);
  const [attachmentUploading, setAttachmentUploading] = useState(false);
  const [previewTarget, setPreviewTarget] = useState<WordPreviewTarget | null>(null);

  // 获取当前项目ID
  const getProjectIdFromQuery = () => {
    const params = new URLSearchParams(location.search);
    return params.get('projectId');
  };

  const projectId = getProjectIdFromQuery();

  // 处理编辑器内容变化
  const handleEditorChange = (value: string | undefined) => {
    const content = value || '';
    setMarkdownContent(content);
  };

  // 从OWASP Top 10 API获取漏洞类型数据
  useEffect(() => {
    const fetchVulnTypes = async () => {
      try {
        const data = await owaspTop10Api.getAllVulnerabilities();
        // 转换API返回的数据结构，使其与现有代码兼容
        const convertedVulnTypes = data.map((vuln: any) => {
          // 处理中文严重程度值
          let defaultSeverity = 1; // 默认INFO
          if (vuln.severity) {
            const severity = vuln.severity.toUpperCase();
            if (severity === '严重' || severity === '严重') {
              defaultSeverity = 5;
            } else if (severity === '高' || severity === '高') {
              defaultSeverity = 4;
            } else if (severity === '中' || severity === '中') {
              defaultSeverity = 3;
            } else if (severity === '低' || severity === '低') {
              defaultSeverity = 2;
            }
          }

          return {
            id: vuln.id.toString(),
            name: vuln.name,
            description: vuln.description,
            fixSuggestion: vuln.remediation, // 修正字段名，从mitigation改为remediation
            defaultSeverity: defaultSeverity,
            severity: vuln.severity // 使用漏洞库中的severity字段
          };
        });
        setVulnTypes(convertedVulnTypes);
      } catch (error) {
        console.error('获取漏洞类型失败:', error);
        message.error('获取漏洞类型失败');
      }
    };

    fetchVulnTypes();
  }, []);

  // 处理漏洞类型选择变化
  const handleVulnTypeChange = (value: string) => {
    setSelectedVulnType(value);
    const selectedType = vulnTypes.find(type => type.name === value);
    if (selectedType) {
      setCurrentVulnDescription(selectedType.description);
      setCurrentFixSuggestion(selectedType.fixSuggestion);
      setSelectedSeverity(convertSeverityNumberToText(selectedType.defaultSeverity));
    }
  };

  // 将严重程度数字转换为文本
  const convertSeverityNumberToText = (severity: number): string => {
    switch (severity) {
      case 1: return 'INFO';
      case 2: return '低危';
      case 3: return '中危';
      case 4: return '高危';
      case 5: return '严重';
      default: return '';
    }
  };

  const buildExternalVulnType = (name: string): VulnerabilityType => ({
    id: `external-${name}`,
    name,
    description: currentVulnDescription || '',
    fixSuggestion: currentFixSuggestion || '',
    defaultSeverity: 3,
    severity: selectedSeverity || '中危',
  });

  const displayedVulnTypes = (() => {
    const currentType = selectedVulnType.trim();
    if (!currentType || vulnTypes.some(type => type.name === currentType)) {
      return vulnTypes;
    }
    return [...vulnTypes, buildExternalVulnType(currentType)];
  })();

  const resetRetestState = () => {
    setIsRetestMode(false);
    setOriginalVulContent('');
    setRetestResult('');
    setRetestDate(dayjs().format('YYYY年MM月DD日'));
    setPersistedRetestContent('');
    setPersistedRetestResult('');
    setPersistedRetestDate('');
  };

  const resetAttachmentState = () => {
    setAttachments([]);
    setPendingAttachments([]);
    setAttachmentUploading(false);
    setPreviewTarget(null);
  };

  const resetImageUploadState = () => {
    setUploadedImages([]);
    setIsDragging(false);
  };

  const restorePageScroll = () => {
    document.body.style.overflow = '';
    document.body.style.width = '';
    document.body.classList.remove('ant-scrolling-effect');
  };

  const loadAttachments = async (vulnId: string) => {
    try {
      const files = await vulnerabilityApi.getAttachments(vulnId);
      setAttachments(files || []);
    } catch {
      setAttachments([]);
    }
  };

  const handleDocUpload = async (file: File) => {
    const validationError = await validateWordAttachment(file);
    if (validationError) {
      message.error(validationError);
      return false;
    }

    if (editingVulnId) {
      setAttachmentUploading(true);
      try {
        await vulnerabilityApi.uploadAttachment(editingVulnId, file);
        message.success('附件上传成功');
        await loadAttachments(editingVulnId);
      } catch (error: any) {
        message.error(error.message || '上传失败');
      } finally {
        setAttachmentUploading(false);
      }
    } else {
      setPendingAttachments((prev) => [...prev, file]);
      message.success('附件已添加，保存漏洞后将自动上传');
    }
    return false;
  };

  const handleDeleteAttachment = async (fileId: number) => {
    if (!editingVulnId) return;
    try {
      await vulnerabilityApi.deleteAttachment(editingVulnId, fileId);
      message.success('附件已删除');
      await loadAttachments(editingVulnId);
    } catch (error: any) {
      message.error(error.message || '删除失败');
    }
  };

  const handleRemovePendingAttachment = (index: number) => {
    setPendingAttachments((prev) => prev.filter((_, i) => i !== index));
  };

  const uploadPendingAttachments = async (vulnId: string) => {
    if (pendingAttachments.length === 0) return;
    setAttachmentUploading(true);
    try {
      await Promise.all(pendingAttachments.map((file) => vulnerabilityApi.uploadAttachment(vulnId, file)));
      message.success(`已上传 ${pendingAttachments.length} 个附件`);
      setPendingAttachments([]);
    } catch (error: any) {
      message.warning(error.message || '漏洞已保存，但部分附件上传失败');
    } finally {
      setAttachmentUploading(false);
    }
  };

  const loadRetestFieldsFromVuln = (fullVuln: any, split: ReturnType<typeof splitVulContent>) => {
    const content = fullVuln.retestContent?.trim() ? fullVuln.retestContent : split.retestContent;
    const result = fullVuln.retestResult || '';
    const date = fullVuln.retestDate || dayjs().format('YYYY年MM月DD日');
    setPersistedRetestContent(content);
    setPersistedRetestResult(result);
    setPersistedRetestDate(date);
    return { content, result, date };
  };

  // 处理删除漏洞
  const handleDeleteVuln = (vulnId: string) => {
    setVulnerabilities(prev => prev.filter(vuln => vuln.id !== vulnId));
  };

  // 状态：是否是复测操作

  // 处理漏洞复测
  const handleRetestVuln = (vuln: Vulnerability) => {
    showVulnerabilityRestModal(vuln);
  };

  const handleStartFlow = async (vuln: Vulnerability) => {
    setFlowLoadingId(vuln.id);
    try {
      const updated = await vulnerabilityApi.startVulnerabilityFlow(vuln.id);
      setVulnerabilities((prev) => prev.map((item) =>
        item.id === vuln.id
          ? {
            ...item,
            status: updated?.status || item.status,
            assigneeId: updated?.assigneeId ?? item.assigneeId,
            systemOwnerUserId: updated?.systemOwnerUserId ?? item.systemOwnerUserId,
          }
          : item,
      ));
      message.success('已开始流转');
    } catch (error: any) {
      message.error(error?.message || '开始流转失败');
    } finally {
      setFlowLoadingId(null);
    }
  };

  // 初始化表单
  const initializeForm = async () => {
    try {
      // 从URL参数中获取projectName、systemName和systemVersion
      const params = new URLSearchParams(location.search);
      const projectName = params.get('projectName');
      const systemName = params.get('systemName');
      const systemVersion = params.get('systemVersion');
      const discoveryType = params.get('discoveryType');
      const resolvedDiscoveryType = discoveryType
        ? decodeURIComponent(discoveryType)
        : DEFAULT_DISCOVERY_TYPE;

      // 初始化表单
      form.setFieldsValue({
        systemName: systemName ? decodeURIComponent(systemName) : (projectName ? decodeURIComponent(projectName) : ''),
        systemVersion: systemVersion ? decodeURIComponent(systemVersion) : '',
        discoveryType: resolvedDiscoveryType,
      });
      setSelectedDiscoveryType(resolvedDiscoveryType);
      if (systemName && systemVersion) {
        // 带系统参数进入时自动查询漏洞列表
        setTimeout(() => {
          void handleSearchVulnerabilities();
        }, 0);
      }
    } catch (error) {
      console.error('初始化表单失败:', error);
      message.error('初始化表单失败');
    }
  };

  // 报告内容由漏洞台账驱动，通过「导出报告」生成 DOCX；不再提供虚假的「保存报告」
  const handleFormSubmit = () => {
    // Form Enter 提交时不触发假保存；漏洞请在弹窗内单独保存
  };



  // 处理导出报告
  const handleExportReport = async () => {
    try {
      // 获取表单中的系统名称、系统版本和发现类型
      const formValues = form.getFieldsValue();
      const systemName = formValues.systemName;
      const systemVersion = formValues.systemVersion;
      const discoveryType = formValues.discoveryType;

      if (!systemName || !systemVersion || !discoveryType) {
        message.warning('请先填写系统名称、系统版本和发现类型');
        return;
      }

      setSaving(true);

      // 调用报告导出API
      const response = await reportApi.exportReport(systemName, systemVersion, discoveryType);

      // 从响应头获取文件名
      const contentDisposition = response.headers.get('content-disposition');
      let filename = `${systemName}${systemVersion}安全报告.docx`;

      if (contentDisposition) {
        const filenameMatch = contentDisposition.match(/filename="([^"]+)"/);
        if (filenameMatch && filenameMatch[1]) {
          filename = filenameMatch[1];
        }
      }

      // 将响应转换为Blob对象
      const blob = await response.blob();

      // 创建下载链接并触发下载
      const downloadUrl = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = downloadUrl;
      link.download = filename;
      link.click();

      // 释放URL对象
      window.URL.revokeObjectURL(downloadUrl);

      message.success('报告导出成功');
    } catch (error: any) {
      console.error('导出报告失败:', error);
      // 根据错误类型提供更具体的错误信息
      if (error.message && error.message.includes('Access Denied')) {
        message.error('导出报告失败：权限不足，请联系管理员获取权限');
      } else if (error.message && error.message.includes('404')) {
        message.error('导出报告失败：报告不存在');
      } else if (error.message && error.message.includes('500')) {
        message.error('导出报告失败：服务器内部错误，请稍后重试');
      } else {
        message.error('导出报告失败，请稍后重试');
      }
    } finally {
      setSaving(false);
    }
  };

  // 处理导出复测报告
  const handleExportRetestReport = async () => {
    try {
      // 获取表单中的系统名称、系统版本和发现类型
      const formValues = form.getFieldsValue();
      const systemName = formValues.systemName;
      const systemVersion = formValues.systemVersion;
      const discoveryType = formValues.discoveryType;

      if (!systemName || !systemVersion || !discoveryType) {
        message.warning('请先填写系统名称、系统版本和发现类型');
        return;
      }

      setSaving(true);

      // 调用复测报告导出API
      const response = await reportApi.exportRetestReport(systemName, systemVersion, discoveryType);

      // 从响应头获取文件名
      const contentDisposition = response.headers.get('content-disposition');
      let filename = `${systemName}${systemVersion}复测报告.docx`;

      if (contentDisposition) {
        const filenameMatch = contentDisposition.match(/filename="([^\"]+)"/);
        if (filenameMatch && filenameMatch[1]) {
          filename = filenameMatch[1];
        }
      }

      // 将响应转换为Blob对象
      const blob = await response.blob();

      // 创建下载链接并触发下载
      const downloadUrl = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = downloadUrl;
      link.download = filename;
      link.click();

      // 释放URL对象
      window.URL.revokeObjectURL(downloadUrl);

      message.success('复测报告导出成功');
    } catch (error: any) {
      console.error('导出复测报告失败:', error);
      // 根据错误类型提供更具体的错误信息
      if (error.message && error.message.includes('Access Denied')) {
        message.error('导出复测报告失败：权限不足，请联系管理员获取权限');
      } else if (error.message && error.message.includes('404')) {
        message.error('导出复测报告失败：报告不存在');
      } else if (error.message && error.message.includes('500')) {
        message.error('导出复测报告失败：服务器内部错误，请稍后重试');
      } else {
        message.error('导出复测报告失败，请稍后重试');
      }
    } finally {
      setSaving(false);
    }
  };

  // 根据系统名称、系统版本和发现类型查询漏洞
  const handleSearchVulnerabilities = async () => {
    try {
      // 获取表单中的系统名称、系统版本和发现类型
      const formValues = form.getFieldsValue();
      const systemName = formValues.systemName;
      const systemVersion = formValues.systemVersion;
      const discoveryType = formValues.discoveryType;

      if (!systemName || !systemVersion) {
        message.warning('请先填写系统名称和系统版本');
        return;
      }

      if (!discoveryType) {
        message.warning('请选择发现类型');
        return;
      }

      // 调用API查询漏洞
      const result = await vulnerabilityApi.getVulnerabilitiesBySystem(systemName, systemVersion, discoveryType);

      // 更新漏洞列表
      setVulnerabilities(result);
      message.success(`查询成功，找到 ${result.length} 个漏洞`);
    } catch (error) {
      console.error('查询漏洞失败:', error);
      message.error('查询漏洞失败，请稍后重试');
    }
  };

  // 处理提交版本无漏洞记录
  const handleSubmitNoVulnerabilities = async () => {
    try {
      // 获取表单中的系统名称、系统版本和发现类型
      const formValues = form.getFieldsValue();
      const systemName = formValues.systemName;
      const systemVersion = formValues.systemVersion;
      const discoveryType = formValues.discoveryType;

      if (!systemName || !systemVersion) {
        message.warning('请先填写系统名称和系统版本');
        return;
      }

      if (!discoveryType) {
        message.warning('请选择发现类型');
        return;
      }

      // 调用API提交无漏洞记录
      await vulnerabilityApi.submitNoVulnerabilities(systemName, systemVersion, discoveryType);

      message.success('版本无漏洞记录提交成功');
    } catch (error) {
      console.error('提交无漏洞记录失败:', error);
      message.error('提交无漏洞记录失败');
    }
  };

  // 显示添加漏洞弹窗
  const showAddVulnerabilityModal = () => {
    // 检查系统版本是否已填写
    const systemVersion = form.getFieldValue('systemVersion');
    if (!systemVersion || systemVersion.trim() === '') {
      message.error('请先填写系统版本');
      return;
    }

    setEditingVulnId(null); // 重置编辑状态
    resetRetestState();
    resetAttachmentState();
    resetImageUploadState();
    setIsModalVisible(true);
    setModalVulnName('');
    setSelectedVulnType('');
    setSelectedSeverity(''); // 改为空字符串
    setSelectedDiscoveryType(DEFAULT_DISCOVERY_TYPE);
    setSelectedDiscoveryDate(dayjs().format('YYYY年MM月DD日')); // 重置发现时间为当前日期
    setCurrentVulnDescription('');
    setCurrentFixSuggestion('');
    setMarkdownContent('开始编写漏洞详情...');
  };

  // 显示编辑漏洞弹窗
  const showEditVulnerabilityModal = async (vuln: Vulnerability) => {
    try {
      resetImageUploadState();
      const fullVuln = await vulnerabilityApi.getVulnerabilityById(vuln.id);
      const split = splitVulContent(fullVuln.vulContent, fullVuln.retestContent);
      loadRetestFieldsFromVuln(fullVuln, split);

      setEditingVulnId(fullVuln.id);
      setIsRetestMode(false);
      setOriginalVulContent(split.originalContent);
      setIsModalVisible(true);
      setModalVulnName(fullVuln.name);
      setSelectedVulnType(fullVuln.type);
      setSelectedSeverity(fullVuln.severity);
      setSelectedDiscoveryType(fullVuln.discoveryType || DEFAULT_DISCOVERY_TYPE);
      setSelectedDiscoveryDate(fullVuln.discoveryDate || dayjs().format('YYYY年MM月DD日'));
      setCurrentVulnDescription(fullVuln.current_Vuln_Description);
      setCurrentFixSuggestion(fullVuln.current_Fix_Suggestion);
      setMarkdownContent(split.originalContent || '开始编写漏洞详情...');
      resetAttachmentState();
      await loadAttachments(fullVuln.id);
    } catch (error) {
      console.error('获取漏洞详情失败:', error);
      message.error('获取漏洞详情失败，请稍后重试');
    }
  };

  const showVulnerabilityRestModal = async (vuln: Vulnerability) => {
    try {
      resetImageUploadState();
      const fullVuln = await vulnerabilityApi.getVulnerabilityById(vuln.id);
      const split = splitVulContent(fullVuln.vulContent, fullVuln.retestContent);
      const retestFields = loadRetestFieldsFromVuln(fullVuln, split);

      setEditingVulnId(fullVuln.id);
      setIsRetestMode(true);
      setOriginalVulContent(split.originalContent);
      setRetestResult(retestFields.result);
      setRetestDate(retestFields.date);
      setIsModalVisible(true);
      setModalVulnName(fullVuln.name);
      setSelectedVulnType(fullVuln.type);
      setSelectedSeverity(fullVuln.severity);
      setSelectedDiscoveryType(fullVuln.discoveryType || DEFAULT_DISCOVERY_TYPE);
      setSelectedDiscoveryDate(fullVuln.discoveryDate || dayjs().format('YYYY年MM月DD日'));
      setCurrentVulnDescription(fullVuln.current_Vuln_Description);
      setCurrentFixSuggestion(fullVuln.current_Fix_Suggestion);
      setMarkdownContent(
        retestFields.content || '开始编写复测过程...\n\n请记录复测步骤、验证结果及截图证据。',
      );
      resetAttachmentState();
      await loadAttachments(fullVuln.id);
    } catch (error) {
      console.error('获取漏洞详情失败:', error);
      message.error('获取漏洞详情失败，请稍后重试');
    }
  };

  // 关闭添加漏洞弹窗
  const handleModalCancel = () => {
    setIsModalVisible(false);
    setEditingVulnId(null);
    resetRetestState();
    resetAttachmentState();
    resetImageUploadState();
  };

  // 在弹窗中保存漏洞
  const handleModalSave = async () => {
    if (!modalVulnName.trim()) {
      message.error('请输入漏洞名称');
      return;
    }

    if (!selectedVulnType) {
      message.error('请选择漏洞类型');
      return;
    }

    if (!selectedSeverity.trim()) {
      message.error('请选择危害等级');
      return;
    }

    // 获取系统名称和版本
    const systemName = form.getFieldValue('systemName');
    const systemVersion = form.getFieldValue('systemVersion');

    if (!systemName || systemName.trim() === '') {
      message.error('请先填写系统名称');
      return;
    }

    if (!systemVersion || systemVersion.trim() === '') {
      message.error('请先填写系统版本');
      return;
    }

    if (isRetestMode && !retestResult) {
      message.error('请选择复测结果');
      return;
    }

    if (isRetestMode && !retestDate) {
      message.error('请选择复测时间');
      return;
    }

    const selectedType = vulnTypes.find(type => type.name === selectedVulnType)
      || buildExternalVulnType(selectedVulnType);

    const vulContentToSave = isRetestMode ? originalVulContent : markdownContent;
    const retestContentToSave = isRetestMode ? markdownContent : persistedRetestContent;
    const retestResultToSave = isRetestMode ? retestResult : persistedRetestResult;
    const retestDateToSave = isRetestMode ? retestDate : persistedRetestDate;

    const newVuln: Vulnerability = {
      id: editingVulnId || Date.now().toString(),
      name: modalVulnName,
      type: selectedVulnType,
      typeName: selectedType?.name,
      typeDescription: currentVulnDescription,
      severity: selectedSeverity,
      description: vulContentToSave,
      fixSuggestion: currentFixSuggestion,
      systemName: systemName,
      systemVersion: systemVersion,
      vulContent: vulContentToSave,
      retestContent: retestContentToSave,
      retestResult: retestResultToSave,
      retestDate: retestDateToSave,
      discoveryType: selectedDiscoveryType,
    };

    const vulnerabilityData = {
      name: modalVulnName,
      systemName: systemName,
      systemVersion: systemVersion,
      type: selectedType.name,
      severity: selectedSeverity,
      discoveryDate: selectedDiscoveryDate,
      discoveryType: selectedDiscoveryType,
      fixDate: undefined,
      remarks: '',
      vulContent: vulContentToSave,
      retestContent: retestContentToSave,
      retestResult: retestResultToSave || undefined,
      retestDate: retestDateToSave || undefined,
      current_Vuln_Description: currentVulnDescription,
      current_Fix_Suggestion: currentFixSuggestion,
      projectId: projectId ? Number(projectId) : undefined,
    };

    try {
      if (editingVulnId) {
        const saved = await vulnerabilityApi.updateVulnerability(editingVulnId, vulnerabilityData);
        setVulnerabilities(vulnerabilities.map((vuln) =>
          vuln.id === editingVulnId
            ? {
              ...newVuln,
              status: saved?.status || vuln.status,
              retestContent: saved?.retestContent ?? retestContentToSave,
              retestResult: saved?.retestResult ?? retestResultToSave,
              retestDate: saved?.retestDate ?? retestDateToSave,
              assigneeId: saved?.assigneeId ?? vuln.assigneeId,
              systemOwnerUserId: saved?.systemOwnerUserId ?? vuln.systemOwnerUserId,
            }
            : vuln,
        ));
        if (isRetestMode && retestResultToSave === 'passed' && saved?.status === 'closed') {
          message.success('复测通过，漏洞状态已同步为已关闭');
        } else {
          message.success(isRetestMode ? '复测内容保存成功' : '漏洞更新成功');
        }
      } else {
        // 添加新漏洞到本地状态
        // 保存到数据库并获取真实ID
        const savedVulnerability = await vulnerabilityApi.createVulnerability(vulnerabilityData);
        // 使用后端返回的真实ID更新本地状态
        const newVulnWithRealId = {
          ...newVuln,
          id: savedVulnerability.id.toString(),
          status: savedVulnerability.status,
          assigneeId: savedVulnerability.assigneeId,
          systemOwnerUserId: savedVulnerability.systemOwnerUserId,
        };
        setVulnerabilities([...vulnerabilities, newVulnWithRealId]);
        await uploadPendingAttachments(savedVulnerability.id.toString());
        message.success('漏洞添加成功');
      }

      setIsModalVisible(false);
      setEditingVulnId(null);
      resetRetestState();
      resetAttachmentState();
      resetImageUploadState();
    } catch (error) {
      console.error('保存漏洞失败:', error);
      message.error(editingVulnId ? '更新漏洞失败' : '添加漏洞失败');
    }
  };

  // 返回系统项目管理页面
  const handleBack = () => {
    navigate('/projects');
  };

  // 获取危害等级文本
  const getSeverityDisplayText = (severity: string) => {
    switch (severity) {
      case 'CRITICAL': return '严重';
      case 'HIGH': return '高危';
      case 'MEDIUM': return '中危';
      case 'LOW': return '低危';
      case 'INFO': return '信息';
      default: return severity;
    }
  };

  // 拖拽上传图片功能实现
  const handleDragEnter = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  };

  const handleDragOver = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);

    const files = Array.from(e.dataTransfer.files);
    const imageFiles = files.filter(file => file.type.startsWith('image/'));

    if (imageFiles.length === 0) {
      message.error('请上传图片文件');
      return;
    }

    handleImageUpload(imageFiles);
  };

  // 处理图片上传
  const handleImageUpload = (files: File[]) => {
    const uploadPromises = files.map((file) =>
      fileApi
        .uploadImage(file)
        .then((data) => {
          if (data.url) {
            const imageMarkdown = `\n![${file.name}](${data.url})\n`;
            setMarkdownContent((prev) => prev + imageMarkdown);
            setUploadedImages((prev) => [...prev, data.url]);
          }
        })
        .catch((error) => {
          console.error(`图片 ${file.name} 上传失败:`, error);
          message.error(`图片 ${file.name} 上传失败`);
        }),
    );

    Promise.all(uploadPromises).then(() => {
      message.success(`成功上传 ${files.length} 张图片`);
    });
  };

  // 处理手动选择文件上传
  const handleFileSelect = (file: File) => {
    if (!file.type.startsWith('image/')) {
      message.error('请上传图片文件');
      return false;
    }

    handleImageUpload([file]);
    return false; // 阻止默认上传行为，使用我们自己的处理逻辑
  };

  // 移除已上传的图片
  const handleRemoveImage = (index: number) => {
    setUploadedImages(prev => prev.filter((_, i) => i !== index));
    message.success('图片已移除');
  };

  // 当组件挂载或URL参数变化时，初始化表单
  useEffect(() => {
    initializeForm();
  }, [location.search]);

  useEffect(() => {
    if (isModalVisible || previewTarget) {
      return;
    }
    const timer = window.setTimeout(restorePageScroll, 250);
    return () => window.clearTimeout(timer);
  }, [isModalVisible, previewTarget]);

  useEffect(() => restorePageScroll, []);

  // 监听编辑器的paste事件，实现Ctrl+V粘贴图片功能
  useEffect(() => {
    const handlePaste = (e: ClipboardEvent) => {
      // 检查是否有图片数据
      const items = Array.from(e.clipboardData?.items || []);
      const imageItems = items.filter(item => item.type.startsWith('image/'));

      if (imageItems.length > 0) {
        // 检查事件是否来自编辑器区域
        const editorElement = editorRef.current;
        if (editorElement) {
          const target = e.target as HTMLElement;
          // 如果事件目标是编辑器的子元素，或者是编辑器本身
          if (editorElement.contains(target) || target === editorElement) {
            e.preventDefault();
            const imageItem = imageItems[0];
            const blob = imageItem.getAsFile();
            if (blob) {
              handleImageUpload([blob]);
            }
          }
        }
      }
    };

    // 添加全局paste事件监听，确保能捕获到编辑器中的粘贴事件
    document.addEventListener('paste', handlePaste);

    // 清理事件监听
    return () => {
      document.removeEventListener('paste', handlePaste);
    };
  }, []);
  return (
    <div style={{ padding: '24px' }}>
      {/* 页面标题和操作按钮 */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <Typography.Title level={2}>
          漏洞报告编辑
        </Typography.Title>
        <div>
          <Button
            icon={<ArrowLeftOutlined />}
            onClick={handleBack}
            style={{ marginRight: '8px' }}
          >
            返回
          </Button>
          {canExportReports && (
            <>
              <Button
                type="primary"
                icon={<SaveOutlined />}
                onClick={handleExportReport}
                loading={saving}
              >
                导出报告
              </Button>
              <Button
                type="primary"
                icon={<SaveOutlined />}
                onClick={handleExportRetestReport}
                loading={saving}
                style={{ marginLeft: '16px' }}
              >
                导出复测报告
              </Button>
            </>
          )}
        </div>
      </div>

      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="报告由漏洞台账生成"
        description="请在本页维护漏洞明细（弹窗内保存即写入台账）。点击「导出报告」生成正式 DOCX，并自动存入个人文件；本页不再提供单独的「保存报告」。"
      />

      {/* 报告编辑表单 */}
      <Form
        form={form}
        layout="vertical"
        onFinish={handleFormSubmit}
      >
        {/* 系统名称和系统版本在同一行 */}
        <Row gutter={16} align="bottom">
          <Col span={8}>
            <Form.Item
              name="systemName"
              label="系统名称"
              rules={[{ required: true, message: '请输入系统名称' }]}
            >
              <Input placeholder="请输入系统名称" />
            </Form.Item>
          </Col>
          <Col span={4}>
            <Form.Item
              name="systemVersion"
              label="系统版本"
              rules={[{ required: true, message: '请选择系统版本' }]}
            >
              <Input placeholder="请输入系统版本" />
            </Form.Item>
          </Col>
          <Col span={4}>
            <Form.Item
              name="discoveryType"
              label="发现类型"
              rules={[{ required: true, message: '请选择发现类型' }]}
            >
              <Select placeholder="请选择发现类型">
                {DISCOVERY_TYPES.map((option) => (
                  <Select.Option key={option.value} value={option.value}>{option.label}</Select.Option>
                ))}
              </Select>
            </Form.Item>
          </Col>
          <Col span={8}>
            <Button
              type="primary"
              icon={<SearchOutlined />}
              onClick={handleSearchVulnerabilities}
              style={{ marginBottom: '16px', marginRight: '8px' }}
            >
              查询漏洞
            </Button>
            <Button
              icon={<CheckCircleOutlined />}
              onClick={handleSubmitNoVulnerabilities}
              style={{ marginBottom: '16px' }}
            >
              提交版本无漏洞记录
            </Button>
          </Col>

        </Row>

        {/* 漏洞列表 */}
        <div style={{ marginBottom: '24px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
            <Typography.Title level={4} style={{ marginBottom: 0 }}>
              漏洞列表
            </Typography.Title>
            <Button
              type="primary"
              icon={<PlusOutlined />}
              onClick={showAddVulnerabilityModal}
            >
              添加漏洞
            </Button>
          </div>

          {vulnerabilities.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '24px', background: '#f5f5f5', borderRadius: '8px' }}>
              暂无漏洞记录，点击"添加漏洞"按钮添加漏洞
            </div>
          ) : (() => {
            // 按 systemName 分组
            const grouped: Record<string, Vulnerability[]> = {};
            vulnerabilities.forEach(vuln => {
              const key = vuln.systemName || '未分类';
              if (!grouped[key]) grouped[key] = [];
              grouped[key].push(vuln);
            });

            // 获取危害等级对应的 Tag 颜色
            const getSeverityColor = (severity: string) => {
              switch (severity) {
                case '严重': return 'red';
                case '高危': return 'orange';
                case '中危': return 'gold';
                case '低危': return 'green';
                default: return 'default';
              }
            };

            const collapseItems = Object.entries(grouped).map(([systemName, vulnList]) => ({
              key: systemName,
              label: (
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <FolderOutlined style={{ color: '#faad14', fontSize: 16 }} />
                  <span style={{ fontWeight: 600, fontSize: 14 }}>{systemName}</span>
                  <Badge
                    count={vulnList.length}
                    style={{ backgroundColor: '#1677ff' }}
                  />
                </div>
              ),
              children: (
                <List
                  dataSource={vulnList}
                  renderItem={(vuln) => (
                    <List.Item
                      style={{ paddingLeft: 16 }}
                      actions={[
                        <Button
                          size="small"
                          icon={<PlayCircleOutlined />}
                          loading={flowLoadingId === vuln.id}
                          onClick={() => handleStartFlow(vuln)}
                          style={{ display: vuln.status === 'open' ? undefined : 'none' }}
                        >
                          开始流转
                        </Button>,
                        <Button
                          size="small"
                          icon={<EditOutlined />}
                          onClick={() => showEditVulnerabilityModal(vuln)}
                        >
                          编辑
                        </Button>,
                        ...(isSecurityRoleOrAdmin ? [(
                          <Button
                            size="small"
                            icon={<CheckCircleOutlined />}
                            onClick={() => handleRetestVuln(vuln)}
                          >
                            {hasRetestData(vuln) ? '编辑复测' : '复测'}
                          </Button>
                        )] : []),
                        <Button
                          size="small"
                          danger
                          icon={<DeleteOutlined />}
                          onClick={() => handleDeleteVuln(vuln.id)}
                        >
                          删除
                        </Button>
                      ]}
                    >
                      <List.Item.Meta
                        title={
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                            <span style={{ fontWeight: 600 }}>{vuln.name}</span>
                            <Tag color={getSeverityColor(getSeverityDisplayText(vuln.severity))}>
                              {getSeverityDisplayText(vuln.severity)}
                            </Tag>
                            {vuln.status && (
                              <Tag color={vuln.status === 'closed' ? 'success' : vuln.status === 'ignored' ? 'default' : 'processing'}>
                                {STATUS_LABELS[vuln.status] || vuln.status}
                              </Tag>
                            )}
                            {hasRetestData(vuln) && (
                              <Tag color="cyan">
                                已复测{vuln.retestResult ? ` · ${RETEST_RESULT_LABELS[vuln.retestResult] || vuln.retestResult}` : ''}
                              </Tag>
                            )}
                          </div>
                        }
                        description={
                          <span style={{ fontSize: 12, color: '#8c8c8c' }}>
                            版本：{vuln.systemVersion}
                            {vuln.discoveryType && `　发现方式：${vuln.discoveryType}`}
                            {vuln.type && `　类型：${vuln.type}`}
                          </span>
                        }
                      />
                    </List.Item>
                  )}
                />
              ),
            }));

            return (
              <Collapse
                defaultActiveKey={Object.keys(grouped)}
                expandIcon={({ isActive }) =>
                  isActive
                    ? <FolderOpenOutlined style={{ color: '#faad14', fontSize: 15 }} />
                    : <FolderOutlined style={{ color: '#faad14', fontSize: 15 }} />
                }
                items={collapseItems}
                style={{ background: '#fff', border: '1px solid #f0f0f0', borderRadius: 8 }}
              />
            );
          })()}
        </div>

      </Form>

      {/* 添加/编辑漏洞的弹窗 */}
      <Modal
        title={
          isRetestMode
            ? '编辑复测'
            : editingVulnId
              ? '编辑漏洞'
              : '添加漏洞'
        }
        open={isModalVisible}
        onOk={handleModalSave}
        onCancel={handleModalCancel}
        okText={isRetestMode ? '保存复测' : '保存'}
        cancelText="取消"
        width={800}
        style={{ top: 24 }}
        styles={{
          body: {
            maxHeight: 'calc(100vh - 176px)',
            overflowY: 'auto',
            paddingRight: 8,
          },
        }}
      >
        {/* 漏洞名称和修复状态 */}
        <div style={{ marginBottom: '16px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '8px' }}>
            <div style={{ width: '70%', marginRight: '16px' }}>
              <Typography.Text strong>漏洞名称:</Typography.Text>
              <Input
                placeholder="请输入漏洞名称"
                value={modalVulnName}
                onChange={(e) => setModalVulnName(e.target.value)}
                style={{ width: '100%', marginTop: '8px' }}
              />
            </div>
          </div>
        </div>

        {/* 漏洞类型和危害等级 */}
        <div style={{ marginBottom: '16px' }}>
          <Typography.Text strong>漏洞类型:</Typography.Text>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '8px' }}>
            <Select
              placeholder="请选择漏洞类型"
              value={selectedVulnType}
              onChange={handleVulnTypeChange}
              style={{ width: '70%', marginRight: '16px' }}
            >
              {displayedVulnTypes.map(type => (
                <Select.Option key={type.name} value={type.name}>
                  {type.name}
                </Select.Option>
              ))}
            </Select>
            <div style={{ display: 'flex', alignItems: 'center', width: '30%' }}>
              <Typography.Text style={{ marginRight: '8px' }}>危害等级:</Typography.Text>
              <Select
                value={selectedSeverity}
                onChange={setSelectedSeverity}
                style={{ width: '100%' }}
              >
                <Select.Option value="低危">低危</Select.Option>
                <Select.Option value="中危">中危</Select.Option>
                <Select.Option value="高危">高危</Select.Option>
                <Select.Option value="严重">严重</Select.Option>
              </Select>
            </div>
          </div>
        </div>

        {/* 发现类型和发现时间选择 */}
        <div style={{ marginBottom: '16px', display: 'flex', justifyContent: 'space-between' }}>
          <div style={{ width: '48%' }}>
            <Typography.Text strong>发现类型:</Typography.Text>
            <Select
              placeholder="请选择发现类型"
              value={selectedDiscoveryType}
              onChange={setSelectedDiscoveryType}
              style={{ width: '100%', marginTop: '8px' }}
            >
              {DISCOVERY_TYPES.map((option) => (
                <Select.Option key={option.value} value={option.value}>{option.label}</Select.Option>
              ))}
            </Select>
          </div>
          <div style={{ width: '48%' }}>
            <Typography.Text strong>发现时间:</Typography.Text>
            <DatePicker
              value={dayjs(selectedDiscoveryDate, 'YYYY年MM月DD日')}
              onChange={(date) => setSelectedDiscoveryDate(date ? date.format('YYYY年MM月DD日') : dayjs().format('YYYY年MM月DD日'))}
              format="YYYY年MM月DD日"
              style={{ width: '100%', marginTop: '8px' }}
            />
          </div>
        </div>

        {/* 漏洞描述显示（可修改） */}
        <div style={{ marginBottom: '16px' }}>
          <Typography.Text strong>漏洞描述:</Typography.Text>
          <Input.TextArea
            value={currentVulnDescription}
            onChange={(e) => setCurrentVulnDescription(e.target.value)}
            style={{ width: '100%', marginTop: '8px', minHeight: '100px' }}
            placeholder="请输入漏洞描述"
          />
        </div>

        {/* 修复建议显示（可修改） */}
        <div style={{ marginBottom: '16px' }}>
          <Typography.Text strong>修复建议:</Typography.Text>
          <Input.TextArea
            value={currentFixSuggestion}
            onChange={(e) => setCurrentFixSuggestion(e.target.value)}
            style={{ width: '100%', marginTop: '8px', minHeight: '100px' }}
            placeholder="请输入修复建议"
          />
        </div>

        {/* 文档附件上传（初测/编辑） */}
        {!isRetestMode && (
          <VulnerabilityWordAttachmentPanel
            title="文档附件"
            vulnerabilityId={editingVulnId || undefined}
            attachments={attachments}
            pendingAttachments={pendingAttachments}
            uploading={attachmentUploading}
            showPendingHint={!editingVulnId}
            onUpload={handleDocUpload}
            onDelete={handleDeleteAttachment}
            onRemovePending={handleRemovePendingAttachment}
            onPreview={setPreviewTarget}
            onDownload={(vulnId, fileId, fileName) => vulnerabilityApi.downloadAttachment(vulnId, fileId, fileName)}
          />
        )}

        {isRetestMode && (
          <>
            <div style={{ marginBottom: '16px', display: 'flex', justifyContent: 'space-between' }}>
              <div style={{ width: '48%' }}>
                <Typography.Text strong>复测结果:</Typography.Text>
                <Select
                  placeholder="请选择复测结果"
                  value={retestResult || undefined}
                  onChange={setRetestResult}
                  style={{ width: '100%', marginTop: '8px' }}
                >
                  {RETEST_RESULT_OPTIONS.map((opt) => (
                    <Select.Option key={opt.value} value={opt.value}>
                      {opt.label}
                    </Select.Option>
                  ))}
                </Select>
              </div>
              <div style={{ width: '48%' }}>
                <Typography.Text strong>复测时间:</Typography.Text>
                <DatePicker
                  value={dayjs(retestDate, 'YYYY年MM月DD日')}
                  onChange={(date) => setRetestDate(date ? date.format('YYYY年MM月DD日') : dayjs().format('YYYY年MM月DD日'))}
                  format="YYYY年MM月DD日"
                  style={{ width: '100%', marginTop: '8px' }}
                />
              </div>
            </div>

            {originalVulContent && (
              <Collapse
                style={{ marginBottom: 16 }}
                items={[
                  {
                    key: 'original',
                    label: '初测过程（只读参考）',
                    children: (
                      <div
                        style={{
                          maxHeight: 300,
                          overflow: 'auto',
                          padding: 12,
                          background: '#fafafa',
                          borderRadius: 6,
                        }}
                      >
                        <VulnerabilityRichContent content={originalVulContent} />
                      </div>
                    ),
                  },
                ]}
              />
            )}
          </>
        )}

        <Typography.Text strong>{isRetestMode ? '复测过程:' : '漏洞详情:'}</Typography.Text>
        {/* 漏洞详情编辑器 */}
        <div ref={editorRef}>
          <LazyMDEditor
            value={markdownContent}
            onChange={handleEditorChange}
            height={400}
          />
        </div>

        {isRetestMode && (
          <VulnerabilityWordAttachmentPanel
            title="复测附件"
            vulnerabilityId={editingVulnId || undefined}
            attachments={attachments}
            uploading={attachmentUploading}
            onUpload={handleDocUpload}
            onDelete={handleDeleteAttachment}
            onPreview={setPreviewTarget}
            onDownload={(vulnId, fileId, fileName) => vulnerabilityApi.downloadAttachment(vulnId, fileId, fileName)}
          />
        )}

        {/* 图片拖拽上传区域 */}
        <div
          ref={dragRef}
          style={{
            marginTop: '24px',
            padding: '40px',
            border: isDragging ? '2px dashed #1890ff' : '2px dashed #d9d9d9',
            borderRadius: '8px',
            textAlign: 'center',
            background: isDragging ? 'rgba(24, 144, 255, 0.05)' : '#fafafa',
            cursor: 'pointer',
            transition: 'all 0.3s ease'
          }}
          onDragEnter={handleDragEnter}
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
        >
          <Upload
            accept="image/*"
            beforeUpload={handleFileSelect}
            showUploadList={false}
          >
            <Typography.Text style={{ color: '#1890ff', cursor: 'pointer' }}>
              点击或拖拽图片到此处上传
            </Typography.Text>
          </Upload>
          <div style={{ fontSize: '12px', color: '#8c8c8c', marginTop: '8px' }}>
            支持 JPG, PNG, GIF 等图片格式
          </div>
        </div>

        {/* 已上传图片预览 */}
        {uploadedImages.length > 0 && (
          <div style={{ marginTop: '24px' }}>
            <Typography.Text strong>已上传图片:</Typography.Text>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px', marginTop: '12px' }}>
              {uploadedImages.map((image, index) => (
                <div key={index} style={{ position: 'relative' }}>
                  <img
                    src={withAccessToken(image)}
                    alt={`上传图片 ${index + 1}`}
                    style={{ width: '150px', height: '150px', objectFit: 'cover', borderRadius: '8px' }}
                  />
                  <Button
                    danger
                    size="small"
                    style={{ position: 'absolute', top: '-8px', right: '-8px', borderRadius: '50%' }}
                    onClick={() => handleRemoveImage(index)}
                  >
                    ×
                  </Button>
                </div>
              ))}
            </div>
          </div>
        )}
      </Modal>

      <WordDocumentPreviewModal
        open={!!previewTarget}
        target={previewTarget}
        onClose={() => setPreviewTarget(null)}
      />
    </div>
  );
};

export default ReportEditor;
