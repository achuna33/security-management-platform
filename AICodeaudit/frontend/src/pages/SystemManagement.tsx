import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import {
  Table,
  Button,
  Modal,
  Form,
  Input,
  Select,
  Alert,
  Tag,
  Typography,
  Space,
  Card,
  Spin,
  message,
  Switch,
  Upload,
  Collapse,
  Pagination,
  Progress,
  Checkbox,
  Tooltip,
  Popover,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import HoverExpandAlert from '../components/HoverExpandAlert';
import {
  PlusOutlined,
  EditOutlined,
  DeleteOutlined,
  FilterOutlined,
  SyncOutlined,
  LinkOutlined,
  UploadOutlined,
  DownloadOutlined,
  PlayCircleOutlined,
  HistoryOutlined,
  ReloadOutlined,
  AlertOutlined,
} from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { get, post, put, del, patch, postForm, getToken } from '../utils/api';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import {
  ENGINE_AI_MEM,
  engineUnavailableReason,
  gateOptionsByCapability,
  languageUnavailableReason,
  normalizeEngineLabel,
} from '../utils/analysisEngine';
import { useEngineCapabilities } from '../hooks/useEngineCapabilities';
import AiMemScanStrategyPanel from '../components/AiMemScanStrategyPanel';

const { Title, Text } = Typography;
const { Option } = Select;

interface BusinessLineOption {
  id: number;
  name: string;
  enabled?: boolean;
}

interface System {
  id: number;
  systemName: string;
  systemShortName: string;
  businessLineId: number;
  businessLine: string;
  systemOwner: string;
  repositoryUrl?: string;
  testInfo?: string;
  internetFacing?: boolean;
  createTime: string;
  updateTime: string;
}

interface ProjectLite {
  id: number;
  systemId: number;
}

interface CredentialOption {
  id: number;
  purpose: string;
  kind: string;
}

interface SystemMappingInfo {
  sastSystemId: number;
  vulnOpsSystemId?: number;
  status: string;
  syncEnabled?: boolean;
  lastSyncAt?: string;
  lastSyncError?: string;
  matchScore?: number;
}

interface SystemMappingPage {
  content: SystemMappingInfo[];
  totalElements: number;
  totalPages: number;
  currentPage: number;
  size: number;
}

interface SyncBatchResult {
  total: number;
  synced: number;
  failed: number;
  skipped: number;
  errors: string[];
}

interface MappingSuggestion {
  sastSystemId: number;
  sastSystemName: string;
  suggestedVulnOpsSystemId?: number;
  suggestedSystemName?: string;
  matchScore?: number;
  matchBasis?: string;
  alreadyMapped: boolean;
}

interface ScanConfigTemplate {
  id?: number;
  name?: string;
  description?: string;
  language?: string;
  engine?: string;
  securityLevel?: number;
  sendEmail?: string;
  gitBranch?: string;
  credentialId?: number | null;
  defaultScanMode?: 'full' | 'incremental';
  scanDependencies?: boolean;
  scanComponentVulnerabilities?: boolean;
  /** AI 审计污点可信度准入阈值（默认 0.5） */
  aiAuditConfidenceThreshold?: number;
  securityAgentEnabled?: boolean;
  securityAgentAutoRun?: boolean;
  securityAgentModules?: string;
  securityAgentRunMode?: 'STATIC_ONLY' | 'STATIC_AI' | 'VERIFY';
  securityAgentConfidenceThreshold?: number;
  securityAgentSyncToVulnOps?: boolean;
  unzipFileBlacklist?: string;
  forceGitRefresh?: boolean;
  sdkSourceSearchEnabled?: boolean;
}

interface BatchScanJob {
  jobId: number;
  status: 'pending' | 'running' | 'success' | 'partial_success' | 'failed';
  total: number;
  queued: number;
  replayed: number;
  skipped: number;
  failed: number;
  templateId?: number;
  currentMessage?: string;
  errorMessage?: string;
  createdAt?: string;
  updatedAt?: string;
  results?: BatchScanResult[];
}

/** 批量扫描预检单项：hasScanResults=true 的可复用项目在重扫时会被重置漏洞信息 */
interface BatchScanPrecheckItem {
  systemId: number;
  systemName?: string;
  projectId?: number;
  version?: string;
  reusableProject?: boolean;
  hasScanResults?: boolean;
  vulnerabilityCount?: number;
  aiAuditConclusionCount?: number;
  componentSnapshotCount?: number;
}

interface BatchScanResult {
  systemId: number;
  systemName: string;
  repositoryUrl?: string;
  projectId?: number;
  taskId?: number;
  status?: string;
  success: boolean;
  skipped: boolean;
  replayed: boolean;
  message?: string;
}

interface BatchSystemDeleteItemResult {
  systemId: number;
  systemName?: string;
  success: boolean;
  message?: string;
}

interface BatchSystemDeleteResponse {
  total: number;
  deleted: number;
  failed: number;
  results: BatchSystemDeleteItemResult[];
}

const defaultBatchTemplate = (): ScanConfigTemplate => ({
  name: '',
  language: 'java源码',
  engine: '内置引擎',
  securityLevel: 1,
  sendEmail: '否',
  gitBranch: 'main',
  defaultScanMode: 'incremental',
  scanDependencies: false,
  scanComponentVulnerabilities: false,
  aiAuditConfidenceThreshold: 0.5,
  securityAgentEnabled: false,
  securityAgentAutoRun: true,
  securityAgentModules: 'CONFIG',
  securityAgentRunMode: 'STATIC_ONLY',
  securityAgentConfidenceThreshold: 0.75,
  securityAgentSyncToVulnOps: true,
  unzipFileBlacklist: '',
  forceGitRefresh: true,
  sdkSourceSearchEnabled: true,
});

const batchStatusText: Record<BatchScanJob['status'], string> = {
  pending: '等待中',
  running: '执行中',
  success: '已完成',
  partial_success: '部分完成',
  failed: '失败',
};

const formatBatchTime = (value?: string) => {
  if (!value) return '-';
  return value.replace('T', ' ').slice(0, 19);
};

const SYSTEM_MAPPING_PAGE_SIZE = 100;

const SystemManagement: React.FC = () => {
  const navigate = useNavigate();
  const ps = usePageStyles();
  const tokens = useThemeTokens();

  const [systems, setSystems] = useState<System[]>([]);
  const [businessLines, setBusinessLines] = useState<BusinessLineOption[]>([]);
  const [projectCountBySystem, setProjectCountBySystem] = useState<Record<number, number>>({});
  const [mappingBySystemId, setMappingBySystemId] = useState<Record<number, SystemMappingInfo>>({});
  const [vulnOpsConfigured, setVulnOpsConfigured] = useState(false);
  const [vulnOpsStatusLoaded, setVulnOpsStatusLoaded] = useState(false);
  const [syncingAll, setSyncingAll] = useState(false);
  const [syncingSystemId, setSyncingSystemId] = useState<number | null>(null);
  const [openSyncModal, setOpenSyncModal] = useState(false);
  const [syncSuggestions, setSyncSuggestions] = useState<MappingSuggestion[]>([]);
  const [loadingSuggestions, setLoadingSuggestions] = useState(false);
  const [confirmingSystemId, setConfirmingSystemId] = useState<number | null>(null);
  const [updatingSyncEnabledId, setUpdatingSyncEnabledId] = useState<number | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [systemPage, setSystemPage] = useState(1);
  const [systemPageSize, setSystemPageSize] = useState(20);
  const [error, setError] = useState<string | null>(null);
  const [openDialog, setOpenDialog] = useState<boolean>(false);
  const [openSearchDialog, setOpenSearchDialog] = useState<boolean>(false);
  const [editingSystem, setEditingSystem] = useState<System | null>(null);
  const [formData, setFormData] = useState({
    systemName: '',
    systemShortName: '',
    businessLineId: '' as number | '',
    systemOwner: '',
    repositoryUrl: '',
    testInfo: '',
    internetFacing: false,
  });
  const [searchParams, setSearchParams] = useState({
    keyword: '',
    systemName: '',
    systemShortName: '',
    systemOwner: '',
    businessLineId: '' as number | '',
    repositoryUrl: '',
    testInfo: '',
    internetFacing: '' as '' | 'true' | 'false',
    repositoryStatus: '' as '' | 'configured' | 'missing',
  });
  const [openImportDialog, setOpenImportDialog] = useState(false);
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importLoading, setImportLoading] = useState(false);
  const [openBatchScanDialog, setOpenBatchScanDialog] = useState(false);
  const [openBatchJobsDialog, setOpenBatchJobsDialog] = useState(false);
  const [batchScanLoading, setBatchScanLoading] = useState(false);
  const [batchJobsLoading, setBatchJobsLoading] = useState(false);
  const [scanTemplates, setScanTemplates] = useState<ScanConfigTemplate[]>([]);
  const [credentials, setCredentials] = useState<CredentialOption[]>([]);
  const [selectedTemplateId, setSelectedTemplateId] = useState<number | undefined>(undefined);
  const [batchTemplate, setBatchTemplate] = useState<ScanConfigTemplate>(defaultBatchTemplate());
  // 引擎注册状态门控：批量模板的语言/引擎可选项与引擎注册对齐
  // （未注册/离线引擎不可新选；可用性查询失败时按状态未知放行，不禁用任何选项）
  const { capabilities: engineCapabilities } = useEngineCapabilities();
  const [batchSaveTemplate, setBatchSaveTemplate] = useState(false);
  const [batchProjectVersion, setBatchProjectVersion] = useState('batch-git');
  const [batchRevision, setBatchRevision] = useState('latest');
  const [batchScanJob, setBatchScanJob] = useState<BatchScanJob | null>(null);
  const [recentBatchJobs, setRecentBatchJobs] = useState<BatchScanJob[]>([]);
  const [includeHiddenBatchTargets, setIncludeHiddenBatchTargets] = useState(false);
  const [selectedSystemIds, setSelectedSystemIds] = useState<number[]>([]);
  const [deleteSystemTarget, setDeleteSystemTarget] = useState<System | null>(null);
  const [deleteSystemConfirmText, setDeleteSystemConfirmText] = useState('');
  const [deletingSystemId, setDeletingSystemId] = useState<number | null>(null);
  const [openBatchDeleteDialog, setOpenBatchDeleteDialog] = useState(false);
  const [batchDeleteConfirmText, setBatchDeleteConfirmText] = useState('');
  const [batchDeleting, setBatchDeleting] = useState(false);

  const fetchBusinessLines = async () => {
    try {
      const data = await get<BusinessLineOption[]>('/api/business-lines');
      setBusinessLines(data);
    } catch {
      setBusinessLines([]);
    }
  };

  const fetchMappings = async () => {
    try {
      const [statusData, firstPage] = await Promise.all([
        get<{ configured: boolean }>('/api/integrations/vuln-ops/system-mappings/status'),
        get<SystemMappingPage>(
          `/api/integrations/vuln-ops/system-mappings?page=0&size=${SYSTEM_MAPPING_PAGE_SIZE}`
        ),
      ]);
      const remainingPages = firstPage.totalPages > 1
        ? await Promise.all(
            Array.from({ length: firstPage.totalPages - 1 }, (_, index) =>
              get<SystemMappingPage>(
                `/api/integrations/vuln-ops/system-mappings?page=${index + 1}&size=${SYSTEM_MAPPING_PAGE_SIZE}`
              )
            )
          )
        : [];
      const mappingsData = [firstPage, ...remainingPages].flatMap((mappingPage) => mappingPage.content);
      setVulnOpsConfigured(statusData.configured);
      const map = mappingsData.reduce<Record<number, SystemMappingInfo>>((acc, item) => {
        acc[item.sastSystemId] = item;
        return acc;
      }, {});
      setMappingBySystemId(map);
    } catch {
      setVulnOpsConfigured(false);
      setMappingBySystemId({});
    } finally {
      setVulnOpsStatusLoaded(true);
    }
  };

  const fetchSystems = async () => {
    setLoading(true);
    try {
      const [systemsData, projectsData] = await Promise.all([
        get<System[]>('/api/systems'),
        get<ProjectLite[]>('/api/projects'),
      ]);
      setSystems(systemsData);

      const countMap = projectsData.reduce<Record<number, number>>((acc, project) => {
        const key = Number(project.systemId);
        if (!Number.isNaN(key)) acc[key] = (acc[key] || 0) + 1;
        return acc;
      }, {});
      setProjectCountBySystem(countMap);
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取系统列表失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchBusinessLines();
    fetchSystems();
    fetchMappings();
    fetchRecentBatchJobs();
  }, []);

  useEffect(() => {
    setSelectedSystemIds((prev) => {
      const existingIds = new Set(systems.map((system) => system.id));
      return prev.filter((id) => existingIds.has(id));
    });
  }, [systems]);

  useEffect(() => {
    if (!batchScanJob?.jobId || (batchScanJob.status !== 'pending' && batchScanJob.status !== 'running')) {
      return undefined;
    }
    const timer = window.setInterval(async () => {
      try {
        const job = await get<BatchScanJob>(`/api/systems/batch-scan/${batchScanJob.jobId}`);
        setBatchScanJob(job);
        if (job.status === 'success' || job.status === 'partial_success' || job.status === 'failed') {
          if (job.status === 'success') {
            message.success(`批量扫描已完成：入队 ${job.queued} 个，跳过 ${job.skipped} 个，失败 ${job.failed} 个`);
          } else if (job.status === 'partial_success') {
            message.warning(`批量扫描部分完成：入队 ${job.queued} 个，跳过 ${job.skipped} 个，失败 ${job.failed} 个`);
          } else {
            message.error('批量扫描作业失败');
          }
          await fetchRecentBatchJobs();
        }
      } catch (err) {
        message.error(err instanceof Error ? err.message : '查询批量扫描状态失败');
      }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [batchScanJob?.jobId, batchScanJob?.status]);

  const handleSyncSystem = async (systemId: number) => {
    setSyncingSystemId(systemId);
    try {
      await post(`/api/integrations/vuln-ops/system-mappings/${systemId}/sync`, {});
      await fetchMappings();
      const systemName = systems.find((s) => s.id === systemId)?.systemName;
      message.success(
        systemName ? `「${systemName}」已同步到漏洞运营` : '系统档案同步成功'
      );
    } catch (err) {
      message.error(err instanceof Error ? err.message : '同步失败');
    } finally {
      setSyncingSystemId(null);
    }
  };

  const handleSyncAll = async () => {
    setSyncingAll(true);
    try {
      const result = await post<SyncBatchResult>('/api/integrations/vuln-ops/system-mappings/sync-all', {});
      await fetchMappings();
      if (result.failed > 0) {
        const detail = result.errors?.length ? `：${result.errors.join('；')}` : '';
        if (result.synced > 0) {
          message.warning(`同步完成：成功 ${result.synced} 个，失败 ${result.failed} 个${detail}`);
        } else {
          message.error(`同步失败：${result.failed} 个系统未能同步${detail}`);
        }
      } else if (result.synced > 0) {
        message.success(`已成功同步 ${result.synced} 个系统到漏洞运营`);
      } else if ((result.skipped ?? 0) > 0) {
        message.info(`无需同步（已跳过 ${result.skipped} 个系统）`);
      } else {
        message.info('没有需要同步的系统');
      }
    } catch (err) {
      message.error(err instanceof Error ? err.message : '批量同步失败');
    } finally {
      setSyncingAll(false);
    }
  };

  const handleOpenSyncSuggestions = async () => {
    setOpenSyncModal(true);
    setLoadingSuggestions(true);
    try {
      const suggestions = await get<MappingSuggestion[]>('/api/integrations/vuln-ops/system-mappings/suggestions');
      setSyncSuggestions(suggestions);
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取匹配建议失败');
      setSyncSuggestions([]);
    } finally {
      setLoadingSuggestions(false);
    }
  };

  const handleConfirmMapping = async (row: MappingSuggestion) => {
    if (!row.suggestedVulnOpsSystemId) {
      message.warning('没有可确认的匹配目标');
      return;
    }
    setConfirmingSystemId(row.sastSystemId);
    try {
      await post(`/api/integrations/vuln-ops/system-mappings/${row.sastSystemId}/confirm`, {
        vulnOpsSystemId: row.suggestedVulnOpsSystemId,
        syncNow: true,
      });
      await fetchMappings();
      const suggestions = await get<MappingSuggestion[]>('/api/integrations/vuln-ops/system-mappings/suggestions');
      setSyncSuggestions(suggestions);
      message.success(`「${row.sastSystemName}」已确认匹配并同步`);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '确认匹配失败');
    } finally {
      setConfirmingSystemId(null);
    }
  };

  const handleToggleSyncEnabled = async (systemId: number, enabled: boolean) => {
    setUpdatingSyncEnabledId(systemId);
    try {
      await patch(`/api/integrations/vuln-ops/system-mappings/${systemId}/sync-enabled`, {
        syncEnabled: enabled,
      });
      await fetchMappings();
      message.success(enabled ? '已启用自动同步' : '已暂停自动同步');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '更新同步开关失败');
    } finally {
      setUpdatingSyncEnabledId(null);
    }
  };

  const renderMappingStatus = (systemId: number) => {
    const mapping = mappingBySystemId[systemId];
    if (!mapping) {
      return <Tag style={{ margin: 0 }}>未同步</Tag>;
    }
    if (mapping.status === 'confirmed') {
      return <Tag color="success" style={{ margin: 0 }}>已对齐</Tag>;
    }
    if (mapping.status === 'conflict') {
      return <Tag color="error" style={{ margin: 0 }}>冲突</Tag>;
    }
    return <Tag color="processing" style={{ margin: 0 }}>{mapping.status}</Tag>;
  };

  const vulnOpsHintContent = (
    <span style={{ fontSize: 12 }}>
      同步按钮不可用。请前往{' '}
      <Button
        type="link"
        size="small"
        style={{ padding: 0, height: 'auto' }}
        onClick={() => navigate('/settings?tab=vuln-ops')}
      >
        平台设置 → 漏洞运营集成
      </Button>
      {' '}配置 API 地址，并确保漏洞运营后端已启动（默认 http://127.0.0.1:8881）。
    </span>
  );

  // 漏洞运营未配置时，以气泡形式挂在被禁用的同步控件上，替代页面级黄色横幅
  const wrapVulnOpsHint = (node: React.ReactNode) =>
    !vulnOpsConfigured && vulnOpsStatusLoaded ? (
      <Popover
        title="漏洞运营集成未配置"
        content={vulnOpsHintContent}
        placement="top"
        overlayStyle={{ maxWidth: 320 }}
      >
        <span style={{ display: 'inline-flex' }}>{node}</span>
      </Popover>
    ) : (
      node
    );

  const handleInputChange = (e: React.ChangeEvent<any>) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
  };

  const handleSearchChange = (e: React.ChangeEvent<any>) => {
    const { name, value } = e.target;
    setSearchParams((prev) => ({ ...prev, [name]: value }));
  };

  const handleResetSearch = () => {
    setSearchParams({
      keyword: '',
      systemName: '',
      systemShortName: '',
      systemOwner: '',
      businessLineId: '',
      repositoryUrl: '',
      testInfo: '',
      internetFacing: '',
      repositoryStatus: '',
    });
  };

  const handleAddSystem = () => {
    setEditingSystem(null);
    setFormData({
      systemName: '',
      systemShortName: '',
      businessLineId: '',
      systemOwner: '',
      repositoryUrl: '',
      testInfo: '',
      internetFacing: false,
    });
    setOpenDialog(true);
  };

  const handleEditSystem = (system: System) => {
    setEditingSystem(system);
    setFormData({
      systemName: system.systemName,
      systemShortName: system.systemShortName,
      businessLineId: system.businessLineId,
      systemOwner: system.systemOwner,
      repositoryUrl: system.repositoryUrl || '',
      testInfo: system.testInfo || '',
      internetFacing: system.internetFacing === true,
    });
    setOpenDialog(true);
  };

  const handleSaveSystem = async () => {
    if (!formData.systemName.trim()) {
      message.error('请输入系统名称');
      return;
    }
    if (!formData.systemShortName.trim()) {
      message.error('请输入子系统名称');
      return;
    }
    if (formData.businessLineId === '') {
      message.error('请选择业务线名称');
      return;
    }
    if (formData.internetFacing !== true && formData.internetFacing !== false) {
      message.error('请选择是否面向互联网');
      return;
    }
    try {
      const payload = {
        systemName: formData.systemName.trim(),
        systemShortName: formData.systemShortName.trim(),
        systemOwner: formData.systemOwner.trim(),
        businessLineId: Number(formData.businessLineId),
        repositoryUrl: formData.repositoryUrl.trim() || null,
        testInfo: formData.testInfo.trim() || null,
        internetFacing: formData.internetFacing,
      };
      if (editingSystem) {
        await put(`/api/systems/${editingSystem.id}`, payload);
      } else {
        await post('/api/systems', payload);
      }
      setOpenDialog(false);
      message.success(editingSystem ? '系统已更新' : '系统已创建');
      fetchSystems();
    } catch (err) {
      setError(err instanceof Error ? err.message : '保存系统失败');
    }
  };

  const handleDeleteSystem = (system: System) => {
    setDeleteSystemTarget(system);
    setDeleteSystemConfirmText('');
  };

  const handleConfirmDeleteSystem = async () => {
    if (!deleteSystemTarget || deleteSystemConfirmText.trim() !== deleteSystemTarget.systemName) {
      return;
    }
    setDeletingSystemId(deleteSystemTarget.id);
    try {
      await del(`/api/systems/${deleteSystemTarget.id}`);
      message.success(`系统「${deleteSystemTarget.systemName}」已删除`);
      setDeleteSystemTarget(null);
      setDeleteSystemConfirmText('');
      fetchSystems();
    } catch (err) {
      const msg = err instanceof Error ? err.message : '删除系统失败';
      setError(msg);
      message.error(msg);
    } finally {
      setDeletingSystemId(null);
    }
  };

  const handleOpenBatchDelete = () => {
    if (batchDeleteTargets.length === 0) {
      message.warning('请先勾选要删除的系统');
      return;
    }
    setBatchDeleteConfirmText('');
    setOpenBatchDeleteDialog(true);
  };

  const handleConfirmBatchDelete = async () => {
    if (batchDeleteConfirmText.trim() !== '删除' || batchDeleteTargets.length === 0) {
      return;
    }
    setBatchDeleting(true);
    try {
      const result = await post<BatchSystemDeleteResponse>('/api/systems/batch-delete', {
        systemIds: batchDeleteTargets.map((system) => system.id),
      });
      setOpenBatchDeleteDialog(false);
      setBatchDeleteConfirmText('');
      const failedItems = (result.results || []).filter((item) => !item.success);
      if (failedItems.length > 0) {
        const detail = failedItems
          .slice(0, 5)
          .map((item) => `「${item.systemName || item.systemId}」${item.message || '删除失败'}`)
          .join('；');
        message.warning(
          `批量删除完成：成功 ${result.deleted} 个，失败 ${result.failed} 个。${detail}` +
            (failedItems.length > 5 ? ` 等 ${failedItems.length} 个失败` : '')
        );
      } else {
        message.success(`已删除 ${result.deleted} 个系统及其关联数据`);
      }
      await fetchSystems();
      await fetchMappings();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '批量删除失败');
    } finally {
      setBatchDeleting(false);
    }
  };

  const handleEnterProjects = (system: System) => {
    navigate(`/system/${system.id}/projects`);
  };

  const handleDownloadImportTemplate = async () => {
    try {
      const token = getToken();
      const response = await fetch('/api/systems/import/template', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!response.ok) {
        throw new Error(`下载模板失败 (${response.status})`);
      }
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = '系统导入文档.xlsx';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.URL.revokeObjectURL(url);
      message.success('模板已下载');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '下载模板失败');
    }
  };

  const handleImportSubmit = async () => {
    if (!importFile) {
      message.error('请选择要导入的文件');
      return;
    }
    setImportLoading(true);
    try {
      const form = new FormData();
      form.append('file', importFile);
      const result = await postForm<{
        total: number;
        success: number;
        failed: number;
        errors?: string[];
      }>('/api/systems/import', form);
      const failed = result.failed || 0;
      const errors = result.errors || [];
      if ((result.total || 0) === 0 && errors.length > 0) {
        message.warning(errors[0]);
      } else if (failed > 0) {
        message.warning(
          `导入完成：成功 ${result.success} 条，失败 ${failed} 条` +
            (errors.length ? `。${errors.slice(0, 3).join('；')}` : '')
        );
      } else {
        message.success(`系统批量导入成功，共 ${result.success} 条`);
      }
      setOpenImportDialog(false);
      setImportFile(null);
      fetchSystems();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '系统批量导入失败，请重试');
    } finally {
      setImportLoading(false);
    }
  };

  const fetchScanTemplates = async () => {
    try {
      const templates = await get<ScanConfigTemplate[]>('/api/scan-config-templates');
      setScanTemplates(Array.isArray(templates) ? templates : []);
    } catch {
      setScanTemplates([]);
    }
  };

  const fetchCredentials = async () => {
    try {
      const data = await get<CredentialOption[]>('/api/credentials');
      setCredentials(Array.isArray(data) ? data : []);
    } catch {
      setCredentials([]);
    }
  };

  const fetchRecentBatchJobs = async () => {
    setBatchJobsLoading(true);
    try {
      const jobs = await get<BatchScanJob[]>('/api/systems/batch-scan');
      setRecentBatchJobs(Array.isArray(jobs) ? jobs : []);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '查询批量扫描任务失败');
      setRecentBatchJobs([]);
    } finally {
      setBatchJobsLoading(false);
    }
  };

  const handleOpenBatchScan = async () => {
    if (batchScanTargets.length === 0) {
      message.warning('请先在当前筛选结果中勾选至少一个配置了 Git 地址的系统');
      return;
    }
    setOpenBatchScanDialog(true);
    setBatchScanJob(null);
    setSelectedTemplateId(undefined);
    setBatchTemplate(defaultBatchTemplate());
    setBatchSaveTemplate(false);
    setBatchProjectVersion('batch-git');
    setBatchRevision('latest');
    setIncludeHiddenBatchTargets(false);
    await Promise.all([fetchScanTemplates(), fetchCredentials()]);
  };

  const handleOpenBatchJobs = async () => {
    setOpenBatchJobsDialog(true);
    await fetchRecentBatchJobs();
  };

  const handleSelectBatchTemplate = (templateId?: number) => {
    setSelectedTemplateId(templateId);
    if (!templateId) {
      setBatchTemplate(defaultBatchTemplate());
      return;
    }
    const template = scanTemplates.find((item) => item.id === templateId);
    if (template) {
      setBatchTemplate({
        ...defaultBatchTemplate(),
        ...template,
        defaultScanMode: template.defaultScanMode === 'full' ? 'full' : 'incremental',
        scanDependencies: Boolean(template.scanComponentVulnerabilities),
      });
      setBatchSaveTemplate(false);
    }
  };

  const updateBatchTemplate = (patch: Partial<ScanConfigTemplate>) => {
    setBatchTemplate((prev) => ({ ...prev, ...patch }));
  };

  /** 批量扫描预检：找出会被复用重扫（重置漏洞信息）的项目 */
  const fetchBatchResetTargets = async (): Promise<BatchScanPrecheckItem[]> => {
    try {
      const items = await post<BatchScanPrecheckItem[]>('/api/systems/batch-scan/precheck', {
        systemIds: batchScanTargets.map((system) => system.id),
        projectVersion: batchProjectVersion.trim() || 'batch-git',
      });
      return (Array.isArray(items) ? items : []).filter(
        (item) => item.hasScanResults && item.reusableProject,
      );
    } catch {
      // 预检失败不阻断提交，与既有提交路径的容错口径一致
      return [];
    }
  };

  const confirmBatchRescanReset = (resetTargets: BatchScanPrecheckItem[]) => {
    const names = resetTargets.map((item) => item.systemName || `系统 #${item.systemId}`);
    const shownNames = names.length > 5
      ? `${names.slice(0, 5).join('、')} 等 ${names.length} 个系统`
      : names.join('、');
    const vulnerabilityTotal = resetTargets.reduce((sum, item) => sum + (item.vulnerabilityCount || 0), 0);
    const aiConclusionTotal = resetTargets.reduce(
      (sum, item) => sum + (item.aiAuditConclusionCount || 0), 0);
    const isFullScan = batchTemplate.defaultScanMode === 'full';
    const resetDescription = isFullScan
      ? '本次为全量扫描：将删除上述项目旧漏洞快照、组件依赖与组件漏洞快照后重建，已写入漏洞台账的 AI 审计结论与人工处置状态会全部丢失。'
      : '本次为增量扫描：将重建上述项目的漏洞台账，变更影响区内的漏洞 AI 审计结论与处置状态会丢失（未变更区结论保留）。';
    Modal.confirm({
      title: `重复扫描会重置 ${resetTargets.length} 个项目的漏洞信息，是否继续？`,
      width: 560,
      content: (
        <div>
          <p>以下系统此前已通过批量扫描生成漏洞数据，重复扫描会重置对应项目的漏洞信息：</p>
          <p style={{ fontWeight: 600 }}>{shownNames}</p>
          <p>
            涉及漏洞记录共 {vulnerabilityTotal} 条
            {aiConclusionTotal > 0 ? `，其中 ${aiConclusionTotal} 条已写入 AI 审计结论` : ''}。
          </p>
          <p>{resetDescription}</p>
        </div>
      ),
      okText: '继续扫描',
      okButtonProps: { danger: true },
      cancelText: '取消',
      onOk: () => submitBatchScanJob(),
    });
  };

  const handleStartBatchScan = async () => {
    if (batchScanTargets.length === 0) {
      message.warning('请先勾选至少一个当前可提交的 Git 系统');
      return;
    }
    if (!String(batchTemplate.language || '').trim()) {
      message.error('请选择模板语言');
      return;
    }
    if (batchSaveTemplate && !String(batchTemplate.name || '').trim()) {
      message.error('保存模板时必须填写模板名称');
      return;
    }
    const resetTargets = await fetchBatchResetTargets();
    if (resetTargets.length > 0) {
      confirmBatchRescanReset(resetTargets);
      return;
    }
    await submitBatchScanJob();
  };

  const submitBatchScanJob = async () => {
    const gitSystems = batchScanTargets;
    setBatchScanLoading(true);
    try {
      const normalizedTemplate = {
        ...batchTemplate,
        scanDependencies: Boolean(batchTemplate.scanComponentVulnerabilities),
      };
      const payload = {
        systemIds: gitSystems.map((system) => system.id),
        templateId: selectedTemplateId,
        template: normalizedTemplate,
        saveTemplate: batchSaveTemplate,
        templateName: batchTemplate.name,
        projectVersion: batchProjectVersion.trim() || 'batch-git',
        revision: batchRevision.trim() || 'latest',
      };
      const job = await post<BatchScanJob>('/api/systems/batch-scan', payload);
      setBatchScanJob(job);
      message.success(`批量扫描作业已提交（${gitSystems.length} 个 Git 系统）`);
      await fetchSystems();
      await fetchScanTemplates();
      await fetchRecentBatchJobs();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '批量扫描提交失败');
    } finally {
      setBatchScanLoading(false);
    }
  };

  const handleViewBatchJob = async (jobId: number) => {
    try {
      const job = await get<BatchScanJob>(`/api/systems/batch-scan/${jobId}`);
      setBatchScanJob(job);
      setOpenBatchScanDialog(true);
      setOpenBatchJobsDialog(false);
      await Promise.all([fetchScanTemplates(), fetchCredentials()]);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '查询批量扫描详情失败');
    }
  };

  const handleSelectRetryTargets = (job?: BatchScanJob | null) => {
    const retryIds = (job?.results || [])
      .filter((row) => row.skipped || !row.success)
      .map((row) => row.systemId)
      .filter((id): id is number => typeof id === 'number');
    if (retryIds.length === 0) {
      message.info('当前作业没有可重试的跳过或失败系统');
      return;
    }
    setSelectedSystemIds(Array.from(new Set(retryIds)));
    setIncludeHiddenBatchTargets(true);
    setOpenBatchScanDialog(true);
    setOpenBatchJobsDialog(false);
    message.info(`已选中 ${retryIds.length} 个待重试系统，请确认配置后重新提交`);
  };

  const filteredSystems = systems.filter((s) => {
    const keyword = searchParams.keyword.trim().toLowerCase();
    const systemName = (s.systemName || '').toLowerCase();
    const shortName = (s.systemShortName || '').toLowerCase();
    const owner = (s.systemOwner || '').toLowerCase();
    const businessLine = (s.businessLine || '').toLowerCase();
    const repositoryUrl = (s.repositoryUrl || '').toLowerCase();
    const testInfo = (s.testInfo || '').toLowerCase();
    const hasRepository = Boolean((s.repositoryUrl || '').trim());
    const matchKeyword =
      !keyword ||
      systemName.includes(keyword) ||
      shortName.includes(keyword) ||
      owner.includes(keyword) ||
      businessLine.includes(keyword) ||
      repositoryUrl.includes(keyword) ||
      testInfo.includes(keyword);
    const matchName = systemName.includes(searchParams.systemName.toLowerCase());
    const matchShort = shortName.includes(searchParams.systemShortName.toLowerCase());
    const matchOwner = owner.includes(searchParams.systemOwner.toLowerCase());
    const matchLine =
      searchParams.businessLineId === '' ||
      s.businessLineId === Number(searchParams.businessLineId);
    const matchRepo =
      !searchParams.repositoryUrl ||
      repositoryUrl.includes(searchParams.repositoryUrl.toLowerCase());
    const matchTestInfo =
      !searchParams.testInfo ||
      testInfo.includes(searchParams.testInfo.toLowerCase());
    const matchInternet =
      searchParams.internetFacing === '' ||
      (searchParams.internetFacing === 'true' ? s.internetFacing === true : s.internetFacing !== true);
    const matchRepositoryStatus =
      searchParams.repositoryStatus === '' ||
      (searchParams.repositoryStatus === 'configured' ? hasRepository : !hasRepository);
    return matchKeyword && matchName && matchShort && matchOwner && matchLine && matchRepo
      && matchTestInfo && matchInternet && matchRepositoryStatus;
  });

  useEffect(() => {
    setSystemPage(1);
  }, [searchParams]);

  useEffect(() => {
    const lastPage = Math.max(1, Math.ceil(filteredSystems.length / systemPageSize));
    if (systemPage > lastPage) {
      setSystemPage(lastPage);
    }
  }, [filteredSystems.length, systemPage, systemPageSize]);

  const activeFilterCount = [
    searchParams.keyword.trim(),
    searchParams.systemName.trim(),
    searchParams.systemShortName.trim(),
    searchParams.systemOwner.trim(),
    searchParams.businessLineId,
    searchParams.repositoryUrl.trim(),
    searchParams.testInfo.trim(),
    searchParams.internetFacing,
    searchParams.repositoryStatus,
  ].filter((value) => value !== '').length;

  const selectedSystemIdSet = useMemo(() => new Set(selectedSystemIds), [selectedSystemIds]);
  const filteredSystemIdSet = useMemo(() => new Set(filteredSystems.map((system) => system.id)), [filteredSystems]);
  // 批量选择面向所有系统（删除等操作不要求配置 Git 地址），可扫描目标再按 Git 地址过滤
  const selectableFilteredSystemIds = filteredSystems.map((system) => system.id);
  const selectedFilteredCount = selectableFilteredSystemIds
    .filter((id) => selectedSystemIdSet.has(id)).length;
  const allFilteredSelected =
    selectableFilteredSystemIds.length > 0 &&
    selectedFilteredCount === selectableFilteredSystemIds.length;
  const selectedVisibleBatchScanTargets = filteredSystems.filter((system) =>
    selectedSystemIdSet.has(system.id) && Boolean((system.repositoryUrl || '').trim())
  );
  const selectedHiddenBatchScanTargets = systems.filter((system) =>
    selectedSystemIdSet.has(system.id) &&
    !filteredSystemIdSet.has(system.id) &&
    Boolean((system.repositoryUrl || '').trim())
  );
  const selectedBatchScanTargets = [
    ...selectedVisibleBatchScanTargets,
    ...selectedHiddenBatchScanTargets,
  ];
  const batchScanTargets = includeHiddenBatchTargets
    ? selectedBatchScanTargets
    : selectedVisibleBatchScanTargets;
  const hiddenBatchTargetCount = selectedHiddenBatchScanTargets.length;
  const batchDeleteTargets = systems.filter((system) => selectedSystemIdSet.has(system.id));
  const batchDeleteProjectTotal = batchDeleteTargets.reduce(
    (sum, system) => sum + (projectCountBySystem[system.id] || 0),
    0
  );
  const retryableBatchResultCount = (batchScanJob?.results || [])
    .filter((row) => row.skipped || !row.success).length;
  const batchProcessed =
    (batchScanJob?.queued || 0) +
    (batchScanJob?.replayed || 0) +
    (batchScanJob?.skipped || 0) +
    (batchScanJob?.failed || 0);
  const batchProgressPercent = batchScanJob?.total
    ? Math.min(100, Math.round((batchProcessed / batchScanJob.total) * 100))
    : 0;

  const pagedSystems = useMemo(() => {
    const start = (systemPage - 1) * systemPageSize;
    return filteredSystems.slice(start, start + systemPageSize);
  }, [filteredSystems, systemPage, systemPageSize]);

  const batchEngineOptionsByLanguage = batchTemplate.language === 'go'
    ? [
        { label: 'Go AST 引擎', value: 'Go高精度引擎' },
        { label: 'AI 巡检引擎', value: 'AI技能引擎' },
        { label: 'CodeQL（兜底）', value: 'CodeQL' },
      ]
    : batchTemplate.language === 'php'
      ? [
          { label: 'PHP 内置引擎', value: 'PHP内置引擎' },
          { label: 'AI 巡检引擎', value: 'AI技能引擎' },
        ]
      : batchTemplate.language === 'javascript'
        ? [
            { label: 'Node 内置引擎', value: 'Node内置引擎' },
            { label: 'AI 巡检引擎', value: 'AI技能引擎' },
          ]
      : batchTemplate.language === 'csharp'
        ? [
            { label: 'C# 内置引擎', value: 'C#内置引擎' },
            { label: 'AI 巡检引擎', value: 'AI技能引擎' },
          ]
      : batchTemplate.language === 'python'
        ? [
            { label: 'Python 内置引擎', value: 'Python内置引擎' },
            { label: 'AI 巡检引擎', value: 'AI技能引擎' },
            { label: 'CodeQL（兜底）', value: 'CodeQL' },
          ]
      : batchTemplate.language === 'cpp'
        ? [
            { label: 'C/C++ 内置引擎', value: 'C/C++内置引擎' },
            { label: 'AI 巡检引擎', value: 'AI技能引擎' },
          ]
      : [
          { label: '默认引擎', value: '内置引擎' },
          { label: 'AI 巡检引擎', value: 'AI技能引擎' },
          { label: 'CodeQL（实验性）', value: 'CodeQL' },
          { label: 'Java 深度引擎', value: 'Java高精度引擎' },
        ];
  // 引擎下拉按注册状态门控：内置 / CodeQL / AI 巡检引擎不受注册表管辖，保持可选
  const batchEngineUnavailableReason = engineUnavailableReason(batchTemplate.engine, engineCapabilities);
  const batchEngineOptions = gateOptionsByCapability(
    batchEngineOptionsByLanguage,
    (option) => engineUnavailableReason(option.value, engineCapabilities),
  );

  const toggleSystemSelection = (systemId: number, checked: boolean) => {
    setSelectedSystemIds((prev) => {
      const next = new Set(prev);
      if (checked) {
        next.add(systemId);
      } else {
        next.delete(systemId);
      }
      return Array.from(next);
    });
  };

  const toggleFilteredSelection = (checked: boolean) => {
    setSelectedSystemIds((prev) => {
      const next = new Set(prev);
      selectableFilteredSystemIds.forEach((id) => {
        if (checked) {
          next.add(id);
        } else {
          next.delete(id);
        }
      });
      return Array.from(next);
    });
  };

  const groupedByTeam = useMemo(() => {
    const map = new Map<string, System[]>();
    pagedSystems.forEach((system) => {
      const team = system.businessLine?.trim() || '未分配业务线';
      const list = map.get(team) || [];
      list.push(system);
      map.set(team, list);
    });
    return Array.from(map.entries())
      .sort(([a], [b]) => a.localeCompare(b, 'zh-CN'))
      .map(([team, items]) => ({
        key: team,
        team,
        items: items.sort((x, y) => x.systemName.localeCompare(y.systemName, 'zh-CN')),
      }));
  }, [pagedSystems]);

  const selectableBusinessLines = useMemo(
    () => businessLines.filter((line) => line.enabled !== false),
    [businessLines]
  );

  // 表头与各业务线分组表体是多个独立渲染的 Table，各自持有横向滚动容器，
  // 需要把所有容器的 scrollLeft 双向同步，滚动表体时表头才能跟随移动
  const listScrollRootRef = useRef<HTMLDivElement | null>(null);

  const syncListHorizontalScroll = useCallback(() => {
    const containers = Array.from(
      listScrollRootRef.current?.querySelectorAll<HTMLElement>(
        '.system-list-header-only .ant-table-content, .system-list-group-table .ant-table-content'
      ) ?? []
    );
    const [header] = containers;
    if (!header) return;
    containers.slice(1).forEach((container) => {
      if (container.scrollLeft !== header.scrollLeft) {
        container.scrollLeft = header.scrollLeft;
      }
    });
  }, []);

  useEffect(() => {
    const root = listScrollRootRef.current;
    if (!root) return undefined;
    let syncing = false;
    // scroll 事件不冒泡但会经过捕获阶段：在根节点捕获监听，
    // 折叠面板重新展开后新挂载的分组表容器也能被覆盖到
    const handleScroll = (event: Event) => {
      const source = event.target as HTMLElement | null;
      if (!source || syncing || !source.classList.contains('ant-table-content')) return;
      const containers = Array.from(
        root.querySelectorAll<HTMLElement>(
          '.system-list-header-only .ant-table-content, .system-list-group-table .ant-table-content'
        )
      );
      syncing = true;
      containers.forEach((container) => {
        if (container !== source && container.scrollLeft !== source.scrollLeft) {
          container.scrollLeft = source.scrollLeft;
        }
      });
      // 用定时器而非 rAF 复位：页面渲染被节流（如后台标签）时 rAF 可能长期不执行，导致同步锁卡死
      window.setTimeout(() => {
        syncing = false;
      }, 100);
    };
    root.addEventListener('scroll', handleScroll, { capture: true, passive: true });
    window.addEventListener('resize', syncListHorizontalScroll);
    // 数据刷新/翻页后对齐一次，避免分组表停留在旧滚动位置
    syncListHorizontalScroll();
    return () => {
      root.removeEventListener('scroll', handleScroll, true);
      window.removeEventListener('resize', syncListHorizontalScroll);
    };
  }, [loading, filteredSystems.length, groupedByTeam, systemPage, systemPageSize, syncListHorizontalScroll]);

  const outlineButtonStyle: React.CSSProperties = {
    borderColor: tokens.color.border.default,
    color: tokens.color.text.secondary,
    fontSize: 12,
    height: 28,
    padding: '0 10px',
    borderRadius: tokens.radius.sm,
  };

  const dangerOutlineButtonStyle: React.CSSProperties = {
    borderColor: tokens.color.risk.high.border,
    color: tokens.color.risk.high.fg,
    fontSize: 12,
    height: 28,
    padding: '0 10px',
    borderRadius: tokens.radius.sm,
  };

  const fieldLabelStyle: React.CSSProperties = {
    fontWeight: 500,
    fontSize: 14,
    color: tokens.color.text.secondary,
    lineHeight: 1.4,
  };

  const columns: ColumnsType<System> = [
    {
      title: (
        <Checkbox
          checked={allFilteredSelected}
          indeterminate={selectedFilteredCount > 0 && !allFilteredSelected}
          disabled={selectableFilteredSystemIds.length === 0}
          onChange={(event) => toggleFilteredSelection(event.target.checked)}
        />
      ),
      key: 'selection',
      width: 52,
      fixed: 'left',
      render: (_: unknown, record: System) => (
        <Checkbox
          checked={selectedSystemIdSet.has(record.id)}
          onChange={(event) => toggleSystemSelection(record.id, event.target.checked)}
        />
      ),
    },
    {
      title: '系统名称',
      dataIndex: 'systemName',
      key: 'systemName',
      width: 160,
      render: (text: string, record: System) => (
        <Button
          type="link"
          style={{ padding: 0, height: 'auto', fontWeight: 600, fontSize: 14 }}
          onClick={() => navigate(`/system/${record.id}`)}
        >
          {text}
        </Button>
      ),
    },
    {
      title: '子系统名称',
      dataIndex: 'systemShortName',
      key: 'systemShortName',
      width: 140,
      render: (text: string) => (
        <Text style={{ fontSize: 14, color: tokens.color.text.secondary }}>{text}</Text>
      ),
    },
    {
      title: '系统负责人',
      dataIndex: 'systemOwner',
      key: 'systemOwner',
      width: 100,
      render: (text: string) => (
        <Text style={{ fontSize: 14, color: tokens.color.text.secondary }}>{text || '-'}</Text>
      ),
    },
    {
      title: '源码仓库地址',
      dataIndex: 'repositoryUrl',
      key: 'repositoryUrl',
      width: 200,
      ellipsis: true,
      render: (text: string) =>
        text ? (
          <a href={text} target="_blank" rel="noopener noreferrer" style={{ fontSize: 13 }}>
            {text}
          </a>
        ) : (
          <Text style={{ fontSize: 14, color: tokens.color.text.tertiary }}>-</Text>
        ),
    },
    {
      title: '测试信息',
      dataIndex: 'testInfo',
      key: 'testInfo',
      width: 160,
      ellipsis: true,
      render: (text: string) => text || '-',
    },
    {
      title: '是否面向互联网',
      dataIndex: 'internetFacing',
      key: 'internetFacing',
      width: 120,
      render: (value: boolean) =>
        value ? (
          <Tag color="orange" style={{ margin: 0 }}>
            是
          </Tag>
        ) : (
          <Tag style={{ margin: 0 }}>否</Tag>
        ),
    },
    {
      title: '项目数量',
      key: 'projectCount',
      width: 90,
      render: (_: unknown, record: System) => (
        <span
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            minWidth: 28,
            padding: '2px 8px',
            borderRadius: 10,
            background: tokens.color.interactive.selectedBg,
            color: tokens.color.primary,
            fontSize: 12,
            fontWeight: 600,
          }}
        >
          {projectCountBySystem[record.id] || 0}
        </span>
      ),
    },
    {
      title: '运营对齐',
      key: 'vulnOpsMapping',
      width: 100,
      render: (_: unknown, record: System) => renderMappingStatus(record.id),
    },
    {
      title: '自动同步',
      key: 'syncEnabled',
      width: 90,
      render: (_: unknown, record: System) => {
        const mapping = mappingBySystemId[record.id];
        const enabled = mapping?.syncEnabled !== false;
        return wrapVulnOpsHint(
          <Switch
            size="small"
            checked={enabled}
            disabled={!vulnOpsConfigured || updatingSyncEnabledId === record.id}
            loading={updatingSyncEnabledId === record.id}
            onChange={(checked) => handleToggleSyncEnabled(record.id, checked)}
          />
        );
      },
    },
    {
      title: '操作',
      key: 'action',
      align: 'right',
      width: 280,
      fixed: 'right',
      render: (_: unknown, record: System) => (
        <Space size={6} style={{ justifyContent: 'flex-end', width: '100%' }}>
          {wrapVulnOpsHint(
            <Button
              size="small"
              icon={<SyncOutlined />}
              loading={syncingSystemId === record.id}
              disabled={!vulnOpsConfigured}
              onClick={() => handleSyncSystem(record.id)}
              style={outlineButtonStyle}
            >
              同步
            </Button>
          )}
          <Button
            size="small"
            onClick={() => handleEnterProjects(record)}
            style={outlineButtonStyle}
          >
            进入项目
          </Button>
          <Button
            size="small"
            icon={<EditOutlined />}
            onClick={() => handleEditSystem(record)}
            style={outlineButtonStyle}
          >
            编辑
          </Button>
          <Button
            size="small"
            icon={<DeleteOutlined />}
            loading={deletingSystemId === record.id}
            disabled={deletingSystemId !== null}
            onClick={() => handleDeleteSystem(record)}
            style={dangerOutlineButtonStyle}
          >
            删除
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <div
      style={{
        padding: 24,
        maxWidth: '100%',
        minHeight: '100vh',
        background: tokens.color.bg.page,
      }}
    >
      {/* 页头 */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 24 }}>
        <div style={ps.pageHeaderIcon}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
            <rect x="3" y="3" width="8" height="8" rx="1.5" fill={tokens.color.primary} />
            <rect x="13" y="3" width="8" height="8" rx="1.5" fill={tokens.color.primary} opacity="0.6" />
            <rect x="3" y="13" width="8" height="8" rx="1.5" fill={tokens.color.primary} opacity="0.6" />
            <rect x="13" y="13" width="8" height="8" rx="1.5" fill={tokens.color.primary} opacity="0.3" />
          </svg>
        </div>
        <div>
          <Title
            level={4}
            style={{
              fontWeight: 600,
              color: tokens.color.text.primary,
              lineHeight: 1.4,
              fontSize: 18,
              margin: 0,
            }}
          >
            应用列表
          </Title>
          <Text type="secondary" style={{ fontSize: 12 }}>
            按业务线分类维护被审计应用，支持检索、编辑与快速进入项目空间
          </Text>
        </div>
      </div>

      {/* 错误提示 */}
      {error && (
        <Alert
          type="error"
          message={error}
          closable
          onClose={() => setError(null)}
          style={{ marginBottom: 16 }}
        />
      )}

      {/* 操作栏 */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 20,
          padding: '10px 16px',
          background: tokens.color.bg.surface,
          borderRadius: tokens.radius.md,
          border: `1px solid ${tokens.color.border.subtle}`,
          boxShadow: tokens.effect.shadowSm,
        }}
      >
        <Space size={8}>
          <Tag
            style={{
              background: tokens.color.interactive.selectedBg,
              color: tokens.color.primary,
              fontWeight: 600,
              border: `1px solid ${tokens.color.interactive.selectedBorder}`,
              fontSize: 12,
              margin: 0,
            }}
          >
            共 {systems.length} 个系统
          </Tag>
          {filteredSystems.length !== systems.length && (
            <Tag
              style={{
                borderColor: tokens.color.border.default,
                color: tokens.color.text.tertiary,
                fontSize: 12,
                background: 'transparent',
                margin: 0,
              }}
            >
              筛选结果 {filteredSystems.length}
            </Tag>
          )}
          {activeFilterCount > 0 && (
            <Tag
              style={{
                borderColor: tokens.color.interactive.selectedBorder,
                color: tokens.color.primary,
                background: tokens.color.interactive.selectedBg,
                fontSize: 12,
                margin: 0,
              }}
            >
              已启用 {activeFilterCount} 个筛选
            </Tag>
          )}
          {selectedSystemIds.length > 0 && (
            <Tag
              style={{
                borderColor: tokens.color.interactive.selectedBorder,
                color: tokens.color.primary,
                background: tokens.color.interactive.selectedBg,
                fontSize: 12,
                margin: 0,
              }}
            >
              已选 {selectedSystemIds.length} 个系统（可扫描 {selectedBatchScanTargets.length}
              {hiddenBatchTargetCount > 0 ? `，含隐藏 ${hiddenBatchTargetCount}` : ''}）
            </Tag>
          )}
        </Space>
        <Space size={8}>
          <Button
            size="small"
            onClick={() => toggleFilteredSelection(!allFilteredSelected)}
            disabled={selectableFilteredSystemIds.length === 0}
            style={outlineButtonStyle}
          >
            {allFilteredSelected ? '取消全选' : '全选'}
          </Button>
          {selectedSystemIds.length > 0 && (
            <Button
              size="small"
              onClick={() => setSelectedSystemIds([])}
              style={outlineButtonStyle}
            >
              清空选择
            </Button>
          )}
          {vulnOpsConfigured && (
            <>
              <Button
                icon={<LinkOutlined />}
                onClick={handleOpenSyncSuggestions}
                size="small"
                style={outlineButtonStyle}
              >
                匹配建议
              </Button>
              <Button
                icon={<SyncOutlined />}
                loading={syncingAll}
                onClick={handleSyncAll}
                size="small"
                style={outlineButtonStyle}
              >
                同步到漏洞运营
              </Button>
            </>
          )}
          <Button
            icon={<FilterOutlined />}
            onClick={() => setOpenSearchDialog(true)}
            size="small"
            type={activeFilterCount > 0 ? 'primary' : 'default'}
            style={activeFilterCount > 0 ? { fontSize: 12, height: 28, borderRadius: tokens.radius.sm } : outlineButtonStyle}
          >
            筛选
          </Button>
          <Button
            icon={<AlertOutlined />}
            onClick={() => navigate('/system-management/scan-health')}
            size="small"
            style={outlineButtonStyle}
          >
            扫描健康度
          </Button>
          <Button
            icon={<UploadOutlined />}
            onClick={() => setOpenImportDialog(true)}
            size="small"
            style={outlineButtonStyle}
          >
            批量导入
          </Button>
          <Button
            icon={<PlayCircleOutlined />}
            onClick={handleOpenBatchScan}
            size="small"
            disabled={batchScanTargets.length === 0}
            style={outlineButtonStyle}
          >
            一键扫描
          </Button>
          <Button
            size="small"
            icon={<DeleteOutlined />}
            onClick={handleOpenBatchDelete}
            disabled={selectedSystemIds.length === 0}
            loading={batchDeleting}
            style={dangerOutlineButtonStyle}
          >
            批量删除
          </Button>
          <Button
            icon={<HistoryOutlined />}
            onClick={handleOpenBatchJobs}
            size="small"
            loading={batchJobsLoading && openBatchJobsDialog}
            style={outlineButtonStyle}
          >
            批量任务
          </Button>
          <Button
            type="primary"
            icon={<PlusOutlined />}
            onClick={handleAddSystem}
            size="small"
            style={{ fontSize: 12, height: 28, borderRadius: tokens.radius.sm }}
          >
            添加系统
          </Button>
        </Space>
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(220px, 1.5fr) minmax(160px, 1fr) minmax(140px, 0.8fr) minmax(140px, 0.8fr) auto',
          gap: 10,
          alignItems: 'center',
          marginBottom: 16,
          padding: '10px 12px',
          background: tokens.color.bg.surface,
          border: `1px solid ${tokens.color.border.subtle}`,
          borderRadius: tokens.radius.md,
        }}
      >
        <Input
          value={searchParams.keyword}
          onChange={(event) => setSearchParams((prev) => ({ ...prev, keyword: event.target.value }))}
          allowClear
          placeholder="搜索系统、子系统、负责人、业务线、仓库"
          style={{ borderRadius: tokens.radius.sm }}
        />
        <Select
          value={searchParams.businessLineId === '' ? undefined : searchParams.businessLineId}
          onChange={(value) => setSearchParams((prev) => ({ ...prev, businessLineId: value ?? '' }))}
          allowClear
          placeholder="全部业务线"
          style={{ width: '100%' }}
        >
          {businessLines.map((line) => (
            <Option key={line.id} value={line.id}>
              {line.name}
            </Option>
          ))}
        </Select>
        <Select
          value={searchParams.internetFacing || undefined}
          onChange={(value) => setSearchParams((prev) => ({ ...prev, internetFacing: value ?? '' }))}
          allowClear
          placeholder="互联网暴露"
          style={{ width: '100%' }}
          options={[
            { label: '面向互联网', value: 'true' },
            { label: '非互联网', value: 'false' },
          ]}
        />
        <Select
          value={searchParams.repositoryStatus || undefined}
          onChange={(value) => setSearchParams((prev) => ({ ...prev, repositoryStatus: value ?? '' }))}
          allowClear
          placeholder="仓库状态"
          style={{ width: '100%' }}
          options={[
            { label: '已配置仓库', value: 'configured' },
            { label: '未配置仓库', value: 'missing' },
          ]}
        />
        <Button
          size="small"
          disabled={activeFilterCount === 0}
          onClick={handleResetSearch}
          style={outlineButtonStyle}
        >
          清空
        </Button>
      </div>

      {/* 系统列表（按业务线分组；表头公用，避免多业务线重复） */}
      <Card style={ps.card} styles={{ body: { padding: loading || filteredSystems.length === 0 ? 24 : '8px 16px 16px' } }}>
        <style>{`
          .system-list-header-only .ant-table-tbody { display: none; }
          .system-list-header-only .ant-table-placeholder { display: none; }
          .system-list-header-only .ant-table { margin-bottom: 0; }
          .system-list-group-table .ant-table-thead { display: none; }
        `}</style>
        <Spin spinning={loading} size="small">
          {!loading && filteredSystems.length === 0 ? (
            <div style={{ textAlign: 'center', color: tokens.color.text.tertiary, padding: '24px 0' }}>
              暂无系统数据
            </div>
          ) : (
            <div ref={listScrollRootRef} style={{ overflowX: 'auto' }}>
              <Table
                className="system-list-header-only"
                columns={columns}
                dataSource={[]}
                rowKey="__header__"
                pagination={false}
                size="small"
                scroll={{ x: 1000 }}
                locale={{ emptyText: '' }}
              />
              <Collapse
                key={groupedByTeam.map((g) => g.key).join('|')}
                bordered={false}
                defaultActiveKey={groupedByTeam.map((g) => g.key)}
                style={{ background: 'transparent' }}
                onChange={() => {
                  // 折叠面板隐藏期间无法设置 scrollLeft，展开后需重新对齐到表头位置
                  window.requestAnimationFrame(syncListHorizontalScroll);
                  window.setTimeout(syncListHorizontalScroll, 400);
                }}
                items={groupedByTeam.map((g) => ({
                  key: g.key,
                  label: (
                    <Space wrap size={8}>
                      <Tag
                        style={{
                          background: tokens.color.risk.low.bg,
                          color: tokens.color.risk.low.fg,
                          border: `1px solid ${tokens.color.risk.low.border}`,
                          fontWeight: 500,
                          fontSize: 12,
                          margin: 0,
                        }}
                      >
                        {g.team}
                      </Tag>
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        （{g.items.length} 个系统）
                      </Text>
                    </Space>
                  ),
                  children: (
                    <Table
                      className="system-list-group-table"
                      columns={columns}
                      dataSource={g.items}
                      rowKey="id"
                      showHeader={false}
                      pagination={false}
                      size="small"
                      scroll={{ x: 1000 }}
                      locale={{ emptyText: '该业务线暂无系统' }}
                    />
                  ),
                }))}
              />
              <Pagination
                current={systemPage}
                pageSize={systemPageSize}
                total={filteredSystems.length}
                showSizeChanger
                pageSizeOptions={[10, 20, 50, 100]}
                showTotal={(total, range) => `第 ${range[0]}-${range[1]} 条，共 ${total} 个系统`}
                onChange={(page, pageSize) => {
                  if (pageSize !== systemPageSize) {
                    setSystemPageSize(pageSize);
                    setSystemPage(1);
                    return;
                  }
                  setSystemPage(page);
                }}
                style={{ marginTop: 16, textAlign: 'right' }}
              />
            </div>
          )}
        </Spin>
      </Card>

      {/* 添加/编辑系统对话框 */}
      <Modal
        open={openDialog}
        onCancel={() => setOpenDialog(false)}
        width={520}
        title={
          <div>
            <div style={{ fontWeight: 600, fontSize: 16, color: tokens.color.text.primary }}>
              {editingSystem ? '编辑系统' : '添加系统'}
            </div>
            <Text type="secondary" style={{ fontSize: 13, fontWeight: 400, marginTop: 4, display: 'block' }}>
              请填写系统基础信息，保存后可进入项目进行配置与审计
            </Text>
          </div>
        }
        footer={
          <div
            style={{
              display: 'flex',
              justifyContent: 'flex-end',
              gap: 8,
              paddingTop: 12,
              borderTop: `1px solid ${tokens.color.border.subtle}`,
            }}
          >
            <Button
              onClick={() => setOpenDialog(false)}
              style={{ color: tokens.color.text.tertiary }}
            >
              取消
            </Button>
            <Button type="primary" onClick={handleSaveSystem} style={{ padding: '0 20px' }}>
              保存
            </Button>
          </div>
        }
        styles={{
          body: { borderRadius: 12, boxShadow: '0 20px 40px rgba(0,0,0,0.12)', padding: '20px 24px 8px' },
        }}
      >
        <Form layout="vertical" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                系统名称
                <span style={{ color: tokens.color.status.error, marginLeft: 2 }}>*</span>
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemName"
              value={formData.systemName}
              onChange={handleInputChange}
              placeholder="请输入系统名称"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                子系统名称
                <span style={{ color: tokens.color.status.error, marginLeft: 2 }}>*</span>
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemShortName"
              value={formData.systemShortName}
              onChange={handleInputChange}
              placeholder="请输入子系统名称"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                系统负责人
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemOwner"
              value={formData.systemOwner}
              onChange={handleInputChange}
              placeholder="选填，可留空"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                业务线名称
                <span style={{ color: tokens.color.status.error, marginLeft: 2 }}>*</span>
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Select
              value={formData.businessLineId === '' ? undefined : formData.businessLineId}
              onChange={(value) =>
                setFormData((prev) => ({ ...prev, businessLineId: value ?? '' }))
              }
              placeholder="请选择业务线名称"
              allowClear
              style={{ width: '100%' }}
              notFoundContent={selectableBusinessLines.length === 0 ? '暂无可用业务线，请先在「业务线管理」中添加' : undefined}
            >
              {selectableBusinessLines.map((line) => (
                <Option key={line.id} value={line.id}>
                  {line.name}
                </Option>
              ))}
            </Select>
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>源码仓库地址</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="repositoryUrl"
              value={formData.repositoryUrl}
              onChange={handleInputChange}
              placeholder="选填，请输入源码仓库地址"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>测试信息</span>}
            style={{ marginBottom: 0 }}
          >
            <Input.TextArea
              name="testInfo"
              value={formData.testInfo}
              onChange={handleInputChange}
              placeholder="选填，请输入测试环境或测试说明"
              rows={4}
              maxLength={600}
              showCount
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={
              <span style={fieldLabelStyle}>
                是否面向互联网
                <span style={{ color: tokens.color.status.error, marginLeft: 2 }}>*</span>
              </span>
            }
            required={false}
            style={{ marginBottom: 0 }}
          >
            <Select
              value={formData.internetFacing ? 'true' : 'false'}
              onChange={(value) =>
                setFormData((prev) => ({ ...prev, internetFacing: value === 'true' }))
              }
              placeholder="请选择是否面向互联网"
              style={{ width: '100%' }}
              options={[
                { label: '否', value: 'false' },
                { label: '是', value: 'true' },
              ]}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="删除系统"
        open={Boolean(deleteSystemTarget)}
        onCancel={() => {
          setDeleteSystemTarget(null);
          setDeleteSystemConfirmText('');
        }}
        onOk={handleConfirmDeleteSystem}
        okText="确认删除"
        okType="danger"
        confirmLoading={deletingSystemId !== null}
        okButtonProps={{
          disabled:
            !deleteSystemTarget ||
            deleteSystemConfirmText.trim() !== deleteSystemTarget.systemName,
        }}
      >
        {deleteSystemTarget && (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            <Alert
              type="error"
              showIcon
              message={`将删除系统「${deleteSystemTarget.systemName}」`}
              description={`该操作会同时删除该系统下的 ${projectCountBySystem[deleteSystemTarget.id] || 0} 个项目，以及项目对应的漏洞信息与关联审计数据。此操作不可恢复。`}
            />
            <div>
              <Text type="secondary">
                请输入系统名称 <Text code>{deleteSystemTarget.systemName}</Text> 以确认删除。
              </Text>
              <Input
                value={deleteSystemConfirmText}
                onChange={(event) => setDeleteSystemConfirmText(event.target.value)}
                placeholder={deleteSystemTarget.systemName}
                style={{ marginTop: 8 }}
              />
            </div>
          </Space>
        )}
      </Modal>

      <Modal
        title="批量删除系统"
        open={openBatchDeleteDialog}
        onCancel={() => {
          setOpenBatchDeleteDialog(false);
          setBatchDeleteConfirmText('');
        }}
        onOk={handleConfirmBatchDelete}
        okText="确认删除"
        okType="danger"
        confirmLoading={batchDeleting}
        okButtonProps={{ disabled: batchDeleteConfirmText.trim() !== '删除' || batchDeleting }}
        width={560}
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Alert
            type="error"
            showIcon
            message={`将删除 ${batchDeleteTargets.length} 个系统`}
            description={`该操作会同时删除这些系统下共 ${batchDeleteProjectTotal} 个项目，以及项目对应的漏洞信息与关联审计数据（扫描记录、审计任务、SBOM 与组件信息等）。此操作不可恢复。`}
          />
          <div>
            <Text type="secondary" style={{ fontSize: 12 }}>
              待删除系统（含各系统项目数）：
            </Text>
            <div
              style={{
                maxHeight: 180,
                overflowY: 'auto',
                marginTop: 6,
                padding: '6px 12px',
                border: `1px solid ${tokens.color.border.subtle}`,
                borderRadius: tokens.radius.sm,
                fontSize: 13,
              }}
            >
              {batchDeleteTargets.map((system) => (
                <div
                  key={system.id}
                  style={{ display: 'flex', justifyContent: 'space-between', gap: 12, padding: '2px 0' }}
                >
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {system.systemName}
                    {system.systemShortName ? `（${system.systemShortName}）` : ''}
                  </span>
                  <Text type="secondary" style={{ flexShrink: 0 }}>
                    {projectCountBySystem[system.id] || 0} 个项目
                  </Text>
                </div>
              ))}
            </div>
          </div>
          <div>
            <Text type="secondary">
              请输入 <Text code>删除</Text> 以确认批量删除 {batchDeleteTargets.length} 个系统。
            </Text>
            <Input
              value={batchDeleteConfirmText}
              onChange={(event) => setBatchDeleteConfirmText(event.target.value)}
              placeholder="删除"
              style={{ marginTop: 8 }}
            />
          </div>
        </Space>
      </Modal>

      {/* 筛选条件弹窗 */}
      <Modal
        open={openSearchDialog}
        onCancel={() => setOpenSearchDialog(false)}
        width={640}
        title={
          <span style={{ fontWeight: 600, fontSize: 16, color: tokens.color.text.primary }}>
            筛选条件
          </span>
        }
        footer={
          <div
            style={{
              display: 'flex',
              justifyContent: 'flex-end',
              gap: 8,
              paddingTop: 12,
              borderTop: `1px solid ${tokens.color.border.subtle}`,
              background: tokens.color.bg.page,
            }}
          >
            <Button onClick={handleResetSearch} style={{ color: tokens.color.text.tertiary }}>
              重置
            </Button>
            <Button type="primary" onClick={() => setOpenSearchDialog(false)}>
              完成
            </Button>
          </div>
        }
        styles={{
          body: { borderRadius: 12, boxShadow: '0 16px 32px rgba(0,0,0,0.10)', padding: '20px 24px 8px' },
        }}
      >
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))',
            gap: 16,
          }}
        >
          <Form.Item
            label={<span style={fieldLabelStyle}>关键词</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="keyword"
              value={searchParams.keyword}
              onChange={handleSearchChange}
              placeholder="系统、子系统、负责人、业务线、仓库"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>系统名称</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemName"
              value={searchParams.systemName}
              onChange={handleSearchChange}
              placeholder="请输入系统名称"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>子系统名称</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemShortName"
              value={searchParams.systemShortName}
              onChange={handleSearchChange}
              placeholder="请输入子系统名称"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>系统负责人</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="systemOwner"
              value={searchParams.systemOwner}
              onChange={handleSearchChange}
              placeholder="请输入系统负责人"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>业务线名称</span>}
            style={{ marginBottom: 0 }}
          >
            <Select
              value={searchParams.businessLineId === '' ? undefined : searchParams.businessLineId}
              onChange={(value) =>
                setSearchParams((prev) => ({ ...prev, businessLineId: value ?? '' }))
              }
              placeholder="全部业务线"
              allowClear
              style={{ width: '100%' }}
            >
              {businessLines.map((line) => (
                <Option key={line.id} value={line.id}>
                  {line.name}
                </Option>
              ))}
            </Select>
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>源码仓库地址</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="repositoryUrl"
              value={searchParams.repositoryUrl}
              onChange={handleSearchChange}
              placeholder="请输入源码仓库地址"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>测试信息</span>}
            style={{ marginBottom: 0 }}
          >
            <Input
              name="testInfo"
              value={searchParams.testInfo}
              onChange={handleSearchChange}
              placeholder="请输入测试信息"
              style={{ borderRadius: tokens.radius.sm }}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>仓库状态</span>}
            style={{ marginBottom: 0 }}
          >
            <Select
              value={searchParams.repositoryStatus || undefined}
              onChange={(value) =>
                setSearchParams((prev) => ({ ...prev, repositoryStatus: value ?? '' }))
              }
              placeholder="全部"
              allowClear
              style={{ width: '100%' }}
              options={[
                { label: '已配置仓库', value: 'configured' },
                { label: '未配置仓库', value: 'missing' },
              ]}
            />
          </Form.Item>
          <Form.Item
            label={<span style={fieldLabelStyle}>是否面向互联网</span>}
            style={{ marginBottom: 0 }}
          >
            <Select
              value={searchParams.internetFacing || undefined}
              onChange={(value) =>
                setSearchParams((prev) => ({ ...prev, internetFacing: value ?? '' }))
              }
              placeholder="全部"
              allowClear
              style={{ width: '100%' }}
              options={[
                { label: '是', value: 'true' },
                { label: '否', value: 'false' },
              ]}
            />
          </Form.Item>
        </div>
      </Modal>

      <Modal
        title="系统档案匹配建议"
        open={openSyncModal}
        onCancel={() => setOpenSyncModal(false)}
        footer={null}
        width={820}
      >
        <Table
          size="small"
          loading={loadingSuggestions}
          rowKey="sastSystemId"
          pagination={false}
          dataSource={syncSuggestions}
          columns={[
            { title: 'SAST 系统', dataIndex: 'sastSystemName', key: 'sastSystemName' },
            {
              title: '建议匹配',
              key: 'suggested',
              render: (_: unknown, row: MappingSuggestion) =>
                row.suggestedSystemName || (row.alreadyMapped ? '已对齐' : '无高置信匹配'),
            },
            {
              title: '得分',
              dataIndex: 'matchScore',
              key: 'matchScore',
              render: (score?: number) => (score != null ? score : '-'),
            },
            {
              title: '状态',
              key: 'status',
              render: (_: unknown, row: MappingSuggestion) =>
                row.alreadyMapped ? <Tag color="success">已对齐</Tag> : <Tag>待同步</Tag>,
            },
            {
              title: '操作',
              key: 'action',
              render: (_: unknown, row: MappingSuggestion) => {
                if (row.alreadyMapped) {
                  return <Text type="secondary">—</Text>;
                }
                if (!row.suggestedVulnOpsSystemId) {
                  return <Text type="secondary">需手动同步</Text>;
                }
                return (
                  <Button
                    size="small"
                    type="primary"
                    loading={confirmingSystemId === row.sastSystemId}
                    onClick={() => handleConfirmMapping(row)}
                  >
                    确认并同步
                  </Button>
                );
              },
            },
          ]}
        />
      </Modal>

      <Modal
        title="一键扫描 Git 系统"
        open={openBatchScanDialog}
        onCancel={() => setOpenBatchScanDialog(false)}
        width={720}
        okText="提交扫描作业"
        cancelText="关闭"
        confirmLoading={batchScanLoading}
        okButtonProps={{ disabled: batchScanTargets.length === 0 }}
        onOk={handleStartBatchScan}
      >
        <HoverExpandAlert
          type="info"
          message={`将提交 ${batchScanTargets.length} 个 Git 系统`}
          description="作业会在后台按队列容量逐个拉取代码并创建扫描任务，队列余量不足或资源水位过高的系统不会提交，需要在结果中重试。"
          style={{ marginBottom: 16 }}
        />
        {hiddenBatchTargetCount > 0 && (
          <HoverExpandAlert
            type="warning"
            message={`当前有 ${hiddenBatchTargetCount} 个已勾选的 Git 系统被筛选条件隐藏`}
            description={(
              <Space wrap size={12}>
                <Text type="secondary">
                  默认只提交当前筛选结果中的勾选项，避免误扫隐藏系统。
                </Text>
                <Switch
                  size="small"
                  checked={includeHiddenBatchTargets}
                  checkedChildren="包含隐藏"
                  unCheckedChildren="排除隐藏"
                  onChange={setIncludeHiddenBatchTargets}
                />
                <Button
                  size="small"
                  onClick={() => {
                    const hiddenIds = new Set(selectedHiddenBatchScanTargets.map((system) => system.id));
                    setSelectedSystemIds((prev) => prev.filter((id) => !hiddenIds.has(id)));
                    setIncludeHiddenBatchTargets(false);
                  }}
                >
                  清除隐藏选择
                </Button>
              </Space>
            )}
            style={{ marginBottom: 16 }}
          />
        )}

        <Form layout="vertical">
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <Form.Item label="使用已有模板" style={{ marginBottom: 12 }}>
              <Select
                allowClear
                placeholder="不使用模板，手动填写"
                value={selectedTemplateId}
                onChange={handleSelectBatchTemplate}
                options={scanTemplates.map((template) => ({
                  label: template.name || `模板 ${template.id}`,
                  value: template.id,
                }))}
              />
            </Form.Item>
            <Form.Item label="模板名称" style={{ marginBottom: 12 }}>
              <Input
                value={batchTemplate.name}
                onChange={(event) => updateBatchTemplate({ name: event.target.value })}
                placeholder="例如：Java 默认 Git 扫描"
              />
            </Form.Item>
            <Form.Item label="编程语言" required style={{ marginBottom: 12 }}>
              <Select
                value={batchTemplate.language}
                onChange={(value) => updateBatchTemplate({
                  language: value,
                  engine: value === 'go'
                    ? 'Go高精度引擎'
                    : value === 'php'
                      ? 'PHP内置引擎'
                      : value === 'javascript'
                        ? 'Node内置引擎'
                        : value === 'csharp'
                          ? 'C#内置引擎'
                          : value === 'python'
                            ? 'Python内置引擎'
                            : value === 'cpp'
                              ? 'C/C++内置引擎'
                              : (batchTemplate.engine || '内置引擎'),
                })}
                options={gateOptionsByCapability(
                  [
                    { label: 'Java 源码', value: 'java源码' },
                    { label: 'Java 字节码', value: 'java字节码' },
                    { label: 'Go', value: 'go' },
                    { label: 'PHP', value: 'php' },
                    { label: 'JavaScript', value: 'javascript' },
                    { label: 'C#', value: 'csharp' },
                    { label: 'Python', value: 'python' },
                    { label: 'C/C++', value: 'cpp' },
                  ],
                  (option) => languageUnavailableReason(option.value, engineCapabilities),
                )}
              />
            </Form.Item>
            <Form.Item label="扫描引擎" required style={{ marginBottom: 12 }}>
              <Select
                value={batchTemplate.engine}
                onChange={(value) => updateBatchTemplate({ engine: value })}
                options={batchEngineOptions}
              />
            </Form.Item>
            {batchEngineUnavailableReason && (
              <Alert
                type="warning"
                showIcon
                style={{ gridColumn: '1 / -1', marginBottom: 12 }}
                message={`${batchEngineUnavailableReason}：该引擎当前不可用，批量扫描将降级执行或失败。请在「系统监控 → 扫描引擎」确认引擎已注册并在线。`}
              />
            )}
            {normalizeEngineLabel(batchTemplate.engine) === ENGINE_AI_MEM ? (
              <div style={{ gridColumn: '1 / -1' }}>
                <AiMemScanStrategyPanel compact />
              </div>
            ) : null}
            <Form.Item label="Git 分支" style={{ marginBottom: 12 }}>
              <Input
                value={batchTemplate.gitBranch}
                onChange={(event) => updateBatchTemplate({ gitBranch: event.target.value })}
                placeholder="main"
              />
            </Form.Item>
            <Form.Item label="Git 凭证" style={{ marginBottom: 12 }}>
              <Select
                allowClear
                placeholder="无需凭证"
                value={batchTemplate.credentialId ?? undefined}
                onChange={(value) => updateBatchTemplate({ credentialId: value ?? null })}
                options={credentials.map((credential) => ({
                  label: `${credential.purpose || '凭证'}（${credential.kind || '-'}）`,
                  value: credential.id,
                }))}
              />
            </Form.Item>
            <Form.Item label="安全级别" style={{ marginBottom: 12 }}>
              <Select
                value={batchTemplate.securityLevel}
                onChange={(value) => updateBatchTemplate({ securityLevel: value })}
                options={[
                  { label: '默认', value: 0 },
                  { label: '高风险', value: 1 },
                  { label: '自定义', value: 2 },
                ]}
              />
            </Form.Item>
            <Form.Item label="项目版本标识" style={{ marginBottom: 12 }}>
              <Input
                value={batchProjectVersion}
                onChange={(event) => setBatchProjectVersion(event.target.value)}
                placeholder="batch-git"
              />
            </Form.Item>
            <Form.Item label="扫描 revision" style={{ marginBottom: 12 }}>
              <Input
                value={batchRevision}
                onChange={(event) => setBatchRevision(event.target.value)}
                placeholder="latest"
              />
            </Form.Item>
            <Form.Item label="默认扫描模式" style={{ marginBottom: 12 }}>
              <Select
                value={batchTemplate.defaultScanMode}
                onChange={(value) => updateBatchTemplate({ defaultScanMode: value })}
                options={[
                  { label: '增量扫描', value: 'incremental' },
                  { label: '全量扫描', value: 'full' },
                ]}
              />
            </Form.Item>
            <Form.Item label="Git 强制刷新源码" style={{ marginBottom: 12 }}>
              <Switch
                checked={Boolean(batchTemplate.forceGitRefresh)}
                checkedChildren="开启"
                unCheckedChildren="关闭"
                onChange={(checked) => updateBatchTemplate({ forceGitRefresh: checked })}
              />
            </Form.Item>
            <Form.Item label="SDK/JAR 源码搜索" style={{ marginBottom: 12 }}>
              <Switch
                checked={Boolean(batchTemplate.sdkSourceSearchEnabled)}
                checkedChildren="开启"
                unCheckedChildren="关闭"
                onChange={(checked) => updateBatchTemplate({ sdkSourceSearchEnabled: checked })}
              />
            </Form.Item>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
            <Form.Item label="启用SCA" style={{ marginBottom: 12 }}>
              <Switch
                checked={Boolean(batchTemplate.scanComponentVulnerabilities)}
                onChange={(checked) => updateBatchTemplate({
                  scanDependencies: checked,
                  scanComponentVulnerabilities: checked,
                })}
              />
            </Form.Item>
            <Form.Item label="AI 审计可信度阈值" style={{ marginBottom: 12 }}>
              <Input
                type="number"
                min={0}
                max={1}
                step={0.05}
                value={batchTemplate.aiAuditConfidenceThreshold}
                onChange={(event) => updateBatchTemplate({
                  aiAuditConfidenceThreshold: Number(event.target.value),
                })}
                placeholder="0 - 1，默认 0.5（Web 入口基准可信度）"
              />
            </Form.Item>
            <Form.Item label="Security Agent" style={{ marginBottom: 12 }}>
              <Switch
                checked={Boolean(batchTemplate.securityAgentEnabled)}
                onChange={(checked) => updateBatchTemplate({ securityAgentEnabled: checked })}
              />
            </Form.Item>
            <Form.Item label="Security Agent 自动运行" style={{ marginBottom: 12 }}>
              <Switch
                checked={Boolean(batchTemplate.securityAgentAutoRun)}
                onChange={(checked) => updateBatchTemplate({ securityAgentAutoRun: checked })}
              />
            </Form.Item>
            <Form.Item label="Security Agent 运行模式" style={{ marginBottom: 12 }}>
              <Select
                value={batchTemplate.securityAgentRunMode}
                onChange={(value) => updateBatchTemplate({ securityAgentRunMode: value })}
                options={[
                  { label: '仅静态分析', value: 'STATIC_ONLY' },
                  { label: '静态分析 + AI', value: 'STATIC_AI' },
                  { label: '验证模式', value: 'VERIFY' },
                ]}
              />
            </Form.Item>
            <Form.Item label="Security Agent 模块" style={{ marginBottom: 12 }}>
              <Input
                value={batchTemplate.securityAgentModules}
                onChange={(event) => updateBatchTemplate({ securityAgentModules: event.target.value })}
                placeholder="例如：CONFIG,AUTHZ"
              />
            </Form.Item>
            <Form.Item label="可信度阈值" style={{ marginBottom: 12 }}>
              <Input
                type="number"
                min={0}
                max={1}
                step={0.05}
                value={batchTemplate.securityAgentConfidenceThreshold}
                onChange={(event) => updateBatchTemplate({
                  securityAgentConfidenceThreshold: Number(event.target.value),
                })}
                placeholder="0 - 1"
              />
            </Form.Item>
            <Form.Item label="同步漏洞运营平台" style={{ marginBottom: 12 }}>
              <Switch
                checked={Boolean(batchTemplate.securityAgentSyncToVulnOps)}
                onChange={(checked) => updateBatchTemplate({ securityAgentSyncToVulnOps: checked })}
              />
            </Form.Item>
            <Form.Item label="解压文件黑名单" style={{ marginBottom: 12 }}>
              <Input.TextArea
                rows={2}
                value={batchTemplate.unzipFileBlacklist}
                onChange={(event) => updateBatchTemplate({ unzipFileBlacklist: event.target.value })}
                placeholder="每行或逗号分隔"
              />
            </Form.Item>
            <Form.Item label="保存为模板" style={{ marginBottom: 12 }}>
              <Switch checked={batchSaveTemplate} onChange={setBatchSaveTemplate} />
            </Form.Item>
          </div>
        </Form>

        {batchScanJob && (
          <div style={{ marginTop: 16 }}>
            <Alert
              type={
                batchScanJob.status === 'failed'
                  ? 'error'
                  : batchScanJob.status === 'partial_success'
                    ? 'warning'
                    : 'success'
              }
              showIcon
              message={`批量扫描作业 #${batchScanJob.jobId}：${batchStatusText[batchScanJob.status] || batchScanJob.status}`}
              description={(
                <Space direction="vertical" size={4}>
                  <span>
                    入队 {batchScanJob.queued || 0} 个，复用 {batchScanJob.replayed || 0} 个，跳过 {batchScanJob.skipped || 0} 个，失败 {batchScanJob.failed || 0} 个
                  </span>
                  {batchScanJob.currentMessage && <span>{batchScanJob.currentMessage}</span>}
                  {batchScanJob.errorMessage && <span>{batchScanJob.errorMessage}</span>}
                </Space>
              )}
              action={
                retryableBatchResultCount > 0 ? (
                  <Button
                    size="small"
                    icon={<ReloadOutlined />}
                    onClick={() => handleSelectRetryTargets(batchScanJob)}
                  >
                    重试跳过/失败项
                  </Button>
                ) : undefined
              }
              style={{ marginBottom: 12 }}
            />
            <Progress percent={batchProgressPercent} size="small" />
            {batchScanJob.results && batchScanJob.results.length > 0 && (
              <Table
                size="small"
                rowKey={(row) => `${row.systemId}-${row.taskId || row.message || 'result'}`}
                dataSource={batchScanJob.results}
                pagination={{ pageSize: 6, size: 'small' }}
                style={{ marginTop: 12 }}
                columns={[
                  {
                    title: '系统',
                    dataIndex: 'systemName',
                    key: 'systemName',
                    ellipsis: true,
                  },
                  {
                    title: '状态',
                    key: 'status',
                    width: 90,
                    render: (_: unknown, row: BatchScanResult) => {
                      if (row.success && row.replayed) return <Tag color="processing">复用</Tag>;
                      if (row.success) return <Tag color="success">入队</Tag>;
                      if (row.skipped) return <Tag>跳过</Tag>;
                      return <Tag color="error">失败</Tag>;
                    },
                  },
                  {
                    title: '任务ID',
                    dataIndex: 'taskId',
                    key: 'taskId',
                    width: 90,
                    render: (taskId?: number) => taskId || '-',
                  },
                  {
                    title: '说明',
                    dataIndex: 'message',
                    key: 'message',
                    ellipsis: true,
                    render: (text?: string) => text || '-',
                  },
                ]}
              />
            )}
          </div>
        )}
      </Modal>

      <Modal
        title="批量扫描任务"
        open={openBatchJobsDialog}
        onCancel={() => setOpenBatchJobsDialog(false)}
        footer={null}
        width={820}
      >
        <Table
          size="small"
          rowKey="jobId"
          loading={batchJobsLoading}
          dataSource={recentBatchJobs}
          pagination={{ pageSize: 8, size: 'small' }}
          locale={{ emptyText: '暂无批量扫描任务' }}
          columns={[
            {
              title: '任务ID',
              dataIndex: 'jobId',
              key: 'jobId',
              width: 90,
              render: (jobId: number) => `#${jobId}`,
            },
            {
              title: '状态',
              dataIndex: 'status',
              key: 'status',
              width: 110,
              render: (status: BatchScanJob['status']) => {
                const color =
                  status === 'failed'
                    ? 'error'
                    : status === 'partial_success'
                      ? 'warning'
                      : status === 'running'
                        ? 'processing'
                        : 'success';
                return <Tag color={color}>{batchStatusText[status] || status}</Tag>;
              },
            },
            {
              title: '进度',
              key: 'progress',
              width: 180,
              render: (_: unknown, row: BatchScanJob) => (
                <Text>
                  入队 {row.queued || 0} / 复用 {row.replayed || 0} / 跳过 {row.skipped || 0} / 失败 {row.failed || 0}
                </Text>
              ),
            },
            {
              title: '最近消息',
              dataIndex: 'currentMessage',
              key: 'currentMessage',
              ellipsis: true,
              render: (messageText?: string) => (
                <Tooltip title={messageText || '-'}>
                  <span>{messageText || '-'}</span>
                </Tooltip>
              ),
            },
            {
              title: '更新时间',
              dataIndex: 'updatedAt',
              key: 'updatedAt',
              width: 165,
              render: formatBatchTime,
            },
            {
              title: '操作',
              key: 'action',
              width: 90,
              align: 'right',
              render: (_: unknown, row: BatchScanJob) => (
                <Button size="small" onClick={() => handleViewBatchJob(row.jobId)}>
                  查看
                </Button>
              ),
            },
          ]}
        />
      </Modal>

      <Modal
        title="批量导入系统"
        open={openImportDialog}
        onOk={handleImportSubmit}
        onCancel={() => {
          setOpenImportDialog(false);
          setImportFile(null);
        }}
        confirmLoading={importLoading}
        width={560}
        okText="开始导入"
      >
        <div style={{ marginBottom: 16 }}>
          <p style={{ marginBottom: 8 }}>
            请上传包含系统信息的 Excel 文件（.xlsx），可先下载模板填写后上传。
          </p>
          <Button
            icon={<DownloadOutlined />}
            onClick={handleDownloadImportTemplate}
            style={{ marginBottom: 12 }}
          >
            下载导入模板
          </Button>
          <p style={{ fontSize: 12, color: tokens.color.text.tertiary, marginBottom: 4 }}>
            Excel 模板格式：
          </p>
          <ul style={{ fontSize: 12, color: tokens.color.text.tertiary, marginLeft: 20, marginTop: 0 }}>
            <li>系统名称（必填）</li>
            <li>子系统名称（必填）</li>
            <li>系统负责人（选填，可留空）</li>
            <li>业务线名称（必填；不存在时自动创建）</li>
            <li>源码仓库地址（选填）</li>
            <li>测试信息（选填，可留空）</li>
            <li>是否面向互联网（必填，填写「是」或「否」）</li>
          </ul>
          <p style={{ fontSize: 12, color: tokens.color.text.tertiary, marginTop: 8 }}>
            提示：第 1 行是表头，从第 2 行起填写真实数据。系统负责人、源码仓库地址、测试信息可留空，其余字段均必填。
          </p>
        </div>
        <Upload
          name="file"
          beforeUpload={(file) => {
            setImportFile(file);
            return false;
          }}
          showUploadList={false}
          accept=".xlsx"
        >
          <Button type="primary" icon={<UploadOutlined />}>
            选择文件
          </Button>
        </Upload>
        {importFile && (
          <div style={{ marginTop: 12, fontSize: 14 }}>已选择文件：{importFile.name}</div>
        )}
      </Modal>
    </div>
  );
};

export default SystemManagement;
