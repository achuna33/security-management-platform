import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Alert,
  AutoComplete,
  Button,
  Card,
  Checkbox,
  Divider,
  Input,
  Segmented,
  Select,
  Slider,
  Spin,
  Switch,
  Tag,
  Typography,
  message,
  Form,
} from 'antd';
import {
  ArrowLeftOutlined,
  DownloadOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import { useParams, useNavigate, useLocation } from 'react-router-dom';
import { get, post } from '../utils/api';
import { sha256HexFromFile } from '../utils/fileContentHash';
import { getStoredUser, hasPermission } from '../utils/authz';
import {
  ENGINE_AI_MEM,
  ENGINE_INTERNAL,
  LANGUAGE_GO,
  LANGUAGE_JAVA_BYTECODE,
  LANGUAGE_JAVA_SOURCE,
  LANGUAGE_PHP,
  LANGUAGE_JAVASCRIPT,
  LANGUAGE_CSHARP,
  analysisEngineLabel,
  getDefaultEngineForLanguage,
  normalizeEngineLabel,
} from '../utils/analysisEngine';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';

const { Text } = Typography;

// 项目接口定义
interface Project {
  id: number;
  name: string;
  version: string;
  description: string;
  language: string;
  status: string;
  createTime: string;
  updateTime: string;
}

interface ProjectConfigResponse {
  projectName?: string;
  version?: string;
  language?: string;
  engine?: string;
  detectionMethod?: string;
  securityLevel?: number;
  sendEmail?: string;
  fileUuid?: string | null;
  gitUrl?: string;
  gitBranch?: string;
  credentialId?: number | null;
  defaultScanMode?: 'full' | 'incremental';
  firstScanCompleted?: boolean;
  scanDependencies?: boolean;
  sdkSourceSearchEnabled?: boolean;
  forceGitRefresh?: boolean;
  scanComponentVulnerabilities?: boolean;
  /** AI 审计污点可信度准入阈值（默认 0.5 = Web 入口基准可信度） */
  aiAuditConfidenceThreshold?: number;
  /** AI 审计总开关：LLM 增强判定层；关闭时 SAST 结论直接入台账（缺省视为开启） */
  aiAuditEnabled?: boolean;
  securityAgentEnabled?: boolean;
  securityAgentAutoRun?: boolean;
  securityAgentModules?: string;
  securityAgentRunMode?: 'STATIC_ONLY' | 'STATIC_AI' | 'VERIFY';
  securityAgentConfidenceThreshold?: number;
  securityAgentSyncToVulnOps?: boolean;
  unzipFileBlacklist?: string | null;
}

interface SystemInfoResponse {
  id?: number;
  repositoryUrl?: string | null;
}

interface FileInfoResponse {
  originalFilename?: string;
  fileSize?: number;
}

interface CredentialOption {
  id: number;
  purpose: string;
  kind: string;
}

interface SecurityAgentReviewerStatus {
  state: 'UP' | 'DEGRADED' | 'UNAVAILABLE' | 'DISABLED';
  runMode: string;
  configured: boolean;
  reachable: boolean;
  summary?: string;
  capabilityGaps?: string[];
  checkedAt?: string;
}

interface SecurityAgentModelSettings {
  provider?: string;
  endpoint?: string;
  apiKeyConfigured?: boolean;
  modelName?: string;
  modelEnabled?: boolean;
}

const buildFallbackProject = (id: number, name: string, version: string, language = ''): Project => ({
  id,
  name,
  version,
  language,
  description: '',
  status: 'active',
  createTime: '',
  updateTime: '',
});

const ProjectConfig: React.FC = () => {
  const { projectId, systemId } = useParams<{ projectId: string; systemId: string }>();
  const location = useLocation();
  const navigate = useNavigate();
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const fileInputRef = useRef<HTMLInputElement>(null);

  // 从URL参数中获取系统名称和版本号（新增项目时）
  const searchParams = new URLSearchParams(location.search);
  const isNewProject = projectId === 'new';
  const initialSystemName = searchParams.get('systemName') || '';
  const initialVersion = searchParams.get('version') || 'v1.0';

  // 状态管理
  const [project, setProject] = useState<Project | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [savingConfig, setSavingConfig] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [formData, setFormData] = useState({
    systemName: '',
    version: 'v1.0',
    language: '',
    engine: ENGINE_INTERNAL,
    detectionMethod: '本地上传', // 本地上传或Git拉取
    securityLevel: 1, // 0: 默认, 1: 高风险, 2: 自定义
    sendEmail: '否',
    fileUuid: null,
    gitUrl: '',
    gitBranch: 'main',
    credentialId: null as number | null,
    defaultScanMode: 'incremental' as 'full' | 'incremental',
    scanDependencies: false,
    sdkSourceSearchEnabled: true,
    forceGitRefresh: false,
    scanComponentVulnerabilities: false,
    aiAuditConfidenceThreshold: 0.5,
    aiAuditEnabled: true,
    securityAgentEnabled: false,
    securityAgentAutoRun: true,
    securityAgentModules: ['CONFIG'] as string[],
    securityAgentRunMode: 'STATIC_ONLY' as 'STATIC_ONLY' | 'STATIC_AI' | 'VERIFY',
    securityAgentConfidenceThreshold: 0.75,
    securityAgentSyncToVulnOps: true,
    unzipFileBlacklist: '',
  });
  const [credentials, setCredentials] = useState<CredentialOption[]>([]);
  const [systemRepositoryUrl, setSystemRepositoryUrl] = useState<string>('');
  const [branchOptions, setBranchOptions] = useState<string[]>([]);
  const [branchLoading, setBranchLoading] = useState<boolean>(false);
  const [branchError, setBranchError] = useState<string | null>(null);
  const [reviewerStatus, setReviewerStatus] = useState<SecurityAgentReviewerStatus | null>(null);
  const [securityAgentModelSettings, setSecurityAgentModelSettings] =
    useState<SecurityAgentModelSettings | null>(null);
  const branchSourceRef = useRef<{ url: string; credentialId: number | null } | null>(null);

  // 上传文件状态
  const [uploadedFile, setUploadedFile] = useState<{
    name: string;
    path: string;
    size: number;
  } | null>(null);

  const [languageError, setLanguageError] = useState<boolean>(false);
  // 一语言一引擎：分析引擎随编程语言自动派生，不再提供引擎选择
  const derivedEngine = getDefaultEngineForLanguage(formData.language);
  // 存量 AI 技能引擎（巡检模式）项目：保存后将切换为语言派生引擎，需要给出警示
  const [legacyAiMem, setLegacyAiMem] = useState<boolean>(false);

  // 编程语言选项
  const languages = [
    { value: LANGUAGE_JAVA_SOURCE, label: 'JAVA源码' },
    { value: LANGUAGE_JAVA_BYTECODE, label: 'JAVA字节码' },
    { value: LANGUAGE_GO, label: 'Go' },
    { value: LANGUAGE_PHP, label: 'PHP' },
    { value: LANGUAGE_JAVASCRIPT, label: 'JavaScript' },
    { value: LANGUAGE_CSHARP, label: 'C#' },
  ];

  const labelStyle: React.CSSProperties = {
    fontWeight: 500,
    fontSize: '0.875rem',
    color: tokens.color.text.secondary,
  };

  const requiredMarkStyle: React.CSSProperties = {
    color: tokens.color.status.error,
    marginLeft: 2,
  };

  const sectionCardStyle: React.CSSProperties = {
    padding: 20,
    borderRadius: tokens.radius.md,
    border: `1px solid ${tokens.color.border.subtle}`,
    background: tokens.color.bg.surface,
  };

  const mutedPanelStyle: React.CSSProperties = {
    border: `1px solid ${tokens.color.border.subtle}`,
    background: tokens.color.bg.muted,
    borderRadius: tokens.radius.sm,
  };

  const dashedPanelStyle: React.CSSProperties = {
    border: `1px dashed ${tokens.color.interactive.selectedBorder}`,
    background: tokens.color.interactive.hoverBg,
    borderRadius: tokens.radius.sm,
  };

  const infoBannerStyle: React.CSSProperties = {
    background: tokens.color.risk.low.bg,
    border: `1px solid ${tokens.color.risk.low.border}`,
    borderRadius: tokens.radius.sm,
  };

  const formRowStyle: React.CSSProperties = {
    display: 'grid',
    gridTemplateColumns: '132px 1fr',
    alignItems: 'center',
    gap: 12,
  };

  const sectionTitleStyle: React.CSSProperties = {
    fontSize: '0.9375rem',
    fontWeight: 600,
    color: tokens.color.text.primary,
    marginBottom: 12,
    display: 'flex',
    alignItems: 'center',
    gap: 8,
  };

  const SectionTitle: React.FC<{ children: React.ReactNode }> = ({ children }) => (
    <div style={sectionTitleStyle}>
      <span
        style={{
          width: 3,
          height: 14,
          borderRadius: 2,
          background: tokens.color.primary,
          flexShrink: 0,
        }}
      />
      <span>{children}</span>
    </div>
  );

  const RequiredLabel: React.FC<{ children: React.ReactNode; required?: boolean }> = ({
    children,
    required = false,
  }) => (
    <span style={labelStyle}>
      {children}
      {required && <span style={requiredMarkStyle}>*</span>}
    </span>
  );

  // 获取项目信息
  const fetchProject = useCallback(async () => {
    if (!projectId) return;
    const numericProjectId = Number(projectId);

    setLoading(true);
    try {
      // 检查是否是新增项目
      if (isNewProject) {
        // 新增项目时，使用URL参数初始化表单
        setProject(buildFallbackProject(0, initialSystemName, initialVersion));
        setLegacyAiMem(false);

        setFormData({
          systemName: initialSystemName,
          version: initialVersion,
          language: '',
          engine: ENGINE_INTERNAL,
          detectionMethod: '本地上传',
          securityLevel: 1,
          sendEmail: '否',
          fileUuid: null,
          gitUrl: '',
          gitBranch: 'main',
          credentialId: null,
          defaultScanMode: 'incremental',
          scanDependencies: false,
          sdkSourceSearchEnabled: true,
          forceGitRefresh: false,
          scanComponentVulnerabilities: false,
          aiAuditConfidenceThreshold: 0.5,
          aiAuditEnabled: true,
          securityAgentEnabled: false,
          securityAgentAutoRun: true,
          securityAgentModules: ['CONFIG'],
          securityAgentRunMode: 'STATIC_ONLY',
          securityAgentConfidenceThreshold: 0.75,
          securityAgentSyncToVulnOps: true,
          unzipFileBlacklist: '',
        });
      } else {
        // 编辑项目时，从后端API获取项目基本信息
        const projectData = await get<Project | null>(`/api/projects/${projectId}`);

        if (projectData) {
          setProject(projectData);

          // 从后端API获取项目配置信息
          const configData = await get<ProjectConfigResponse | null>(`/api/project-configs/project/${projectId}`);
          if (configData) {
            // 使用配置数据初始化表单：引擎由语言派生（一语言一引擎），存量巡检配置给出切换警示
            const initialLanguage = configData.language || '';
            setLegacyAiMem(normalizeEngineLabel(configData.engine) === ENGINE_AI_MEM);
            setFormData({
              systemName: configData.projectName || projectData.name,
              version: configData.version || 'v1.0',
              language: initialLanguage,
              engine: getDefaultEngineForLanguage(initialLanguage),
              detectionMethod: configData.detectionMethod || '本地上传',
              securityLevel: configData.securityLevel || 1,
              sendEmail: configData.sendEmail || '否',
              fileUuid: configData.fileUuid || null,
              gitUrl: configData.gitUrl || '',
              gitBranch: configData.gitBranch || 'main',
              credentialId: configData.credentialId || null,
              defaultScanMode: configData.defaultScanMode === 'full' ? 'full' : 'incremental',
              scanDependencies: Boolean(configData.scanComponentVulnerabilities),
              // 缺少该字段时按新的默认值开启；已保存的 false 仍保持关闭。
              sdkSourceSearchEnabled: configData.sdkSourceSearchEnabled !== false,
              forceGitRefresh: false,
              scanComponentVulnerabilities: Boolean(configData.scanComponentVulnerabilities),
              aiAuditConfidenceThreshold: typeof configData.aiAuditConfidenceThreshold === 'number'
                ? configData.aiAuditConfidenceThreshold
                : 0.5,
              aiAuditEnabled: configData.aiAuditEnabled !== false,
              securityAgentEnabled: Boolean(configData.securityAgentEnabled),
              securityAgentAutoRun: configData.securityAgentAutoRun !== false,
              securityAgentModules: (configData.securityAgentModules || 'CONFIG')
                .split(',')
                .map((module) => module.trim())
                .filter(Boolean),
              securityAgentRunMode: configData.securityAgentRunMode || 'STATIC_ONLY',
              securityAgentConfidenceThreshold:
                configData.securityAgentConfidenceThreshold ?? 0.75,
              securityAgentSyncToVulnOps: configData.securityAgentSyncToVulnOps !== false,
              unzipFileBlacklist: configData.unzipFileBlacklist || '',
            });

            // 如果有fileUuid，设置已上传文件信息
            if (configData.fileUuid) {
              // 去除fileUuid中的文件后缀
              const fileUuidWithoutExtension = configData.fileUuid.includes('.')
                ? configData.fileUuid.substring(0, configData.fileUuid.lastIndexOf('.'))
                : configData.fileUuid;

              console.log('原始fileUuid:', configData.fileUuid);
              console.log('去除后缀后的fileUuid:', fileUuidWithoutExtension);

              // 从后端获取文件详细信息，包括原文件名
              try {
                const fileInfo = await get<FileInfoResponse>(`/api/files/info?fileUuid=${fileUuidWithoutExtension}`);
                console.log('获取到的文件信息:', fileInfo);
                setUploadedFile({
                  name: fileInfo.originalFilename || `upload_${configData.fileUuid}`,
                  path: `/uploads/${configData.fileUuid}`,
                  size: fileInfo.fileSize || 0
                });
              } catch (error) {
                console.error('获取文件信息失败:', error);
                // 出错时使用默认值
                setUploadedFile({
                  name: `upload_${configData.fileUuid}`,
                  path: `/uploads/${configData.fileUuid}`,
                  size: 0
                });
              }
            }
          } else {
            // 如果没有配置信息，使用默认值
            setLegacyAiMem(false);
            setFormData({
              systemName: projectData.name,
              version: projectData.version || 'v1.0',
              language: '',
              engine: ENGINE_INTERNAL,
              detectionMethod: '本地上传',
              securityLevel: 1,
              sendEmail: '否',
              fileUuid: null,
              gitUrl: '',
              gitBranch: 'main',
              credentialId: null,
              defaultScanMode: 'incremental',
              scanDependencies: false,
              sdkSourceSearchEnabled: true,
              forceGitRefresh: false,
              scanComponentVulnerabilities: false,
              aiAuditConfidenceThreshold: 0.5,
          aiAuditEnabled: true,
              securityAgentEnabled: false,
              securityAgentAutoRun: true,
              securityAgentModules: ['CONFIG'],
              securityAgentRunMode: 'STATIC_ONLY',
              securityAgentConfidenceThreshold: 0.75,
              securityAgentSyncToVulnOps: true,
              unzipFileBlacklist: '',
            });
          }
        } else {
          // 如果项目信息为空，使用默认值
          setLegacyAiMem(false);
          setProject(buildFallbackProject(Number.isFinite(numericProjectId) ? numericProjectId : 0, `项目${projectId}`, 'v1.0'));

          // 使用默认值初始化表单
          setFormData({
            systemName: `项目${projectId}`,
            version: 'v1.0',
            language: '',
            engine: ENGINE_INTERNAL,
            detectionMethod: '本地上传',
            securityLevel: 1,
            sendEmail: '否',
            fileUuid: null,
            gitUrl: '',
            gitBranch: 'main',
            credentialId: null,
            defaultScanMode: 'incremental',
            scanDependencies: false,
            sdkSourceSearchEnabled: true,
            forceGitRefresh: false,
            scanComponentVulnerabilities: false,
            aiAuditConfidenceThreshold: 0.5,
          aiAuditEnabled: true,
            securityAgentEnabled: false,
            securityAgentAutoRun: true,
            securityAgentModules: ['CONFIG'],
            securityAgentRunMode: 'STATIC_ONLY',
            securityAgentConfidenceThreshold: 0.75,
            securityAgentSyncToVulnOps: true,
            unzipFileBlacklist: '',
          });
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取项目信息失败');

      // 出错时使用默认值
      setLegacyAiMem(false);
      setProject(
        buildFallbackProject(
          Number.isFinite(numericProjectId) ? numericProjectId : 0,
          isNewProject ? initialSystemName : `项目${projectId}`,
          isNewProject ? initialVersion : 'v1.0'
        )
      );

      setFormData({
        systemName: isNewProject ? initialSystemName : `项目${projectId}`,
        version: isNewProject ? initialVersion : 'v1.0',
        language: '',
        engine: ENGINE_INTERNAL,
        detectionMethod: '本地上传',
        securityLevel: 1,
        sendEmail: '否',
        fileUuid: null,
        gitUrl: '',
        gitBranch: 'main',
        credentialId: null,
        defaultScanMode: 'incremental',
        scanDependencies: false,
        sdkSourceSearchEnabled: true,
        forceGitRefresh: false,
        scanComponentVulnerabilities: false,
        aiAuditConfidenceThreshold: 0.5,
        securityAgentEnabled: false,
        securityAgentAutoRun: true,
        securityAgentModules: ['CONFIG'],
        securityAgentRunMode: 'STATIC_ONLY',
        securityAgentConfidenceThreshold: 0.75,
        securityAgentSyncToVulnOps: true,
        unzipFileBlacklist: '',
      });
    } finally {
      setLoading(false);
    }
  }, [initialSystemName, initialVersion, isNewProject, projectId]);

  // 初始化时获取项目信息
  useEffect(() => {
    fetchProject();
  }, [fetchProject]);

  useEffect(() => {
    const numericSystemId = Number(systemId);
    if (!Number.isFinite(numericSystemId)) {
      return;
    }

    let active = true;
    setSystemRepositoryUrl('');
    get<SystemInfoResponse>(`/api/systems/${numericSystemId}`)
      .then((system) => {
        if (!active) return;
        const repositoryUrl = (system?.repositoryUrl || '').trim();
        setSystemRepositoryUrl(repositoryUrl);
      })
      .catch((err) => {
        console.error('获取系统仓库信息失败:', err);
      });

    return () => {
      active = false;
    };
  }, [systemId]);

  useEffect(() => {
    if (loading || !systemRepositoryUrl) {
      return;
    }
    setFormData((prev) => {
      if (prev.gitUrl.trim()) {
        return prev;
      }
      return {
        ...prev,
        detectionMethod: 'Git拉取',
        gitUrl: systemRepositoryUrl,
        gitBranch: prev.gitBranch?.trim() ? prev.gitBranch : 'main',
      };
    });
  }, [loading, systemRepositoryUrl]);

  useEffect(() => {
    const role = (getStoredUser().role || '').toLowerCase();
    const canViewReviewerStatus = hasPermission('security-agent:view')
      || role === 'super_admin'
      || role === 'admin';
    if (isNewProject || !canViewReviewerStatus) {
      setReviewerStatus(null);
      return;
    }
    let active = true;
    get<SecurityAgentReviewerStatus>('/api/security-agent/reviewer/status')
      .then((status) => {
        if (active) setReviewerStatus(status);
      })
      .catch(() => {
        if (active) {
          setReviewerStatus({
            state: 'UNAVAILABLE',
            runMode: 'STATIC_AI',
            configured: false,
            reachable: false,
            summary: 'Reviewer 状态检查失败',
          });
        }
      });
    return () => {
      active = false;
    };
  }, [isNewProject]);

  useEffect(() => {
    const role = (getStoredUser().role || '').toLowerCase();
    const canManageModel = hasPermission('system:security-agent-model:manage')
      || role === 'super_admin'
      || role === 'admin';
    if (!canManageModel) {
      setSecurityAgentModelSettings(null);
      return;
    }
    let active = true;
    get<SecurityAgentModelSettings>('/api/system/security-agent-model/settings')
      .then((settings) => {
        if (active) setSecurityAgentModelSettings(settings);
      })
      .catch(() => {
        if (active) setSecurityAgentModelSettings(null);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const fetchCredentials = async () => {
      try {
        const data = await get('/api/credentials') as CredentialOption[];
        setCredentials(Array.isArray(data) ? data : []);
      } catch (err) {
        console.error('获取凭证列表失败:', err);
      }
    };
    fetchCredentials();
  }, []);

  useEffect(() => {
    setBranchOptions([]);
    setBranchError(null);
    branchSourceRef.current = null;
  }, [formData.gitUrl, formData.credentialId, formData.detectionMethod]);

  // 处理表单输入变化
  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const { name, value } = e.target;
    const parsedValue = name === 'credentialId'
      ? (value === '' ? null : Number(value))
      : value;
    setFormData(prev => ({
      ...prev,
      [name]: parsedValue,
    }));
  };

  const handleSegmentedChange = (
    field: 'detectionMethod'
  ) => (newValue: string) => {
    if (newValue === null || newValue === undefined) return;
    setFormData(prev => ({
      ...prev,
      [field]: newValue,
    }));
  };

  const fetchGitBranches = async (source?: {
    gitUrl?: string;
    credentialId?: number | null;
    detectionMethod?: string;
    force?: boolean;
  }) => {
    const detectionMethod = source?.detectionMethod ?? formData.detectionMethod;
    if (branchLoading || detectionMethod !== 'Git拉取') {
      return;
    }
    const trimmedUrl = (source?.gitUrl ?? formData.gitUrl).trim();
    if (!trimmedUrl) {
      return;
    }
    const credentialId = source?.credentialId ?? formData.credentialId ?? null;
    const cached = branchSourceRef.current;
    if (
      !source?.force &&
      cached &&
      cached.url === trimmedUrl &&
      cached.credentialId === credentialId &&
      branchOptions.length > 0
    ) {
      return;
    }

    setBranchLoading(true);
    setBranchError(null);
    try {
      const params = new URLSearchParams({ gitUrl: trimmedUrl });
      if (credentialId) {
        params.append('credentialId', String(credentialId));
      }
      const data = await get<string[]>(`/api/git/branches?${params.toString()}`);
      const branches = Array.isArray(data) ? data : [];
      setBranchOptions(branches);
      setFormData((prev) => {
        if (prev.gitBranch.trim() || branches.length === 0 || prev.gitUrl.trim() !== trimmedUrl) {
          return prev;
        }
        return {
          ...prev,
          gitBranch: branches[0],
        };
      });
      branchSourceRef.current = { url: trimmedUrl, credentialId };
    } catch (err) {
      console.error('获取Git分支失败:', err);
      setBranchError(err instanceof Error ? err.message : '获取Git分支失败');
      setBranchOptions([]);
    } finally {
      setBranchLoading(false);
    }
  };

  // 处理安全级别变化
  const handleSecurityLevelChange = (newValue: number) => {
    setFormData(prev => ({
      ...prev,
      securityLevel: newValue,
    }));
  };

  // 返回项目列表页面
  const handleBack = () => {
    navigate(`/system/${systemId}/projects`);
  };

  // 保存配置
  const handleSaveConfig = async () => {
    if (savingConfig) return;
    if (!String(formData.language || '').trim()) {
      setLanguageError(true);
      message.warning('请选择编程语言类型');
      return;
    }
    if (formData.detectionMethod === 'Git拉取' && !formData.gitUrl.trim()) {
      message.warning('Git拉取方式下，Git仓库地址不能为空');
      return;
    }

    setSavingConfig(true);
    const hideSaving = message.loading(
      formData.detectionMethod === 'Git拉取'
        ? '正在保存配置，必要时会同步 Git 源码...'
        : '正在保存项目配置...',
      0
    );
    try {
      // 一语言一引擎：保存值由语言派生（后端 resolveEngineForLanguage 同口径兜底）
      const normalizedEngine = getDefaultEngineForLanguage(formData.language);
      let currentProjectId: number;

      // 检查是否是新增项目
      if (isNewProject) {
        // 构建项目数据
        const projectData = {
          name: formData.systemName,
          systemId: parseInt(systemId),
          version: formData.version,
          language: formData.language,
          detectionMethod: formData.detectionMethod,
          configCompleted: false,
          auditCompleted: false,
          hasUnfixedVulnerabilities: false,
          status: 'active',
        };

        // 调用后端API创建项目
        const newProject = await post<Project>('/api/projects', projectData);
        if (!newProject?.id) throw new Error('创建项目成功，但无法获取项目ID');
        currentProjectId = newProject.id as number;
      } else {
        // 编辑项目时，使用现有项目ID
        currentProjectId = parseInt(projectId);
      }

      // 构建配置数据
      const configData = {
        projectId: currentProjectId,
        projectName: formData.systemName,
        systemId: parseInt(systemId),
        version: formData.version,
        language: formData.language,
        engine: normalizedEngine,
        securityLevel: formData.securityLevel,
        sendEmail: formData.sendEmail,
        detectionMethod: formData.detectionMethod,
        gitConfigId: null,
        gitUrl: formData.detectionMethod === 'Git拉取' ? formData.gitUrl.trim() : '',
        gitBranch: formData.detectionMethod === 'Git拉取' ? (formData.gitBranch.trim() || 'main') : '',
        credentialId: formData.detectionMethod === 'Git拉取' ? formData.credentialId : null,
        fileUuid: formData.fileUuid,
        defaultScanMode: formData.defaultScanMode,
        scanDependencies: formData.scanComponentVulnerabilities,
        sdkSourceSearchEnabled: formData.sdkSourceSearchEnabled,
        forceGitRefresh: formData.forceGitRefresh,
        scanComponentVulnerabilities: formData.scanComponentVulnerabilities,
        aiAuditConfidenceThreshold: formData.aiAuditConfidenceThreshold,
        aiAuditEnabled: formData.aiAuditEnabled,
        securityAgentEnabled: formData.securityAgentEnabled,
        securityAgentAutoRun: formData.securityAgentAutoRun,
        securityAgentModules: formData.securityAgentModules.join(','),
        securityAgentRunMode: formData.securityAgentRunMode,
        securityAgentConfidenceThreshold: formData.securityAgentConfidenceThreshold,
        securityAgentSyncToVulnOps: formData.securityAgentSyncToVulnOps,
        unzipFileBlacklist: formData.unzipFileBlacklist,
      };

      // 打印配置数据，检查fileUuid字段
      console.log('提交的配置数据:', configData);

      // 调用后端API保存配置
      const result = await post('/api/project-configs', configData);
      console.log('保存配置成功:', result);

      // 保存成功后显示提示信息
      message.success(
        formData.detectionMethod === 'Git拉取' && formData.forceGitRefresh
          ? '配置保存成功，已重新拉取源码'
          : '配置保存成功'
      );

      // 跳转到项目列表页面
      navigate(`/system/${systemId}/projects`);
    } catch (err) {
      message.error('保存配置失败: ' + (err instanceof Error ? err.message : '未知错误'));
    } finally {
      hideSaving();
      setSavingConfig(false);
    }
  };

  const filteredBranchOptions = branchOptions.map(option => ({ value: option }));

  const hasGitUrl = Boolean(formData.gitUrl.trim());
  const branchHelperText = branchError
    ? branchError
    : (hasGitUrl
      ? (branchOptions.length > 0
        ? '输入关键字可模糊匹配分支，支持手动输入'
        : '点击下拉自动获取远程分支列表')
      : '请先输入Git仓库地址');
  const securityAgentAiModeSelected =
    formData.securityAgentEnabled && formData.securityAgentRunMode === 'STATIC_AI';
  const securityAgentModelKnownReady = Boolean(
    securityAgentModelSettings?.modelEnabled
      && securityAgentModelSettings?.apiKeyConfigured
      && securityAgentModelSettings?.modelName?.trim()
  );
  const reviewerReady = reviewerStatus?.state === 'UP' && reviewerStatus.configured && reviewerStatus.reachable;
  const shouldShowSecurityAgentModelHint =
    securityAgentAiModeSelected && (!securityAgentModelKnownReady || !reviewerReady);
  const securityAgentModelHintDescription = !securityAgentModelSettings
    ? '未能读取 Security Agent 模型配置，请确认当前账号具备系统模型配置权限，或联系管理员完成配置。'
    : !securityAgentModelSettings.modelEnabled
      ? 'Security Agent 模型未启用，静态 + AI 模式会降级为静态分析并记录能力缺口。'
      : !securityAgentModelSettings.apiKeyConfigured
        ? 'Security Agent 模型 API Key 尚未配置，静态 + AI 模式无法调用模型复核。'
        : !securityAgentModelSettings.modelName?.trim()
          ? 'Security Agent 模型名称尚未配置，静态 + AI 模式无法确定要调用的模型。'
          : reviewerStatus && !reviewerReady
            ? (reviewerStatus.summary || reviewerStatus.capabilityGaps?.[0] || 'Security Agent 复核服务当前不可用。')
            : 'Security Agent 智能复核尚未就绪，请检查模型绑定与复核配置。';

  return (
    <div className="workbench-page project-config-workbench">
      <WorkbenchPageHeader
        eyebrow="PROJECT CONFIGURATION"
        title={project ? `${project.name} · 扫描配置` : '项目配置'}
        description="配置代码接入方式、分析引擎（随语言自动匹配）与 AI 审计策略。"
        actions={<Button type="text" icon={<ArrowLeftOutlined />} onClick={handleBack}>返回项目列表</Button>}
      />

      {/* 错误提示 */}
      {error && (
        <Alert
          type="error"
          message={error}
          closable
          onClose={() => setError(null)}
          style={{ marginBottom: 20, borderRadius: 8 }}
        />
      )}

      {/* 配置表单 */}
      <Card
        style={{
          ...ps.card,
          maxWidth: 1100,
          padding: 0,
        }}
        styles={{ body: { padding: 24 } }}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>

          <div style={sectionCardStyle}>
            <SectionTitle>基础信息</SectionTitle>
            <Divider style={{ margin: '0 0 11px' }} />
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 11 }}>
              {/* 工程名称 */}
              <div style={formRowStyle}>
                <RequiredLabel required>系统名称</RequiredLabel>
                <Input
                  name="systemName"
                  value={formData.systemName}
                  onChange={handleInputChange}
                  required
                  style={{ borderRadius: tokens.radius.sm }}
                />
              </div>

              {/* 版本或说明 */}
              <div style={formRowStyle}>
                <RequiredLabel required>版本或说明</RequiredLabel>
                <Input
                  name="version"
                  value={formData.version}
                  onChange={handleInputChange}
                  required
                  style={{ borderRadius: tokens.radius.sm }}
                />
              </div>

              {/* 编程语言类型 */}
              <div style={formRowStyle}>
                <RequiredLabel required>编程语言类型</RequiredLabel>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  <Select
                    value={formData.language || undefined}
                    onChange={(value) => {
                      setLanguageError(false);
                      setFormData(prev => ({ ...prev, language: value }));
                    }}
                    placeholder="请选择编程语言类型"
                    status={languageError ? 'error' : undefined}
                    style={{
                      width: '100%',
                      maxWidth: 320,
                      ...(formData.language
                        ? {
                            background: tokens.color.interactive.selectedBg,
                          }
                        : {}),
                    }}
                    options={languages.map((lang) => ({
                      value: lang.value,
                      label: lang.label,
                    }))}
                  />
                  {languageError && (
                    <Text style={{ color: tokens.color.status.error, fontSize: 12 }}>
                      编程语言类型为必选项，请先选择后再保存
                    </Text>
                  )}
                </div>
              </div>

              {/* 检测方式 */}
              <div style={formRowStyle}>
                <RequiredLabel required>检测方式</RequiredLabel>
                <Segmented
                  value={formData.detectionMethod}
                  onChange={handleSegmentedChange('detectionMethod')}
                  options={[
                    { label: '本地上传', value: '本地上传' },
                    { label: 'Git拉取', value: 'Git拉取' },
                  ]}
                />
              </div>

              {/* 分析引擎：一语言一引擎，随编程语言自动匹配（LLM 为增强能力，见扫描策略区 AI 审计开关） */}
              <div style={formRowStyle}>
                <Text style={labelStyle}>分析引擎</Text>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    {formData.language ? (
                      <Tag color="blue" style={{ margin: 0 }}>
                        {analysisEngineLabel(derivedEngine)}
                      </Tag>
                    ) : (
                      <Text type="secondary">选择编程语言后自动匹配</Text>
                    )}
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      随编程语言自动匹配，无需手动选择
                    </Text>
                  </div>
                  {legacyAiMem && (
                    <Alert
                      type="warning"
                      showIcon
                      message="存量配置为 AI 技能引擎（巡检模式）"
                      description={`保存后将切换为「${analysisEngineLabel(derivedEngine)}」，原巡检发现会转入疑似已修复；巡检记录仍可在 AI 记录页回溯。`}
                    />
                  )}
                </div>
              </div>
            </div>
          </div>

          <div style={sectionCardStyle}>
            <SectionTitle>扫描策略</SectionTitle>
            <Divider style={{ margin: '0 0 8px' }} />
            {/* 检测安全级别 */}
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
                marginLeft: 112,
                padding: 16,
                ...mutedPanelStyle,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
                <Text style={{ fontWeight: 500, color: tokens.color.status.error }}>*</Text>
                <Text style={{ fontWeight: 500 }}>检测安全级别</Text>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <Slider
                  value={formData.securityLevel}
                  onChange={handleSecurityLevelChange}
                  step={1}
                  min={0}
                  max={2}
                  marks={{ 0: '', 1: '', 2: '' }}
                  trackStyle={{ background: tokens.color.primary }}
                  railStyle={{ background: tokens.color.border.default, opacity: 0.4 }}
                />
                <div style={{ display: 'flex', justifyContent: 'space-between', padding: '0 4px' }}>
                  <Text
                    style={{
                      color: formData.securityLevel === 0
                        ? tokens.color.primary
                        : tokens.color.text.secondary,
                    }}
                  >
                    默认
                  </Text>
                  <Text
                    style={{
                      color: formData.securityLevel === 1
                        ? tokens.color.status.error
                        : tokens.color.text.secondary,
                    }}
                  >
                    高风险
                  </Text>
                  <Text
                    style={{
                      color: formData.securityLevel === 2
                        ? tokens.color.primary
                        : tokens.color.text.secondary,
                    }}
                  >
                    自定义
                  </Text>
                </div>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>默认扫描模式</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <Segmented
                  value={formData.defaultScanMode}
                  onChange={(value) => setFormData((prev) => ({
                    ...prev,
                    defaultScanMode: value as 'full' | 'incremental',
                  }))}
                  options={[
                    { label: '全量扫描', value: 'full' },
                    { label: '增量扫描', value: 'incremental' },
                  ]}
                />
                <Text type="secondary" style={{ fontSize: 12 }}>
                  项目级设置优先于系统全局默认；首次扫描将自动使用全量，完成后按此默认执行。
                </Text>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>AI 审计</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <Switch
                    checked={formData.aiAuditEnabled}
                    checkedChildren="开启"
                    unCheckedChildren="关闭"
                    onChange={(checked) => setFormData((prev) => ({
                      ...prev,
                      aiAuditEnabled: checked,
                    }))}
                  />
                  <Text strong>
                    {formData.aiAuditEnabled ? 'LLM 增强判定' : '仅 SAST 静态审计'}
                  </Text>
                </div>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  {formData.aiAuditEnabled
                    ? 'SAST 扫描产出的漏洞候选由 LLM 逐缺陷复核（判定/证据/修复建议），审计结论回写漏洞台账。'
                    : '关闭后 SAST 扫描结论直接进入漏洞台账，不调用 LLM 判定；单条与批量审计入口将一并拒绝。'}
                </Text>
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 8,
                    opacity: formData.aiAuditEnabled ? 1 : 0.45,
                  }}
                >
                  <Text strong>
                    可信度 ≥ {formData.aiAuditConfidenceThreshold.toFixed(2)} 的漏洞进入 AI 审计
                  </Text>
                  <Slider
                    min={0.5}
                    max={1}
                    step={0.05}
                    disabled={!formData.aiAuditEnabled}
                    value={formData.aiAuditConfidenceThreshold}
                    onChange={(value) => setFormData((prev) => ({
                      ...prev,
                      aiAuditConfidenceThreshold: value,
                    }))}
                  />
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    取代原「AI全量漏洞审计」开关（Hit_faile_to_ai）。默认 0.5 = 确认为 Web 入口的基准可信度；污点贯通确认的漏洞为 100%。无污点可信度数据的历史漏洞按 0.5 参与判定；手动勾选与 SCA 组件漏洞不受此阈值限制。
                  </Text>
                </div>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>Security Agent</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {reviewerStatus && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <Tag
                      color={
                        reviewerStatus.state === 'UP'
                          ? 'success'
                          : reviewerStatus.state === 'DEGRADED'
                            ? 'warning'
                            : 'error'
                      }
                      style={{ margin: 0 }}
                    >
                      {reviewerStatus.state === 'UP'
                        ? 'AI Reviewer 可用'
                        : reviewerStatus.state === 'DEGRADED'
                          ? 'AI Reviewer 降级'
                          : reviewerStatus.state === 'DISABLED'
                            ? 'AI Reviewer 未启用'
                            : 'AI Reviewer 不可用'}
                    </Tag>
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      {reviewerStatus.capabilityGaps?.[0] || reviewerStatus.summary}
                    </Text>
                  </div>
                )}
                <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <Switch
                    checked={formData.securityAgentEnabled}
                    checkedChildren="开启"
                    unCheckedChildren="关闭"
                    onChange={(checked) => setFormData((prev) => ({
                      ...prev,
                      securityAgentEnabled: checked,
                    }))}
                  />
                  <Text strong>
                    {formData.securityAgentEnabled ? '已启用' : '未启用'}
                  </Text>
                </div>

                <Checkbox.Group
                  value={formData.securityAgentModules}
                  disabled={!formData.securityAgentEnabled}
                  options={[
                    { label: '越权审计', value: 'AUTHZ' },
                    { label: '配置风险', value: 'CONFIG' },
                    { label: '加密与脱敏', value: 'CRYPTO_PRIVACY' },
                  ]}
                  onChange={(values) => setFormData((prev) => ({
                    ...prev,
                    securityAgentModules: values.length > 0
                      ? values.map(String)
                      : ['CONFIG'],
                  }))}
                />

                <Segmented
                  value={formData.securityAgentRunMode}
                  disabled={!formData.securityAgentEnabled}
                  options={[
                    { label: '静态分析', value: 'STATIC_ONLY' },
                    { label: '静态 + AI', value: 'STATIC_AI' },
                    { label: '动态验证', value: 'VERIFY' },
                  ]}
                  onChange={(value) => setFormData((prev) => ({
                    ...prev,
                    securityAgentRunMode:
                      value as 'STATIC_ONLY' | 'STATIC_AI' | 'VERIFY',
                  }))}
                />

                {formData.securityAgentEnabled && (
                  <Alert
                    type={shouldShowSecurityAgentModelHint ? 'warning' : 'info'}
                    showIcon
                    message={
                      formData.securityAgentRunMode === 'STATIC_AI'
                        ? (shouldShowSecurityAgentModelHint
                          ? '静态 + AI 需要先配置 Security Agent 模型'
                          : 'Security Agent 模型已就绪')
                        : formData.securityAgentRunMode === 'VERIFY'
                          ? '动态验证优先使用验证器，AI 复核仍取决于模型配置'
                          : '静态分析无需模型配置'
                    }
                    description={
                      formData.securityAgentRunMode === 'STATIC_AI'
                        ? (shouldShowSecurityAgentModelHint
                          ? securityAgentModelHintDescription
                          : `当前将使用 ${securityAgentModelSettings?.modelName || '已配置模型'} 进行候选复核。`)
                        : formData.securityAgentRunMode === 'VERIFY'
                          ? '未配置模型不会阻塞静态验证；需要 AI 复核时请先完成 Security Agent 模型配置。'
                          : '该模式只运行确定性规则，适合模型未配置或需要稳定离线运行的场景。'
                    }
                    action={
                      shouldShowSecurityAgentModelHint ? (
                        <Button
                          size="small"
                          type="link"
                          onClick={() => navigate('/settings?tab=ai-providers')}
                        >
                          去配置
                        </Button>
                      ) : undefined
                    }
                    style={{ borderRadius: tokens.radius.sm }}
                  />
                )}

                <div>
                  <Text type="secondary">
                    入台账可信度：{formData.securityAgentConfidenceThreshold.toFixed(2)}
                  </Text>
                  <Slider
                    min={0.5}
                    max={1}
                    step={0.05}
                    disabled={!formData.securityAgentEnabled}
                    value={formData.securityAgentConfidenceThreshold}
                    onChange={(value) => setFormData((prev) => ({
                      ...prev,
                      securityAgentConfidenceThreshold: value,
                    }))}
                  />
                </div>

                <Checkbox
                  checked={formData.securityAgentAutoRun}
                  disabled={!formData.securityAgentEnabled}
                  onChange={(event) => setFormData((prev) => ({
                    ...prev,
                    securityAgentAutoRun: event.target.checked,
                  }))}
                >
                  基础扫描完成后自动运行
                </Checkbox>
                <Checkbox
                  checked={formData.securityAgentSyncToVulnOps}
                  disabled={!formData.securityAgentEnabled}
                  onChange={(event) => setFormData((prev) => ({
                    ...prev,
                    securityAgentSyncToVulnOps: event.target.checked,
                  }))}
                >
                  沿用现有流程同步到漏洞运营
                </Checkbox>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  当前已接入越权审计、配置风险、加密与脱敏的静态分析，配置风险包含 Swagger/OpenAPI/Knife4j 暴露检测。静态 + AI 依赖 Security Agent 模型配置；动态验证模式会在结果中标记验证能力缺口。
                </Text>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>依赖与源码</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <Checkbox
                  checked={formData.sdkSourceSearchEnabled}
                  onChange={(event) => setFormData((prev) => ({
                    ...prev,
                    sdkSourceSearchEnabled: event.target.checked,
                  }))}
                >
                  搜索 SDK/JAR 源码
                </Checkbox>
                <Checkbox
                  checked={formData.scanComponentVulnerabilities}
                  onChange={(event) => setFormData((prev) => ({
                    ...prev,
                    scanDependencies: event.target.checked,
                    scanComponentVulnerabilities: event.target.checked,
                  }))}
                >
                  扫描组件漏洞
                </Checkbox>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  SDK/JAR 源码搜索仅用于源码查看和跳转定义，不参与漏洞检测；开启组件漏洞扫描后，组件依赖代码才会进入 Neo4j 调用图和漏洞分析。
                </Text>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>解压黑名单</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <Input.TextArea
                  value={formData.unzipFileBlacklist}
                  onChange={(event) => setFormData((prev) => ({
                    ...prev,
                    unzipFileBlacklist: event.target.value,
                  }))}
                  autoSize={{ minRows: 3, maxRows: 6 }}
                  placeholder="每行一个目录前缀，例如 BOOT-INF/lib/"
                  style={{ borderRadius: tokens.radius.sm }}
                />
                <Text type="secondary" style={{ fontSize: 12 }}>
                  项目级配置会与全局变量 Unzip_file_blackList 合并，仅影响当前项目。
                </Text>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            {/* 发送邮件 */}
            <div style={formRowStyle}>
              <RequiredLabel>发送邮件</RequiredLabel>
              <Select
                value={formData.sendEmail}
                onChange={(value) => setFormData(prev => ({ ...prev, sendEmail: value }))}
                style={{ width: '100%', borderRadius: tokens.radius.sm }}
                options={[
                  { value: '是', label: '是' },
                  { value: '否', label: '否' },
                ]}
              />
            </div>
          </div>

          {/* S6/TODO-074：信任边界声明——计划器 TRUST_BOUNDARY 源的配置入口 */}
          <div style={sectionCardStyle}>
            <SectionTitle>信任边界声明</SectionTitle>
            <Divider style={{ margin: '0 0 12px' }} />
            <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 8 }}>
              声明本项目的信任边界（对外网关、管理后台等）。计划驱动审计（plan-mode=STRUCTURED）时，
              边界内公共方法将作为独立单元纳入审计计划。为空时该来源静默跳过。
            </Text>
            <Form.Item
              label="信任边界"
              name="trustBoundaries"
              tooltip="每行一个边界声明，格式：名称|描述（如 对外网关|REST API 入口）"
            >
              <Input.TextArea
                rows={3}
                placeholder={'对外网关|REST API 对外入口\n管理后台|内部管理界面\n消息队列|Kafka 消费者入口'}
              />
            </Form.Item>
          </div>

          <div style={sectionCardStyle}>
            <SectionTitle>代码接入方式</SectionTitle>
            <Divider style={{ margin: '0 0 12px' }} />

            {/* 文件上传 */}
            {formData.detectionMethod === '本地上传' && (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  alignItems: 'center',
                  gap: 13,
                  padding: 20,
                  ...dashedPanelStyle,
                }}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  hidden
                  accept=".zip,.rar,.jar,.war,.ear,.apk"
                  onChange={async (e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;

                    const hide = message.loading('正在校验并上传文件...', 0);

                    try {
                      const expectedSha256 = await sha256HexFromFile(file);
                      const formData = new FormData();
                      formData.append('file', file);
                      formData.append('expectedSha256', expectedSha256);
                      if (projectId && projectId !== 'new') {
                        formData.append('projectId', projectId);
                      }

                      const response = await fetch('/api/files/upload', {
                        method: 'POST',
                        headers: {
                          Authorization: `Bearer ${localStorage.getItem('token') || ''}`,
                        },
                        body: formData,
                      });
                      const data = await response.json();
                      if (!response.ok) {
                        throw new Error(data.message || data.error || '上传失败');
                      }

                      const filePath = `/uploads/${data.filename}`;
                      setUploadedFile({
                        name: data.originalFilename,
                        path: filePath,
                        size: data.size,
                      });

                      hide();
                      message.success('文件上传成功');

                      setFormData((prev) => ({
                        ...prev,
                        fileUuid: data.filename,
                      }));
                    } catch (error) {
                      console.error('上传失败:', error);
                      hide();
                      message.error(
                        '上传失败: ' + (error instanceof Error ? error.message : '未知错误')
                      );
                    }
                  }}
                />
                <Button
                  type="primary"
                  onClick={() => fileInputRef.current?.click()}
                  style={{
                    borderRadius: 8,
                    padding: '4px 20px',
                    fontSize: '0.875rem',
                    fontWeight: 500,
                  }}
                >
                  上传代码包(zip/rar压缩包或jar/war/ear/apk包)
                </Button>

                <div style={{ width: '100%', maxWidth: 720, textAlign: 'left' }}>
                  {/* 已上传文件信息 */}
                  {uploadedFile && (
                    <div style={{ marginBottom: 10, padding: 12, ...infoBannerStyle }}>
                      <Text strong style={{ display: 'block', marginBottom: 8 }}>已上传文件</Text>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
                        <Text style={{ flex: 1, wordBreak: 'break-all' }}>
                          <span style={{ color: tokens.color.text.secondary }}>文件路径: </span>
                          {uploadedFile.path}
                        </Text>
                        <Button
                          size="small"
                          icon={<DownloadOutlined />}
                          onClick={() => {
                            // 从文件路径中提取文件名
                            const filename = uploadedFile.path.split('/').pop();
                            if (filename) {
                              // 打开下载链接
                              window.open(`/api/files/download?filename=${filename}`, '_blank');
                            }
                          }}
                          style={{
                            borderColor: tokens.color.border.default,
                            color: tokens.color.text.secondary,
                          }}
                        >
                          下载
                        </Button>
                      </div>
                      <Text style={{ display: 'block', marginTop: 8, wordBreak: 'break-all' }}>
                        <span style={{ color: tokens.color.text.secondary }}>原文件名: </span>
                        {uploadedFile.name}
                      </Text>
                      <Text style={{ display: 'block', marginTop: 8, color: tokens.color.text.secondary, fontSize: 12 }}>
                        文件大小: {Math.round(uploadedFile.size / 1024)} KB
                      </Text>
                    </div>
                  )}

                  {/* 上传提示 */}
                  <Text style={{ display: 'block', marginBottom: 4, color: tokens.color.status.warning, fontSize: 12 }}>
                    ⚠️ 检测前,请把与检测无关的文件(.svn,.git,exe,word)等删除,以免影响检测效率
                  </Text>
                  <Text style={{ display: 'block', marginBottom: 4, color: tokens.color.status.warning, fontSize: 12 }}>
                    ⚠️ 上传jar/war/ear包时，如果不包含源文件(java)，项目检测类型请选择JAVA字节码
                  </Text>
                  <Text style={{ display: 'block', color: tokens.color.status.warning, fontSize: 12 }}>
                    ⚠️ 压缩包支持zip/rar，使用主流压缩工具(WinRAR,7-zip)直接打包即可；其它压缩格式可能导致解压失败
                  </Text>
                </div>
              </div>
            )}

            {/* Git拉取配置 */}
            {formData.detectionMethod === 'Git拉取' && (
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 12,
                  padding: 16,
                  marginLeft: 112,
                  ...mutedPanelStyle,
                }}
              >
                <Text strong style={{ color: tokens.color.text.primary }}>
                  Git 拉取配置
                </Text>
                <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
                  <span style={{ ...labelStyle, minWidth: 100 }}>Git仓库地址</span>
                  <Input
                    name="gitUrl"
                    value={formData.gitUrl}
                    onChange={handleInputChange}
                    placeholder="支持 https://...、git@host:group/repo.git、ssh://git@host/group/repo.git"
                    style={{ borderRadius: tokens.radius.sm }}
                  />
                </div>
                <div style={{ display: 'flex', alignItems: 'flex-start', gap: 16 }}>
                  <span style={{ ...labelStyle, minWidth: 100, marginTop: 6 }}>分支</span>
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <AutoComplete
                        value={formData.gitBranch || ''}
                        options={filteredBranchOptions}
                        disabled={!formData.gitUrl.trim()}
                        filterOption={false}
                        onFocus={() => {
                          fetchGitBranches();
                        }}
                        onDropdownVisibleChange={(open) => {
                          if (open) {
                            fetchGitBranches();
                          }
                        }}
                        onChange={(value) => {
                          setFormData(prev => ({ ...prev, gitBranch: value }));
                        }}
                        onSearch={(value) => {
                          setFormData(prev => ({ ...prev, gitBranch: value }));
                        }}
                        placeholder="请输入或选择分支名称"
                        status={branchError ? 'error' : undefined}
                        notFoundContent={
                          branchLoading ? (
                            <Spin size="small" />
                          ) : (
                            formData.gitUrl.trim() ? '未获取到分支' : '请先输入Git仓库地址'
                          )
                        }
                        style={{ flex: 1 }}
                      />
                      <Button
                        icon={<ReloadOutlined />}
                        loading={branchLoading}
                        disabled={!formData.gitUrl.trim()}
                        onClick={() => fetchGitBranches({ force: true })}
                        aria-label="刷新分支"
                        title="刷新分支"
                      />
                    </div>
                    <Text
                      type={branchError ? 'danger' : 'secondary'}
                      style={{ display: 'block', marginTop: 4, fontSize: 12 }}
                    >
                      {branchHelperText}
                    </Text>
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
                  <span style={{ ...labelStyle, minWidth: 100 }}>凭证</span>
                  <Select
                    value={formData.credentialId ?? ''}
                    onChange={(value) =>
                      setFormData(prev => ({
                        ...prev,
                        credentialId: value === '' || value === undefined ? null : Number(value),
                      }))
                    }
                    style={{ width: '100%', borderRadius: tokens.radius.sm }}
                    options={[
                      { value: '', label: '不使用凭证（公开仓库）' },
                      ...credentials.map((item) => ({
                        value: item.id,
                        label: `${item.purpose} (${item.kind})`,
                      })),
                    ]}
                  />
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
                  <span style={{ ...labelStyle, minWidth: 100 }}>源码同步</span>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <Checkbox
                      checked={formData.forceGitRefresh}
                      onChange={(event) => setFormData((prev) => ({
                        ...prev,
                        forceGitRefresh: event.target.checked,
                      }))}
                    >
                      保存时重新拉取源码
                    </Checkbox>
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      默认仅在 Git 地址、分支或凭证变化时重新拉取；勾选后会强制更新源码包。
                    </Text>
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* 保存按钮 */}
          <div
            style={{
              display: 'flex',
              justifyContent: 'flex-end',
              alignItems: 'center',
              gap: 12,
              marginTop: 8,
              paddingTop: 16,
              borderTop: `1px solid ${tokens.color.border.divider}`,
            }}
          >
            <Button
              onClick={handleBack}
              disabled={savingConfig}
              style={{
                borderColor: tokens.color.border.default,
                color: tokens.color.text.secondary,
              }}
            >
              取消
            </Button>
            <Button
              type="primary"
              onClick={handleSaveConfig}
              loading={savingConfig}
              style={{ padding: '0 20px' }}
            >
              保存配置
            </Button>
          </div>
        </div>
      </Card>

      {/* 加载中 */}
      <Spin fullscreen spinning={loading} />
    </div>
  );
};

export default ProjectConfig;
