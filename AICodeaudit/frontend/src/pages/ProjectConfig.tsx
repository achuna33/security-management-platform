import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Alert,
  AutoComplete,
  Button,
  Card,
  Checkbox,
  Divider,
  Input,
  InputNumber,
  Modal,
  Popover,
  Radio,
  Segmented,
  Select,
  Space,
  Spin,
  Switch,
  Table,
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
import HoverExpandAlert from '../components/HoverExpandAlert';
import { useParams, useNavigate, useLocation } from 'react-router-dom';
import { get, post } from '../utils/api';
import { sha256HexFromFile } from '../utils/fileContentHash';
import RagKnowledgeBaseSection from '../components/RagKnowledgeBaseSection';
import ProjectKnowledgeSection from '../components/ProjectKnowledgeSection';
import {
  ENGINE_AI_MEM,
  ENGINE_INTERNAL,
  LANGUAGE_GO,
  LANGUAGE_JAVA_BYTECODE,
  LANGUAGE_JAVA_SOURCE,
  LANGUAGE_PHP,
  LANGUAGE_JAVASCRIPT,
  LANGUAGE_CSHARP,
  LANGUAGE_PYTHON,
  LANGUAGE_CPP,
  analysisEngineLabel,
  gateOptionsByCapability,
  getDefaultEngineForLanguage,
  languageUnavailableReason,
  normalizeEngineLabel,
} from '../utils/analysisEngine';
import { useEngineCapabilities } from '../hooks/useEngineCapabilities';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import {
  fetchCodeQlRules,
  fetchSastRules,
  type SastRuleLanguage,
} from '../services/sastRuleService';
import type { CodeQlRule, SastRule } from '../types/sastRule';
import { SEVERITY_FILTER_OPTIONS } from '../utils/defectFilters';
import { getVulnerabilityTypeLabel } from '../utils/vulnerabilityTypeDisplay';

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
  /** 拉取依赖文件：Maven/npm/Go/PHP 自动识别清单下载依赖到包内（Git 拉取与 zip 上传均适用） */
  fetchDependencies?: boolean;
  /** SAST 与 AI 分析依赖代码（与组件漏洞扫描相互独立；默认关闭） */
  analyzeDependencyCode?: boolean;
  /** 依赖代码扫描模式：ALL=忽略名单外全扫（默认）；CUSTOM=只扫白名单规则匹配项 */
  dependencyScanMode?: string;
  /** CUSTOM 模式白名单规则（每行一条，* 为通配，如 *demo*） */
  dependencyCustomPatterns?: string;
  /** 保存未阻断但源码包同步失败（如依赖工具链缺失）时的后端告警 */
  sourceSyncWarning?: string;
  /** 尽力拉取的依赖失败明细（JSON 数组字符串：ecosystem/name/version/error）；空=全部成功 */
  depFetchFailures?: string;
  /** AI 审计污点可信度准入阈值（默认 0.5 = Web 入口基准可信度） */
  aiAuditConfidenceThreshold?: number;
  /** AI 审计总开关：LLM 增强判定层；关闭时 SAST 结论直接入台账（缺省视为开启） */
  aiAuditEnabled?: boolean;
  aiAuditContractMode?: 'LEGACY' | 'SHADOW_V2' | 'ENFORCE_V2';
  aiAuditShadowTokenBudget?: number;
  /** 项目级代码审计模型覆盖；空 = 跟随系统绑定（设置→模型与密钥） */
  aiAuditModel?: string | null;
  /** 项目级 RAG 生成模型覆盖；空 = 跟随系统绑定 */
  aiRagModel?: string | null;
  /** 项目级嵌入模型覆盖；空 = 跟随系统绑定；变更后需重建知识库索引 */
  aiEmbeddingModel?: string | null;
  /** AI 审计高级范围过滤——漏洞类型白名单（CSV 类型码）；与危害等级白名单范围相加（并集）；空 = 该维度不参与 */
  aiAuditFilterVulnTypes?: string | null;
  /** AI 审计高级范围过滤——危害等级白名单（CSV：CRITICAL/HIGH/MEDIUM/LOW）；与漏洞类型白名单并集；空 = 该维度不参与 */
  aiAuditFilterSeverities?: string | null;
  /** AI 审计高级范围过滤——Web 输入源模式：空 = 不过滤；ONLY_WEB=仅 Web 输入源；EXCLUDE_WEB=仅非 Web 输入源 */
  aiAuditFilterWebSource?: string | null;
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

interface DependencyIgnoreRuleItem {
  id: number;
  ecosystem: string;
  componentName: string;
  remark?: string | null;
  enabled: boolean;
}

interface DependencyFetchFailureItem {
  ecosystem: string;
  name: string;
  version: string;
  error: string;
}

const DEP_IGNORE_ECOSYSTEM_LABELS: Record<string, string> = {
  MAVEN: 'Maven',
  NPM: 'npm',
  GO: 'Go',
  COMPOSER: 'Composer',
  ANY: '全生态',
};

interface FileInfoResponse {
  originalFilename?: string;
  fileSize?: number;
}

interface CredentialOption {
  id: number;
  purpose: string;
  kind: string;
}

/** 模型候选（/api/ai-audit/model-config/model-options）：仅模型名与条目名，不含密钥 */
interface ModelOptionRow {
  model: string;
  entryName: string;
  label: string;
}

interface ModelOptionSlot {
  defaultModel: string;
  options: ModelOptionRow[];
}

interface ModelOptionsResponse {
  audit: ModelOptionSlot;
  rag: ModelOptionSlot;
  embedding: ModelOptionSlot;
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
  // 用户是否手动切换过检测方式（区别于程序预填），用于抑制系统仓库地址预填的覆盖
  const detectionMethodTouchedRef = useRef(false);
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
    fetchDependencies: false,
    analyzeDependencyCode: false,
    dependencyScanMode: 'ALL',
    dependencyCustomPatterns: '',
    aiAuditConfidenceThreshold: 0.5,
    aiAuditEnabled: true,
    aiAuditContractMode: 'LEGACY' as 'LEGACY' | 'SHADOW_V2' | 'ENFORCE_V2',
    aiAuditShadowTokenBudget: 0,
    aiAuditModel: '',
    aiRagModel: '',
    aiEmbeddingModel: '',
    // AI 审计高级范围过滤：类型/等级两个白名单范围相加（并集），均为空 = 不过滤
    aiAuditVulnTypes: [] as string[],
    aiAuditSeverities: [] as string[],
    aiAuditWebSource: '' as '' | 'ONLY_WEB' | 'EXCLUDE_WEB',
    securityAgentEnabled: false,
    securityAgentAutoRun: true,
    securityAgentModules: ['CONFIG'] as string[],
    securityAgentRunMode: 'STATIC_ONLY' as 'STATIC_ONLY' | 'STATIC_AI' | 'VERIFY',
    securityAgentConfidenceThreshold: 0.75,
    securityAgentSyncToVulnOps: true,
    unzipFileBlacklist: '',
  });
  const [credentials, setCredentials] = useState<CredentialOption[]>([]);
  // 项目级 AI 模型覆盖候选（TODO-090）：系统已保存模型 + 各槽位当前系统默认
  const [modelOptions, setModelOptions] = useState<ModelOptionsResponse | null>(null);
  const [systemRepositoryUrl, setSystemRepositoryUrl] = useState<string>('');
  const [branchOptions, setBranchOptions] = useState<string[]>([]);
  const [branchLoading, setBranchLoading] = useState<boolean>(false);
  const [branchError, setBranchError] = useState<string | null>(null);

  // 依赖分析高级弹窗：组件忽略名单（只读展示，维护入口在 设置→扫描引擎→组件忽略名单）
  const [depAdvancedOpen, setDepAdvancedOpen] = useState(false);
  const [depIgnoreRules, setDepIgnoreRules] = useState<DependencyIgnoreRuleItem[]>([]);
  const [depIgnoreLoading, setDepIgnoreLoading] = useState(false);
  // 尽力拉取的依赖失败明细（进入项目气泡提示；保存响应也会更新）
  const [depFetchFailures, setDepFetchFailures] = useState<DependencyFetchFailureItem[]>([]);

  // AI 审计高级配置弹窗：范围过滤（类型/等级并集 + Web 输入源），未配置 = 全部进入 AI 审核
  const [aiAdvancedOpen, setAiAdvancedOpen] = useState(false);
  const [vulnTypeOptions, setVulnTypeOptions] = useState<{ value: string; label: string }[]>([]);
  const [vulnTypesLoading, setVulnTypesLoading] = useState(false);
  // 开关仅控制弹窗内两个下拉的可见性（开启但未选择 = 不过滤，保存为空值）
  const [aiRuleFilterUiOn, setAiRuleFilterUiOn] = useState(false);

  // 类型选项聚合自当前启用的规则库（SAST 五语言 + CodeQL）：只列出实际有启用规则的类型
  const openAiAdvanced = async () => {
    setAiAdvancedOpen(true);
    if (vulnTypeOptions.length > 0 || vulnTypesLoading) {
      return;
    }
    setVulnTypesLoading(true);
    try {
      const languages: SastRuleLanguage[] = ['java', 'go', 'php', 'javascript', 'csharp', 'python', 'cpp'];
      const [sastLists, codeQlRules] = await Promise.all([
        Promise.all(languages.map((language) =>
          fetchSastRules(language).catch(() => [] as SastRule[]))),
        fetchCodeQlRules().catch(() => [] as CodeQlRule[]),
      ]);
      const types = new Set<string>();
      for (const rule of [...sastLists.flat(), ...codeQlRules]) {
        if (rule.enabled === false) {
          continue;
        }
        const type = (rule.ruleType ?? '').trim();
        if (type) {
          types.add(type);
        }
      }
      setVulnTypeOptions([...types]
        .sort((left, right) =>
          getVulnerabilityTypeLabel(left).localeCompare(getVulnerabilityTypeLabel(right), 'zh-Hans-CN'))
        .map((type) => ({ value: type, label: getVulnerabilityTypeLabel(type) })));
    } catch {
      // 规则库加载失败不阻断弹窗：可稍后重开弹窗重试
    } finally {
      setVulnTypesLoading(false);
    }
  };

  const parseDepFetchFailures = (raw?: string | null): DependencyFetchFailureItem[] => {
    if (!raw || !raw.trim()) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  };

  useEffect(() => {
    if (depFetchFailures.length > 0) {
      message.warning(`上次依赖拉取有 ${depFetchFailures.length} 个失败，详见「依赖与源码」区块提示`, 6);
    }
  }, [depFetchFailures]);

  const openDependencyAdvanced = async () => {
    setDepAdvancedOpen(true);
    if (depIgnoreRules.length > 0 || depIgnoreLoading) return;
    setDepIgnoreLoading(true);
    try {
      const data = await get<{ content: DependencyIgnoreRuleItem[] }>('/api/component-ignore-rules');
      setDepIgnoreRules(data?.content ?? []);
    } catch (err) {
      message.warning('组件忽略名单加载失败（可能需要管理员权限），可在 设置 → 扫描引擎 → 组件忽略名单 中查看');
    } finally {
      setDepIgnoreLoading(false);
    }
  };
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
  // 引擎注册状态门控：语言可选项与引擎注册对齐——未注册/离线引擎对应的语言不可新选，
  // 存量配置仍可见但给出提示（可用性查询失败时按状态未知放行，不禁用任何语言）
  const { capabilities: engineCapabilities } = useEngineCapabilities();
  const engineUnavailableReason = languageUnavailableReason(formData.language, engineCapabilities);
  // 拉取依赖文件支持的生态（JAVA字节码为制品形态、C# 暂不支持，均不显示开关）
  const dependencyFetchSupported = [
    LANGUAGE_JAVA_SOURCE,
    LANGUAGE_JAVASCRIPT,
    LANGUAGE_GO,
    LANGUAGE_PHP,
  ].includes(formData.language);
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
    { value: LANGUAGE_PYTHON, label: 'Python' },
    { value: LANGUAGE_CPP, label: 'C/C++' },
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
          fetchDependencies: false,
          analyzeDependencyCode: false,
          dependencyScanMode: 'ALL',
          dependencyCustomPatterns: '',
          aiAuditConfidenceThreshold: 0.5,
          aiAuditEnabled: true,
          aiAuditContractMode: 'LEGACY',
          aiAuditShadowTokenBudget: 0,
          aiAuditModel: '',
          aiRagModel: '',
          aiEmbeddingModel: '',
          aiAuditVulnTypes: [],
          aiAuditSeverities: [],
          aiAuditWebSource: '',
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
            const loadedAiVulnTypes = (configData.aiAuditFilterVulnTypes || '')
              .split(',')
              .map((item) => item.trim())
              .filter(Boolean);
            const loadedAiSeverities = (configData.aiAuditFilterSeverities || '')
              .split(',')
              .map((item) => item.trim())
              .filter(Boolean);
            setAiRuleFilterUiOn(loadedAiVulnTypes.length > 0 || loadedAiSeverities.length > 0);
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
              fetchDependencies: Boolean(configData.fetchDependencies),
              analyzeDependencyCode: Boolean(configData.analyzeDependencyCode),
              dependencyScanMode: configData.dependencyScanMode === 'CUSTOM' ? 'CUSTOM' : 'ALL',
              dependencyCustomPatterns: configData.dependencyCustomPatterns || '',
              aiAuditConfidenceThreshold: typeof configData.aiAuditConfidenceThreshold === 'number'
                ? configData.aiAuditConfidenceThreshold
                : 0.5,
              aiAuditEnabled: configData.aiAuditEnabled !== false,
              aiAuditContractMode: configData.aiAuditContractMode ?? 'LEGACY',
              aiAuditShadowTokenBudget: configData.aiAuditShadowTokenBudget ?? 0,
              aiAuditModel: configData.aiAuditModel || '',
              aiRagModel: configData.aiRagModel || '',
              aiEmbeddingModel: configData.aiEmbeddingModel || '',
              aiAuditVulnTypes: loadedAiVulnTypes,
              aiAuditSeverities: loadedAiSeverities,
              aiAuditWebSource: configData.aiAuditFilterWebSource === 'ONLY_WEB'
                || configData.aiAuditFilterWebSource === 'EXCLUDE_WEB'
                ? configData.aiAuditFilterWebSource
                : '',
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
            // 尽力拉取失败明细（后端 JSON）→ 气泡展示（effect 触发进页 warning）
            setDepFetchFailures(parseDepFetchFailures(configData.depFetchFailures));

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
              fetchDependencies: false,
              analyzeDependencyCode: false,
              dependencyScanMode: 'ALL',
              dependencyCustomPatterns: '',
              aiAuditConfidenceThreshold: 0.5,
          aiAuditEnabled: true,
          aiAuditContractMode: 'LEGACY',
          aiAuditShadowTokenBudget: 0,
          aiAuditModel: '',
          aiRagModel: '',
          aiEmbeddingModel: '',
          aiAuditVulnTypes: [],
          aiAuditSeverities: [],
          aiAuditWebSource: '',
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
            fetchDependencies: false,
            analyzeDependencyCode: false,
            dependencyScanMode: 'ALL',
            dependencyCustomPatterns: '',
            aiAuditConfidenceThreshold: 0.5,
          aiAuditEnabled: true,
          aiAuditContractMode: 'LEGACY',
          aiAuditShadowTokenBudget: 0,
          aiAuditModel: '',
          aiRagModel: '',
          aiEmbeddingModel: '',
          aiAuditVulnTypes: [],
          aiAuditSeverities: [],
          aiAuditWebSource: '',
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
        credentialId: null as number | null,
        defaultScanMode: 'incremental',
        scanDependencies: false,
        sdkSourceSearchEnabled: true,
        forceGitRefresh: false,
        scanComponentVulnerabilities: false,
        fetchDependencies: false,
        analyzeDependencyCode: false,
        dependencyScanMode: 'ALL',
        dependencyCustomPatterns: '',
        aiAuditConfidenceThreshold: 0.5,
        aiAuditEnabled: true,
        aiAuditContractMode: 'LEGACY',
        aiAuditShadowTokenBudget: 0,
        aiAuditModel: '',
        aiRagModel: '',
        aiEmbeddingModel: '',
        aiAuditVulnTypes: [],
        aiAuditSeverities: [],
        aiAuditWebSource: '',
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
    // 系统仓库地址仅作为「新建项目」的默认拉取方式预填。编辑态必须以已保存配置为准：
    // 本地上传配置的 gitUrl 恒为空，此前该 effect 在每次进页时把保存过的「本地上传」
    // 强制翻回「Git拉取」并回填系统仓库地址，造成"保存后被服务端回退"的假象。
    // 用户手动切换过检测方式后也不再覆盖（新建态防竞态）。
    if (loading || !systemRepositoryUrl || !isNewProject || detectionMethodTouchedRef.current) {
      return;
    }
    setFormData((prev) => {
      if (prev.gitUrl.trim() || prev.detectionMethod === 'Git拉取') {
        return prev;
      }
      return {
        ...prev,
        detectionMethod: 'Git拉取',
        gitUrl: systemRepositoryUrl,
        gitBranch: prev.gitBranch?.trim() ? prev.gitBranch : 'main',
      };
    });
  }, [loading, systemRepositoryUrl, isNewProject]);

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
    get<ModelOptionsResponse>('/api/ai-audit/model-config/model-options')
      .then((data) => setModelOptions(data))
      .catch((err) => console.error('获取模型候选列表失败:', err));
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
    if (field === 'detectionMethod') {
      // 用户显式选择检测方式后锁定，系统仓库地址预填不再覆盖（见预填 effect 注释）
      detectionMethodTouchedRef.current = true;
    }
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
        fetchDependencies: formData.fetchDependencies,
        analyzeDependencyCode: formData.analyzeDependencyCode,
        dependencyScanMode: formData.dependencyScanMode || 'ALL',
        dependencyCustomPatterns: formData.dependencyCustomPatterns || '',
        aiAuditConfidenceThreshold: formData.aiAuditConfidenceThreshold,
        aiAuditEnabled: formData.aiAuditEnabled,
        aiAuditContractMode: formData.aiAuditContractMode,
        aiAuditShadowTokenBudget: formData.aiAuditShadowTokenBudget,
        aiAuditModel: formData.aiAuditModel || '',
        aiRagModel: formData.aiRagModel || '',
        aiEmbeddingModel: formData.aiEmbeddingModel || '',
        aiAuditFilterVulnTypes: formData.aiAuditVulnTypes.join(','),
        aiAuditFilterSeverities: formData.aiAuditSeverities.join(','),
        aiAuditFilterWebSource: formData.aiAuditWebSource || '',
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
      const result = await post<ProjectConfigResponse>('/api/project-configs', configData);
      console.log('保存配置成功:', result);

      // 源码包同步失败不阻断保存（如依赖工具链缺失），但必须让用户知道当前包未按新口径更新
      if (result?.sourceSyncWarning) {
        message.warning(result.sourceSyncWarning, 8);
      }

      // 尽力拉取：保存成功但有失败依赖 —— toast 提示数量（明细气泡在下次进入配置页展示）
      const savedFailures = parseDepFetchFailures(result?.depFetchFailures);
      if (savedFailures.length > 0) {
        message.warning(`依赖拉取完成，${savedFailures.length} 个依赖失败（已尽力拉取其余依赖），详见依赖与源码提示`, 10);
      }

      // 保存成功后显示提示信息
      message.success(
        formData.detectionMethod === 'Git拉取' && formData.forceGitRefresh
          ? '配置保存成功，已重新拉取源码'
          : '配置保存成功'
      );

      // 跳转到项目列表页面
      navigate(`/system/${systemId}/projects`);
    } catch (err) {
      // 依赖拉取等失败详情较长（含缺失构件与仓库地址），toast 停留 12s 保证可读完
      message.error('保存配置失败: ' + (err instanceof Error ? err.message : '未知错误'), 12);
    } finally {
      hideSaving();
      setSavingConfig(false);
    }
  };

  const filteredBranchOptions = branchOptions.map(option => ({ value: option }));

  // AI 审计高级范围过滤派生态：开关由已选值推导（空 = 该维度不过滤）
  const aiRuleFilterOn = formData.aiAuditVulnTypes.length > 0 || formData.aiAuditSeverities.length > 0;
  const aiScopeFilterActive = aiRuleFilterOn || formData.aiAuditWebSource !== '';
  const aiScopeSummary = (): string => {
    const parts: string[] = [];
    if (aiRuleFilterOn) {
      const pieces: string[] = [];
      if (formData.aiAuditVulnTypes.length > 0) {
        pieces.push(`${formData.aiAuditVulnTypes.length} 类漏洞`);
      }
      if (formData.aiAuditSeverities.length > 0) {
        const labels = formData.aiAuditSeverities
          .map((code) => SEVERITY_FILTER_OPTIONS.find((option) => option.value === code)?.label ?? code);
        pieces.push(`${labels.join('/')} 等级`);
      }
      parts.push(`${pieces.join(' 或 ')}（范围相加）`);
    }
    if (formData.aiAuditWebSource === 'ONLY_WEB') {
      parts.push('仅 Web 输入源');
    } else if (formData.aiAuditWebSource === 'EXCLUDE_WEB') {
      parts.push('仅非 Web 输入源');
    }
    return parts.join(' · ');
  };

  const hasGitUrl = Boolean(formData.gitUrl.trim());
  const branchHelperText = branchError
    ? branchError
    : (hasGitUrl
      ? (branchOptions.length > 0
        ? '输入关键字可模糊匹配分支，支持手动输入'
        : '点击下拉自动获取远程分支列表')
      : '请先输入Git仓库地址');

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
                    options={gateOptionsByCapability(
                      languages.map((lang) => ({ value: lang.value, label: lang.label })),
                      (option) => languageUnavailableReason(option.value, engineCapabilities),
                    )}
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
                      <Tag color={engineUnavailableReason ? 'warning' : 'blue'} style={{ margin: 0 }}>
                        {analysisEngineLabel(derivedEngine)}
                      </Tag>
                    ) : (
                      <Text type="secondary">选择编程语言后自动匹配</Text>
                    )}
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      随编程语言自动匹配，无需手动选择
                    </Text>
                  </div>
                  {engineUnavailableReason && (
                    <Text type="warning" style={{ fontSize: 12 }}>
                      {engineUnavailableReason}：该语言的分析引擎当前不可用，扫描将降级执行或失败。
                      请在「系统监控 → 扫描引擎」确认引擎已注册并在线。
                    </Text>
                  )}
                  {legacyAiMem && (
                    <HoverExpandAlert
                      type="warning"
                      message="存量配置为 AI 巡检模式（原「AI 技能引擎」）"
                      description={`保存后将切换为「${analysisEngineLabel(derivedEngine)}」，原巡检发现会转入疑似已修复；巡检记录仍可在 Agent 记录页回溯。`}
                    />
                  )}
                </div>
              </div>
            </div>
          </div>

          <div style={sectionCardStyle}>
            <SectionTitle>扫描策略</SectionTitle>
            <Divider style={{ margin: '0 0 8px' }} />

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
                    {formData.aiAuditEnabled ? '技能（SKILL）驱动代码审计' : '仅 SAST 静态审计'}
                  </Text>
                </div>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  {formData.aiAuditEnabled
                    ? 'SAST 扫描产出的漏洞候选由 AI 模型按命中技能逐条复核（判定/证据/修复建议），结论回写漏洞台账。'
                    : '关闭后 SAST 扫描结论直接进入漏洞台账，不调用 LLM 判定；单条与批量审计入口将一并拒绝。'}
                </Text>
                {formData.aiAuditEnabled && (
                  <>
                    <Space wrap>
                      <Text>入口审计契约</Text>
                      <Select
                        aria-label="入口审计契约"
                        style={{ width: 250 }}
                        value={formData.aiAuditContractMode}
                        options={[
                          { value: 'LEGACY', label: 'LEGACY · 原链路' },
                          { value: 'SHADOW_V2', label: 'SHADOW_V2 · 影子评估，不发布' },
                          { value: 'ENFORCE_V2', label: 'ENFORCE_V2 · 新契约权威结果' },
                        ]}
                        onChange={(value: 'LEGACY' | 'SHADOW_V2' | 'ENFORCE_V2') => setFormData((previous) => ({
                          ...previous, aiAuditContractMode: value,
                        }))}
                      />
                      {formData.aiAuditContractMode === 'SHADOW_V2' && (
                        <InputNumber
                          aria-label="每任务影子 Token 上限"
                          min={0}
                          max={1000000000}
                          precision={0}
                          value={formData.aiAuditShadowTokenBudget}
                          addonBefore="影子 Token 上限"
                          onChange={(value) => setFormData((previous) => ({ ...previous, aiAuditShadowTokenBudget: value ?? 0 }))}
                        />
                      )}
                    </Space>
                    {formData.aiAuditContractMode !== 'LEGACY' && (
                      <Alert
                        type="warning"
                        showIcon
                        message="v2 按任务冻结源码快照、模型、预算和发布模式"
                        description={formData.aiAuditContractMode === 'SHADOW_V2'
                          ? 'v1 保持权威结果。额外模型调用必须设置独立正数上限；0 不表示不限量，任务将拒绝派发。'
                          : '需要 READY 快照与巡检设置中的正数 Token 上限。独立复核未执行或有分歧时保留缺口，未经复核的发现不发布。当前为灰度实现，不代表已通过真实模型召回评测。'}
                      />
                    )}
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      入场券由引擎按内置策略决定（污点贯通确认、Web 入口基准可信度等）；手动勾选的漏洞不受限制，可随时进入审计。
                    </Text>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12, marginTop: 4 }}>
                      {([
                        { key: 'aiAuditModel', label: '代码审计模型', slot: modelOptions?.audit },
                        { key: 'aiRagModel', label: 'RAG 生成模型', slot: modelOptions?.rag },
                        { key: 'aiEmbeddingModel', label: '嵌入模型', slot: modelOptions?.embedding },
                      ] as const).map((item) => (
                        <div key={item.key} style={{ minWidth: 0 }}>
                          <Text style={{ fontSize: 12, color: tokens.color.text.secondary, display: 'block', marginBottom: 4 }}>
                            {item.label}
                            {item.slot?.defaultModel
                              ? `（系统默认：${item.slot.defaultModel}）`
                              : '（系统默认：未配置）'}
                          </Text>
                          <Select
                            allowClear
                            showSearch
                            optionFilterProp="label"
                            style={{ width: '100%', borderRadius: tokens.radius.sm }}
                            placeholder="跟随系统默认"
                            value={formData[item.key] || undefined}
                            onChange={(value) => setFormData((prev) => ({ ...prev, [item.key]: value ?? '' }))}
                            options={(item.slot?.options ?? []).map((opt) => ({ value: opt.model, label: opt.label }))}
                            notFoundContent={modelOptions ? '暂无已保存模型' : '加载中...'}
                          />
                        </div>
                      ))}
                    </div>
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      覆盖仅对本项目生效，凭据沿用系统绑定的模型条目；清空即回到跟随系统默认。嵌入模型变更后需重建知识库索引。
                    </Text>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 4 }}>
                      <Typography.Link
                        style={{ fontSize: 12 }}
                        onClick={() => void openAiAdvanced()}
                      >
                        高级
                      </Typography.Link>
                      {aiScopeFilterActive ? (
                        <Tag color="processing" style={{ marginInlineEnd: 0 }}>{aiScopeSummary()}</Tag>
                      ) : (
                        <Text type="secondary" style={{ fontSize: 12 }}>
                          未配置过滤——全部漏洞候选按现有流程进入 AI 审核
                        </Text>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            <div style={formRowStyle}>
              <Text style={labelStyle}>依赖与源码</Text>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {depFetchFailures.length > 0 && (
                  <Popover
                    title={`依赖拉取失败（${depFetchFailures.length} 个，其余依赖已尽力拉取）`}
                    trigger="click"
                    placement="topLeft"
                    content={(
                      <div style={{ maxWidth: 620 }}>
                        <Table<DependencyFetchFailureItem>
                          rowKey={(r) => `${r.ecosystem}:${r.name}:${r.version}`}
                          size="small"
                          dataSource={depFetchFailures}
                          pagination={false}
                          scroll={{ y: 240 }}
                          columns={[
                            { title: '生态', dataIndex: 'ecosystem', width: 80 },
                            { title: '依赖', dataIndex: 'name', render: (v: string) => <Text code style={{ fontSize: 12 }}>{v}</Text> },
                            { title: '版本', dataIndex: 'version', width: 90 },
                            {
                              title: '失败原因',
                              dataIndex: 'error',
                              render: (v: string) => (
                                <Text type="secondary" style={{ fontSize: 12 }}>{v || '依赖解析失败'}</Text>
                              ),
                            },
                          ]}
                        />
                        <Text type="secondary" style={{ fontSize: 12 }}>
                          失败依赖不进入分析（SCA 组件清单不受影响）；修复私服/网络后勾选「保存时重新拉取源码」重试。
                        </Text>
                      </div>
                    )}
                  >
                    <Text
                      type="danger"
                      style={{ fontSize: 12, cursor: 'pointer', width: 'fit-content' }}
                    >
                      ⚠ {depFetchFailures.length} 个依赖拉取失败，其余依赖已尽力拉取——点击查看明细
                    </Text>
                  </Popover>
                )}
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
                  启用SCA
                </Checkbox>
                {dependencyFetchSupported && (
                  <Checkbox
                    checked={formData.fetchDependencies}
                    onChange={(event) => setFormData((prev) => ({
                      ...prev,
                      fetchDependencies: event.target.checked,
                    }))}
                  >
                  拉取依赖文件
                </Checkbox>
                )}
                <div style={{ display: 'flex', alignItems: 'center' }}>
                  <Checkbox
                    checked={formData.analyzeDependencyCode}
                    onChange={(event) => setFormData((prev) => ({
                      ...prev,
                      analyzeDependencyCode: event.target.checked,
                    }))}
                  >
                  SAST 与 AI 分析依赖代码
                </Checkbox>
                  <Typography.Link
                    style={{ fontSize: 12, marginLeft: 6 }}
                    onClick={() => void openDependencyAdvanced()}
                  >
                    高级
                  </Typography.Link>
                </div>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  SDK/JAR 源码搜索仅用于源码查看和跳转定义，不参与漏洞检测；启用 SCA 后，组件依赖清单进入漏洞比对。
                  {' 勾选「SAST 与 AI 分析依赖代码」后，依赖代码才会进入 Neo4j 调用图、SAST 检测与 AI 审计（与 SCA 相互独立）；默认关闭——第三方代码问题通常以升级组件方式修复（见 SCA 组件扫描），分析成本高；注意关闭时 SCA 可达性标注会因调用图缺少依赖代码路径而精度下降。'}
                  {dependencyFetchSupported
                    ? ' 依赖拉取自动识别 Maven/npm/Go/PHP 清单（pom.xml、package.json、go.mod、composer.json），下载至包内 target/dependency、node_modules、vendor（需开启「分析依赖代码」才会参与分析）；本地上传 zip 与 Git 拉取均适用；依赖源优先平台设置的 Nexus（各生态仓库名可配），未配置回退服务端配置。' : ''}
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

          {/* TODO-090 配置收敛：系统知识库（RAG）生命周期与构建参数在此配置；
              AI 审计工作台只消费知识库，不再承载配置入口 */}
          <div style={sectionCardStyle}>
            <SectionTitle>系统知识库</SectionTitle>
            <Divider style={{ margin: '0 0 12px' }} />
            {isNewProject ? (
              <Text type="secondary" style={{ fontSize: 12 }}>
                保存项目后即可在此创建知识库（分段规则、索引方式、Embedding 模型、检索策略）。
              </Text>
            ) : (
              <RagKnowledgeBaseSection projectId={String(projectId)} projectName={project?.name} />
            )}
          </div>

          {/* 工作流 C6：项目知识库只读展示——扫描提取与批次蒸馏沉淀的架构事实 */}
          <div style={sectionCardStyle}>
            <SectionTitle>项目知识（自动沉淀）</SectionTitle>
            <Divider style={{ margin: '0 0 12px' }} />
            {isNewProject ? (
              <Text type="secondary" style={{ fontSize: 12 }}>
                保存项目并完成一次扫描或批量审计后，此处展示自动沉淀的项目架构事实。
              </Text>
            ) : (
              <ProjectKnowledgeSection projectId={String(projectId)} />
            )}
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
                              window.open(`/api/files/download?filename=${encodeURIComponent(filename)}`, '_blank');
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

      {/* 依赖分析范围（高级）弹窗 */}
      <Modal
        open={depAdvancedOpen}
        title="依赖分析范围（高级）"
        footer={null}
        onCancel={() => setDepAdvancedOpen(false)}
        width={780}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <Text strong style={{ fontSize: 13 }}>扫描模式</Text>
          <Radio.Group
            value={formData.dependencyScanMode || 'ALL'}
            onChange={(event) => setFormData((prev) => ({
              ...prev,
              dependencyScanMode: event.target.value,
            }))}
          >
            <Space direction="vertical">
              <Radio value="ALL">
                <Text style={{ fontSize: 13 }}>不在忽略名单里的全扫（默认）</Text>
              </Radio>
              <Radio value="CUSTOM">
                <Text style={{ fontSize: 13 }}>只扫描自定义规则的内容</Text>
              </Radio>
            </Space>
          </Radio.Group>
          <Text type="secondary" style={{ fontSize: 12 }}>
            模式在「SAST 与 AI 分析依赖代码」开启时生效；业务源码不受模式影响（始终扫描）；SCA 组件清单与 CVE 比对不受模式影响。
          </Text>
        </div>

        {(formData.dependencyScanMode || 'ALL') === 'CUSTOM' && (
          <>
            <Divider style={{ margin: '12px 0' }} />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <Text strong style={{ fontSize: 13 }}>
                <Tag color="green" style={{ marginRight: 6 }}>扫描依赖</Tag>
                匹配以下规则的依赖
              </Text>
              <Input.TextArea
                value={formData.dependencyCustomPatterns || ''}
                onChange={(event) => setFormData((prev) => ({
                  ...prev,
                  dependencyCustomPatterns: event.target.value,
                }))}
                autoSize={{ minRows: 4, maxRows: 10 }}
                placeholder={'每行一条规则，* 为任意字符通配，例如：\n*demo*\n*internal-sdk*\n*/company-core-*'}
                style={{ fontFamily: 'monospace', fontSize: 12 }}
              />
              <Text type="secondary" style={{ fontSize: 12 }}>
                规则匹配制品内条目完整路径（含 jar 文件名与嵌套包内路径，如 initial/target/dependency/my-demo-lib-1.0.jar!/com/x/Y.class）；
                多条规则任一命中即扫描。留空表示依赖全部不进入分析。修改规则后下次扫描生效（扫描范围指纹变化会触发全量重扫）。
              </Text>
            </div>
          </>
        )}

        <Divider style={{ margin: '12px 0' }} />

        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <Text strong style={{ fontSize: 13 }}>
            <Tag color={(formData.dependencyScanMode || 'ALL') === 'CUSTOM' ? 'default' : 'green'} style={{ marginRight: 6 }}>
              {(formData.dependencyScanMode || 'ALL') === 'CUSTOM' ? '扫描范围' : '扫描依赖'}
            </Tag>
            {(formData.dependencyScanMode || 'ALL') === 'CUSTOM'
              ? '仅匹配上方规则的依赖进入分析'
              : '未列入忽略名单的依赖组件'}
          </Text>

          <Text strong style={{ fontSize: 13, marginTop: 4 }}>
            <Tag color="red" style={{ marginRight: 6 }}>不扫描依赖</Tag>
            组件忽略名单（{depIgnoreLoading ? '加载中…' : `${depIgnoreRules.filter((r) => r.enabled).length} 条启用`}）
          </Text>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {(formData.dependencyScanMode || 'ALL') === 'CUSTOM'
              ? '当前为自定义白名单模式：忽略名单不参与依赖代码分析（白名单即完整规则）；以下名单仅作参考维护。'
              : '名单内组件的代码不进入调用图与 SAST/AI 分析——将大而稳的基础框架排除在分析之外，控制图规模与扫描耗时；组件版本漏洞仍由 SCA 报告。'}
          </Text>
          <Table<DependencyIgnoreRuleItem>
            rowKey="id"
            size="small"
            loading={depIgnoreLoading}
            dataSource={depIgnoreRules}
            pagination={{ pageSize: 8, showSizeChanger: false, hideOnSinglePage: true }}
            locale={{ emptyText: '暂无忽略规则' }}
            columns={[
              {
                title: '生态',
                dataIndex: 'ecosystem',
                key: 'ecosystem',
                width: 90,
                render: (value: string) => (
                  <Tag>{DEP_IGNORE_ECOSYSTEM_LABELS[value] ?? value}</Tag>
                ),
              },
              {
                title: '组件标识',
                dataIndex: 'componentName',
                key: 'componentName',
                render: (value: string) => <Text code style={{ fontSize: 12 }}>{value}</Text>,
              },
              {
                title: '启用',
                dataIndex: 'enabled',
                key: 'enabled',
                width: 70,
                render: (enabled: boolean) => (
                  <Tag color={enabled ? 'green' : 'default'}>{enabled ? '启用' : '停用'}</Tag>
                ),
              },
            ]}
          />
          <Space>
            <Typography.Link
              style={{ fontSize: 12 }}
              onClick={() => {
                setDepAdvancedOpen(false);
                navigate('/settings?tab=component-ignore');
              }}
            >
              在设置中维护名单（增删改）
            </Typography.Link>
          </Space>
        </div>
      </Modal>

      {/* AI 审计范围（高级）弹窗：仅决定哪些漏洞候选进入 AI 审核，不改变复核流程 */}
      <Modal
        open={aiAdvancedOpen}
        title="AI 审计范围（高级）"
        footer={null}
        onCancel={() => setAiAdvancedOpen(false)}
        width={720}
      >
        <Text type="secondary" style={{ fontSize: 12 }}>
          配置后，SAST 扫描产出的漏洞候选中仅符合以下条件的进入 AI 复核（判定/证据/修复建议流程不变）；
          未配置则全部候选进入。手动勾选发起的审计不受限制；改动随底部「保存配置」按钮生效。
        </Text>

        <Divider style={{ margin: '12px 0' }} />

        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Switch
              size="small"
              checked={aiRuleFilterUiOn}
              onChange={(checked) => {
                setAiRuleFilterUiOn(checked);
                if (!checked) {
                  setFormData((prev) => ({ ...prev, aiAuditVulnTypes: [], aiAuditSeverities: [] }));
                }
              }}
            />
            <Text strong style={{ fontSize: 13 }}>按规则属性筛选（类型 + 等级，范围相加）</Text>
          </div>
          {aiRuleFilterUiOn && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
                <div style={{ minWidth: 0 }}>
                  <Text style={{ fontSize: 12, color: tokens.color.text.secondary, display: 'block', marginBottom: 4 }}>
                    漏洞类型（可多选）
                  </Text>
                  <Select
                    mode="multiple"
                    allowClear
                    showSearch
                    optionFilterProp="label"
                    maxTagCount="responsive"
                    style={{ width: '100%' }}
                    placeholder="命中任一所选类型即进入审计"
                    value={formData.aiAuditVulnTypes}
                    loading={vulnTypesLoading}
                    options={vulnTypeOptions}
                    notFoundContent={vulnTypesLoading ? '规则库加载中…' : '暂无可用类型（未查询到启用的 SAST/CodeQL 规则，可稍后重开弹窗重试）'}
                    onChange={(value) => setFormData((prev) => ({ ...prev, aiAuditVulnTypes: value }))}
                  />
                </div>
                <div style={{ minWidth: 0 }}>
                  <Text style={{ fontSize: 12, color: tokens.color.text.secondary, display: 'block', marginBottom: 4 }}>
                    危害等级（可多选）
                  </Text>
                  <Select
                    mode="multiple"
                    allowClear
                    maxTagCount="responsive"
                    style={{ width: '100%' }}
                    placeholder="命中任一所选等级即进入审计"
                    value={formData.aiAuditSeverities}
                    options={SEVERITY_FILTER_OPTIONS}
                    onChange={(value) => setFormData((prev) => ({ ...prev, aiAuditSeverities: value }))}
                  />
                </div>
              </div>
              <Text type="secondary" style={{ fontSize: 12 }}>
                两个选择的范围相加：命中任一所选漏洞类型，或任一所选危害等级的候选即进入 AI 审核；
                只配一边则由该边单独决定。类型选项来自当前启用的 SAST/CodeQL 规则库；
                关闭开关或两边均清空 = 不按规则属性过滤。
              </Text>
            </>
          )}
        </div>

        <Divider style={{ margin: '12px 0' }} />

        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <Text strong style={{ fontSize: 13 }}>Web 输入源</Text>
          <Radio.Group
            value={formData.aiAuditWebSource || 'ANY'}
            onChange={(event) => setFormData((prev) => ({
              ...prev,
              aiAuditWebSource: event.target.value === 'ANY' ? '' : event.target.value,
            }))}
          >
            <Space direction="vertical">
              <Radio value="ANY"><Text style={{ fontSize: 13 }}>不限（默认）</Text></Radio>
              <Radio value="ONLY_WEB"><Text style={{ fontSize: 13 }}>仅审计有 Web 输入源的漏洞</Text></Radio>
              <Radio value="EXCLUDE_WEB"><Text style={{ fontSize: 13 }}>仅审计无 Web 输入源的漏洞</Text></Radio>
            </Space>
          </Radio.Group>
          <Text type="secondary" style={{ fontSize: 12 }}>
            Web 输入源由引擎按污点入口证据判定（HTTP 请求、文件上传等）。
          </Text>
        </div>

        <Divider style={{ margin: '12px 0' }} />

        <Text strong style={{ fontSize: 13 }}>
          <Tag color={aiScopeFilterActive ? 'orange' : 'green'} style={{ marginRight: 6 }}>
            {aiScopeFilterActive ? '进入 AI 审核' : '全部进入'}
          </Tag>
          {aiScopeFilterActive ? aiScopeSummary() : '未配置过滤——全部漏洞候选按现有流程进入 AI 审核'}
        </Text>
      </Modal>
    </div>
  );
};

export default ProjectConfig;
