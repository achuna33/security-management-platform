import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  AutoComplete,
  Button,
  Card,
  Checkbox,
  Collapse,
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
} from 'antd';
import {
  ArrowLeftOutlined,
  DownloadOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import HoverExpandAlert from '../components/HoverExpandAlert';
import { useLocation, useNavigate, useParams } from 'react-router-dom';
import { get, post } from '../utils/api';
import { sha256HexFromFile } from '../utils/fileContentHash';
import { checkUploadSize, loadUploadLimitBytes, readUploadErrorMessage } from '../utils/scanUpload';
import RagKnowledgeBaseSection from '../components/RagKnowledgeBaseSection';
import ProjectKnowledgeSection from '../components/ProjectKnowledgeSection';
import {
  ENGINE_AI_MEM,
  LANGUAGE_GO,
  LANGUAGE_JAVA_SOURCE,
  LANGUAGE_JAVASCRIPT,
  LANGUAGE_PHP,
  getDefaultEngineForLanguage,
  languageUnavailableReason,
  normalizeEngineLabel,
} from '../utils/analysisEngine';
import { detectLanguageFromFile, type ArchiveLanguageDetection } from '../utils/archiveLanguageDetect';
import { useEngineCapabilities } from '../hooks/useEngineCapabilities';
import { useUploadLimitMb } from '../hooks/useUploadLimit';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import WorkbenchPageHeader from '../components/WorkbenchPageHeader';
import { hasMenu } from '../utils/authz';
import {
  fetchCodeQlRules,
  fetchSastRules,
  type SastRuleLanguage,
} from '../services/sastRuleService';
import type { CodeQlRule, SastRule } from '../types/sastRule';
import { SEVERITY_FILTER_OPTIONS } from '../utils/defectFilters';
import { getVulnerabilityTypeLabel } from '../utils/vulnerabilityTypeDisplay';
import {
  auditModeSelectValue,
  auditModeStoredValue,
  AUDIT_MODE_SELECT_OPTIONS,
  branchForMethodSwitch,
  buildAuditEntry,
  buildScanSummary,
  clearProjectConfigDraft,
  createDefaultFormData,
  createProjectConfigDraft,
  defaultBranchFor,
  engineDisplayLabel,
  engineLabelForLanguage,
  formDataFromRecord,
  isJavaLanguage,
  isVcsPullMethod,
  mergeModelOptions,
  projectLanguageLabel,
  readProjectConfigDraft,
  restoreFormDataFromDraft,
  selectableLanguageOptions,
  validateProjectConfig,
  writeProjectConfigDraft,
  type DetectionMethod,
  type ModelOptionRow,
  type ProjectConfigErrorField,
  type ProjectConfigFormData,
  type ProjectConfigRecord,
  type UploadedFileInfo,
} from '../utils/projectConfigModel';

const { Text } = Typography;

// 平台设置里的两个去处：模型绑定、组件忽略名单
const SETTINGS_MODEL_PATH = '/settings?tab=ai-providers';
const SETTINGS_UPLOAD_LIMIT_PATH = '/settings?tab=upload-limit';
const SETTINGS_COMPONENT_IGNORE_PATH = '/settings?tab=component-ignore';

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

/** POST /api/project-configs 的返回：已保存配置 + 保存过程中产生的告警 */
interface ProjectConfigSaveResponse extends ProjectConfigRecord {
  /** 保存未阻断但源码包同步失败（如依赖工具链缺失）时的后端告警 */
  sourceSyncWarning?: string;
}

interface SystemInfoResponse {
  id?: number;
  repositoryUrl?: string | null;
}

interface DependencyFetchFailureItem {
  ecosystem: string;
  name: string;
  version: string;
  error: string;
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

/** 模型候选（/api/ai-audit/model-config/model-options）：仅模型名与条目名，不含密钥 */
interface ModelOptionSlot {
  defaultModel: string;
  options: ModelOptionRow[];
}

interface ModelOptionsResponse {
  audit: ModelOptionSlot;
  rag: ModelOptionSlot;
  embedding: ModelOptionSlot;
}

/** 模型槽位：代码审计 / RAG 生成 / 嵌入 */
type ModelSlotId = 'audit' | 'rag' | 'embedding';

/** 实时拉取结果（/api/ai-audit/model-config/model-options/live）：按槽位用系统绑定条目拉取，仅模型名与条目名 */
interface LiveModelOptionsResponse {
  success: boolean;
  message?: string;
  models?: string[];
  entryName?: string;
}

type FieldErrors = Partial<Record<ProjectConfigErrorField, string>>;

const EMPTY_MODEL_SLOTS: Record<ModelSlotId, ModelOptionRow[]> = { audit: [], rag: [], embedding: [] };
const IDLE_MODEL_SLOTS: Record<ModelSlotId, boolean> = { audit: false, rag: false, embedding: false };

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

/** fileUuid 带扩展名时，查询文件信息用的是不带扩展名的部分 */
const stripFileExtension = (fileUuid: string): string =>
  (fileUuid.includes('.') ? fileUuid.substring(0, fileUuid.lastIndexOf('.')) : fileUuid);

/**
 * 新建项目的系统仓库地址预填：系统登记过仓库地址时，默认走 Git 拉取并带上该地址。
 * 用户已填仓库地址或已选 Git 时不覆盖。
 */
const withSystemRepoPrefill = (
  form: ProjectConfigFormData,
  repositoryUrl: string,
): ProjectConfigFormData => {
  if (!repositoryUrl || form.gitUrl.trim() || form.detectionMethod === 'Git拉取') {
    return form;
  }
  return {
    ...form,
    detectionMethod: 'Git拉取',
    gitUrl: repositoryUrl,
    gitBranch: branchForMethodSwitch('Git拉取', form.gitBranch),
  };
};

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
  const [formData, setFormData] = useState<ProjectConfigFormData>(() =>
    createDefaultFormData({ systemName: initialSystemName, version: initialVersion }));
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  // 出错时滚到对应字段（居中，避开吸顶栏）
  const fieldRefs = {
    systemName: useRef<HTMLDivElement>(null),
    version: useRef<HTMLDivElement>(null),
    language: useRef<HTMLDivElement>(null),
    gitUrl: useRef<HTMLDivElement>(null),
    codePackage: useRef<HTMLDivElement>(null),
  };
  const [credentials, setCredentials] = useState<CredentialOption[]>([]);
  // URL 直链导入（本地上传的附属能力：服务端代取内网 Nexus/Artifactory 等制品直链，按本地上传口径绑定 fileUuid）
  const [importUrl, setImportUrl] = useState('');
  const [importCredentialId, setImportCredentialId] = useState<number | null>(null);
  const [importing, setImporting] = useState(false);
  // 平台设置的代码包大小上限（提示文字用；预检在 handleFileSelected 里按最新值取）
  const uploadLimitMb = useUploadLimitMb();
  // 项目级 AI 模型覆盖候选（TODO-090）：系统已保存模型 + 各槽位当前系统默认
  const [modelOptions, setModelOptions] = useState<ModelOptionsResponse | null>(null);
  // 打开下拉时自动从供应商拉取的实时候选（按槽位，用该用途系统绑定条目），与已保存候选合并展示
  const [liveModelOptions, setLiveModelOptions] = useState<Record<ModelSlotId, ModelOptionRow[]>>(EMPTY_MODEL_SLOTS);
  const [liveModelFetching, setLiveModelFetching] = useState<Record<ModelSlotId, boolean>>(IDLE_MODEL_SLOTS);
  const liveFetchedRef = useRef<Record<ModelSlotId, boolean>>(IDLE_MODEL_SLOTS);
  const [systemRepositoryUrl, setSystemRepositoryUrl] = useState<string>('');
  const [branchOptions, setBranchOptions] = useState<string[]>([]);
  const [branchLoading, setBranchLoading] = useState<boolean>(false);
  const [branchError, setBranchError] = useState<string | null>(null);
  const branchSourceRef = useRef<{ url: string; credentialId: number | null } | null>(null);

  // 依赖代码扫描范围弹窗（扫描方式 + 自定义规则；组件忽略名单在平台设置里维护）
  const [depAdvancedOpen, setDepAdvancedOpen] = useState(false);
  // 尽力拉取的依赖失败明细（进入项目气泡提示；保存响应也会更新）
  const [depFetchFailures, setDepFetchFailures] = useState<DependencyFetchFailureItem[]>([]);

  // AI 复核范围弹窗（仅编辑态）：范围过滤（类型/等级并集 + Web 输入源），未配置 = 全部进入 AI 复核
  const [aiAdvancedOpen, setAiAdvancedOpen] = useState(false);
  const [vulnTypeOptions, setVulnTypeOptions] = useState<{ value: string; label: string }[]>([]);
  const [vulnTypesLoading, setVulnTypesLoading] = useState(false);
  // 开关仅控制弹窗内两个下拉的可见性（开启但未选择 = 不过滤，保存为空值）
  const [aiRuleFilterUiOn, setAiRuleFilterUiOn] = useState(false);

  // 上传文件状态
  const [uploadedFile, setUploadedFile] = useState<(UploadedFileInfo & { path: string }) | null>(null);
  // 上传后的语言自动识别结果；languageSourceRef 记录当前语言是用户手选的还是自动填的
  const [languageDetection, setLanguageDetection] = useState<ArchiveLanguageDetection | null>(null);
  const languageSourceRef = useRef<'manual' | 'auto'>('manual');

  // 存量 AI 技能引擎（巡检模式）项目：保存后将切换为语言派生引擎，需要给出警示
  const [legacyAiMem, setLegacyAiMem] = useState<boolean>(false);
  // 新建项目必然是首次扫描；编辑态取已保存配置
  const [firstScanCompleted, setFirstScanCompleted] = useState<boolean>(false);

  // 新建态草稿：用户改过内容后才开始存；保存成功或放弃草稿后停止
  const [draftRestored, setDraftRestored] = useState(false);
  const [draftFileExpired, setDraftFileExpired] = useState(false);
  const draftEligibleRef = useRef(false);

  // 一语言一引擎：分析引擎随编程语言自动派生，不再提供引擎选择
  // 引擎注册状态门控：语言可选项与引擎注册对齐——未注册/离线引擎对应的语言不可新选，
  // 存量配置仍可见但给出提示（可用性查询失败时按状态未知放行，不禁用任何语言）
  const { capabilities: engineCapabilities } = useEngineCapabilities();
  const engineUnavailableReason = languageUnavailableReason(formData.language, engineCapabilities);
  // 拉取依赖文件支持的生态（JAVA字节码为制品形态、C# 暂不支持，均不显示该能力）
  const dependencyFetchSupported = [
    LANGUAGE_JAVA_SOURCE,
    LANGUAGE_JAVASCRIPT,
    LANGUAGE_GO,
    LANGUAGE_PHP,
  ].includes(formData.language);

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

  const errorTextStyle: React.CSSProperties = {
    display: 'block',
    marginTop: 4,
    color: tokens.color.status.error,
    fontSize: 12,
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

  const parseDepFetchFailures = (raw?: string | null): DependencyFetchFailureItem[] => {
    if (!raw || !raw.trim()) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  };

  /** 获取项目信息 */
  const fetchProject = useCallback(async () => {
    if (!projectId) return;
    const numericProjectId = Number(projectId);

    setLoading(true);
    try {
      if (isNewProject) {
        // 新增项目：名称和版本来自地址栏；有草稿就在此基础上恢复
        const fresh = createDefaultFormData({ systemName: initialSystemName, version: initialVersion });
        setProject(buildFallbackProject(0, initialSystemName, initialVersion));
        setLegacyAiMem(false);
        setFirstScanCompleted(false);
        const draft = readProjectConfigDraft(window.localStorage, String(systemId));
        if (draft) {
          setFormData(restoreFormDataFromDraft(
            draft,
            fresh,
            { systemName: initialSystemName, version: initialVersion },
          ));
          setDraftRestored(true);
          draftEligibleRef.current = true;
          if (draft.detectionMethodTouched) {
            detectionMethodTouchedRef.current = true;
          }
          if (draft.formData.fileUuid && draft.uploadedFile) {
            // 草稿里的代码包还在服务端才作数；已被清理就当作没传
            setUploadedFile({
              ...draft.uploadedFile,
              path: `/uploads/${draft.formData.fileUuid}`,
            });
            try {
              const fileInfo = await get<FileInfoResponse>(
                `/api/files/info?fileUuid=${encodeURIComponent(stripFileExtension(draft.formData.fileUuid))}`,
              );
              setUploadedFile({
                name: fileInfo.originalFilename || draft.uploadedFile.name,
                path: `/uploads/${draft.formData.fileUuid}`,
                size: fileInfo.fileSize || draft.uploadedFile.size,
              });
            } catch {
              setFormData((prev) => ({ ...prev, fileUuid: null }));
              setUploadedFile(null);
              setDraftFileExpired(true);
            }
          }
        } else {
          setFormData(fresh);
        }
      } else {
        // 编辑项目时，从后端API获取项目基本信息
        const projectData = await get<Project | null>(`/api/projects/${projectId}`);

        if (projectData) {
          setProject(projectData);

          // 从后端API获取项目配置信息
          const configData = await get<ProjectConfigRecord | null>(`/api/project-configs/project/${projectId}`);
          if (configData) {
            // 使用配置数据初始化表单：引擎由语言派生（一语言一引擎），存量巡检配置给出切换警示
            setLegacyAiMem(normalizeEngineLabel(configData.engine) === ENGINE_AI_MEM);
            setFirstScanCompleted(Boolean(configData.firstScanCompleted));
            setFormData(formDataFromRecord(configData, { name: projectData.name, version: projectData.version }));
            // 尽力拉取失败明细（后端 JSON）→ 气泡展示（effect 触发进页 warning）
            setDepFetchFailures(parseDepFetchFailures(configData.depFetchFailures));

            // 如果有fileUuid，设置已上传文件信息
            if (configData.fileUuid) {
              const fileUuidWithoutExtension = stripFileExtension(configData.fileUuid);
              try {
                const fileInfo = await get<FileInfoResponse>(`/api/files/info?fileUuid=${fileUuidWithoutExtension}`);
                setUploadedFile({
                  name: fileInfo.originalFilename || `upload_${configData.fileUuid}`,
                  path: `/uploads/${configData.fileUuid}`,
                  size: fileInfo.fileSize || 0,
                });
              } catch {
                // 出错时使用默认值
                setUploadedFile({
                  name: `upload_${configData.fileUuid}`,
                  path: `/uploads/${configData.fileUuid}`,
                  size: 0,
                });
              }
            }
          } else {
            // 如果没有配置信息，使用默认值
            setLegacyAiMem(false);
            setFirstScanCompleted(true);
            setFormData(createDefaultFormData({
              systemName: projectData.name,
              version: projectData.version || 'v1.0',
            }));
          }
        } else {
          // 如果项目信息为空，使用默认值
          setLegacyAiMem(false);
          setFirstScanCompleted(true);
          setProject(buildFallbackProject(
            Number.isFinite(numericProjectId) ? numericProjectId : 0,
            `项目${projectId}`,
            'v1.0',
          ));
          setFormData(createDefaultFormData({ systemName: `项目${projectId}` }));
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '获取项目信息失败');

      // 出错时使用默认值
      setLegacyAiMem(false);
      setFirstScanCompleted(true);
      setProject(
        buildFallbackProject(
          Number.isFinite(numericProjectId) ? numericProjectId : 0,
          isNewProject ? initialSystemName : `项目${projectId}`,
          isNewProject ? initialVersion : 'v1.0',
        ),
      );
      setFormData(createDefaultFormData({
        systemName: isNewProject ? initialSystemName : `项目${projectId}`,
        version: isNewProject ? initialVersion : 'v1.0',
      }));
    } finally {
      setLoading(false);
    }
  }, [initialSystemName, initialVersion, isNewProject, projectId, systemId]);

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
    setFormData((prev) => withSystemRepoPrefill(prev, systemRepositoryUrl));
  }, [loading, systemRepositoryUrl, isNewProject]);

  // 新建态草稿：改过内容就存，离开再回来能接着填
  useEffect(() => {
    if (!isNewProject || loading || !draftEligibleRef.current) {
      return;
    }
    writeProjectConfigDraft(
      window.localStorage,
      String(systemId),
      createProjectConfigDraft(formData, uploadedFile, detectionMethodTouchedRef.current),
    );
  }, [formData, uploadedFile, isNewProject, loading, systemId]);

  /** 用户动过表单：之后的离开都值得留一份草稿 */
  const markDraftEligible = () => {
    draftEligibleRef.current = true;
  };

  /** 放弃草稿：清掉本地存储，回到刚进页时的样子 */
  const discardDraft = () => {
    clearProjectConfigDraft(window.localStorage, String(systemId));
    draftEligibleRef.current = false;
    detectionMethodTouchedRef.current = false;
    languageSourceRef.current = 'manual';
    setDraftRestored(false);
    setDraftFileExpired(false);
    setLanguageDetection(null);
    setUploadedFile(null);
    setFieldErrors({});
    setFormData(withSystemRepoPrefill(
      createDefaultFormData({ systemName: initialSystemName, version: initialVersion }),
      systemRepositoryUrl,
    ));
    message.info('已放弃草稿');
  };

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
    if (depFetchFailures.length > 0) {
      message.warning(`上次依赖拉取有 ${depFetchFailures.length} 个失败，详见「依赖与源码」区块提示`, 6);
    }
  }, [depFetchFailures]);

  // 已保存过复核范围的项目：打开弹窗时开关为开
  const aiRuleFilterOn = formData.aiAuditVulnTypes.length > 0 || formData.aiAuditSeverities.length > 0;
  useEffect(() => {
    if (aiRuleFilterOn) {
      setAiRuleFilterUiOn(true);
    }
  }, [aiRuleFilterOn]);

  /**
   * 从供应商实时拉取模型列表（密钥由服务端解析，不下发）。
   * 打开下拉时自动触发，每个槽位成功一次后就不再重复；失败不留提示，下次打开再试。
   */
  const fetchLiveModels = async (slot: ModelSlotId) => {
    setLiveModelFetching((prev) => ({ ...prev, [slot]: true }));
    try {
      const result = await get<LiveModelOptionsResponse>(
        `/api/ai-audit/model-config/model-options/live?slot=${slot}`,
      );
      const models = result?.models;
      if (result?.success && models?.length) {
        const entryName = result.entryName || '';
        liveFetchedRef.current = { ...liveFetchedRef.current, [slot]: true };
        setLiveModelOptions((prev) => ({
          ...prev,
          [slot]: models.map((model) => ({
            model, entryName, label: entryName ? `${entryName} · ${model}` : model,
          })),
        }));
      } else {
        liveFetchedRef.current = { ...liveFetchedRef.current, [slot]: false };
        console.warn(`获取${slot}模型列表失败:`, result?.message || '未获取到模型列表');
      }
    } catch (err) {
      liveFetchedRef.current = { ...liveFetchedRef.current, [slot]: false };
      console.warn(`获取${slot}模型列表失败:`, err);
    } finally {
      setLiveModelFetching((prev) => ({ ...prev, [slot]: false }));
    }
  };

  const handleModelDropdownOpen = (slot: ModelSlotId, open: boolean) => {
    if (!open || liveFetchedRef.current[slot]) {
      return;
    }
    liveFetchedRef.current = { ...liveFetchedRef.current, [slot]: true };
    void fetchLiveModels(slot);
  };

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

  useEffect(() => {
    setBranchOptions([]);
    setBranchError(null);
    branchSourceRef.current = null;
  }, [formData.gitUrl, formData.credentialId, formData.detectionMethod]);

  /** 出错时滚到对应字段并聚焦，让用户当场看到该改哪里 */
  const scrollToField = (field: ProjectConfigErrorField) => {
    const node = fieldRefs[field].current;
    if (!node) return;
    node.scrollIntoView?.({ behavior: 'smooth', block: 'center' });
    // 「请先上传代码包」时焦点给上传按钮，而不是旁边的直链输入框
    const focusable =
      field === 'codePackage'
        ? node.querySelector<HTMLElement>('button')
        : node.querySelector<HTMLElement>('input:not([type="file"]), textarea, .ant-select input');
    focusable?.focus({ preventScroll: true });
  };

  // 处理表单输入变化
  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const { name, value } = e.target;
    const parsedValue = name === 'credentialId'
      ? (value === '' ? null : Number(value))
      : value;
    markDraftEligible();
    if (name === 'systemName' || name === 'version' || name === 'gitUrl') {
      setFieldErrors((prev) => ({ ...prev, [name]: undefined }));
    }
    setFormData(prev => ({
      ...prev,
      [name]: parsedValue,
    }));
  };

  const handleSegmentedChange = (
    field: 'detectionMethod'
  ) => (newValue: string) => {
    if (newValue === null || newValue === undefined) return;
    // 用户显式选择检测方式后锁定，系统仓库地址预填不再覆盖（见预填 effect 注释）
    detectionMethodTouchedRef.current = true;
    markDraftEligible();
    setFieldErrors((prev) => ({ ...prev, gitUrl: undefined, codePackage: undefined }));
    const method = newValue as DetectionMethod;
    setFormData(prev => ({
      ...prev,
      [field]: method,
      // Git 默认分支 main、SVN 默认版本路径 trunk：空值或另一种方式留下的占位随之切换
      gitBranch: branchForMethodSwitch(method, prev.gitBranch),
    }));
  };

  /** 上传后的语言自动识别：只填空着的、或上次自动填的语言；用户手选过的不覆盖 */
  const applyDetectedLanguage = (detection: ArchiveLanguageDetection) => {
    if (!detection.language) return;
    // 识别出来的语言引擎当前不可用：不替用户选一个扫不了的语言
    if (languageUnavailableReason(detection.language, engineCapabilities)) return;
    const manuallyChosen = languageSourceRef.current === 'manual' && formData.language.trim();
    if (manuallyChosen && formData.language !== detection.language) return;
    languageSourceRef.current = 'auto';
    setFormData((prev) => ({ ...prev, language: detection.language as string }));
    setFieldErrors((prev) => ({ ...prev, language: undefined }));
  };

  const fetchGitBranches = async (source?: {
    gitUrl?: string;
    credentialId?: number | null;
    detectionMethod?: string;
    force?: boolean;
  }) => {
    const detectionMethod = source?.detectionMethod ?? formData.detectionMethod;
    const isSvn = detectionMethod === 'SVN拉取';
    if (branchLoading || (detectionMethod !== 'Git拉取' && !isSvn)) {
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
      // Git 与 SVN 同形契约：Git 传 gitUrl，SVN 传 url（返回 trunk/branches/* 等版本路径）
      const params = new URLSearchParams(isSvn ? { url: trimmedUrl } : { gitUrl: trimmedUrl });
      if (credentialId) {
        params.append('credentialId', String(credentialId));
      }
      const endpoint = isSvn ? '/api/svn/branches' : '/api/git/branches';
      const data = await get<string[]>(`${endpoint}?${params.toString()}`);
      const branches = Array.isArray(data) ? data : [];
      setBranchOptions(branches);
      setFormData((prev) => {
        if (prev.gitUrl.trim() !== trimmedUrl) {
          return prev;
        }
        if (branches.length === 0) {
          return prev;
        }
        // 仅空值与跨方式遗留的默认占位（Git↔SVN 切换后的 main/trunk）可自动回填；用户输入一律保留
        const current = prev.gitBranch.trim();
        const replaceable =
          current === '' ||
          (isSvn && current === 'main') ||
          (!isSvn && current === 'trunk');
        if (!replaceable) {
          return prev;
        }
        return { ...prev, gitBranch: branches[0] };
      });
      branchSourceRef.current = { url: trimmedUrl, credentialId };
    } catch (err) {
      console.error(isSvn ? '获取SVN版本路径失败:' : '获取Git分支失败:', err);
      setBranchError(err instanceof Error ? err.message : (isSvn ? '获取SVN版本路径失败' : '获取Git分支失败'));
      setBranchOptions([]);
    } finally {
      setBranchLoading(false);
    }
  };

  // URL 直链导入：服务端代取制品直链 → 走与本地上传相同的入库链路（白名单/魔数/归一化）→ 绑定 fileUuid
  const handleImportFromUrl = async () => {
    const trimmed = importUrl.trim();
    if (!trimmed) {
      message.warning('请输入源码包直链 URL');
      return;
    }
    if (importing) return;
    setImporting(true);
    const hide = message.loading('正在从 URL 拉取源码包...', 0);
    try {
      const data = await post<{
        filename: string;
        originalFilename?: string;
        size: number;
      }>('/api/url-source/pull', {
        url: trimmed,
        credentialId: importCredentialId,
        projectId: projectId && projectId !== 'new' ? Number(projectId) : undefined,
      });
      hide();
      message.success('URL 源码包导入成功');
      markDraftEligible();
      setLanguageDetection(null);
      setUploadedFile({
        name: data.originalFilename || trimmed,
        path: `/uploads/${data.filename}`,
        size: data.size,
      });
      setFormData((prev) => ({
        ...prev,
        fileUuid: data.filename,
      }));
      setFieldErrors((prev) => ({ ...prev, codePackage: undefined }));
    } catch (err) {
      hide();
      message.error('URL 导入失败: ' + (err instanceof Error ? err.message : '未知错误'));
    } finally {
      setImporting(false);
    }
  };

  /** 选了代码包：先识别语言，再上传 */
  const handleFileSelected = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    // 清掉选中值，同一个文件重新选也能触发 change
    event.target.value = '';
    if (!file) return;

    // 先按大小预检：超限的包没必要走本地语言识别、SHA-256 和整包上传（服务端一律 413）。上限取平台设置的最新值
    const sizeError = checkUploadSize(file, await loadUploadLimitBytes());
    if (sizeError) {
      message.error(sizeError, 10);
      return;
    }

    markDraftEligible();
    const detection = await detectLanguageFromFile(file, file.name);
    setLanguageDetection(detection);
    applyDetectedLanguage(detection);

    const hide = message.loading('正在校验并上传文件...', 0);
    try {
      const expectedSha256 = await sha256HexFromFile(file);
      const multipart = new FormData();
      multipart.append('file', file);
      multipart.append('expectedSha256', expectedSha256);
      if (projectId && projectId !== 'new') {
        multipart.append('projectId', projectId);
      }

      const response = await fetch('/api/files/upload', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${localStorage.getItem('token') || ''}`,
        },
        body: multipart,
      });
      if (!response.ok) {
        throw new Error(await readUploadErrorMessage(response));
      }
      const data = await response.json();

      hide();
      message.success('文件上传成功');
      setUploadedFile({
        name: data.originalFilename || file.name,
        path: `/uploads/${data.filename}`,
        size: data.size,
      });
      setFormData((prev) => ({
        ...prev,
        fileUuid: data.filename,
      }));
      setFieldErrors((prev) => ({ ...prev, codePackage: undefined }));
    } catch (uploadError) {
      hide();
      message.error(
        '上传失败: ' + (uploadError instanceof Error ? uploadError.message : '未知错误')
      );
    }
  };

  /** 移除已上传的代码包（仅新建态：项目还没保存，移除不丢任何东西） */
  const removeUploadedFile = () => {
    setUploadedFile(null);
    setLanguageDetection(null);
    setFormData((prev) => ({ ...prev, fileUuid: null }));
  };

  // 返回项目列表页面
  const handleBack = () => {
    navigate(`/system/${systemId}/projects`);
  };

  /**
   * 新建保存后的落点：与版本列表「开始审计」同一条路径。
   * Git/SVN 要等服务端生成审计文件；还没有就先回版本列表。
   */
  const goToAuditEntry = async (createdProjectId: number) => {
    let fileUuid = formData.fileUuid;
    if (isVcsPullMethod(formData.detectionMethod)) {
      const saved = await get<ProjectConfigRecord>(
        `/api/project-configs/project/${createdProjectId}`,
      ).catch(() => null);
      fileUuid = saved?.fileUuid ?? null;
    }
    if (!fileUuid) {
      message.info('配置已保存，源码拉取完成后在版本列表点「开始审计」');
      navigate(`/system/${systemId}/projects`);
      return;
    }
    const entryParams = {
      projectId: createdProjectId,
      systemId: systemId || '',
      systemName: formData.systemName,
      projectName: formData.systemName,
      fileUuid,
    };
    if (formData.aiAuditEnabled && hasMenu('ai_audit')) {
      navigate(buildAuditEntry({ ...entryParams, aiAuditEnabled: true }).path);
    } else if (hasMenu('defect_audit')) {
      navigate(buildAuditEntry({ ...entryParams, aiAuditEnabled: false }).path);
    } else {
      navigate(`/system/${systemId}/projects`);
    }
  };

  // 保存配置
  const handleSaveConfig = async () => {
    if (savingConfig) return;
    const validationErrors = validateProjectConfig(formData, { requireCodePackage: isNewProject });
    if (validationErrors.length > 0) {
      const nextErrors: FieldErrors = {};
      for (const item of validationErrors) {
        nextErrors[item.field] = item.message;
      }
      setFieldErrors(nextErrors);
      scrollToField(validationErrors[0].field);
      message.warning(validationErrors[0].message);
      return;
    }
    setFieldErrors({});

    const isVcsPull = isVcsPullMethod(formData.detectionMethod);
    setSavingConfig(true);
    const hideSaving = message.loading(
      isVcsPull
        ? formData.detectionMethod === 'SVN拉取'
          ? '正在保存配置，必要时会同步 SVN 源码...'
          : '正在保存配置，必要时会同步 Git 源码...'
        : isNewProject ? '正在创建项目...' : '正在保存配置...',
      0
    );
    try {
      // 一语言一引擎：保存值由语言派生（后端 resolveEngineForLanguage 同口径兜底）
      const normalizedEngine = getDefaultEngineForLanguage(formData.language);
      let currentProjectId: number;

      // 检查是否是新增项目
      if (isNewProject) {
        // 调用后端API创建项目
        const newProject = await post<Project>('/api/projects', {
          name: formData.systemName,
          systemId: parseInt(systemId),
          version: formData.version,
          language: formData.language,
          detectionMethod: formData.detectionMethod,
          configCompleted: false,
          auditCompleted: false,
          hasUnfixedVulnerabilities: false,
          status: 'active',
        });
        if (!newProject?.id) throw new Error('创建项目成功，但无法获取项目ID');
        currentProjectId = newProject.id;
      } else {
        // 编辑项目时，使用现有项目ID
        currentProjectId = parseInt(projectId);
      }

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
        gitUrl: isVcsPull ? formData.gitUrl.trim() : '',
        gitBranch: isVcsPull ? (formData.gitBranch.trim() || defaultBranchFor(formData.detectionMethod)) : '',
        credentialId: isVcsPull ? formData.credentialId : null,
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

      // 调用后端API保存配置
      const result = await post<ProjectConfigSaveResponse>('/api/project-configs', configData);

      // 源码包同步失败不阻断保存（如依赖工具链缺失），但必须让用户知道当前包未按新口径更新
      if (result?.sourceSyncWarning) {
        message.warning(result.sourceSyncWarning, 8);
      }

      // 尽力拉取：保存成功但有失败依赖 —— toast 提示数量（明细气泡在下次进入配置页展示）
      const savedFailures = parseDepFetchFailures(result?.depFetchFailures);
      if (savedFailures.length > 0) {
        message.warning(`依赖拉取完成，${savedFailures.length} 个依赖失败（已尽力拉取其余依赖），详见依赖与源码提示`, 10);
      }

      if (isNewProject) {
        // 项目已建好，草稿没有用了
        clearProjectConfigDraft(window.localStorage, String(systemId));
        draftEligibleRef.current = false;
        message.success('项目已创建');
        await goToAuditEntry(currentProjectId);
        return;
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
      parts.push(`${pieces.join(' 或 ')}（满足其一）`);
    }
    if (formData.aiAuditWebSource === 'ONLY_WEB') {
      parts.push('仅 Web 输入源');
    } else if (formData.aiAuditWebSource === 'EXCLUDE_WEB') {
      parts.push('仅非 Web 输入源');
    }
    return parts.join(' · ');
  };

  const hasGitUrl = Boolean(formData.gitUrl.trim());
  const isSvnPull = formData.detectionMethod === 'SVN拉取';
  const branchHelperText = branchError
    ? branchError
    : (hasGitUrl
      ? (branchOptions.length > 0
        ? (isSvnPull ? '输入关键字可模糊匹配版本路径，支持手动输入（如 branches/1.0）' : '输入关键字可模糊匹配分支，支持手动输入')
        : (isSvnPull ? '点击下拉自动获取版本路径（trunk/branches）' : '点击下拉自动获取远程分支列表'))
      : (isSvnPull ? '请先输入SVN仓库地址' : '请先输入Git仓库地址'));

  // 「更多设置」里被调整过的项数：默认折叠，但要让用户知道里面有自己改过的东西
  const moreSettingsCount = [
    formData.unzipFileBlacklist.trim().length > 0,
    !isNewProject && aiScopeFilterActive,
    !isNewProject && formData.aiAuditContractMode !== 'LEGACY',
  ].filter(Boolean).length;

  const scanSummary = buildScanSummary({
    language: formData.language,
    firstScan: isNewProject || !firstScanCompleted,
    defaultScanMode: formData.defaultScanMode,
    aiAuditEnabled: formData.aiAuditEnabled,
    scanComponentVulnerabilities: formData.scanComponentVulnerabilities,
    analyzeDependencyCode: formData.analyzeDependencyCode,
  });

  // 上传后的语言识别提示
  const detectionNotice = (() => {
    if (!languageDetection) return null;
    const detectedLabel = languageDetection.language
      ? projectLanguageLabel(languageDetection.language)
      : '';
    const unavailable = languageDetection.language
      ? languageUnavailableReason(languageDetection.language, engineCapabilities)
      : null;
    if (!languageDetection.language) {
      return { type: 'info' as const, text: languageDetection.reason };
    }
    if (unavailable) {
      return { type: 'warning' as const, text: `识别为 ${detectedLabel}，但它的分析引擎当前${unavailable}，请另选语言` };
    }
    if (formData.language && formData.language !== languageDetection.language) {
      return {
        type: 'info' as const,
        text: `这个包识别为 ${detectedLabel}（${languageDetection.reason}）；当前选的是 ${projectLanguageLabel(formData.language)}，已保留你的选择`,
      };
    }
    return { type: 'success' as const, text: `已自动识别为 ${detectedLabel}：${languageDetection.reason}` };
  })();

  const showJavaPackageHint = !uploadedFile && (!formData.language || isJavaLanguage(formData.language));
  const titleParts = [
    isNewProject ? (formData.systemName.trim() || '新项目') : (project?.name ?? formData.systemName).trim(),
    formData.version.trim(),
  ].filter(Boolean);
  const pageTitle = `${titleParts.join(' ')} · ${isNewProject ? '新建扫描' : '扫描设置'}`;

  const credentialOptions = [
    { value: '', label: '不使用凭证（公开仓库）' },
    ...credentials.map((item) => ({
      value: item.id,
      label: `${item.purpose} (${item.kind})`,
    })),
  ];

  /** Git / SVN 拉取面板：地址、分支或版本路径、凭证 */
  const renderVcsPanel = (method: 'Git拉取' | 'SVN拉取') => {
    const svn = method === 'SVN拉取';
    return (
      <div
        ref={fieldRefs.gitUrl}
        style={{
          display: 'flex',
          flexDirection: 'column',
          gap: 12,
          padding: 16,
          ...mutedPanelStyle,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <span style={{ ...labelStyle, minWidth: 100 }}>{svn ? 'SVN仓库地址' : 'Git仓库地址'}</span>
          <div style={{ flex: 1, minWidth: 0 }}>
            <Input
              name="gitUrl"
              value={formData.gitUrl}
              onChange={handleInputChange}
              placeholder={svn
                ? '仓库根地址，支持 http(s):// 或 svn://（如 http://svn.example.com/repo；svn+ssh 暂不支持）'
                : '支持 https://...、git@host:group/repo.git、ssh://git@host/group/repo.git'}
              status={fieldErrors.gitUrl ? 'error' : undefined}
              style={{ borderRadius: tokens.radius.sm }}
            />
            {fieldErrors.gitUrl && (
              <Text style={errorTextStyle}>{fieldErrors.gitUrl}</Text>
            )}
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 16 }}>
          <span style={{ ...labelStyle, minWidth: 100, marginTop: 6 }}>{svn ? '版本路径' : '分支'}</span>
          <div style={{ flex: 1 }}>
            <div style={{ display: 'flex', gap: 8 }}>
              <AutoComplete
                aria-label={svn ? 'SVN 版本路径' : 'Git 分支'}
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
                  markDraftEligible();
                  setFormData(prev => ({ ...prev, gitBranch: value }));
                }}
                onSearch={(value) => {
                  markDraftEligible();
                  setFormData(prev => ({ ...prev, gitBranch: value }));
                }}
                placeholder={svn ? '请输入或选择版本路径（trunk / branches/xxx / tags/xxx）' : '请输入或选择分支名称'}
                status={branchError ? 'error' : undefined}
                notFoundContent={
                  branchLoading ? (
                    <Spin size="small" />
                  ) : (
                    formData.gitUrl.trim()
                      ? (svn ? '未获取到版本路径（非标准布局可手动输入）' : '未获取到分支')
                      : (svn ? '请先输入SVN仓库地址' : '请先输入Git仓库地址')
                  )
                }
                style={{ flex: 1 }}
              />
              <Button
                icon={<ReloadOutlined />}
                loading={branchLoading}
                disabled={!formData.gitUrl.trim()}
                onClick={() => fetchGitBranches({ force: true })}
                aria-label={svn ? '刷新版本路径' : '刷新分支'}
                title={svn ? '刷新版本路径' : '刷新分支'}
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
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 16 }}>
          <span style={{ ...labelStyle, minWidth: 100, marginTop: 6 }}>凭证</span>
          <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 4 }}>
            <Select
              aria-label="拉取凭证"
              value={formData.credentialId ?? ''}
              onChange={(value) => {
                markDraftEligible();
                setFormData(prev => ({
                  ...prev,
                  credentialId: value === '' || value === undefined ? null : Number(value),
                }));
              }}
              style={{ width: '100%', borderRadius: tokens.radius.sm }}
              options={credentialOptions}
            />
            {svn && (
              <Text type="secondary" style={{ fontSize: 12 }}>
                SVN 暂只支持用户名密码凭证；密钥凭证仅适用于 Git。
              </Text>
            )}
          </div>
        </div>
        {!isNewProject && (
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: 16 }}>
            <span style={{ ...labelStyle, minWidth: 100, marginTop: 6 }}>源码同步</span>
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
                默认仅在{svn ? ' SVN 地址、版本路径' : ' Git 地址、分支'}或凭证变化时重新拉取；勾选后会强制更新源码包。
              </Text>
            </div>
          </div>
        )}
      </div>
    );
  };

  /** 本地上传面板：选包、从 URL 导入、已上传信息、语言识别提示 */
  const renderUploadPanel = () => (
    <div
      ref={fieldRefs.codePackage}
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
        accept=".zip,.rar,.jar,.war,.ear,.apk,.aar,.tar,.tar.gz,.tgz,.tar.bz2,.tbz2,.tar.xz,.txz,.7z"
        onChange={handleFileSelected}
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
        上传代码包
      </Button>
      <Text type="secondary" style={{ fontSize: 12, textAlign: 'center', maxWidth: 720 }}>
        支持 zip / rar / tar / 7z 压缩包，以及 jar / war / ear / apk / aar；推荐 zip（rar5 可能解压失败）。
        打包前请去掉 .git、.svn、exe、Word 等与代码无关的文件，扫描更快
        {uploadLimitMb !== null ? `；单个代码包不超过 ${uploadLimitMb}MB` : ''}。
        {/* 新标签打开，与模型旁的「去平台设置配置」一致：用户还在填表，不把当前页带走 */}
        {hasMenu('settings') && (
          <>
            {' '}
            <Typography.Link
              href={SETTINGS_UPLOAD_LIMIT_PATH}
              target="_blank"
              style={{ fontSize: 12 }}
            >
              去平台设置调整上限
            </Typography.Link>
          </>
        )}
      </Text>
      {showJavaPackageHint && (
        <Text type="secondary" style={{ fontSize: 12, textAlign: 'center', maxWidth: 720 }}>
          jar/war/ear 等编译包对应「Java 字节码」，含 .java 源码的压缩包对应「Java 源码」；上传后会自动识别并填好。
        </Text>
      )}
      {detectionNotice && (
        <Alert
          type={detectionNotice.type}
          showIcon
          message={detectionNotice.text}
          style={{ width: '100%', maxWidth: 720, borderRadius: tokens.radius.sm, textAlign: 'left' }}
        />
      )}
      {uploadedFile && (
        <div style={{ width: '100%', maxWidth: 720, padding: 12, ...infoBannerStyle, textAlign: 'left' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
            <Text strong style={{ flex: 1, minWidth: 0, wordBreak: 'break-all' }}>{uploadedFile.name}</Text>
            <Text type="secondary" style={{ fontSize: 12 }}>
              {Math.max(1, Math.round(uploadedFile.size / 1024))} KB
            </Text>
            <Button
              size="small"
              icon={<DownloadOutlined />}
              onClick={() => {
                // 从文件路径中提取文件名
                const filename = uploadedFile.path.split('/').pop();
                if (filename) {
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
            {isNewProject && (
              <Button size="small" type="text" onClick={removeUploadedFile}>
                移除
              </Button>
            )}
          </div>
        </div>
      )}
      {fieldErrors.codePackage && (
        <Text type="danger" style={{ fontSize: 12 }}>{fieldErrors.codePackage}</Text>
      )}

      {/* URL 直链导入：服务端代取内网制品直链，入库链路与本地上传一致 */}
      <div style={{ width: '100%', maxWidth: 720, display: 'flex', flexDirection: 'column', gap: 8 }}>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <Input
            value={importUrl}
            onChange={(e) => setImportUrl(e.target.value)}
            onPressEnter={handleImportFromUrl}
            placeholder="也可以从内网制品库的直链导入，如 http(s)://制品库地址/源码包.zip"
            disabled={importing}
            style={{ flex: 1, minWidth: 260, borderRadius: tokens.radius.sm }}
          />
          <Select
            value={importCredentialId ?? ''}
            onChange={(value) => setImportCredentialId(value === '' || value === undefined ? null : Number(value))}
            size="small"
            aria-label="直链导入凭证"
            style={{ width: 180, borderRadius: tokens.radius.sm }}
            options={[
              { value: '', label: '无凭证（公开直链）' },
              ...credentials.map((item) => ({
                value: item.id,
                label: `${item.purpose} (${item.kind})`,
              })),
            ]}
          />
          <Button
            loading={importing}
            disabled={!importUrl.trim()}
            onClick={handleImportFromUrl}
            style={{ borderRadius: 8 }}
          >
            从 URL 导入
          </Button>
        </div>
        <Text type="secondary" style={{ fontSize: 12, textAlign: 'left' }}>
          需要登录的制品库，可在右侧选择已配置的凭证。
        </Text>
      </div>
    </div>
  );

  return (
    <div className="workbench-page project-config-workbench">
      <WorkbenchPageHeader
        title={pageTitle}
        description={isNewProject
          ? '选择代码从哪来，其余保持默认即可开始。'
          : '修改这个项目的代码来源和扫描方式。'}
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

      {/* 草稿恢复提示 */}
      {isNewProject && draftRestored && (
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 20, borderRadius: 8 }}
          message={draftFileExpired
            ? '已恢复上次未保存的内容；上次的代码包已失效，请重新上传'
            : '已恢复上次未保存的内容'}
          action={(
            <Button size="small" onClick={discardDraft}>
              放弃草稿
            </Button>
          )}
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
              {/* 系统名称 */}
              <div style={formRowStyle} ref={fieldRefs.systemName}>
                <RequiredLabel required>系统名称</RequiredLabel>
                <div>
                  <Input
                    name="systemName"
                    value={formData.systemName}
                    onChange={handleInputChange}
                    status={fieldErrors.systemName ? 'error' : undefined}
                    style={{ borderRadius: tokens.radius.sm }}
                  />
                  {fieldErrors.systemName && <Text style={errorTextStyle}>{fieldErrors.systemName}</Text>}
                </div>
              </div>

              {/* 版本或说明 */}
              <div style={formRowStyle} ref={fieldRefs.version}>
                <RequiredLabel required>版本或说明</RequiredLabel>
                <div>
                  <Input
                    name="version"
                    value={formData.version}
                    onChange={handleInputChange}
                    status={fieldErrors.version ? 'error' : undefined}
                    style={{ borderRadius: tokens.radius.sm }}
                  />
                  {fieldErrors.version && <Text style={errorTextStyle}>{fieldErrors.version}</Text>}
                </div>
              </div>

              {/* 编程语言类型 */}
              <div style={formRowStyle} ref={fieldRefs.language}>
                <RequiredLabel required>编程语言类型</RequiredLabel>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 5 }}>
                  <Select
                    aria-label="编程语言类型"
                    value={formData.language || undefined}
                    onChange={(value) => {
                      languageSourceRef.current = 'manual';
                      markDraftEligible();
                      setFieldErrors((prev) => ({ ...prev, language: undefined }));
                      setFormData(prev => ({ ...prev, language: value }));
                    }}
                    placeholder="上传代码包后自动识别，也可手动选择"
                    status={fieldErrors.language ? 'error' : undefined}
                    style={{
                      width: '100%',
                      maxWidth: 320,
                      ...(formData.language
                        ? {
                            background: tokens.color.interactive.selectedBg,
                          }
                        : {}),
                    }}
                    options={selectableLanguageOptions(engineCapabilities, formData.language)}
                  />
                  {fieldErrors.language && (
                    <Text style={{ ...errorTextStyle, marginTop: 0 }}>{fieldErrors.language}</Text>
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
                    { label: 'SVN拉取', value: 'SVN拉取' },
                  ]}
                />
              </div>

              {/* 分析引擎：一语言一引擎，随编程语言自动匹配（LLM 为增强能力，见下方 AI 审计开关） */}
              <div style={formRowStyle}>
                <Text style={labelStyle}>分析引擎</Text>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    {formData.language ? (
                      <Tag color={engineUnavailableReason ? 'warning' : 'blue'} style={{ margin: 0 }}>
                        {engineDisplayLabel(formData.language)}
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
                      description={`保存后将切换为「${engineLabelForLanguage(formData.language)}」，原巡检发现会转入疑似已修复；巡检记录仍可在 Agent 记录页回溯。`}
                    />
                  )}
                </div>
              </div>
            </div>

            <Divider style={{ margin: '16px 0' }} />

            {/* 代码来源：紧跟在检测方式下方，切换 Git / SVN 就地展开 */}
            <div style={{ ...formRowStyle, alignItems: 'flex-start' }}>
              <Text style={{ ...labelStyle, marginTop: 8 }}>代码来源</Text>
              <div style={{ minWidth: 0 }}>
                {formData.detectionMethod === '本地上传' && renderUploadPanel()}
                {formData.detectionMethod === 'Git拉取' && renderVcsPanel('Git拉取')}
                {formData.detectionMethod === 'SVN拉取' && renderVcsPanel('SVN拉取')}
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
                  style={{ alignSelf: 'flex-start' }}
                  value={formData.defaultScanMode}
                  onChange={(value) => {
                    markDraftEligible();
                    setFormData((prev) => ({
                      ...prev,
                      defaultScanMode: value as 'full' | 'incremental',
                    }));
                  }}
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
                    onChange={(checked) => {
                      markDraftEligible();
                      setFormData((prev) => ({
                        ...prev,
                        aiAuditEnabled: checked,
                      }));
                    }}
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
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      哪些漏洞进入 AI 复核由引擎按内置策略决定；你手动勾选的漏洞不受限制，随时可以发起审计。
                    </Text>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12, marginTop: 4 }}>
                      {([
                        { key: 'aiAuditModel', label: '代码审计模型', slotId: 'audit' },
                        { key: 'aiRagModel', label: 'RAG 生成模型', slotId: 'rag' },
                        { key: 'aiEmbeddingModel', label: '嵌入模型', slotId: 'embedding' },
                      ] as const).map((item) => {
                        const slot = modelOptions?.[item.slotId];
                        const fetching = liveModelFetching[item.slotId];
                        return (
                          <div key={item.key} style={{ minWidth: 0 }}>
                            <Text style={{ fontSize: 12, color: tokens.color.text.secondary, display: 'block', marginBottom: 4 }}>
                              {item.label}
                              {slot?.defaultModel
                                ? `（默认：${slot.defaultModel}）`
                                : '（平台未配置默认模型）'}
                              {modelOptions && !slot?.defaultModel && (
                                <>
                                  {' '}
                                  <Typography.Link
                                    href={SETTINGS_MODEL_PATH}
                                    target="_blank"
                                    style={{ fontSize: 12 }}
                                  >
                                    去平台设置配置
                                  </Typography.Link>
                                </>
                              )}
                            </Text>
                            <Select
                              aria-label={item.label}
                              allowClear
                              showSearch
                              optionFilterProp="label"
                              style={{ width: '100%', borderRadius: tokens.radius.sm }}
                              placeholder="跟随平台默认"
                              value={formData[item.key] || undefined}
                              onChange={(value) => {
                                markDraftEligible();
                                setFormData((prev) => ({ ...prev, [item.key]: value ?? '' }));
                              }}
                              onDropdownVisibleChange={(open) => handleModelDropdownOpen(item.slotId, open)}
                              loading={fetching}
                              options={mergeModelOptions(slot?.options, liveModelOptions[item.slotId])
                                .map((opt) => ({ value: opt.model, label: opt.label }))}
                              notFoundContent={modelOptions
                                ? (fetching ? '正在获取模型列表…' : '暂无可选模型，请先在平台设置里配置')
                                : '加载中...'}
                            />
                          </div>
                        );
                      })}
                    </div>
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      不选则跟随平台默认；在这里选了只对本项目生效。更换嵌入模型后需要重建知识库索引。
                    </Text>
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
                          失败依赖不进入分析（组件漏洞比对不受影响）；修复私服或网络后勾选「保存时重新拉取源码」重试。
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
                  checked={formData.scanComponentVulnerabilities}
                  onChange={(event) => {
                    markDraftEligible();
                    setFormData((prev) => ({
                      ...prev,
                      scanDependencies: event.target.checked,
                      scanComponentVulnerabilities: event.target.checked,
                    }));
                  }}
                >
                  检查第三方组件的已知漏洞
                </Checkbox>
                <Text type="secondary" style={{ fontSize: 12 }}>
                  按依赖清单（pom.xml、go.mod、package.json 等）比对已知漏洞，成本低、结论稳。
                </Text>
                {isJavaLanguage(formData.language) && (
                  <>
                    <Checkbox
                      checked={formData.sdkSourceSearchEnabled}
                      onChange={(event) => {
                        markDraftEligible();
                        setFormData((prev) => ({
                          ...prev,
                          sdkSourceSearchEnabled: event.target.checked,
                        }));
                      }}
                    >
                      查看代码时可检索依赖 JAR 的源码
                    </Checkbox>
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      只影响查看源码和跳转定义，不参与漏洞检测。
                    </Text>
                  </>
                )}
                <Checkbox
                  checked={formData.analyzeDependencyCode}
                  onChange={(event) => {
                    markDraftEligible();
                    const enabled = event.target.checked;
                    setFormData((prev) => ({
                      ...prev,
                      analyzeDependencyCode: enabled,
                      // 依赖代码要先进到代码包里才谈得上分析：勾了就一并拉取
                      fetchDependencies: enabled && dependencyFetchSupported,
                    }));
                  }}
                >
                  连第三方依赖代码一起分析
                </Checkbox>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    更慢、更费；第三方代码的问题通常靠升级组件解决。
                    {dependencyFetchSupported && ' 开启后会自动下载依赖到代码包里。'}
                  </Text>
                  {formData.analyzeDependencyCode && (
                    <Typography.Link
                      style={{ fontSize: 12 }}
                      onClick={() => setDepAdvancedOpen(true)}
                    >
                      调整分析范围
                    </Typography.Link>
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* 更多设置：少数人才会改的项，默认收起；「已调整 N 项」提示里面有自己改过的东西 */}
          <Collapse
            data-testid="project-config-more-settings"
            items={[{
              key: 'more',
              label: (
                <span style={{ fontWeight: 500 }}>
                  更多设置
                  {moreSettingsCount > 0 && (
                    <Text type="secondary" style={{ fontSize: 12, marginLeft: 8 }}>
                      已调整 {moreSettingsCount} 项
                    </Text>
                  )}
                </span>
              ),
              children: (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
                  <div style={formRowStyle}>
                    <Text style={labelStyle}>解压时忽略的目录</Text>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <Input.TextArea
                        value={formData.unzipFileBlacklist}
                        onChange={(event) => {
                          markDraftEligible();
                          setFormData((prev) => ({
                            ...prev,
                            unzipFileBlacklist: event.target.value,
                          }));
                        }}
                        autoSize={{ minRows: 3, maxRows: 6 }}
                        placeholder="每行一个目录名，例如 docs/ 或 test-data/"
                        style={{ borderRadius: tokens.radius.sm }}
                      />
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        解压代码包时跳过这些目录；与平台设置里的全局名单合并，只影响本项目。
                      </Text>
                    </div>
                  </div>

                  {!isNewProject && (
                    <>
                      <div style={{ ...formRowStyle, alignItems: 'flex-start' }}>
                        <Text style={{ ...labelStyle, marginTop: 6 }}>AI 复核范围</Text>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <Typography.Link onClick={() => void openAiAdvanced()}>
                            调整复核范围
                          </Typography.Link>
                          {aiScopeFilterActive ? (
                            <Tag color="processing" style={{ marginInlineEnd: 0 }}>{aiScopeSummary()}</Tag>
                          ) : (
                            <Text type="secondary" style={{ fontSize: 12 }}>
                              所有漏洞候选都会进入 AI 复核
                            </Text>
                          )}
                        </div>
                      </div>

                      <div style={formRowStyle}>
                        <Text style={labelStyle}>AI 审计方式</Text>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                          <Space wrap>
                            <Select
                              aria-label="AI 审计方式"
                              style={{ width: 280 }}
                              value={auditModeSelectValue(formData.aiAuditContractMode)}
                              options={AUDIT_MODE_SELECT_OPTIONS.map(({ value, label }) => ({ value, label }))}
                              onChange={(value) => setFormData((previous) => ({
                                ...previous, aiAuditContractMode: auditModeStoredValue(value),
                              }))}
                            />
                            {formData.aiAuditContractMode === 'SHADOW_V2' && (
                              <InputNumber
                                aria-label="试运行 Token 上限"
                                min={0}
                                max={1000000000}
                                precision={0}
                                value={formData.aiAuditShadowTokenBudget}
                                addonBefore="试运行 Token 上限"
                                onChange={(value) => setFormData((previous) => ({ ...previous, aiAuditShadowTokenBudget: value ?? 0 }))}
                              />
                            )}
                          </Space>
                          <Text type="secondary" style={{ fontSize: 12 }}>
                            灰度中的新审计方式，一般项目保持默认即可。
                          </Text>
                          {formData.aiAuditContractMode !== 'LEGACY' && (
                            <Alert
                              type="warning"
                              showIcon
                              message="新版审计方式为灰度功能"
                              description={formData.aiAuditContractMode === 'SHADOW_V2'
                                ? '现行方式仍是权威结果。额外模型调用必须设置独立正数上限；0 不表示不限量，任务将拒绝派发。'
                                : '需要就绪的源码快照与巡检设置中的正数 Token 上限。独立复核未执行或有分歧时保留缺口，未经复核的发现不发布。当前为灰度实现，不代表已通过真实模型召回评测。'}
                            />
                          )}
                        </div>
                      </div>
                    </>
                  )}
                </div>
              ),
            }]}
          />

          {/* 系统知识库（RAG）与项目知识：项目保存之后才有内容，新建时不摆空卡片 */}
          {!isNewProject && (
            <>
              {/* TODO-090 配置收敛：系统知识库（RAG）生命周期与构建参数在此配置；
                  AI 审计工作台只消费知识库，不再承载配置入口 */}
              <div style={sectionCardStyle}>
                <SectionTitle>系统知识库</SectionTitle>
                <Divider style={{ margin: '0 0 12px' }} />
                <RagKnowledgeBaseSection projectId={String(projectId)} projectName={project?.name} />
              </div>

              {/* 工作流 C6：项目知识库只读展示——扫描提取与批次蒸馏沉淀的架构事实 */}
              <div style={sectionCardStyle}>
                <SectionTitle>项目知识（自动沉淀）</SectionTitle>
                <Divider style={{ margin: '0 0 12px' }} />
                <ProjectKnowledgeSection projectId={String(projectId)} />
              </div>
            </>
          )}

          {/* 这次扫描会做什么 + 操作 */}
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: 12,
              flexWrap: 'wrap',
              marginTop: 8,
              paddingTop: 16,
              borderTop: `1px solid ${tokens.color.border.divider}`,
            }}
          >
            <div style={{ minWidth: 0, flex: 1 }}>
              <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 6 }}>
                {isNewProject ? '这次扫描' : '保存后的扫描'}
              </Text>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }} data-testid="project-config-scan-summary">
                {scanSummary.map((item) => (
                  <Tag key={item} style={{ margin: 0 }}>{item}</Tag>
                ))}
              </div>
            </div>
            <Space>
              <Button
                onClick={handleBack}
                disabled={savingConfig}
                style={{
                  borderColor: tokens.color.border.default,
                  color: tokens.color.text.secondary,
                }}
              >
                {isNewProject ? '返回' : '取消'}
              </Button>
              <Button
                type="primary"
                onClick={handleSaveConfig}
                loading={savingConfig}
                style={{ padding: '0 20px' }}
              >
                {isNewProject ? '保存并开始扫描' : '保存'}
              </Button>
            </Space>
          </div>
        </div>
      </Card>

      {/* 加载中 */}
      <Spin fullscreen spinning={loading} />

      {/* 依赖代码扫描范围弹窗：只决定第三方依赖代码进不进分析；名单在平台设置里维护 */}
      <Modal
        open={depAdvancedOpen}
        title="依赖代码的扫描范围"
        footer={null}
        onCancel={() => setDepAdvancedOpen(false)}
        width={640}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <Text strong style={{ fontSize: 13 }}>扫描方式</Text>
          <Radio.Group
            value={formData.dependencyScanMode || 'ALL'}
            onChange={(event) => setFormData((prev) => ({
              ...prev,
              dependencyScanMode: event.target.value,
            }))}
          >
            <Space direction="vertical">
              <Radio value="ALL">
                <Text style={{ fontSize: 13 }}>除忽略名单外全部扫描（默认）</Text>
              </Radio>
              <Radio value="CUSTOM">
                <Text style={{ fontSize: 13 }}>只扫描符合自定义规则的依赖</Text>
              </Radio>
            </Space>
          </Radio.Group>
          <Text type="secondary" style={{ fontSize: 12 }}>
            只影响第三方依赖代码；项目自己的代码始终全量扫描，组件漏洞比对也不受影响。
          </Text>
        </div>

        {(formData.dependencyScanMode || 'ALL') === 'CUSTOM' && (
          <>
            <Divider style={{ margin: '12px 0' }} />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <Text strong style={{ fontSize: 13 }}>符合以下规则的依赖会进入分析</Text>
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
                规则匹配依赖在代码包里的完整路径（含 jar 文件名与包内路径）；多条规则任一命中即扫描。
                留空表示依赖全部不进入分析。修改规则后下次扫描生效。
              </Text>
            </div>
          </>
        )}

        <Divider style={{ margin: '12px 0' }} />

        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {(formData.dependencyScanMode || 'ALL') === 'CUSTOM' ? (
            <Text strong style={{ fontSize: 13 }}>
              当前为自定义规则模式：组件忽略名单不参与依赖代码分析。
            </Text>
          ) : (
            <Text strong style={{ fontSize: 13 }}>
              组件忽略名单里的依赖不进入分析——多为大而稳的基础框架，用来控制耗时；它们的版本漏洞仍会被组件检查报出。
            </Text>
          )}
          {/* 新标签打开，与模型旁的「去平台设置配置」一致：用户还在填表，不把当前页带走 */}
          <Typography.Link
            href={SETTINGS_COMPONENT_IGNORE_PATH}
            target="_blank"
            rel="noopener noreferrer"
            style={{ fontSize: 12 }}
          >
            去平台设置维护名单
          </Typography.Link>
        </div>
      </Modal>

      {/* AI 复核范围弹窗（仅编辑态）：只决定哪些漏洞候选进入 AI 复核，不改变复核流程 */}
      <Modal
        open={aiAdvancedOpen}
        title="AI 复核范围"
        footer={null}
        onCancel={() => setAiAdvancedOpen(false)}
        width={720}
      >
        <Text type="secondary" style={{ fontSize: 12 }}>
          配置后，静态检测产出的漏洞候选中只有符合以下条件的会交给 AI 复核；不配置则全部复核。
          你手动勾选发起的审计不受范围限制；改动在点「保存」后生效。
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
            <Text strong style={{ fontSize: 13 }}>按漏洞类型或等级筛选（满足其一）</Text>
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
                    placeholder="命中任一所选类型即进入复核"
                    value={formData.aiAuditVulnTypes}
                    loading={vulnTypesLoading}
                    options={vulnTypeOptions}
                    notFoundContent={vulnTypesLoading ? '规则库加载中…' : '暂无可用类型（未查询到启用的规则，可稍后重开弹窗重试）'}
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
                    placeholder="命中任一所选等级即进入复核"
                    value={formData.aiAuditSeverities}
                    options={SEVERITY_FILTER_OPTIONS}
                    onChange={(value) => setFormData((prev) => ({ ...prev, aiAuditSeverities: value }))}
                  />
                </div>
              </div>
              <Text type="secondary" style={{ fontSize: 12 }}>
                两项各自生效、满足其一即可：命中任一所选漏洞类型，或任一所选危害等级的候选都会交给 AI 复核。
                只选一项时由该项决定。关闭开关或两项都清空，则不按类型和等级筛选。
              </Text>
            </>
          )}
        </div>

        <Divider style={{ margin: '12px 0' }} />

        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <Text strong style={{ fontSize: 13 }}>是否只看来自外部输入的漏洞</Text>
          <Radio.Group
            value={formData.aiAuditWebSource || 'ANY'}
            onChange={(event) => setFormData((prev) => ({
              ...prev,
              aiAuditWebSource: event.target.value === 'ANY' ? '' : event.target.value,
            }))}
          >
            <Space direction="vertical">
              <Radio value="ANY"><Text style={{ fontSize: 13 }}>不限（默认）</Text></Radio>
              <Radio value="ONLY_WEB"><Text style={{ fontSize: 13 }}>只复核有外部输入的漏洞</Text></Radio>
              <Radio value="EXCLUDE_WEB"><Text style={{ fontSize: 13 }}>只复核没有外部输入的漏洞</Text></Radio>
            </Space>
          </Radio.Group>
          <Text type="secondary" style={{ fontSize: 12 }}>
            外部输入指 HTTP 请求参数、上传文件等由引擎判定的入口。
          </Text>
        </div>

        <Divider style={{ margin: '12px 0' }} />

        <Text strong style={{ fontSize: 13 }}>
          <Tag color={aiScopeFilterActive ? 'orange' : 'green'} style={{ marginRight: 6 }}>
            {aiScopeFilterActive ? '进入 AI 复核' : '全部复核'}
          </Tag>
          {aiScopeFilterActive ? aiScopeSummary() : '未设置范围，所有漏洞候选都会进入 AI 复核'}
        </Text>
      </Modal>
    </div>
  );
};

export default ProjectConfig;
