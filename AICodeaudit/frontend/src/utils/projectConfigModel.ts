import type { EngineCapabilitiesResponse } from '../services/engineCapability';
import {
  ENGINE_INTERNAL,
  LANGUAGE_JAVA_BYTECODE,
  LANGUAGE_JAVA_SOURCE,
  analysisEngineLabel,
  getDefaultEngineForLanguage,
  languageUnavailableReason,
} from './analysisEngine';

/**
 * 扫描配置页的纯逻辑：默认值、校验、文案、草稿。
 * 不含 React，页面组件只负责渲染与请求。
 */

export type DetectionMethod = '本地上传' | 'Git拉取' | 'SVN拉取';
export type ScanMode = 'full' | 'incremental';
export type AuditContractMode = 'LEGACY' | 'SHADOW_V2' | 'ENFORCE_V2';
export type AiAuditWebSource = '' | 'ONLY_WEB' | 'EXCLUDE_WEB';
export type SecurityAgentRunMode = 'STATIC_ONLY' | 'STATIC_AI' | 'VERIFY';

export const DETECTION_METHODS: DetectionMethod[] = ['本地上传', 'Git拉取', 'SVN拉取'];

export interface ProjectConfigFormData {
  systemName: string;
  version: string;
  language: string;
  engine: string;
  detectionMethod: DetectionMethod;
  securityLevel: number;
  sendEmail: string;
  fileUuid: string | null;
  gitUrl: string;
  gitBranch: string;
  credentialId: number | null;
  defaultScanMode: ScanMode;
  scanDependencies: boolean;
  sdkSourceSearchEnabled: boolean;
  forceGitRefresh: boolean;
  scanComponentVulnerabilities: boolean;
  fetchDependencies: boolean;
  analyzeDependencyCode: boolean;
  dependencyScanMode: string;
  dependencyCustomPatterns: string;
  aiAuditConfidenceThreshold: number;
  aiAuditEnabled: boolean;
  aiAuditContractMode: AuditContractMode;
  aiAuditShadowTokenBudget: number;
  aiAuditModel: string;
  aiRagModel: string;
  aiEmbeddingModel: string;
  aiAuditVulnTypes: string[];
  aiAuditSeverities: string[];
  aiAuditWebSource: AiAuditWebSource;
  securityAgentEnabled: boolean;
  securityAgentAutoRun: boolean;
  securityAgentModules: string[];
  securityAgentRunMode: SecurityAgentRunMode;
  securityAgentConfidenceThreshold: number;
  securityAgentSyncToVulnOps: boolean;
  unzipFileBlacklist: string;
}

/** 新建项目的默认值：什么都不改，只差「代码从哪来」和「什么语言」两件事 */
export const createDefaultFormData = (
  overrides?: Partial<ProjectConfigFormData>,
): ProjectConfigFormData => ({
  systemName: '',
  version: 'v1.0',
  language: '',
  engine: ENGINE_INTERNAL,
  detectionMethod: '本地上传',
  securityLevel: 1, // 0: 默认, 1: 高风险, 2: 自定义
  sendEmail: '否',
  fileUuid: null,
  gitUrl: '',
  gitBranch: 'main',
  credentialId: null,
  defaultScanMode: 'incremental',
  scanDependencies: true,
  // 只影响查看代码/跳转定义时能否在依赖 JAR 里找到源码，不参与检测，默认开
  sdkSourceSearchEnabled: true,
  forceGitRefresh: false,
  // 组件已知漏洞比对成本低、结论稳：新项目默认检查
  scanComponentVulnerabilities: true,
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
  ...overrides,
});

// ── 语言 ─────────────────────────────────────────────────────────────────────

export const PROJECT_LANGUAGE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: LANGUAGE_JAVA_SOURCE, label: 'Java 源码' },
  { value: LANGUAGE_JAVA_BYTECODE, label: 'Java 字节码（jar/war 等编译包）' },
  { value: 'go', label: 'Go' },
  { value: 'php', label: 'PHP' },
  { value: 'javascript', label: 'JavaScript / TypeScript' },
  { value: 'csharp', label: 'C#' },
  { value: 'python', label: 'Python' },
  { value: 'cpp', label: 'C / C++' },
];

export const projectLanguageLabel = (language?: string | null): string => {
  const value = String(language || '');
  return PROJECT_LANGUAGE_OPTIONS.find((option) => option.value === value)?.label ?? value;
};

/** 两种 Java 语言（源码 / 字节码）共用的选项才对它们显示，例如「搜索 SDK/JAR 源码」 */
export const isJavaLanguage = (language?: string | null): boolean =>
  language === LANGUAGE_JAVA_SOURCE || language === LANGUAGE_JAVA_BYTECODE;

/**
 * 新建可选的语言：分析引擎未注册/离线/未启用的语言不列出来（选了也扫不了）。
 * 当前已选的那一种始终保留——编辑存量项目时不能把已保存的值弄丢。
 * 引擎状态未知（能力接口还没回来或失败）时全部放行。
 */
export const selectableLanguageOptions = (
  capabilities: EngineCapabilitiesResponse | null,
  currentLanguage?: string | null,
): Array<{ value: string; label: string }> => PROJECT_LANGUAGE_OPTIONS
  .filter((option) => option.value === currentLanguage
    || languageUnavailableReason(option.value, capabilities) === null);

// ── 检测方式与分支 ───────────────────────────────────────────────────────────

export const normalizeDetectionMethod = (value?: string | null): DetectionMethod =>
  (DETECTION_METHODS as string[]).includes(String(value || '')) ? value as DetectionMethod : '本地上传';

export const isVcsPullMethod = (method?: string | null): boolean =>
  method === 'Git拉取' || method === 'SVN拉取';

/** Git 默认分支是 main，SVN 默认版本路径是 trunk */
export const defaultBranchFor = (method?: string | null): string =>
  method === 'SVN拉取' ? 'trunk' : 'main';

/** 这个分支值是不是「另一种拉取方式」的默认值（切换 Git↔SVN 后留下的占位） */
export const isOtherMethodDefaultBranch = (method?: string | null, branch?: string | null): boolean => {
  const value = String(branch || '').trim();
  return method === 'SVN拉取' ? value === 'main' : value === 'trunk';
};

/** 切换检测方式时给出应显示的分支：空值或另一种方式的默认占位，换成新方式的默认值；用户填过的一律保留 */
export const branchForMethodSwitch = (
  method: DetectionMethod,
  branch?: string | null,
): string => {
  const value = String(branch || '').trim();
  if (!value || isOtherMethodDefaultBranch(method, value)) {
    return defaultBranchFor(method);
  }
  return value;
};

// ── 已保存配置 → 表单 ────────────────────────────────────────────────────────

/** GET /api/project-configs/project/{id} 的返回 */
export interface ProjectConfigRecord {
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
  defaultScanMode?: string;
  firstScanCompleted?: boolean;
  scanDependencies?: boolean;
  sdkSourceSearchEnabled?: boolean;
  forceGitRefresh?: boolean;
  scanComponentVulnerabilities?: boolean;
  fetchDependencies?: boolean;
  analyzeDependencyCode?: boolean;
  dependencyScanMode?: string;
  dependencyCustomPatterns?: string;
  depFetchFailures?: string;
  aiAuditConfidenceThreshold?: number;
  aiAuditEnabled?: boolean;
  aiAuditContractMode?: string | null;
  aiAuditShadowTokenBudget?: number | null;
  aiAuditModel?: string | null;
  aiRagModel?: string | null;
  aiEmbeddingModel?: string | null;
  aiAuditFilterVulnTypes?: string | null;
  aiAuditFilterSeverities?: string | null;
  aiAuditFilterWebSource?: string | null;
  securityAgentEnabled?: boolean;
  securityAgentAutoRun?: boolean;
  securityAgentModules?: string;
  securityAgentRunMode?: string;
  securityAgentConfidenceThreshold?: number | null;
  securityAgentSyncToVulnOps?: boolean;
  unzipFileBlacklist?: string | null;
}

export const splitCsv = (raw?: string | null): string[] =>
  (raw || '').split(',').map((item) => item.trim()).filter(Boolean);

const normalizeContractMode = (value?: string | null): AuditContractMode =>
  value === 'SHADOW_V2' || value === 'ENFORCE_V2' ? value : 'LEGACY';

/**
 * 「AI 审计方式」下拉的选项。选项值也用白话：下拉控件会把选项值渲染成读屏文本，
 * 存储用的内部代号不该出现在页面里；保存时再换回存储值。
 */
export const AUDIT_MODE_SELECT_OPTIONS = [
  { value: '现行方式', storedValue: 'LEGACY', label: '现行方式（默认）' },
  { value: '试运行', storedValue: 'SHADOW_V2', label: '新版 · 试运行（只对比，不发布结论）' },
  { value: '以新版为准', storedValue: 'ENFORCE_V2', label: '新版 · 以新版结论为准' },
] as const;

/** 已保存的存储值 → 下拉选中的白话值；认不出的旧值按「现行方式」显示 */
export const auditModeSelectValue = (stored?: string | null): string =>
  AUDIT_MODE_SELECT_OPTIONS.find((option) => option.storedValue === stored)?.value
  ?? AUDIT_MODE_SELECT_OPTIONS[0].value;

/** 下拉选中的白话值 → 保存用的存储值 */
export const auditModeStoredValue = (selected?: string | null): AuditContractMode =>
  AUDIT_MODE_SELECT_OPTIONS.find((option) => option.value === selected)?.storedValue ?? 'LEGACY';

const normalizeWebSource = (value?: string | null): AiAuditWebSource =>
  value === 'ONLY_WEB' || value === 'EXCLUDE_WEB' ? value : '';

const normalizeRunMode = (value?: string | null): SecurityAgentRunMode =>
  value === 'STATIC_AI' || value === 'VERIFY' ? value : 'STATIC_ONLY';

/** 编辑态：用已保存的配置填表。缺少的字段按新建默认值；已保存的 false 不被默认值覆盖。 */
export const formDataFromRecord = (
  record: ProjectConfigRecord,
  fallback: { name: string; version?: string },
): ProjectConfigFormData => {
  const method = normalizeDetectionMethod(record.detectionMethod);
  const savedBranch = (record.gitBranch || '').trim();
  return createDefaultFormData({
    systemName: record.projectName || fallback.name,
    version: record.version || fallback.version || 'v1.0',
    language: record.language || '',
    engine: getDefaultEngineForLanguage(record.language || ''),
    detectionMethod: method,
    securityLevel: record.securityLevel || 1,
    sendEmail: record.sendEmail || '否',
    fileUuid: record.fileUuid || null,
    gitUrl: record.gitUrl || '',
    // 旧界面上 SVN 留过 Git 的默认值 main：按占位处理，回到 trunk
    gitBranch: savedBranch && !isOtherMethodDefaultBranch(method, savedBranch)
      ? savedBranch
      : defaultBranchFor(method),
    credentialId: record.credentialId || null,
    defaultScanMode: record.defaultScanMode === 'full' ? 'full' : 'incremental',
    scanDependencies: Boolean(record.scanComponentVulnerabilities),
    sdkSourceSearchEnabled: record.sdkSourceSearchEnabled !== false,
    forceGitRefresh: false,
    scanComponentVulnerabilities: Boolean(record.scanComponentVulnerabilities),
    fetchDependencies: Boolean(record.fetchDependencies),
    analyzeDependencyCode: Boolean(record.analyzeDependencyCode),
    dependencyScanMode: record.dependencyScanMode === 'CUSTOM' ? 'CUSTOM' : 'ALL',
    dependencyCustomPatterns: record.dependencyCustomPatterns || '',
    aiAuditConfidenceThreshold: typeof record.aiAuditConfidenceThreshold === 'number'
      ? record.aiAuditConfidenceThreshold
      : 0.5,
    aiAuditEnabled: record.aiAuditEnabled !== false,
    aiAuditContractMode: normalizeContractMode(record.aiAuditContractMode),
    aiAuditShadowTokenBudget: record.aiAuditShadowTokenBudget ?? 0,
    aiAuditModel: record.aiAuditModel || '',
    aiRagModel: record.aiRagModel || '',
    aiEmbeddingModel: record.aiEmbeddingModel || '',
    aiAuditVulnTypes: splitCsv(record.aiAuditFilterVulnTypes),
    aiAuditSeverities: splitCsv(record.aiAuditFilterSeverities),
    aiAuditWebSource: normalizeWebSource(record.aiAuditFilterWebSource),
    securityAgentEnabled: Boolean(record.securityAgentEnabled),
    securityAgentAutoRun: record.securityAgentAutoRun !== false,
    securityAgentModules: splitCsv(record.securityAgentModules || 'CONFIG'),
    securityAgentRunMode: normalizeRunMode(record.securityAgentRunMode),
    securityAgentConfidenceThreshold: record.securityAgentConfidenceThreshold ?? 0.75,
    securityAgentSyncToVulnOps: record.securityAgentSyncToVulnOps !== false,
    unzipFileBlacklist: record.unzipFileBlacklist || '',
  });
};

// ── 校验 ─────────────────────────────────────────────────────────────────────

export type ProjectConfigErrorField = 'systemName' | 'version' | 'language' | 'gitUrl' | 'codePackage';

export interface ProjectConfigValidationError {
  field: ProjectConfigErrorField;
  message: string;
}

/**
 * 保存前的校验，按页面上字段从上到下的顺序返回；第一项就是要滚过去给用户看的那一个。
 * requireCodePackage：新建项目必须带上代码才能开始扫描；编辑存量项目时允许先存别的设置。
 */
export const validateProjectConfig = (
  form: ProjectConfigFormData,
  options?: { requireCodePackage?: boolean },
): ProjectConfigValidationError[] => {
  const errors: ProjectConfigValidationError[] = [];
  if (!form.systemName.trim()) {
    errors.push({ field: 'systemName', message: '请填写系统名称' });
  }
  if (!form.version.trim()) {
    errors.push({ field: 'version', message: '请填写版本号' });
  }
  if (!form.language.trim()) {
    errors.push({ field: 'language', message: '请选择编程语言' });
  }
  if (isVcsPullMethod(form.detectionMethod) && !form.gitUrl.trim()) {
    errors.push({
      field: 'gitUrl',
      message: form.detectionMethod === 'SVN拉取' ? '请填写 SVN 仓库地址' : '请填写 Git 仓库地址',
    });
  }
  if (form.detectionMethod === '本地上传' && !form.fileUuid && options?.requireCodePackage) {
    errors.push({ field: 'codePackage', message: '开始扫描前请先上传代码包' });
  }
  return errors;
};

// ── 白话摘要 ─────────────────────────────────────────────────────────────────

export interface ScanSummaryInput {
  language: string;
  firstScan: boolean;
  defaultScanMode: ScanMode;
  aiAuditEnabled: boolean;
  scanComponentVulnerabilities: boolean;
  analyzeDependencyCode: boolean;
}

/** 保存按钮上方的一行话：这次扫描会做什么。只写用户关心的结果，不写实现。 */
export const buildScanSummary = (input: ScanSummaryInput): string[] => {
  const parts: string[] = [];
  if (input.language) {
    parts.push(`${projectLanguageLabel(input.language)} 项目`);
  }
  if (input.firstScan) {
    parts.push('首次为全量扫描');
  } else {
    parts.push(input.defaultScanMode === 'full' ? '每次全量扫描' : '只扫描有变化的部分');
  }
  parts.push(input.aiAuditEnabled ? '静态检测结果由 AI 逐条复核' : '仅静态检测，不调用 AI');
  parts.push(input.scanComponentVulnerabilities ? '检查第三方组件的已知漏洞' : '不检查第三方组件漏洞');
  parts.push(input.analyzeDependencyCode ? '连第三方依赖代码一起分析' : '不分析第三方依赖代码');
  return parts;
};

// ── 保存后的落点 ─────────────────────────────────────────────────────────────

export interface AuditEntryParams {
  projectId: number;
  systemId: string;
  systemName: string;
  projectName: string;
  fileUuid?: string | null;
  /** 后端对旧配置可能回 null：只有明确为 true 才进 AI 审计页，否则走纯结果页 */
  aiAuditEnabled?: boolean | null;
}

/**
 * 项目的审计入口，与版本列表「开始审计」按钮同一条路径：
 * 开启 AI 审计 → AI 审计工作台；未开启 → 静态检测结果页。
 */
export const buildAuditEntry = (params: AuditEntryParams): { kind: 'ai-audit' | 'defect-audit'; path: string } => {
  const query =
    `projectId=${params.projectId}` +
    `&systemName=${encodeURIComponent(params.systemName || '')}` +
    `&projectName=${encodeURIComponent(params.projectName || '')}` +
    `&systemId=${params.systemId || ''}`;
  if (params.aiAuditEnabled === true) {
    return { kind: 'ai-audit', path: `/ai-audit?${query}` };
  }
  return { kind: 'defect-audit', path: `/defect-audit?${query}&fileUuid=${params.fileUuid || ''}` };
};

// ── 草稿 ─────────────────────────────────────────────────────────────────────

const PROJECT_CONFIG_DRAFT_VERSION = 1;

export interface UploadedFileInfo {
  name: string;
  size: number;
}

export interface ProjectConfigDraft {
  version: number;
  savedAt: string;
  formData: ProjectConfigFormData;
  uploadedFile: UploadedFileInfo | null;
  detectionMethodTouched: boolean;
}

/** 新建态按系统分开存：同一个系统只会有一个没保存完的新建 */
export const projectConfigDraftStorageKey = (systemId: string): string =>
  `project-config-draft:v${PROJECT_CONFIG_DRAFT_VERSION}:${systemId}:new`;

const ENUM_GUARDS: Array<{ key: keyof ProjectConfigFormData; allowed: readonly string[] }> = [
  { key: 'detectionMethod', allowed: DETECTION_METHODS },
  { key: 'defaultScanMode', allowed: ['full', 'incremental'] },
  { key: 'aiAuditContractMode', allowed: ['LEGACY', 'SHADOW_V2', 'ENFORCE_V2'] },
  { key: 'aiAuditWebSource', allowed: ['', 'ONLY_WEB', 'EXCLUDE_WEB'] },
  { key: 'securityAgentRunMode', allowed: ['STATIC_ONLY', 'STATIC_AI', 'VERIFY'] },
];

/** 默认值为 null 的字段：草稿里出现时按这里声明的类型校验（不能用「与默认值同类型」判断） */
const NULLABLE_KEYS: Partial<Record<keyof ProjectConfigFormData, 'string' | 'number'>> = {
  fileUuid: 'string',
  credentialId: 'number',
};

/** 只认默认值里有的键，且类型一致、取值在允许范围内——草稿是本地存储，可能过期或被改过 */
const sanitizeDraftFormData = (raw: unknown): ProjectConfigFormData => {
  const defaults = createDefaultFormData();
  if (!raw || typeof raw !== 'object') return defaults;
  const source = raw as Record<string, unknown>;
  const result = { ...defaults } as unknown as Record<string, unknown>;
  for (const key of Object.keys(defaults)) {
    const value = source[key];
    if (value === undefined || value === null) continue;
    const typedKey = key as keyof ProjectConfigFormData;
    const defaultValue = defaults[typedKey];
    if (Array.isArray(defaultValue)) {
      if (Array.isArray(value)) {
        result[key] = value.filter((item): item is string => typeof item === 'string');
      }
      continue;
    }
    const expectedType = defaultValue === null ? NULLABLE_KEYS[typedKey] : typeof defaultValue;
    if (!expectedType || typeof value !== expectedType) continue;
    const guard = ENUM_GUARDS.find((item) => item.key === key);
    if (guard && !guard.allowed.includes(value as string)) continue;
    result[key] = value;
  }
  return result as unknown as ProjectConfigFormData;
};

export const createProjectConfigDraft = (
  formData: ProjectConfigFormData,
  uploadedFile: UploadedFileInfo | null,
  detectionMethodTouched: boolean,
  now: Date = new Date(),
): ProjectConfigDraft => ({
  version: PROJECT_CONFIG_DRAFT_VERSION,
  savedAt: now.toISOString(),
  formData,
  uploadedFile: uploadedFile ? { name: uploadedFile.name, size: uploadedFile.size } : null,
  detectionMethodTouched,
});

export const parseProjectConfigDraft = (raw: string | null | undefined): ProjectConfigDraft | null => {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<ProjectConfigDraft> | null;
    // 表单部分必须是对象：否则当作没有草稿，免得弹一条「已恢复」却什么都没恢复
    if (!parsed || typeof parsed !== 'object' || parsed.version !== PROJECT_CONFIG_DRAFT_VERSION
      || !parsed.formData || typeof parsed.formData !== 'object') {
      return null;
    }
    const uploaded = parsed.uploadedFile;
    const uploadedFile = uploaded
      && typeof uploaded === 'object'
      && typeof uploaded.name === 'string'
      && typeof uploaded.size === 'number'
      ? { name: uploaded.name, size: uploaded.size }
      : null;
    return {
      version: PROJECT_CONFIG_DRAFT_VERSION,
      savedAt: typeof parsed.savedAt === 'string' ? parsed.savedAt : '',
      formData: sanitizeDraftFormData(parsed.formData),
      uploadedFile,
      detectionMethodTouched: parsed.detectionMethodTouched === true,
    };
  } catch {
    return null;
  }
};

type DraftStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

export const readProjectConfigDraft = (storage: DraftStorage, systemId: string): ProjectConfigDraft | null => {
  try {
    return parseProjectConfigDraft(storage.getItem(projectConfigDraftStorageKey(systemId)));
  } catch {
    // 隐私模式等场景下读本地存储会抛错：当作没有草稿
    return null;
  }
};

/** 写入失败（配额满、隐私模式）不抛错：草稿是锦上添花，不能因此打断填写 */
export const writeProjectConfigDraft = (
  storage: DraftStorage,
  systemId: string,
  draft: ProjectConfigDraft,
): boolean => {
  try {
    storage.setItem(projectConfigDraftStorageKey(systemId), JSON.stringify(draft));
    return true;
  } catch {
    return false;
  }
};

export const clearProjectConfigDraft = (storage: DraftStorage, systemId: string): void => {
  try {
    storage.removeItem(projectConfigDraftStorageKey(systemId));
  } catch {
    // 忽略：清不掉只会让下次多一条恢复提示
  }
};

/**
 * 用草稿恢复表单。名称和版本也是用户填过的内容，以草稿为准，草稿里为空才退回地址栏；
 * 「保存时重新拉取源码」是一次性动作，不从草稿恢复。
 */
export const restoreFormDataFromDraft = (
  draft: ProjectConfigDraft,
  fresh: ProjectConfigFormData,
  source: { systemName: string; version: string },
): ProjectConfigFormData => ({
  ...fresh,
  ...draft.formData,
  systemName: draft.formData.systemName || source.systemName,
  version: draft.formData.version || source.version,
  forceGitRefresh: false,
});

// ── 模型候选 ─────────────────────────────────────────────────────────────────

export interface ModelOptionRow {
  model: string;
  entryName: string;
  label: string;
}

/** 已保存候选在前、供应商实时拉到的在后，按模型名去重 */
export const mergeModelOptions = (
  saved: ModelOptionRow[] | undefined,
  live: ModelOptionRow[],
): ModelOptionRow[] => {
  const seen = new Set<string>();
  const merged: ModelOptionRow[] = [];
  for (const row of [...(saved ?? []), ...live]) {
    if (!row?.model || seen.has(row.model)) continue;
    seen.add(row.model);
    merged.push(row);
  }
  return merged;
};

/** 给「分析引擎」那一行用的展示名 */
export const engineLabelForLanguage = (language?: string | null): string =>
  analysisEngineLabel(getDefaultEngineForLanguage(language));

/** 泛称引擎名：后端给两种 Java 语言配的引擎就叫「默认引擎」 */
const GENERIC_ENGINE_LABEL = '默认引擎';

/**
 * 页面上「分析引擎」旁的标签。Java 的引擎名是个泛称，单独放在页面上看不懂是什么，
 * 补上语言名；其余语言沿用引擎自己的名字（如「Go AST 引擎」）。
 */
export const engineDisplayLabel = (language?: string | null): string => {
  const label = engineLabelForLanguage(language);
  if (label !== GENERIC_ENGINE_LABEL || !language) return label;
  return `${isJavaLanguage(language) ? 'Java' : projectLanguageLabel(language)} ${label}`;
};
