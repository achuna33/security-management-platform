/**
 * SAST 规则中心 API 服务层：封装 sast_rules / codeql_rules / vulnerability_types
 * 全部管理端接口。页面组件一律通过本模块访问后端，不再散落硬编码 URL。
 */
import { get, post, put, del, postForm, getToken } from '../utils/api';
import type {
  ApiResponse,
  CodeQlRule,
  PatternCandidate,
  RuleExportPayload,
  RuleImportMode,
  RuleImportResult,
  RulePreviewResponse,
  SastRule,
  VulnerabilityType,
} from '../types/sastRule';

const SAST_RULES_BASE = '/api/sast-rules';
const CODEQL_RULES_BASE = '/api/codeql-rules';

/** 后端 findForManagementByLanguage 一次只能查一种语言，统一视图按语言并行拉取 */
export type SastRuleLanguage = 'java' | 'go' | 'php' | 'javascript' | 'csharp' | 'python' | 'cpp';

// ---------------- SAST 规则（java / go / php / javascript / csharp / python / cpp） ----------------

export const fetchSastRules = (language: SastRuleLanguage): Promise<SastRule[]> =>
  get<SastRule[]>(`${SAST_RULES_BASE}?language=${language}`);

export const createSastRule = (payload: Partial<SastRule>): Promise<ApiResponse<SastRule>> =>
  post<ApiResponse<SastRule>>(SAST_RULES_BASE, payload);

export const updateSastRule = (id: number, payload: Partial<SastRule>): Promise<ApiResponse<SastRule>> =>
  put<ApiResponse<SastRule>>(`${SAST_RULES_BASE}/${id}`, payload);

export const deleteSastRule = (id: number): Promise<void> => del(`${SAST_RULES_BASE}/${id}`);

export const updateSastRuleStatus = (id: number, enabled: boolean): Promise<ApiResponse<unknown>> =>
  put<ApiResponse<unknown>>(`${SAST_RULES_BASE}/${id}/status`, { enabled });

export const initializeDefaultJavaRules = (): Promise<ApiResponse<null>> =>
  post<ApiResponse<null>>(`${SAST_RULES_BASE}/initialize`, {});

export const initializeDefaultGoRules = (): Promise<ApiResponse<null>> =>
  post<ApiResponse<null>>(`${SAST_RULES_BASE}/initialize-go`, {});

export const initializeDefaultJavascriptRules = (): Promise<ApiResponse<null>> =>
  post<ApiResponse<null>>(`${SAST_RULES_BASE}/initialize-javascript`, {});

export const initializeDefaultCsharpRules = (): Promise<ApiResponse<null>> =>
  post<ApiResponse<null>>(`${SAST_RULES_BASE}/initialize-csharp`, {});

/** 导出规则 JSON 并触发浏览器下载，成功返回 true */
export const exportSastRulesToFile = async (): Promise<boolean> => {
  const token = getToken();
  const response = await fetch(`${SAST_RULES_BASE}/export`, {
    method: 'GET',
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
  if (!response.ok) {
    throw new Error(`导出失败: ${response.status}`);
  }
  const data = (await response.json()) as RuleExportPayload;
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
  return true;
};

/** 导入规则 JSON；mode 经 FormData 字段传递（与后端导入接口既有契约一致） */
export const importSastRules = (file: File, mode: RuleImportMode): Promise<RuleImportResult> => {
  const formData = new FormData();
  formData.append('file', file);
  formData.append('mode', mode);
  return postForm<RuleImportResult>(`${SAST_RULES_BASE}/import`, formData);
};

// ---------------- Pattern 生成与规则试跑 ----------------

export interface PatternGenerateResponse extends ApiResponse<null> {
  mode?: string;
  candidates?: PatternCandidate[];
}

export const generateMethodSinkPattern = (
  mode: 'code' | 'ai',
  functionInput: string
): Promise<PatternGenerateResponse> =>
  post<PatternGenerateResponse>(`${SAST_RULES_BASE}/pattern/generate`, { mode, functionInput });

export const previewJavaDeepRule = (payload: Record<string, unknown>): Promise<RulePreviewResponse> =>
  post<RulePreviewResponse>(`${SAST_RULES_BASE}/java-deep/preview`, payload);

export const previewGoDeepRule = (payload: Record<string, unknown>): Promise<RulePreviewResponse> =>
  post<RulePreviewResponse>(`${SAST_RULES_BASE}/go-deep/preview`, payload);

// ---------------- CodeQL 规则 ----------------

export const fetchCodeQlRules = (): Promise<CodeQlRule[]> => get<CodeQlRule[]>(CODEQL_RULES_BASE);

export const createCodeQlRule = (payload: Partial<CodeQlRule>): Promise<CodeQlRule> =>
  post<CodeQlRule>(CODEQL_RULES_BASE, payload);

export const updateCodeQlRule = (id: number, payload: Partial<CodeQlRule>): Promise<CodeQlRule> =>
  put<CodeQlRule>(`${CODEQL_RULES_BASE}/${id}`, payload);

export const deleteCodeQlRule = (id: number): Promise<void> => del(`${CODEQL_RULES_BASE}/${id}`);

export const updateCodeQlRuleStatus = (id: number, enabled: boolean): Promise<unknown> =>
  put<unknown>(`${CODEQL_RULES_BASE}/${id}/status`, { enabled });

export const initializeDefaultCodeQlRules = (): Promise<ApiResponse<null>> =>
  post<ApiResponse<null>>(`${CODEQL_RULES_BASE}/initialize`, {});

// ---------------- 漏洞类型字典 ----------------

export const fetchVulnerabilityTypes = (): Promise<ApiResponse<VulnerabilityType[]>> =>
  get<ApiResponse<VulnerabilityType[]>>(`${SAST_RULES_BASE}/types`);

export const createVulnerabilityType = (payload: Partial<VulnerabilityType>): Promise<ApiResponse<VulnerabilityType>> =>
  post<ApiResponse<VulnerabilityType>>(`${SAST_RULES_BASE}/types`, payload);

export const updateVulnerabilityType = (
  id: number,
  payload: Partial<VulnerabilityType>
): Promise<ApiResponse<VulnerabilityType>> =>
  put<ApiResponse<VulnerabilityType>>(`${SAST_RULES_BASE}/types/${id}`, payload);

export const deleteVulnerabilityType = (id: number): Promise<void> => del(`${SAST_RULES_BASE}/types/${id}`);

export const updateVulnerabilityTypeStatus = (id: number, enabled: boolean): Promise<ApiResponse<unknown>> =>
  put<ApiResponse<unknown>>(`${SAST_RULES_BASE}/types/${id}/status`, { enabled });

export const initializeDefaultVulnerabilityTypes = (): Promise<ApiResponse<null>> =>
  post<ApiResponse<null>>(`${SAST_RULES_BASE}/types/initialize`, {});
