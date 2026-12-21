// API服务文件，用于处理与后端的通信

import dayjs from 'dayjs';
import { getApiBaseUrl, getEmbeddedLoginPath, toAbsoluteAppPath } from '../config/embedConfig';
import {
  clearAuthTokens,
  getAccessToken,
  getRefreshToken,
  isAccessTokenExpiringSoon,
  saveAuthTokens,
} from '../utils/authStorage';

const resolveApiBaseUrl = () => getApiBaseUrl();
const IS_DEV = import.meta.env.DEV;

type RequestOptions = RequestInit & { _retried?: boolean };

export interface UploadedImage {
  id: number;
  url: string;
  fileName: string;
  fileSize: number;
  fileType: string;
}

const debugLog = (...args: unknown[]) => {
  if (IS_DEV) {
    console.debug('[api]', ...args);
  }
};

let refreshInFlight: Promise<boolean> | null = null;

const refreshAccessToken = async (): Promise<boolean> => {
  const refreshToken = getRefreshToken();
  if (!refreshToken) {
    return false;
  }
  try {
    const response = await fetch(`${resolveApiBaseUrl()}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken }),
    });
    if (!response.ok) {
      return false;
    }
    const data = await response.json();
    if (!data?.token || !data?.refreshToken) {
      return false;
    }
    saveAuthTokens({
      token: data.token,
      refreshToken: data.refreshToken,
      expiresIn: data.expiresIn ?? 604800,
    });
    return true;
  } catch {
    return false;
  }
};

const ensureValidAccessToken = async (skipAuth: boolean) => {
  if (skipAuth || !isAccessTokenExpiringSoon()) {
    return;
  }
  if (!refreshInFlight) {
    refreshInFlight = refreshAccessToken().finally(() => {
      refreshInFlight = null;
    });
  }
  await refreshInFlight;
};

const redirectToLogin = () => {
  clearAuthTokens();
  setTimeout(() => {
    // 嵌入模式必须带 /vuln-ops-app 前缀，否则整页跳转逃逸到主系统 SPA（I1）
    window.location.href = toAbsoluteAppPath(getEmbeddedLoginPath());
  }, 100);
};

const request = async (url: string, options: RequestOptions = {}, skipAuth: boolean = false) => {
  await ensureValidAccessToken(skipAuth);

  const token = skipAuth ? null : getAccessToken();
  const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData;
  const mergedOptions: RequestOptions = {
    ...options,
    headers: {
      ...(!isFormData && { 'Content-Type': 'application/json' }),
      ...(token && { Authorization: `Bearer ${token}` }),
      ...options.headers,
    },
  };

  debugLog('request', `${resolveApiBaseUrl()}${url}`, mergedOptions.method ?? 'GET');

  try {
    const response = await fetch(`${resolveApiBaseUrl()}${url}`, mergedOptions);

    if (!response.ok) {
      if ((response.status === 401 || response.status === 403) && !skipAuth && !options._retried) {
        if (!refreshInFlight) {
          refreshInFlight = refreshAccessToken().finally(() => {
            refreshInFlight = null;
          });
        }
        const refreshed = await refreshInFlight;
        if (refreshed) {
          return request(url, { ...options, _retried: true }, skipAuth);
        }
        redirectToLogin();
        throw new Error('令牌无效或过期，请重新登录');
      }

      const raw = await response.text();
      let message = `HTTP error! status: ${response.status}`;
      // TODO-017：透传标准失败体的 errorCode / retryable，供调用方机器分支（可选消费）
      let errorCode: string | undefined;
      let retryable = false;
      if (raw) {
        try {
          const errorData = JSON.parse(raw);
          if (typeof errorData === 'string' && errorData.trim()) {
            message = errorData;
          } else if (errorData?.message) {
            message = errorData.message;
          } else if (errorData?.error) {
            message = errorData.error;
          }
          if (errorData && typeof errorData === 'object') {
            if (typeof errorData.errorCode === 'string') {
              errorCode = errorData.errorCode;
            }
            if (typeof errorData.retryable === 'boolean') {
              retryable = errorData.retryable;
            }
          }
        } catch {
          message = raw;
        }
      }
      const apiError = new Error(normalizeApiErrorMessage(message, response.status)) as Error & {
        errorCode?: string;
        retryable?: boolean;
      };
      if (errorCode) {
        apiError.errorCode = errorCode;
      }
      apiError.retryable = retryable;
      throw apiError;
    }

    const text = await response.text();
    if (!text || text === '') {
      return true;
    }

    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  } catch (error) {
    if (IS_DEV) {
      console.error('[api] request failed', error);
    }
    throw error;
  }
};

const normalizeApiErrorMessage = (message: string, status: number) => {
  const text = (message || '').trim();
  if (!text) {
    return status >= 500 ? '服务器处理失败，请稍后重试或联系管理员' : '请求失败，请检查输入后重试';
  }
  if (text.includes('Current request is not a multipart request')) {
    return '请使用页面上传文件，或以 multipart/form-data 格式提交导入文件';
  }
  if (text.includes('Internal server error')) {
    return '服务器处理失败，请稍后重试或联系管理员';
  }
  if (text === 'No message available' || text === 'No static resource available') {
    return status === 404
      ? '该功能暂不可用，请刷新页面；若仍失败，请确认后端服务已更新'
      : '请求失败，请稍后重试';
  }
  if (text.includes('HTTP error! status')) {
    return status >= 500 ? '服务器处理失败，请稍后重试或联系管理员' : `请求失败（${status}）`;
  }
  return text;
};

// 项目相关API
export const projectApi = {
  // 获取所有项目
  getAllProjects: () => request('/projects'),
  
  // 获取单个项目
  getProjectById: (id: string) => request(`/projects/${encodeURIComponent(id)}`),
  
  // 创建项目
  createProject: (projectData: any) => request('/projects', {
    method: 'POST',
    body: JSON.stringify(projectData),
  }),
  
  // 更新项目
  updateProject: (id: string, projectData: any) => request(`/projects/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(projectData),
  }),
  
  // 删除项目
  deleteProject: (id: string) => request(`/projects/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),
  
  // 添加团队成员
  addTeamMember: (projectId: string, userId: string) => request(`/projects/${encodeURIComponent(projectId)}/team`, {
    method: 'POST',
    body: JSON.stringify({ userId }),
  }),
  
  // 移除团队成员
  removeTeamMember: (projectId: string, userId: string) => request(`/projects/${encodeURIComponent(projectId)}/team/${encodeURIComponent(userId)}`, {
    method: 'DELETE',
  }),

  getVulnerabilitySummary: (id: string) => request(`/projects/${encodeURIComponent(id)}/vulnerability-summary`),
};

export const slaPolicyApi = {
  getAll: () => request('/sla-policies'),
  update: (id: number, data: { fixDays: number; enabled?: boolean }) =>
    request(`/sla-policies/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
};

// 用户相关API
export const userApi = {
  // 获取所有用户
  getAllUsers: () => request('/users'),

  // 获取业务选择器可用的最小用户信息
  getUserOptions: () => request('/users/options'),
  
  // 获取单个用户
  getUserById: (id: string) => request(`/users/${encodeURIComponent(id)}`),
  
  // 创建用户
  createUser: (userData: any) => request('/users', {
    method: 'POST',
    body: JSON.stringify(userData),
  }),
  
  // 更新用户
  updateUser: (id: string, userData: any) => request(`/users/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(userData),
  }),
  
  // 删除用户
  deleteUser: (id: string) => request(`/users/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),

  // 启用用户
  activateUser: (id: string) => request(`/users/${encodeURIComponent(id)}/activate`, {
    method: 'PUT',
  }),

  // 禁用用户
  deactivateUser: (id: string) => request(`/users/${encodeURIComponent(id)}/deactivate`, {
    method: 'PUT',
  }),

  downloadImportTemplate: async () => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/users/import/template`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`下载模板失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'user_import_template.xlsx';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  importXlsx: async (file: File) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${resolveApiBaseUrl()}/users/import/xlsx`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(text || `导入失败 (${response.status})`);
    }
    return response.json();
  },
};

// 登录API
export const authApi = {
  // 登录
  login: (credentials: { username: string; password: string }) => request('/auth/login', {
    method: 'POST',
    body: JSON.stringify(credentials),
  }, true),
  
  // 注册
  register: (userData: any) => request('/auth/register', {
    method: 'POST',
    body: JSON.stringify(userData),
  }, true),
  
  // 获取当前用户信息
  getCurrentUser: () => request('/auth/me'),

  changePassword: (passwords: { oldPassword: string; newPassword: string }) => request('/auth/change-password', {
    method: 'POST',
    body: JSON.stringify(passwords),
  }),

  refresh: (refreshToken: string) => request('/auth/refresh', {
    method: 'POST',
    body: JSON.stringify({ refreshToken }),
  }, true),

  /** Exchange AICodeaudit host JWT for vuln-ops tokens */
  sso: (hostToken: string) => request('/auth/sso', {
    method: 'POST',
    body: JSON.stringify({ hostToken }),
  }, true),
};

// 用户业务线分配 API（仅 super_admin）
export const userBusinessLineApi = {
  /** 从技术系统全表汇总的业务线（用于用户分配，不受当前用户数据权限过滤） */
  getDistinctBusinessLines: () => request('/users/business-lines/distinct'),
  getUserBusinessLines: (userId: string | number) =>
    request(`/users/${encodeURIComponent(userId)}/business-lines`),
  replaceUserBusinessLines: (userId: string | number, businessLines: string[]) =>
    request(`/users/${encodeURIComponent(userId)}/business-lines`, {
      method: 'PUT',
      body: JSON.stringify({ businessLines }),
    }),
};

// OWASP Top 10漏洞API
export const owaspTop10Api = {
  // 获取所有漏洞
  getAllVulnerabilities: () => request('/owasp-top10'),

  // 根据ID获取单个漏洞
  getVulnerabilityById: (id: number) => request(`/owasp-top10/${encodeURIComponent(id)}`, {}, true),

  // 导出全部漏洞
  exportVulnerabilities: async () => {
    const response = await downloadRequest('/owasp-top10/export', { method: 'GET' });
    await downloadFetchResponse(response, `owasp_top10_${dayjs().format('YYYYMMDD_HHmmss')}.xlsx`);
  },

  // 导入漏洞（格式与导出一致）
  importVulnerabilities: async (file: File) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${resolveApiBaseUrl()}/owasp-top10/import`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(text || `导入失败 (${response.status})`);
    }
    return response.json();
  },

  // 创建漏洞
  createVulnerability: (vulnerabilityData: any) => request('/owasp-top10', {
    method: 'POST',
    body: JSON.stringify(vulnerabilityData),
  }, true),

  // 更新漏洞
  updateVulnerability: (id: number, vulnerabilityData: any) => request(`/owasp-top10/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(vulnerabilityData),
  }, true),

  // 删除漏洞
  deleteVulnerability: (id: number) => request(`/owasp-top10/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }, true),
};

const appendQueryValues = (query: URLSearchParams, key: string, values?: (string | number)[]) => {
  if (!values?.length) return;
  values.forEach((value) => {
    if (value !== undefined && value !== null && value !== '') {
      query.append(key, String(value));
    }
  });
};

// 漏洞管理相关API
export const vulnerabilityApi = {
  getVulnerabilities: (params: {
    page?: number;
    size?: number;
    search?: string;
    type?: string[];
    severity?: string[];
    status?: string[];
    teamName?: string[];
    systemName?: string[];
    subsystemName?: string[];
    discoveryType?: string;
    projectId?: number[];
    sastProjectId?: number;
    sastSystemId?: number;
    tagId?: number[];
    discoveryDateFrom?: string;
    discoveryDateTo?: string;
    remarks?: string;
  }) => {
    const query = new URLSearchParams();
    query.set('page', String(params.page ?? 0));
    query.set('size', String(params.size ?? 10));
    if (params.search) query.set('search', params.search);
    appendQueryValues(query, 'type', params.type);
    appendQueryValues(query, 'severity', params.severity);
    appendQueryValues(query, 'status', params.status);
    appendQueryValues(query, 'teamName', params.teamName);
    appendQueryValues(query, 'systemName', params.systemName);
    appendQueryValues(query, 'subsystemName', params.subsystemName);
    if (params.discoveryType) query.set('discoveryType', params.discoveryType);
    appendQueryValues(query, 'projectId', params.projectId);
    if (params.sastProjectId != null) query.set('sastProjectId', String(params.sastProjectId));
    if (params.sastSystemId != null) query.set('sastSystemId', String(params.sastSystemId));
    appendQueryValues(query, 'tagId', params.tagId);
    if (params.discoveryDateFrom) query.set('discoveryDateFrom', params.discoveryDateFrom);
    if (params.discoveryDateTo) query.set('discoveryDateTo', params.discoveryDateTo);
    if (params.remarks) query.set('remarks', params.remarks);
    return request(`/vulnerabilities?${query.toString()}`);
  },

  /** @deprecated 请使用 getVulnerabilities 分页接口 */
  getAllVulnerabilities: () => request('/vulnerabilities?size=200'),
  
  // 获取单个漏洞
  getVulnerabilityById: (id: string) => request(`/vulnerabilities/${encodeURIComponent(id)}`),
  
  // 创建漏洞
  createVulnerability: (vulnerabilityData: any) => request('/vulnerabilities', {
    method: 'POST',
    body: JSON.stringify(vulnerabilityData),
  }),
  
  // 更新漏洞
  updateVulnerability: (id: string, vulnerabilityData: any) => request(`/vulnerabilities/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(vulnerabilityData),
  }),
  
  // 根据系统名称、版本和发现类型查询漏洞
  getVulnerabilitiesBySystem: (systemName: string, systemVersion: string, discoveryType: string) => request('/vulnerabilities/system', {
    method: 'POST',
    body: JSON.stringify({ systemName, systemVersion, discoveryType }),
  }),

  
  // 根据系统名称获取所有版本
  getSystemVersions: (systemName: string) => request('/vulnerabilities/versions', {
    method: 'POST',
    body: JSON.stringify({ systemName }),
  }),
  
  // 新增：获取版本统计信息
  getVersionStatistics: (systemName: string) => request('/vulnerabilities/version-statistics', {
    method: 'POST',
    body: JSON.stringify({ systemName }),
  }),
  
  // 新增：提交版本无漏洞记录
  submitNoVulnerabilities: (systemName: string, systemVersion: string, discoveryType: string) => request('/vulnerabilities/no-vulnerabilities', {
    method: 'POST',
    body: JSON.stringify({ systemName, systemVersion, discoveryType }),
  }),

  linkHostAssets: () => request('/vulnerabilities/link-host-assets', {
    method: 'POST',
  }),

  repairMisplacedAssetIp: (discoveryType?: string) => {
    const query = discoveryType
      ? `?discoveryType=${encodeURIComponent(discoveryType)}`
      : '';
    return request(`/vulnerabilities/repair/misplaced-asset-ip${query}`, {
      method: 'POST',
    });
  },
  
  // 删除漏洞
  deleteVulnerability: (id: string) => request(`/vulnerabilities/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),

  getMyVulnerabilities: (params: {
    tab?: string;
    status?: string;
    search?: string;
    overdueOnly?: boolean;
    discoveryType?: string;
    page?: number;
    size?: number;
  }) => {
    const query = new URLSearchParams();
    if (params.tab) query.set('tab', params.tab);
    if (params.status) query.set('status', params.status);
    if (params.search) query.set('search', params.search);
    if (params.overdueOnly) query.set('overdueOnly', 'true');
    if (params.discoveryType) query.set('discoveryType', params.discoveryType);
    query.set('page', String(params.page ?? 0));
    query.set('size', String(params.size ?? 10));
    return request(`/vulnerabilities/my?${query.toString()}`);
  },

  getMyVulnerabilityCount: (discoveryType?: string) => {
    const query = new URLSearchParams();
    if (discoveryType) query.set('discoveryType', discoveryType);
    return request(`/vulnerabilities/my/count${query.toString() ? `?${query.toString()}` : ''}`);
  },

  getVulnerabilityTimeline: (id: string) => request(`/vulnerabilities/${encodeURIComponent(id)}/timeline`),

  transitionVulnerability: (id: string, data: {
    toStatus: string;
    comment?: string;
    assigneeId?: number;
    closeReasonType?: string;
    closeReason?: string;
  }) =>
    request(`/vulnerabilities/${encodeURIComponent(id)}/transition`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  batchAdminVulnerabilityAction: (data: {
    action: 'ignore' | 'close' | 'close_non_vulnerability';
    vulnerabilityIds: number[];
    reason?: string;
    comment?: string;
  }) =>
    request('/vulnerabilities/batch-action', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  claimVulnerability: (id: string, comment?: string) =>
    request(`/vulnerabilities/${encodeURIComponent(id)}/claim`, {
      method: 'POST',
      body: JSON.stringify({ comment }),
    }),

  assignVulnerability: (id: string, assigneeId: number, comment?: string) =>
    request(`/vulnerabilities/${encodeURIComponent(id)}/assign`, {
      method: 'POST',
      body: JSON.stringify({ assigneeId, comment }),
    }),

  startVulnerabilityFlow: (id: string) =>
    request(`/vulnerabilities/${encodeURIComponent(id)}/start-flow`, {
      method: 'POST',
    }),

  addVulnerabilityComment: (id: string, comment: string, imageIds: number[] = []) =>
    request(`/vulnerabilities/${encodeURIComponent(id)}/comments`, {
      method: 'POST',
      body: JSON.stringify({ comment, imageIds }),
    }),

  submitApprovalRequest: (vulnerabilityId: string, data: { requestType: string; reason: string; deferUntil?: string }) =>
    request(`/vulnerability-approvals/vulnerability/${encodeURIComponent(vulnerabilityId)}`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  getAttachments: (id: string) => request(`/vulnerabilities/${encodeURIComponent(id)}/attachments`),

  uploadAttachment: async (id: string, file: File) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/${encodeURIComponent(id)}/attachments`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      const errorData = await response.json().catch(() => ({}));
      throw new Error(errorData.message || `上传失败 (${response.status})`);
    }
    return response.json();
  },

  downloadAttachment: async (id: string, fileId: number, fileName: string) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(
      `${resolveApiBaseUrl()}/vulnerabilities/${encodeURIComponent(id)}/attachments/${fileId}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      throw new Error(`下载失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  fetchAttachmentBlob: async (id: string, fileId: number) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(
      `${resolveApiBaseUrl()}/vulnerabilities/${encodeURIComponent(id)}/attachments/${fileId}`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      throw new Error(`加载附件失败 (${response.status})`);
    }
    return response.blob();
  },

  fetchAttachmentPreviewHtml: async (id: string, fileId: number) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(
      `${resolveApiBaseUrl()}/vulnerabilities/${encodeURIComponent(id)}/attachments/${fileId}/preview`,
      { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    );
    if (!response.ok) {
      const errorData = await response.json().catch(() => ({}));
      throw new Error(errorData.message || `预览失败 (${response.status})`);
    }
    return response.text();
  },

  deleteAttachment: (id: string, fileId: number) =>
    request(`/vulnerabilities/${encodeURIComponent(id)}/attachments/${fileId}`, { method: 'DELETE' }),

  exportVulnerabilities: async (params: {
    search?: string;
    type?: string[];
    severity?: string[];
    status?: string[];
    teamName?: string[];
    systemName?: string[];
    subsystemName?: string[];
    discoveryType?: string;
    projectId?: number[];
    sastProjectId?: number;
    sastSystemId?: number;
    tagId?: number[];
    discoveryDateFrom?: string;
    discoveryDateTo?: string;
    remarks?: string;
    fields?: string[];
    format?: 'csv' | 'xlsx';
  }) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const format = params.format === 'xlsx' ? 'xlsx' : 'csv';
    const body = {
      search: params.search,
      type: params.type,
      severity: params.severity,
      status: params.status,
      teamName: params.teamName,
      systemName: params.systemName,
      subsystemName: params.subsystemName,
      discoveryType: params.discoveryType,
      projectId: params.projectId,
      sastProjectId: params.sastProjectId,
      sastSystemId: params.sastSystemId,
      tagId: params.tagId,
      discoveryDateFrom: params.discoveryDateFrom,
      discoveryDateTo: params.discoveryDateTo,
      remarks: params.remarks,
      fields: params.fields,
      format,
    };
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/export`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      const errorText = await response.text().catch(() => '');
      throw new Error(errorText || `导出失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `vulnerabilities_${dayjs().format('YYYYMMDD_HHmmss')}.${format}`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  downloadImportTemplate: async () => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/import/template`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`下载模板失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = '漏洞导入模板.docx';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  downloadCsvImportTemplate: async () => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/import/template/csv`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`下载 CSV 模板失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'vulnerability_import_template.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  downloadScanImportTemplate: async () => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/import/template/scan-xls`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`下载漏洞扫描模板失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = '漏洞扫描导入模板.xls';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  downloadMonitoringImportTemplate: async () => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/import/template/monitoring-xlsx`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`下载监控分析模板失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = '监控分析导入模板.xls';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  importDocx: async (file: File) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/import/docx`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      let detail = `DOCX 导入失败 (${response.status})`;
      try {
        const text = await response.text();
        if (text) {
          detail = text.startsWith('"') ? JSON.parse(text) : text;
        }
      } catch {
        // ignore
      }
      throw new Error(detail);
    }
    return response.json();
  },

  importCsv: async (file: File) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/import/csv`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      throw new Error(`CSV 导入失败 (${response.status})`);
    }
    return response.json();
  },

  importMonitoringXlsx: async (
    file: File,
    systemName?: string,
    mode?: 'create' | 'overwrite',
  ) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const params = new URLSearchParams();
    if (systemName) params.set('systemName', systemName);
    if (mode) params.set('mode', mode);
    const query = params.toString() ? `?${params.toString()}` : '';
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/import/xlsx${query}`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(text || `监控分析 XLSX 导入失败 (${response.status})`);
    }
    return response.json();
  },

  importScanXls: async (file: File, sourceScanner?: string, mode?: 'create' | 'overwrite', remarks?: string) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const params = new URLSearchParams();
    if (sourceScanner) params.set('sourceScanner', sourceScanner);
    if (mode) params.set('mode', mode);
    if (remarks?.trim()) params.set('remarks', remarks.trim());
    const query = params.toString() ? `?${params.toString()}` : '';
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/import/scan-xls${query}`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(text || `漏洞扫描 XLS 导入失败 (${response.status})`);
    }
    return response.json();
  },

  importJson: async (payload: Record<string, unknown>) => {
    return request('/vulnerabilities/import/json', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },
};

// 模板管理相关API
export const templateApi = {
  // 获取所有模板
  getAllTemplates: () => request('/templates'),
  
  // 根据ID获取模板
  getTemplateById: (id: number) => request(`/templates/${encodeURIComponent(id)}`),
  
  // 根据类型获取模板
  getTemplatesByType: (type: string) => request(`/templates/type/${encodeURIComponent(type)}`),
  
  // 获取默认模板
  getDefaultTemplate: (type: string) => request(`/templates/default/${encodeURIComponent(type)}`),

  // 预览模板
  previewTemplate: (id: number) => request(`/templates/${encodeURIComponent(id)}/preview`),
  
  // 创建模板
  createTemplate: (templateData: any) => request('/templates', {
    method: 'POST',
    body: JSON.stringify(templateData),
  }),
  
  // 更新模板
  updateTemplate: (id: number, templateData: any) => request(`/templates/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(templateData),
  }),
  
  // 删除模板
  deleteTemplate: (id: number) => request(`/templates/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),
};

// 业务系统相关API
// 战队管理 API（原业务线）
export const businessLineApi = {
  getAll: () => request('/business-lines'),
  getEnabledNames: () => request('/business-lines/names'),
  getSelectable: () => request('/business-lines/selectable') as Promise<{ id: number; name: string }[]>,
  create: (data: any) => request('/business-lines', { method: 'POST', body: JSON.stringify(data) }),
  update: (id: number, data: any) => request(`/business-lines/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  delete: (id: number) => request(`/business-lines/${id}`, { method: 'DELETE' }),
};

export const vulnTagApi = {
  getAll: () => request('/vuln-tags'),
  getEnabled: () => request('/vuln-tags/enabled'),
  create: (data: any) => request('/vuln-tags', { method: 'POST', body: JSON.stringify(data) }),
  update: (id: number, data: any) => request(`/vuln-tags/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  delete: (id: number) => request(`/vuln-tags/${id}`, { method: 'DELETE' }),
};

export interface VulnerabilityVisibilityPolicyPayload {
  discoveryType: string;
  subjectType: 'USER' | 'ROLE' | 'ALL_USERS';
  subjectCode?: string;
  effect: 'ALLOW' | 'DENY';
  allowScopeMode?: 'INTERSECT' | 'ALL_IN_DISCOVERY_TYPE';
  denyMode?: 'LIST_ONLY' | 'FULL';
  priority?: number;
  enabled?: boolean;
  description?: string;
}

export const vulnerabilityVisibilityPolicyApi = {
  list: () => request('/vulnerability-visibility-policies'),
  getOptions: () => request('/vulnerability-visibility-policies/options'),
  create: (payload: VulnerabilityVisibilityPolicyPayload) =>
    request('/vulnerability-visibility-policies', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  update: (id: number, payload: VulnerabilityVisibilityPolicyPayload) =>
    request(`/vulnerability-visibility-policies/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  delete: (id: number) =>
    request(`/vulnerability-visibility-policies/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
};

export const vulnerabilityVisibilityApi = {
  getEffectiveTabs: () => request('/vulnerability-visibility/effective-tabs') as Promise<Array<{
    discoveryType: string;
    label: string;
    visible: boolean;
    scopeMode?: string;
    denyMode?: string;
    effect?: string;
    matchedPolicyId?: number;
    priority?: number;
    reason?: string;
  }>>,
};

/** 当前登录用户的个人偏好（按 key 隔离，跨设备持久化） */
export const userPreferenceApi = {
  get: (key: string) => request(`/user-preferences/${encodeURIComponent(key)}`),
  save: (key: string, value: unknown) =>
    request(`/user-preferences/${encodeURIComponent(key)}`, {
      method: 'PUT',
      body: JSON.stringify({ value }),
    }),
};

export const systemApi = {
  // 从技术系统表自动汇总的去重业务线列表
  getDistinctBusinessLines: () => request('/systems/business-lines/distinct'),

  // 获取所有系统
  getAllSystems: () => request('/systems'),

  // 获取带摘要指标的系统列表
  getAllSystemsWithSummary: () => request('/systems?includeSummary=true'),
  
  // 获取单个系统
  getSystemById: (id: number) => request(`/systems/${encodeURIComponent(id)}`),

  // 获取系统总览
  getSystemOverview: (id: number, year?: number) => {
    const url = year
      ? `/systems/${encodeURIComponent(id)}/overview?year=${encodeURIComponent(year)}`
      : `/systems/${encodeURIComponent(id)}/overview`;
    return request(url);
  },

  // 多系统对比
  compareSystems: (ids: number[], year?: number) => {
    const params = new URLSearchParams();
    ids.forEach((id) => params.append('ids', String(id)));
    if (year != null) params.append('year', String(year));
    return request(`/systems/compare?${params.toString()}`);
  },

  // 导出系统安全态势总览
  exportSystemOverview: (id: number, year?: number) => {
    const qs = year != null ? `?year=${encodeURIComponent(year)}` : '';
    return downloadRequest(`/systems/${encodeURIComponent(id)}/export-overview${qs}`, { method: 'GET' });
  },
  
  // 创建系统
  createSystem: (systemData: any) => request('/systems', {
    method: 'POST',
    body: JSON.stringify(systemData),
  }),
  
  // 更新系统
  updateSystem: async (id: number, systemData: any) => {
    return request(`/systems/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(systemData),
    });
  },
  
  // 删除系统
  deleteSystem: (id: number) => request(`/systems/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),
  
  // 批量导入系统
  importSystems: async (formData: FormData) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/systems/import`, {
      method: 'POST',
      body: formData,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });

    const text = await response.text();
    if (!response.ok) {
      throw new Error(text || `系统批量导入失败 (${response.status})`);
    }
    return text || '系统批量导入成功';
  },

  downloadImportTemplate: async () => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/systems/import/template`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`下载模板失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'system_import_template.xlsx';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  pushToSast: (mode: 'incremental' | 'overwrite') =>
    request(`/systems/push-sast?mode=${encodeURIComponent(mode)}`, { method: 'POST' }),
};

export const hostAssetApi = {
  getAll: () => request('/host-assets'),
  importXlsx: async (file: File, mode: 'create' | 'overwrite' = 'create') => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    formData.append('mode', mode);
    const response = await fetch(`${resolveApiBaseUrl()}/host-assets/import`, {
      method: 'POST',
      body: formData,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const text = await response.text();
    if (!response.ok) {
      throw new Error(text || `主机资产导入失败 (${response.status})`);
    }
    return text || '主机资产导入成功';
  },

  downloadImportTemplate: async () => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/host-assets/import/template`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`下载模板失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'host_asset_import_template.xlsx';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  downloadContainerImportTemplate: async () => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/host-assets/import/template/container`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`下载模板失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = '容器资产导入模板.xlsx';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },
};

/** 从「战队管理」加载可选名称；extraLines 用于保留已分配但已停用的历史项 */
export async function fetchBusinessLineOptions(extraLines: string[] = []): Promise<string[]> {
  const normalize = (lines: string[]) =>
    [...new Set(lines.map((l) => (l || '').trim()).filter((l) => l.length > 0))];

  let names: string[] = [];
  try {
    const selectable = await businessLineApi.getSelectable();
    if (Array.isArray(selectable)) {
      names = selectable.map((bl) => bl.name);
    }
  } catch (e) {
    console.warn('加载战队选项失败', e);
  }

  return normalize([...names, ...extraLines]).sort((a, b) => a.localeCompare(b, 'zh-CN'));
}

// 报告相关API
export const reportApi = {
  getAllReports: () => request('/reports'),
  getReportById: (id: number) => request(`/reports/${encodeURIComponent(id)}`),
  // 导出报告
  exportReport: (systemName: string, systemVersion: string, discoveryType: string) => downloadRequest(`/reports/export?systemName=${encodeURIComponent(systemName)}&systemVersion=${encodeURIComponent(systemVersion)}&discoveryType=${encodeURIComponent(discoveryType)}`, {
    method: 'GET',
  }),
  // 导出复测报告
  exportRetestReport: (systemName: string, systemVersion: string, discoveryType: string) => downloadRequest(`/reports/retest/export?systemName=${encodeURIComponent(systemName)}&systemVersion=${encodeURIComponent(systemVersion)}&discoveryType=${encodeURIComponent(discoveryType)}`, {
    method: 'GET',
  }),
  // 导出单个漏洞报告
  exportVulnerabilityReport: (id: string | number) => downloadRequest(`/reports/vulnerabilities/${encodeURIComponent(id)}/export`, {
    method: 'GET',
  }),
};

// 通用文件下载请求处理函数 - 用于处理二进制文件响应
const downloadRequest = async (url: string, options: RequestInit = {}) => {
  const token = getAccessToken();
  console.log('下载请求 - token存在:', !!token);
  if (token) {
    console.log('下载请求 - token:', token.substring(0, 20) + '...');
  } else {
    console.error('下载请求 - token不存在');
    throw new Error('用户未登录或会话已过期');
  }
  
  const defaultOptions = {
    headers: {
      ...(token && { 'Authorization': `Bearer ${token}` }),
    },
  };
  
  // 合并options和defaultOptions，特别处理headers以确保Authorization头不会丢失
  const mergedOptions = {
    ...defaultOptions,
    ...options,
    headers: {
      ...defaultOptions.headers,
      ...options.headers,
    },
  };
  
  console.log('下载请求 - URL:', `${resolveApiBaseUrl()}${url}`);
  console.log('下载请求 - options:', mergedOptions);
  
  try {
    const response = await fetch(`${resolveApiBaseUrl()}${url}`, mergedOptions);
    console.log('下载请求 - 响应状态:', response.status);
    
    if (!response.ok) {
      let errorMessage = `HTTP error! status: ${response.status}`;
      
      // 处理403 Access Denied错误
      if (response.status === 403) {
        errorMessage = 'Access Denied: 您没有权限执行此操作，请联系管理员获取权限';
      }
      // 处理401 Unauthorized错误
      else if (response.status === 401) {
        errorMessage = 'Access Denied: 用户未登录或会话已过期';
      }
      // 尝试获取更详细的错误信息
      else {
        try {
          const errorData = await response.json();
          errorMessage = errorData.message || errorMessage;
        } catch (jsonError) {
          // 如果响应不是JSON格式，使用默认错误信息
          console.log('下载请求 - 响应不是JSON格式:', jsonError);
        }
      }
      
      console.error('下载请求 - 错误信息:', errorMessage);
      throw new Error(errorMessage);
    }
    
    console.log('下载请求 - 响应成功');
    return response;
  } catch (error) {
    console.error('下载请求 - 网络错误:', error);
    if (error instanceof TypeError && error.message.includes('Failed to fetch')) {
      console.error('下载请求 - 可能的原因: 网络连接问题、CORS配置问题、服务器未响应');
      // 检查token是否仍然存在
      const tokenStillExists = getAccessToken();
      console.error('下载请求 - 错误时token是否仍然存在:', !!tokenStillExists);
      // 检查resolveApiBaseUrl()是否正确
      console.error('下载请求 - resolveApiBaseUrl():', resolveApiBaseUrl());
      // 检查完整URL
      console.error('下载请求 - 完整URL:', `${resolveApiBaseUrl()}${url}`);
    }
    throw error;
  }
};

// Coding配置相关API
export const codingConfigApi = {
  // 获取所有配置
  getAllConfigs: () => request('/system/coding-configs'),
  
  // 创建配置
  createConfig: (configData: any) => request('/system/coding-configs', {
    method: 'POST',
    body: JSON.stringify(configData),
  }),
  
  // 更新配置
  updateConfig: (id: number, configData: any) => request(`/system/coding-configs/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(configData),
  }),
  
  // 删除配置
  deleteConfig: (id: number) => request(`/system/coding-configs/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),
};

// 平台邮件 SMTP 配置
export const mailConfigApi = {
  getConfig: () => request('/system/mail-config'),
  saveConfig: (data: any) => request('/system/mail-config', {
    method: 'PUT',
    body: JSON.stringify(data),
  }),
  sendTestEmail: () => request('/system/mail-config/test', { method: 'POST' }),
  sendTestDingTalk: () => request('/system/mail-config/dingtalk/test', { method: 'POST' }),
};

// 随影·代码审计系统同步接入配置
export const sastIntegrationConfigApi = {
  getConfig: () => request('/system/sast-integration-config'),
  saveConfig: (data: any) => request('/system/sast-integration-config', {
    method: 'PUT',
    body: JSON.stringify(data),
  }),
};

// RequirementDesignTemplate相关API
export const requirementDesignTemplateApi = {
  // 获取所有模板
  getAllTemplates: () => request('/requirement-design-templates'),

  // 导出现有需求设计模板数据
  exportTemplates: async () => {
    const response = await downloadRequest('/requirement-design-templates/export', { method: 'GET' });
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `requirement_design_templates_${dayjs().format('YYYYMMDD_HHmmss')}.xlsx`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },

  // 导入需求设计模板数据
  importTemplates: async (file: File) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${resolveApiBaseUrl()}/requirement-design-templates/import`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(text || `导入失败 (${response.status})`);
    }
    return response.json();
  },
  
  // 根据ID获取单个模板
  getTemplateById: (id: number) => request(`/requirement-design-templates/${encodeURIComponent(id)}`),
  
  // 根据类别获取模板
  getTemplatesByCategory: (category: string) => request(`/requirement-design-templates/category/${encodeURIComponent(category)}`),
  
  // 根据子类获取模板
  getTemplatesBySubCategory: (subCategory: string) => request(`/requirement-design-templates/subcategory/${encodeURIComponent(subCategory)}`),
  
  // 根据项目类型获取模板
  getTemplatesByProjectType: (projectType: string) => request(`/requirement-design-templates/project-type/${encodeURIComponent(projectType)}`),
  
  // 根据安全等级获取模板
  getTemplatesBySecurityLevel: (securityLevel: string) => request(`/requirement-design-templates/security-level/${encodeURIComponent(securityLevel)}`),
  
  // 创建模板
  createTemplate: (templateData: any) => request('/requirement-design-templates', {
    method: 'POST',
    body: JSON.stringify(templateData),
  }),
  
  // 更新模板
  updateTemplate: (id: number, templateData: any) => request(`/requirement-design-templates/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(templateData),
  }),
  
  // 删除模板
  deleteTemplate: (id: number) => request(`/requirement-design-templates/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),
};

// 数据分类分级知识库API
export const dataClassificationKnowledgeApi = {
  getAllEntries: () => request('/data-classification-knowledge'),
};

// RequirementReview相关API
export const requirementReviewApi = {
  // 保存需求评审信息
  saveRequirementReview: (reviewData: any) => request('/requirement-reviews', {
    method: 'POST',
    body: JSON.stringify(reviewData),
  }),
  
  // 获取所有需求评审记录
  getAllRequirementReviews: () => request('/requirement-reviews'),
  
  // 根据ID获取需求评审记录
  getRequirementReviewById: (id: number) => request(`/requirement-reviews/${encodeURIComponent(id)}`),
  
  // 根据需求ID获取需求评审记录
  getRequirementReviewByRequirementId: (requirementId: number) => request(`/requirement-reviews/requirement/${encodeURIComponent(requirementId)}`),
  
  // 更新评审状态为已完成
  completeReview: (requirementId: number) => request(`/requirement-reviews/complete/${encodeURIComponent(requirementId)}`, {
    method: 'PUT',
  }),
  
  // 根据多个子类别获取安全设计（批量查询）
  // 批量查询安全设计
  getSecurityDesignBySubCategories: (subCategories: string[]) => request('/requirement-reviews/security-design/batch', {
    method: 'POST',
    body: JSON.stringify(subCategories),
  }),
  
  // 生成评审结论
  generateReviewConclusion: async (params: { requirementId: number, selectedItems: number[] }) => {
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/requirement-reviews/generate-conclusion`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token && { 'Authorization': `Bearer ${token}` }),
      },
      body: JSON.stringify(params),
    });
    
    if (!response.ok) {
      const errorData = await response.json().catch(() => ({}));
      throw new Error(errorData.message || `HTTP error! status: ${response.status}`);
    }
    
    return await response.text();
  },
};

// 安全设计API接口
export const securityDesignApi = {
  getAllSecurityDesigns: () => request('/security-designs'),
  exportSecurityDesigns: async () => {
    const response = await downloadRequest('/requirement-design-templates/export', { method: 'GET' });
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `security_designs_${dayjs().format('YYYYMMDD_HHmmss')}.xlsx`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
  },
  importSecurityDesigns: async (file: File) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${resolveApiBaseUrl()}/requirement-design-templates/import`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      const text = await response.text();
      throw new Error(text || `导入失败 (${response.status})`);
    }
    return response.json();
  },
  getSecurityDesignById: (id: number) => request(`/security-designs/${encodeURIComponent(id)}`),
  createSecurityDesign: (data: any) => request('/security-designs', {
    method: 'POST',
    body: JSON.stringify(data),
  }),
  updateSecurityDesign: (id: number, data: any) => request(`/security-designs/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
  }),
  deleteSecurityDesign: (id: number) => request(`/security-designs/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),
  getByFirstCategory: (category: string) => request(`/security-designs/first-category/${encodeURIComponent(category)}`),
  getBySecondCategory: (category: string) => request(`/security-designs/second-category/${encodeURIComponent(category)}`),
  getBySecondCategories: (categories: string[]) => request('/security-designs/by-subcategories', {
    method: 'POST',
    body: JSON.stringify(categories),
  }),
  getAllFirstCategories: () => request('/security-designs/categories/first'),
  getSecondCategoriesByFirstCategory: (category: string) => request(`/security-designs/categories/second/${encodeURIComponent(category)}`)
};

// 前端安全设计 API（Web / App / 小程序）
export const frontendSecurityDesignApi = {
  getAll: () => request('/frontend-security-designs'),
  getById: (id: number) => request(`/frontend-security-designs/${encodeURIComponent(id)}`),
  create: (data: Record<string, unknown>) => request('/frontend-security-designs', {
    method: 'POST',
    body: JSON.stringify(data),
  }),
  update: (id: number, data: Record<string, unknown>) => request(`/frontend-security-designs/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(data),
  }),
  remove: (id: number) => request(`/frontend-security-designs/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),
  getByApplicationType: (applicationType: string) => request(
    `/frontend-security-designs/application-type/${encodeURIComponent(applicationType)}`,
  ),
};

// Requirement相关API
export const requirementApi = {
  // 获取所有需求
  getAllRequirements: (businessLine: string = '', systemName: string = '', status: string = '', result: string = '') => {
    // 构建查询参数
    const params = new URLSearchParams();
    if (businessLine) params.append('businessLine', businessLine);
    if (systemName) params.append('systemName', systemName);
    if (status) params.append('status', status);
    if (result) params.append('result', result);
    
    const url = `/requirements${params.toString() ? '?' + params.toString() : ''}`;
    return request(url);
  },
  
  // 获取单个需求
  getRequirementById: (id: string) => request(`/requirements/${encodeURIComponent(id)}`),
  
  // 创建需求
  createRequirement: (requirementData: any) => request('/requirements', {
    method: 'POST',
    body: JSON.stringify(requirementData),
  }),
  
  // 更新需求
  updateRequirement: (id: string, requirementData: any) => request(`/requirements/${encodeURIComponent(id)}`, {
    method: 'PUT',
    body: JSON.stringify(requirementData),
  }),
  
  // 删除需求
  deleteRequirement: (id: string) => request(`/requirements/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),

};

// 时段统计 API
export const statisticsApi = {
  getPeriodStatistics: (startDate: string, endDate: string) => {
    const params = new URLSearchParams({
      startDate,
      endDate,
    });
    return request(`/statistics/period?${params.toString()}`);
  },
};

// 仪表盘相关API
export const dashboardApi = {
  // 获取仪表盘数据（可选指定年份）
  getDashboardStatistics: (year?: number) => {
    const url = year ? `/dashboard/statistics?year=${encodeURIComponent(year)}` : '/dashboard/statistics';
    return request(url);
  },
  
  // 根据年份获取仪表盘数据
  getDashboardByYear: (year: number) => request(`/dashboard/year/${encodeURIComponent(year)}`),
  
  // 获取当前年份仪表盘数据
  getCurrentDashboard: () => request('/dashboard/current'),
  
  // 获取漏洞类型分布数据（仅返回漏洞数量前十的漏洞类型）
  getVulnerabilityDistribution: (year?: number) => {
    const url = year ? `/dashboard/vulnerability-distribution?year=${encodeURIComponent(year)}` : '/dashboard/vulnerability-distribution';
    return request(url);
  },
  
  getSystemVulnerabilityDistribution: (year?: number) => {
    const url = year ? `/dashboard/vulnerability-distribution?year=${encodeURIComponent(year)}` : '/dashboard/vulnerability-distribution';
    return request(url);
  },

  getDimensionStats: (dimension: string, year?: number) => {
    const params = new URLSearchParams();
    params.set('dimension', dimension);
    if (year) {
      params.set('year', String(year));
    }
    return request(`/dashboard/dimension-stats?${params.toString()}`);
  },
  
  getSystemTrendBySystemName: (systemName: string, year?: number) => {
    const url = year 
      ? `/dashboard/system-trend?systemName=${encodeURIComponent(systemName)}&year=${encodeURIComponent(year)}` 
      : `/dashboard/system-trend?systemName=${encodeURIComponent(systemName)}`;
    return request(url);
  },
  
  getSystemMonthlyVulnerabilityCount: (systemName: string, year: number) => {
    const url = `/dashboard/system-monthly-count?systemName=${encodeURIComponent(systemName)}&year=${encodeURIComponent(year)}`;
    return request(url);
  },
  
  getWeeklySecuritySituation: (startDate: string, endDate: string, auditType: string) => {
    const url = `/dashboard/weekly-security-situation?startDate=${encodeURIComponent(startDate)}&endDate=${encodeURIComponent(endDate)}&auditType=${encodeURIComponent(auditType)}`;
    return request(url);
  },

  getMySummary: () => request('/dashboard/my-summary'),
  getCompliance: () => request('/dashboard/compliance'),
};

// 通知 API
export const notificationApi = {
  getNotifications: (params: { page?: number; size?: number }) => {
    const query = new URLSearchParams();
    query.set('page', String(params.page ?? 0));
    query.set('size', String(params.size ?? 20));
    return request(`/notifications?${query.toString()}`);
  },
  getUnreadCount: () => request('/notifications/unread-count'),
  markAsRead: (id: number) => request(`/notifications/${id}/read`, { method: 'PUT' }),
  markAllAsRead: () => request('/notifications/read-all', { method: 'PUT' }),
};

// 漏洞审批 API
export const approvalApi = {
  createRequest: (vulnerabilityId: string, data: { requestType: string; reason: string; deferUntil?: string }) =>
    request(`/vulnerability-approvals/vulnerability/${encodeURIComponent(vulnerabilityId)}`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  getPending: (params?: { page?: number; size?: number; requestType?: string; search?: string }) => {
    const query = new URLSearchParams();
    query.set('page', String(params?.page ?? 0));
    query.set('size', String(params?.size ?? 10));
    if (params?.requestType) query.set('requestType', params.requestType);
    if (params?.search) query.set('search', params.search);
    return request(`/vulnerability-approvals/pending?${query.toString()}`);
  },
  getMyRequests: (params?: { page?: number; size?: number; status?: string; requestType?: string; search?: string }) => {
    const query = new URLSearchParams();
    query.set('page', String(params?.page ?? 0));
    query.set('size', String(params?.size ?? 10));
    if (params?.status) query.set('status', params.status);
    if (params?.requestType) query.set('requestType', params.requestType);
    if (params?.search) query.set('search', params.search);
    return request(`/vulnerability-approvals/my?${query.toString()}`);
  },
  review: (id: number, data: { approved: boolean; reviewComment?: string }) =>
    request(`/vulnerability-approvals/${id}/review`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
};

// 事项管理相关API
export const taskApi = {
  // 同步事项信息
  syncTasks: () => request('/tasks/sync', {
    method: 'POST',
  }),
};

// 安全审计任务（需求评审触发）
export const securityAuditTaskApi = {
  list: (status?: string, assigneeId?: number) => {
    const params = new URLSearchParams();
    if (status) params.append('status', status);
    if (assigneeId != null) params.append('assigneeId', String(assigneeId));
    const qs = params.toString();
    return request(`/security-audit-tasks${qs ? `?${qs}` : ''}`);
  },
  getById: (id: number) => request(`/security-audit-tasks/${encodeURIComponent(id)}`),
  getByRequirementId: (requirementId: number) =>
    request(`/security-audit-tasks/by-requirement/${encodeURIComponent(requirementId)}`),
  updateStatus: (id: number, status: string, resultNotes?: string) =>
    request(`/security-audit-tasks/${encodeURIComponent(id)}/status`, {
      method: 'PUT',
      body: JSON.stringify({ status, resultNotes }),
    }),
  assign: (id: number, assigneeId: number) =>
    request(`/security-audit-tasks/${encodeURIComponent(id)}/assign`, {
      method: 'PUT',
      body: JSON.stringify({ assigneeId }),
    }),
  claim: (id: number) =>
    request(`/security-audit-tasks/${encodeURIComponent(id)}/claim`, {
      method: 'POST',
    }),
  listAssignees: () => request('/security-audit-tasks/assignees'),
};

const downloadFetchResponse = async (response: Response, fallbackFilename: string) => {
  const blob = await response.blob();
  const disposition = response.headers.get('Content-Disposition') || '';
  const match = disposition.match(/filename\*=UTF-8''([^;]+)|filename="?([^"]+)"?/i);
  const filename = decodeURIComponent(match?.[1] || match?.[2] || fallbackFilename);
  const url = window.URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
};

export const passwordAuditApi = {
  list: (filters: { status?: string; projectId?: number; systemId?: number } = {}) => {
    const params = new URLSearchParams();
    if (filters.status) params.append('status', filters.status);
    if (filters.projectId != null) params.append('projectId', String(filters.projectId));
    if (filters.systemId != null) params.append('systemId', String(filters.systemId));
    const qs = params.toString();
    return request(`/password-audits${qs ? `?${qs}` : ''}`);
  },
  get: (id: number) => request(`/password-audits/${encodeURIComponent(id)}`),
  algorithms: () => request('/password-audits/algorithms'),
  dictionaries: () => request('/password-audits/dictionaries'),
  check: (data: {
    checkMode: string;
    value: string;
    algorithm?: string;
    salt?: string;
    saltMode?: string;
    keyHex?: string;
    ivHex?: string;
  }) => {
    const params = new URLSearchParams();
    Object.entries(data).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') {
        params.append(key, String(value));
      }
    });
    return request('/password-audits/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString(),
    });
  },
  batchCheck: (formData: FormData) =>
    request('/password-audits/batch-check', {
      method: 'POST',
      body: formData,
    }),
  downloadBatchTemplate: async (params: { checkMode?: string; algorithm?: string } = {}) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const query = new URLSearchParams();
    if (params.checkMode) query.append('checkMode', params.checkMode);
    if (params.algorithm) query.append('algorithm', params.algorithm);
    const qs = query.toString();
    const response = await fetch(`${resolveApiBaseUrl()}/password-audits/batch-template${qs ? `?${qs}` : ''}`, {
      headers: {
        ...(token && { Authorization: `Bearer ${token}` }),
      },
    });
    if (!response.ok) {
      throw new Error(await response.text() || '下载弱口令批量检测模板失败');
    }
    await downloadFetchResponse(response, 'weak-password-batch-template.xlsx');
  },
  exportBatchCheck: async (formData: FormData) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/password-audits/batch-check/export`, {
      method: 'POST',
      headers: {
        ...(token && { Authorization: `Bearer ${token}` }),
      },
      body: formData,
    });
    if (!response.ok) {
      throw new Error(await response.text() || '导出批量弱口令检测结果失败');
    }
    await downloadFetchResponse(response, 'weak-password-batch-result.xlsx');
  },
  results: (id: number, page = 0, size = 20, revealPlaintext = false) =>
    request(`/password-audits/${encodeURIComponent(id)}/results?page=${page}&size=${size}&revealPlaintext=${revealPlaintext}`),
  create: (formData: FormData) =>
    request('/password-audits', {
      method: 'POST',
      body: formData,
    }),
  cancel: (id: number) =>
    request(`/password-audits/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
    }),
  export: async (id: number) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const response = await fetch(`${resolveApiBaseUrl()}/password-audits/${encodeURIComponent(id)}/export`, {
      headers: {
        ...(token && { Authorization: `Bearer ${token}` }),
      },
    });
    if (!response.ok) {
      throw new Error(await response.text() || '导出弱口令审计结果失败');
    }
    await downloadFetchResponse(response, `password-audit-${id}.xlsx`);
  },
};

export const passwordDictionaryApi = {
  listEntries: (params: { keyword?: string; page?: number; size?: number } = {}) => {
    const query = new URLSearchParams();
    if (params.keyword?.trim()) query.append('keyword', params.keyword.trim());
    query.append('page', String(params.page ?? 0));
    query.append('size', String(params.size ?? 20));
    return request(`/password-dictionary/entries?${query.toString()}`);
  },
  stats: () => request('/password-dictionary/stats'),
  exportEntries: async (keyword?: string) => {
    const query = new URLSearchParams();
    if (keyword?.trim()) query.append('keyword', keyword.trim());
    const qs = query.toString();
    const response = await downloadRequest(`/password-dictionary/export${qs ? `?${qs}` : ''}`, {
      method: 'GET',
    });
    await downloadFetchResponse(response, `password_dictionary_${dayjs().format('YYYYMMDD_HHmmss')}.xlsx`);
  },
  addEntries: (passwords: string) =>
    request('/password-dictionary/entries', {
      method: 'POST',
      body: JSON.stringify({ passwords }),
    }),
};

// 权限相关API
export const permissionApi = {
  // 获取所有权限
  getAllPermissions: () => request('/permissions'),

  getPermissionBundles: () => request('/permissions/bundles'),

  previewPermissionExpansion: (permissionIds: number[]) =>
    request('/permissions/expand-preview', {
      method: 'POST',
      body: JSON.stringify(permissionIds),
    }),
  
  // 根据用户ID获取用户拥有的权限
  getPermissionsByUserId: (userId: string) => request(`/permissions/user/${encodeURIComponent(userId)}`),
  
  // 分配权限给用户
  assignPermissionsToUser: (userId: string, permissionIds: number[]) => request(`/permissions/assign/${encodeURIComponent(userId)}`, {
    method: 'POST',
    body: JSON.stringify(permissionIds),
  }),
};

export const roleApi = {
  listRoles: () => request('/roles'),

  createRole: (payload: {
    roleCode: string;
    roleName: string;
    description?: string;
    capability: string;
    copyFromRole?: string;
  }) =>
    request('/roles', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateRole: (
    roleCode: string,
    payload: { roleName?: string; description?: string; capability?: string },
  ) =>
    request(`/roles/${encodeURIComponent(roleCode)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteRole: (roleCode: string) =>
    request(`/roles/${encodeURIComponent(roleCode)}`, {
      method: 'DELETE',
    }),

  getRolePermissions: (roleCode: string) =>
    request(`/roles/${encodeURIComponent(roleCode)}/permissions`),

  assignRolePermissions: (roleCode: string, permissionIds: number[]) =>
    request(`/roles/${encodeURIComponent(roleCode)}/permissions`, {
      method: 'PUT',
      body: JSON.stringify(permissionIds),
    }),

  resetRoleDefaults: (roleCode: string) =>
    request(`/roles/${encodeURIComponent(roleCode)}/reset-defaults`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  applyRoleToUsers: (roleCode: string): Promise<{ updatedUsers: number; message?: string }> =>
    request(`/roles/${encodeURIComponent(roleCode)}/apply-to-users`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),
};

// 文件管理相关API
export const fileApi = {
  // 获取当前用户的文件列表
  getFiles: () => request('/files'),
  
  // 下载文件
  downloadFile: (id: number) => downloadRequest(`/files/${encodeURIComponent(id)}`, {
    method: 'GET',
  }),
  
  // 删除文件
  deleteFile: (id: number) => request(`/files/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),

  // 上传 Markdown 编辑器图片
  uploadImage: async (file: File, retried = false): Promise<UploadedImage> => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${resolveApiBaseUrl()}/files/upload`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!response.ok) {
      if ((response.status === 401 || response.status === 403) && !retried) {
        const refreshed = await refreshAccessToken();
        if (refreshed) {
          return fileApi.uploadImage(file, true);
        }
        redirectToLogin();
      }
      const errorData = await response.json().catch(() => ({}));
      throw new Error(errorData.message || `上传失败 (${response.status})`);
    }
    return response.json() as Promise<UploadedImage>;
  },
};

// 日志管理相关API
export const logApi = {
  // 获取支持的日志类型
  getTypes: () => request('/logs/types'),

  // 读取最近日志行
  getLogs: (params: { type: string; date?: string; page?: number; size?: number | 'all' }) => {
    const query = new URLSearchParams();
    query.append('type', params.type);
    if (params.date) {
      query.append('date', params.date);
    }
    if (params.page !== undefined) {
      query.append('page', String(params.page));
    }
    query.append('size', params.size === 'all' ? 'all' : String(params.size ?? 100));
    return request(`/logs?${query.toString()}`);
  },
};
