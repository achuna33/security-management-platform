// API服务文件，用于处理与后端的通信

import dayjs from 'dayjs';
import { getApiBaseUrl, getEmbeddedLoginPath } from '../config/embedConfig';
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
    window.location.href = getEmbeddedLoginPath();
  }, 100);
};

const request = async (url: string, options: RequestOptions = {}, skipAuth: boolean = false) => {
  await ensureValidAccessToken(skipAuth);

  const token = skipAuth ? null : getAccessToken();
  const mergedOptions: RequestOptions = {
    ...options,
    headers: {
      'Content-Type': 'application/json',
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
        } catch {
          message = raw;
        }
      }
      throw new Error(message);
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

// 漏洞管理相关API
export const vulnerabilityApi = {
  getVulnerabilities: (params: {
    page?: number;
    size?: number;
    search?: string;
    type?: string;
    severity?: string;
    status?: string;
    discoveryType?: string;
    projectId?: number;
    sastProjectId?: number;
    sastSystemId?: number;
  }) => {
    const query = new URLSearchParams();
    query.set('page', String(params.page ?? 0));
    query.set('size', String(params.size ?? 10));
    if (params.search) query.set('search', params.search);
    if (params.type) query.set('type', params.type);
    if (params.severity) query.set('severity', params.severity);
    if (params.status) query.set('status', params.status);
    if (params.discoveryType) query.set('discoveryType', params.discoveryType);
    if (params.projectId != null) query.set('projectId', String(params.projectId));
    if (params.sastProjectId != null) query.set('sastProjectId', String(params.sastProjectId));
    if (params.sastSystemId != null) query.set('sastSystemId', String(params.sastSystemId));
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
  
  // 删除漏洞
  deleteVulnerability: (id: string) => request(`/vulnerabilities/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  }),

  getMyVulnerabilities: (params: {
    tab?: string;
    status?: string;
    search?: string;
    overdueOnly?: boolean;
    page?: number;
    size?: number;
  }) => {
    const query = new URLSearchParams();
    if (params.tab) query.set('tab', params.tab);
    if (params.status) query.set('status', params.status);
    if (params.search) query.set('search', params.search);
    if (params.overdueOnly) query.set('overdueOnly', 'true');
    query.set('page', String(params.page ?? 0));
    query.set('size', String(params.size ?? 10));
    return request(`/vulnerabilities/my?${query.toString()}`);
  },

  getMyVulnerabilityCount: () => request('/vulnerabilities/my/count'),

  getVulnerabilityTimeline: (id: string) => request(`/vulnerabilities/${encodeURIComponent(id)}/timeline`),

  transitionVulnerability: (id: string, data: { toStatus: string; comment?: string; assigneeId?: number }) =>
    request(`/vulnerabilities/${encodeURIComponent(id)}/transition`, {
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

  addVulnerabilityComment: (id: string, comment: string) =>
    request(`/vulnerabilities/${encodeURIComponent(id)}/comments`, {
      method: 'POST',
      body: JSON.stringify({ comment }),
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
    type?: string;
    severity?: string;
    status?: string;
    discoveryType?: string;
    projectId?: number;
    sastProjectId?: number;
    sastSystemId?: number;
  }) => {
    await ensureValidAccessToken(false);
    const token = getAccessToken();
    const query = new URLSearchParams();
    if (params.search) query.set('search', params.search);
    if (params.type) query.set('type', params.type);
    if (params.severity) query.set('severity', params.severity);
    if (params.status) query.set('status', params.status);
    if (params.discoveryType) query.set('discoveryType', params.discoveryType);
    if (params.projectId != null) query.set('projectId', String(params.projectId));
    if (params.sastProjectId != null) query.set('sastProjectId', String(params.sastProjectId));
    if (params.sastSystemId != null) query.set('sastSystemId', String(params.sastSystemId));
    const response = await fetch(`${resolveApiBaseUrl()}/vulnerabilities/export?${query.toString()}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) {
      throw new Error(`导出失败 (${response.status})`);
    }
    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `vulnerabilities_${dayjs().format('YYYYMMDD_HHmmss')}.csv`;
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
    link.download = 'vulnerability_import_template.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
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
// 业务线（部门）管理 API
export const businessLineApi = {
  getAll: () => request('/business-lines'),
  getEnabledNames: () => request('/business-lines/names'),
  getSelectable: () => request('/business-lines/selectable') as Promise<{ id: number; name: string }[]>,
  create: (data: any) => request('/business-lines', { method: 'POST', body: JSON.stringify(data) }),
  update: (id: number, data: any) => request(`/business-lines/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  delete: (id: number) => request(`/business-lines/${id}`, { method: 'DELETE' }),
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
  importSystems: (formData: FormData) => request('/systems/import', {
    method: 'POST',
    body: formData,
    headers: {
      // 不设置Content-Type，让浏览器自动设置为multipart/form-data
    },
  }),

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
};

/** 从「业务线（部门）管理」加载可选名称；extraLines 用于保留已分配但已停用的历史项 */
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
    console.warn('加载业务线（部门）选项失败', e);
  }

  return normalize([...names, ...extraLines]).sort((a, b) => a.localeCompare(b, 'zh-CN'));
}

// 报告相关API
export const reportApi = {
  // 导出报告
  exportReport: (systemName: string, systemVersion: string, discoveryType: string) => downloadRequest(`/reports/export?systemName=${encodeURIComponent(systemName)}&systemVersion=${encodeURIComponent(systemVersion)}&discoveryType=${encodeURIComponent(discoveryType)}`, {
    method: 'GET',
  }),
  // 导出复测报告
  exportRetestReport: (systemName: string, systemVersion: string, discoveryType: string) => downloadRequest(`/reports/retest/export?systemName=${encodeURIComponent(systemName)}&systemVersion=${encodeURIComponent(systemVersion)}&discoveryType=${encodeURIComponent(discoveryType)}`, {
    method: 'GET',
  })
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
};

// RequirementDesignTemplate相关API
export const requirementDesignTemplateApi = {
  // 获取所有模板
  getAllTemplates: () => request('/requirement-design-templates'),
  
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

// 权限相关API
export const permissionApi = {
  // 获取所有权限
  getAllPermissions: () => request('/permissions'),
  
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
  uploadImage: async (file: File, retried = false): Promise<{ url: string }> => {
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
    return response.json() as Promise<{ url: string }>;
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
