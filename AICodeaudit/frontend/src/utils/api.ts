import { redirectToLoginOnUnauthorized } from './authRedirect';
import { redirectToLicenseIfRequired } from './licenseGuard';

// API工具函数，用于处理带有JWT认证的API请求

/** 统一 API 失败：对齐 errors-and-conventions 失败体字段。 */
export class ApiError extends Error {
  readonly status: number;
  readonly errorCode?: string;
  readonly retryable: boolean;
  readonly requestId?: string;
  readonly details?: unknown;

  constructor(
    message: string,
    options: {
      status: number;
      errorCode?: string;
      retryable?: boolean;
      requestId?: string;
      details?: unknown;
    },
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = options.status;
    this.errorCode = options.errorCode;
    this.retryable = options.retryable === true;
    this.requestId = options.requestId;
    this.details = options.details;
  }
}

type ApiErrorBody = {
  success?: boolean;
  errorCode?: string;
  message?: string;
  error?: string;
  retryable?: boolean;
  requestId?: string;
  details?: unknown;
};

/** 解析优先级：message → errorCode → error（过渡字段） */
export const parseApiErrorBody = (body: unknown, status: number): ApiError => {
  if (body && typeof body === 'object') {
    const b = body as ApiErrorBody;
    const message =
      (b.message && b.message.trim()) ||
      (b.errorCode && b.errorCode.trim()) ||
      (b.error && b.error.trim()) ||
      `API请求失败: ${status}`;
    const errorCode =
      (b.errorCode && b.errorCode.trim()) ||
      (b.error && b.error.trim() && b.error !== b.message ? b.error.trim() : undefined);
    return new ApiError(message, {
      status,
      errorCode,
      retryable: b.retryable === true,
      requestId: b.requestId,
      details: b.details,
    });
  }
  return new ApiError(`API请求失败: ${status}`, { status });
};

const handleHttpAuthFailure = async (
  response: Response,
  suppressAuthRedirect = false,
): Promise<never> => {
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    // ignore
  }
  if (response.status === 403 && redirectToLicenseIfRequired(body)) {
    throw new ApiError('系统未授权，请先上传 license', {
      status: 403,
      errorCode: 'LICENSE_REQUIRED',
    });
  }
  if (response.status === 401) {
    // 401 才是会话失效；suppressAuthRedirect：长任务轮询（审计抽屉等）401 只抛错
    // 由调用方局部提示，不整页跳登录——任务在服务端继续跑，页面保持可读
    if (!suppressAuthRedirect) {
      redirectToLoginOnUnauthorized();
    }
    throw new ApiError('登录已过期，请重新登录', {
      status: 401,
      errorCode: 'UNAUTHORIZED',
    });
  }
  if (response.status === 403) {
    // 403 = 权限不足而非会话失效——不得登出（否则 USER 打开含 admin-only 接口的
    // 表单即被踢出登录）。抛错由调用方局部提示"无权限"
    throw new ApiError('无权限执行此操作', {
      status: 403,
      errorCode: 'FORBIDDEN',
    });
  }
  throw parseApiErrorBody(body, response.status);
};

/** 失败响应 → 可读的 ApiError（JSON 错误包取 message，纯文本取原文，空响应用通用文案）。无副作用，附件下载类请求复用。 */
export const parseApiErrorFromResponse = async (response: Response): Promise<ApiError> => {
  const contentType = response.headers.get('content-type') || '';
  try {
    if (contentType.includes('application/json')) {
      const body = await response.json();
      return parseApiErrorBody(body, response.status);
    }
    const text = await response.text();
    if (text.trim()) {
      return new ApiError(text.trim(), { status: response.status });
    }
  } catch {
    // ignore body parse errors
  }
  return new ApiError(`API请求失败: ${response.status}`, { status: response.status });
};

// 获取存储的token
export const getToken = (): string | null => {
  return localStorage.getItem('token');
};

const parseResponseBody = async <T>(response: Response): Promise<T> => {
  if (response.status === 204) {
    return undefined as T;
  }
  const text = await response.text();
  if (!text.trim()) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
};

// 创建带有认证头的请求选项（fetch HeadersInit 与 axios headers 均兼容）
export const createAuthHeaders = (): Record<string, string> => {
  const token = getToken();
  return {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
};

// 公开 GET（不触发 401/403 整页跳转，供登录页/授权页使用）
export const getPublic = async <T>(url: string): Promise<T> => {
  const response = await fetch(url, {
    method: 'GET',
    headers: { 'Content-Type': 'application/json' },
  });
  if (!response.ok) {
    throw await parseApiErrorFromResponse(response);
  }
  return parseResponseBody<T>(response);
};

// 通用GET请求（opts.suppressAuthRedirect：401 抛错不整页跳转，调用方局部处理）
export const get = async <T>(
  url: string,
  opts?: { suppressAuthRedirect?: boolean },
): Promise<T> => {
  const response = await fetch(url, {
    method: 'GET',
    headers: createAuthHeaders()
  });
  
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      return handleHttpAuthFailure(response, opts?.suppressAuthRedirect === true);
    }
    throw await parseApiErrorFromResponse(response);
  }
  
  return parseResponseBody<T>(response);
};

// 通用POST请求
export const post = async <T>(url: string, data: any): Promise<T> => {
  const response = await fetch(url, {
    method: 'POST',
    headers: createAuthHeaders(),
    body: JSON.stringify(data)
  });
  
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      return handleHttpAuthFailure(response);
    }
    throw await parseApiErrorFromResponse(response);
  }
  
  return parseResponseBody<T>(response);
};

// 通用PUT请求
export const put = async <T>(url: string, data: any): Promise<T> => {
  const response = await fetch(url, {
    method: 'PUT',
    headers: createAuthHeaders(),
    body: JSON.stringify(data)
  });
  
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      return handleHttpAuthFailure(response);
    }
    throw await parseApiErrorFromResponse(response);
  }
  
  return parseResponseBody<T>(response);
};

// 通用PATCH请求
export const patch = async <T>(url: string, data: unknown): Promise<T> => {
  const response = await fetch(url, {
    method: 'PATCH',
    headers: createAuthHeaders(),
    body: JSON.stringify(data),
  });

  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      return handleHttpAuthFailure(response);
    }
    throw await parseApiErrorFromResponse(response);
  }

  return parseResponseBody<T>(response);
};

// multipart/form-data POST（不设置 Content-Type，由浏览器附带 boundary）
export const postForm = async <T>(url: string, formData: FormData): Promise<T> => {
  const token = getToken();
  const response = await fetch(url, {
    method: 'POST',
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    body: formData,
  });

  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      return handleHttpAuthFailure(response);
    }
    throw await parseApiErrorFromResponse(response);
  }

  return parseResponseBody<T>(response);
};

// 通用DELETE请求
export const del = async (url: string): Promise<void> => {
  const response = await fetch(url, {
    method: 'DELETE',
    headers: createAuthHeaders()
  });
  
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      return handleHttpAuthFailure(response);
    }
    throw await parseApiErrorFromResponse(response);
  }
};

// 创建带有认证头的EventSource
export const createAuthEventSource = (url: string): EventSource => {
  const token = getToken();
  const urlWithToken = token ? `${url}${url.includes('?') ? '&' : '?'}token=${token}` : url;
  return new EventSource(urlWithToken);
};
