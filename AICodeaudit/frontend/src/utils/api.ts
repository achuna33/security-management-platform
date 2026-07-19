import { redirectToLoginOnUnauthorized } from './authRedirect';
import { redirectToLicenseIfRequired } from './licenseGuard';

// API工具函数，用于处理带有JWT认证的API请求

const handleHttpAuthFailure = async (response: Response): Promise<never> => {
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    // ignore
  }
  if (response.status === 403 && redirectToLicenseIfRequired(body)) {
    throw new Error('系统未授权，请先上传 license');
  }
  if (response.status === 401 || response.status === 403) {
    redirectToLoginOnUnauthorized();
    throw new Error('未授权，请重新登录');
  }
  throw new Error(await parseApiErrorMessageFromBody(body, response.status));
};

const parseApiErrorMessageFromBody = (body: unknown, status: number): string => {
  if (body && typeof body === 'object') {
    const b = body as { error?: string; message?: string };
    if (b.message && b.message.trim()) return b.message;
    if (b.error && b.error.trim()) return b.error;
  }
  return `API请求失败: ${status}`;
};

// 获取存储的token
export const getToken = (): string | null => {
  return localStorage.getItem('token');
};

const parseApiErrorMessage = async (response: Response): Promise<string> => {
  const contentType = response.headers.get('content-type') || '';
  try {
    if (contentType.includes('application/json')) {
      const body = await response.json();
      if (body && typeof body.error === 'string' && body.error.trim()) {
        return body.error;
      }
      if (body && typeof body.message === 'string' && body.message.trim()) {
        return body.message;
      }
    } else {
      const text = await response.text();
      if (text.trim()) {
        return text.trim();
      }
    }
  } catch {
    // ignore body parse errors
  }
  return `API请求失败: ${response.status}`;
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

// 创建带有认证头的请求选项
export const createAuthHeaders = (): HeadersInit => {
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
    throw new Error(await parseApiErrorMessage(response));
  }
  return parseResponseBody<T>(response);
};

// 通用GET请求
export const get = async <T>(url: string): Promise<T> => {
  const response = await fetch(url, {
    method: 'GET',
    headers: createAuthHeaders()
  });
  
  if (!response.ok) {
    if (response.status === 401 || response.status === 403) {
      return handleHttpAuthFailure(response);
    }
    throw new Error(await parseApiErrorMessage(response));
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
    throw new Error(await parseApiErrorMessage(response));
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
    throw new Error(await parseApiErrorMessage(response));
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
    throw new Error(await parseApiErrorMessage(response));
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
    throw new Error(await parseApiErrorMessage(response));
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
    throw new Error(await parseApiErrorMessage(response));
  }
};

// 创建带有认证头的EventSource
export const createAuthEventSource = (url: string): EventSource => {
  const token = getToken();
  const urlWithToken = token ? `${url}${url.includes('?') ? '&' : '?'}token=${token}` : url;
  return new EventSource(urlWithToken);
};
