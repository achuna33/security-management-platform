import axios from 'axios';
import type { InternalAxiosRequestConfig } from 'axios';
import { ApiError, getToken, parseApiErrorBody } from './api';
import { isAuthBypassApiPath, redirectToLoginOnUnauthorized } from './authRedirect';
import { redirectToLicenseIfRequired } from './licenseGuard';

/**
 * 为所有 axios 请求附加 Bearer token，与 Spring Security JwtAuthenticationFilter 对齐。
 * 登录等页面使用 fetch，不受影响。
 */
axios.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  const token = getToken();
  if (token && config.headers) {
    config.headers.set('Authorization', `Bearer ${token}`);
  }
  return config;
});

axios.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error?.response?.status;
    const body = error?.response?.data;
    const requestUrl = String(error?.config?.url || '');
    let pathname = requestUrl;
    try {
      pathname = new URL(requestUrl, window.location.origin).pathname;
    } catch {
      pathname = requestUrl.split('?')[0];
    }

    if (status === 401 && pathname.startsWith('/api/') && !isAuthBypassApiPath(pathname)) {
      redirectToLoginOnUnauthorized();
      return Promise.reject(new ApiError('未授权，请重新登录', {
        status: 401,
        errorCode: 'UNAUTHORIZED',
      }));
    }
    if (status === 403 && redirectToLicenseIfRequired(body)) {
      return Promise.reject(new ApiError('系统未授权，请先上传 license', {
        status: 403,
        errorCode: 'LICENSE_REQUIRED',
      }));
    }
    if (typeof status === 'number' && body !== undefined) {
      return Promise.reject(parseApiErrorBody(body, status));
    }
    return Promise.reject(error);
  },
);
