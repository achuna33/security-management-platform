import { ApiError } from '../../../utils/api';

/**
 * 处置 / 台账请求失败时给人看的原因。
 *
 * 台账接口失败时控制器返回空 body，前端拿不到 message，所以按状态码给可读文案；
 * 403 一律是「没有处置权限」（后端对无权限的写请求返回 403）。
 */
export const describeSubmitError = (error: unknown, fallback = '请求失败'): string => {
  const status =
    error instanceof ApiError ? error.status : (error as { status?: number } | null)?.status;
  const errorCode = error instanceof ApiError ? error.errorCode : undefined;
  const raw = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  // 同为 403，但这是「系统未授权」而不是「没有处置权限」
  if (status === 403 && errorCode !== 'LICENSE_REQUIRED') return '没有处置权限';
  if (status === 404) return '台账接口暂不可用（404）：后端尚未提供该接口，或台账记录不存在';
  if (status === 401) return '登录已过期，请重新登录';
  if (status === 409) return raw && !/^API请求失败/.test(raw) ? raw : '状态已被他人更新，请刷新后重试';
  const generic = /^API请求失败: \d+$/.test(raw);
  if (raw && !generic) return raw;
  if (status != null) return `${fallback}（HTTP ${status}），请稍后重试`;
  return `${fallback}，请稍后重试`;
};
