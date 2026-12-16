/**
 * 入口巡检「采信 / 驳回」的纯逻辑：权限键、理由校验、接口错误码 → 用户可读文案。
 * 接口按后端契约编码；后端未上线时（404/405）给出可读提示，不用假数据兜底。
 */
import { UPDATE_STATUS_PERMISSION_NAME } from '../../utils/permissionDisplay';


/** 处置入口巡检发现所需的权限键（与漏洞状态变更同一权限） */
export const PATROL_DISPOSITION_PERMISSION = 'vulnerability:update_status';

/** 驳回理由长度上限（后端契约：≤500 字） */
export const REJECT_REASON_MAX = 500;

export type PatrolDisposition = 'adopted' | 'rejected';

export interface RejectReasonValidation {
  valid: boolean;
  /** 校验失败时的提示；通过时为空串 */
  error: string;
}

/** 驳回理由校验：必填、去首尾空白后不超过上限 */
export function validateRejectReason(reason: string): RejectReasonValidation {
  const trimmed = (reason ?? '').trim();
  if (!trimmed) {
    return { valid: false, error: '请填写驳回理由' };
  }
  if (trimmed.length > REJECT_REASON_MAX) {
    return { valid: false, error: `驳回理由不能超过 ${REJECT_REASON_MAX} 字（当前 ${trimmed.length} 字）` };
  }
  return { valid: true, error: '' };
}

interface HttpLikeError {
  status?: number;
  message?: string;
}

/**
 * 采信 / 驳回失败 → 用户可读文案。
 * 404 结果不存在（含后端接口尚未上线时网关返回的 404/405）；409 结论已不可处置；403 没有权限。
 */
export function describePatrolDispositionError(error: unknown): string {
  const status = (error as HttpLikeError | null)?.status;
  const serverMessage = (error as HttpLikeError | null)?.message?.trim();
  if (status === 403) {
    return `没有处置权限：需要「${UPDATE_STATUS_PERMISSION_NAME}」权限`;
  }
  if (status === 409) {
    return '该入口的结论已不是「Agent 确认」或「需人工复核」，无需再处置；请刷新后查看最新结论';
  }
  if (status === 404 || status === 405) {
    return '处置接口暂不可用或该巡检结果不存在：入口巡检的采信 / 驳回功能可能尚未部署，或结果已被新批次替换。请联系管理员确认后重试';
  }
  return `处置失败：${serverMessage || '请稍后重试'}`;
}

/**
 * 服务端结果行的处置状态（dispositionStatus，后端 EntryPatrolTriageService#enrichDispositionStatus
 * 按关联台账/快照行的当前状态回显）→ 采信 / 驳回徽标口径：
 * confirmed=已采信（采信后台账/快照为已确认）、false_positive=已驳回；
 * open / 空 / 其他处置（风险接受、忽略、修复中…）不转成采信/驳回徽标。
 */
export function dispositionFromServerStatus(status: string | null | undefined): PatrolDisposition | null {
  const normalized = (status ?? '').trim().toLowerCase();
  if (normalized === 'confirmed') {
    return 'adopted';
  }
  if (normalized === 'false_positive') {
    return 'rejected';
  }
  return null;
}
