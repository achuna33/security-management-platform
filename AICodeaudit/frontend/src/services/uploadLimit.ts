/**
 * 代码包大小上限 API 服务层：后端按「平台设置 → 上传限制」给出当前生效值
 * （见 backend UploadLimitController）。上传页据此预检、设置页据此回显并限定可调范围。
 */
import { get } from '../utils/api';

export interface UploadLimitResponse {
  /** 系统设置键；保存时走 PUT /api/system-settings/batch */
  settingKey: string;
  /** 当前生效的代码包大小上限（MB，整数） */
  maxSizeMb: number;
  maxSizeBytes: number;
  /** 硬上限（MB）：来自启动期的 multipart 配置，是设置项可调范围的上界 */
  hardLimitMb: number;
}

export const fetchUploadLimit = (): Promise<UploadLimitResponse> =>
  get<UploadLimitResponse>('/api/system/upload-limit');
