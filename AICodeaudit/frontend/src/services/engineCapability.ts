/**
 * 引擎能力可用性 API 服务层：后端按「引擎注册状态 × 派发通道」给出唯一判据
 * （见 backend EngineCapabilityService），能力选择入口（项目配置 / 批量扫描模板）
 * 据此禁用未注册或离线的引擎，不再只依赖前端静态映射。
 */
import { get } from '../utils/api';

// ---------------- 类型 ----------------

export type EngineCapabilityState =
  /** 注册表有在线实例 */
  | 'ONLINE'
  /** 本地 CLI 通道（worker 脚本与运行时齐备，按需拉起，无需注册） */
  | 'LOCAL'
  /** 注册表未在收心跳，按静态派发配置判定（未经注册表验证） */
  | 'STATIC'
  /** 内置引擎，随主服务 */
  | 'BUILT_IN'
  /** 已注册，但在册实例全部离线 */
  | 'OFFLINE'
  /** 未注册 */
  | 'UNREGISTERED'
  /** 注册表未在收心跳且未配置任何派发通道 */
  | 'NOT_CONFIGURED';

export interface EngineCapability {
  engineCode: string;
  engineName: string;
  state: EngineCapabilityState;
  available: boolean;
  /** 注册表在册实例数（ONLINE + OFFLINE） */
  totalInstances: number;
  onlineInstances: number;
}

export interface LanguageCapability {
  language: string;
  engineCode: string;
  engineName: string;
  state: EngineCapabilityState;
  available: boolean;
}

export interface EngineCapabilitiesResponse {
  /** false = 注册表未在收心跳，本次可用性按静态派发配置判定 */
  registryOperational: boolean;
  checkedAt: string;
  engines: EngineCapability[];
  languages: LanguageCapability[];
}

// ---------------- 查询 ----------------

export const fetchEngineCapabilities = (): Promise<EngineCapabilitiesResponse> =>
  get<EngineCapabilitiesResponse>('/api/system-monitor/engines/capabilities');
