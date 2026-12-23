import { message } from 'antd';
import { createAuthHeaders } from './api';

/**
 * 设置域使用埋点（简化改造 T0）：面板访问（SETTINGS_PANEL_VIEW）与
 * 操作结果（SETTINGS_ACTION）两类事件，走 /api/system/ai-logs/client-events
 * 落 ai_audit_logs（scene = 面板 key），供「面板访问分布 / 配置错误率 /
 * 高级功能使用」等指标观察期取数。
 *
 * fire-and-forget：上报失败静默忽略，绝不打断设置主流程、不弹提示。
 */

export type SettingsUsageAction =
  | 'save'
  | 'test'
  | 'toggle'
  | 'batch-toggle'
  | 'restore-default'
  | 'import'
  | 'uninstall'
  | 'review'
  | 'export'
  | 'sync'
  | 'clear-binding'
  | 'delete';

type UsageResult = 'success' | 'failed';

const CLIENT_EVENT_ENDPOINT = '/api/system/ai-logs/client-events';

const reportUsageEvent = (payload: {
  eventType: 'SETTINGS_PANEL_VIEW' | 'SETTINGS_ACTION';
  scene: string;
  action?: SettingsUsageAction;
  result?: UsageResult;
  source?: string;
}) => {
  try {
    void fetch(CLIENT_EVENT_ENDPOINT, {
      method: 'POST',
      headers: createAuthHeaders(),
      body: JSON.stringify(payload),
      keepalive: true,
    }).catch(() => undefined);
  } catch {
    // 忽略：埋点不影响业务
  }
};

/** 面板访问：进入设置页与每次切换 tab 各报一次（source 区分导航/深链） */
export const reportSettingsPanelView = (panelKey: string, source = 'settings-nav') =>
  reportUsageEvent({ eventType: 'SETTINGS_PANEL_VIEW', scene: panelKey, source });

/** 操作结果上报：可单独调用（无 toast 的动作） */
export const reportSettingsAction = (
  panelKey: string,
  action: SettingsUsageAction,
  result: UsageResult,
) => reportUsageEvent({ eventType: 'SETTINGS_ACTION', scene: panelKey, action, result });

/**
 * 生效语义映射（简化改造 T4）：设置保存后到底何时生效，集中一处维护；
 * 保存类成功 toast 统一追加此处文案，消除「改了到底生效没」的评估鸿沟。
 */
export const SETTINGS_EFFECT_COPY: Record<string, string> = {
  'ai-providers': '后续审计任务立即按新绑定调用',
  'skill-engine': '采样参数对新发起的技能扫描生效',
  'audit-skills': '项目开关在下一次审计任务生效',
  'ai-mem-docs': '下一次审计任务生效',
  'code-store': '约 3 秒内热生效，无需重启后端',
  'upload-limit': '约 3 秒内生效，对之后的代码包上传与 URL 直链导入生效',
};

const withEffectCopy = (panelKey: string, action: SettingsUsageAction, content: string) =>
  action === 'save' && SETTINGS_EFFECT_COPY[panelKey]
    ? `${content} · ${SETTINGS_EFFECT_COPY[panelKey]}`
    : content;

/** 操作成功 toast：保存类自动追加生效语义，并上报 success */
export const toastSettingsSuccess = (
  panelKey: string,
  action: SettingsUsageAction,
  content: string,
) => {
  message.success(withEffectCopy(panelKey, action, content));
  reportSettingsAction(panelKey, action, 'success');
};

/** 操作失败 toast：上报 failed（驱动指标「配置错误率」取数） */
export const toastSettingsError = (
  panelKey: string,
  action: SettingsUsageAction,
  content: string,
) => {
  message.error(content);
  reportSettingsAction(panelKey, action, 'failed');
};

/** 弱失败（服务端返回但非错误级提示）：保持 warning 展示，同样计入 failed */
export const toastSettingsWarning = (
  panelKey: string,
  action: SettingsUsageAction,
  content: string,
) => {
  message.warning(content);
  reportSettingsAction(panelKey, action, 'failed');
};
