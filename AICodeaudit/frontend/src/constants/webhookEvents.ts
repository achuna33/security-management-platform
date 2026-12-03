/** Webhook 事件类型（与后端 ScanTaskWebhookNotifier 对齐） */
export const WEBHOOK_EVENT_OPTIONS = [
  {
    value: 'scan.task.completed',
    label: '扫描成功',
    description: 'SAST / CodeQL 任务成功完成并落库',
    color: 'success',
  },
  {
    value: 'scan.task.failed',
    label: '扫描失败',
    description: '任务失败或超时',
    color: 'error',
  },
  {
    value: 'scan.task.cancelled',
    label: '扫描取消',
    description: '用户或系统取消任务',
    color: 'default',
  },
  {
    value: 'vulnerability.high_found',
    label: '发现高危漏洞',
    description: '本次扫描新增 CRITICAL / HIGH 级别问题',
    color: 'red',
  },
  {
    value: 'vulnerability.threshold_exceeded',
    label: '门禁未通过',
    description: 'CI 门禁或项目策略判定未通过',
    color: 'orange',
  },
] as const;

export type WebhookEventType = (typeof WEBHOOK_EVENT_OPTIONS)[number]['value'];

/**
 * 运维告警事件（TODO-241 / OPS-06）：后端 AlertWebhookNotifier 会派发这两类事件，
 * 但此前界面的事件目录里没有，经界面创建的端点永远订阅不到告警。
 * 告警不归属项目、含引擎实例等内部运行信息，只开放给系统级端点，不在个人 Webhook 里提供。
 */
export const WEBHOOK_OPS_EVENT_OPTIONS = [
  {
    value: 'ops.alert.triggered',
    label: '告警触发',
    description: '运维告警触发，以及持续未恢复时的重复通知（引擎离线、队列积压、降级率超标、补码内容库导入失败等）',
    color: 'volcano',
  },
  {
    value: 'ops.alert.resolved',
    label: '告警恢复',
    description: '运维告警恢复正常',
    color: 'green',
  },
] as const;

export type WebhookOpsEventType = (typeof WEBHOOK_OPS_EVENT_OPTIONS)[number]['value'];

/** 系统级端点（平台设置 → Webhook 通知）可选的全部事件 = 扫描类 + 运维告警类。 */
export const WEBHOOK_SYSTEM_EVENT_OPTIONS = [...WEBHOOK_EVENT_OPTIONS, ...WEBHOOK_OPS_EVENT_OPTIONS] as const;

export type WebhookSystemEventType = (typeof WEBHOOK_SYSTEM_EVENT_OPTIONS)[number]['value'];

export interface WebhookEndpointRow {
  id: number;
  name: string;
  url: string;
  enabled: boolean;
  events: Array<WebhookEventType | WebhookOpsEventType>;
  projectId?: number | null;
  secretMasked?: string;
  lastDeliveryAt?: string;
  lastDeliveryStatus?: string;
}

export interface WebhookDeliveryRow {
  id: number;
  endpointName?: string;
  eventType: string;
  responseStatus?: number;
  durationMs?: number;
  status: string;
  createdAt?: string;
}

export interface ProjectOption {
  id: number;
  name: string;
}
