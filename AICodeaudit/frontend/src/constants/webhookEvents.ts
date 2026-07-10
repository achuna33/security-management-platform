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

export interface WebhookEndpointRow {
  id: number;
  name: string;
  url: string;
  enabled: boolean;
  events: WebhookEventType[];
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
