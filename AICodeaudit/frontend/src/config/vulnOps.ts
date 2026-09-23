/** 漏洞运营子系统（code-audit-report-system）集成配置 */

export const VULN_OPS_APP_PREFIX = '/vuln-ops-app';
export const VULN_OPS_API_PREFIX = '/vuln-ops-api';
export const VULN_OPS_ROUTE_PREFIX = '/vuln-ops';

/** 开发环境子系统默认地址（可被 Vite 环境变量覆盖） */
export const VULN_OPS_DEV_APP_TARGET =
  import.meta.env.VITE_VULN_OPS_APP_URL || 'http://127.0.0.1:3000';
export const VULN_OPS_DEV_API_TARGET =
  import.meta.env.VITE_VULN_OPS_API_URL || 'http://127.0.0.1:8881';

export type VulnOpsNavItem = {
  key: string;
  label: string;
  path: string;
};

/** 主系统侧栏菜单项 → 子系统路由 */
export const VULN_OPS_NAV_ITEMS: VulnOpsNavItem[] = [
  { key: 'dashboard', label: '看板', path: '/dashboard' },
  { key: 'vulnerabilities', label: '漏洞台账', path: '/vulnerabilities' },
  { key: 'my-vulnerabilities', label: '我的漏洞', path: '/vulnerabilities/my' },
  { key: 'approvals', label: '审批管理', path: '/vulnerability-approvals' },
  { key: 'projects', label: '审计项目', path: '/projects' },
  { key: 'systems', label: '应用系统', path: '/systems' },
  { key: 'reports', label: '审计报告', path: '/reports' },
  { key: 'sla', label: 'SLA 策略', path: '/system/sla-policies' },
];

/** RBAC menuKey for each vuln-ops nav item */
export const VULN_OPS_MENU_KEY_BY_NAV_KEY: Record<string, string> = {
  dashboard: 'vuln_ops_dashboard',
  vulnerabilities: 'vuln_ops_vulnerabilities',
  'my-vulnerabilities': 'vuln_ops_my',
  approvals: 'vuln_ops_approvals',
  projects: 'vuln_ops_projects',
  systems: 'vuln_ops_systems',
  reports: 'vuln_ops_reports',
  sla: 'vuln_ops_sla',
};

export function toVulnOpsMenuKey(navKey: string): string {
  return VULN_OPS_MENU_KEY_BY_NAV_KEY[navKey] || `vuln_ops_${navKey}`;
}

/** 侧栏 RBAC menuKey 是否属于漏洞运营子系统 */
export function isVulnOpsMenuKey(menuKey: string): boolean {
  return menuKey === 'vuln_ops' || menuKey.startsWith('vuln_ops_');
}

/** 主系统路由是否进入漏洞运营嵌入页 */
export function isVulnOpsHostPath(path: string): boolean {
  return path === VULN_OPS_ROUTE_PREFIX || path.startsWith(`${VULN_OPS_ROUTE_PREFIX}/`);
}

export const VULN_OPS_INTEGRATION_REQUIRED_TIP =
  '请先在「平台设置 → 漏洞运营集成」中填写 API 地址、同步令牌并启用；漏洞运营平台侧也需配置相同的 integration.sast 同步令牌';

/** 集成已配置且状态加载完成，才允许进入漏洞运营菜单/页面 */
export function isVulnOpsIntegrationReady(loading: boolean, configured: boolean): boolean {
  return !loading && configured;
}

/** 侧栏与子入口是否应禁用（加载中或未配置均不可点） */
export function isVulnOpsNavigationBlocked(loading: boolean, configured: boolean): boolean {
  return loading || !configured;
}

export function toVulnOpsHostNavPath(navItem: VulnOpsNavItem): string {
  const sub = navItem.path.replace(/^\/+/, '');
  return `${VULN_OPS_ROUTE_PREFIX}/${sub}`;
}

export function toVulnOpsHostPath(subPath: string = ''): string {
  const normalized = subPath.replace(/^\/+/, '');
  return normalized ? `${VULN_OPS_ROUTE_PREFIX}/${normalized}` : VULN_OPS_ROUTE_PREFIX;
}

export function toVulnOpsEmbedSrc(subPath: string, searchParams?: URLSearchParams | string): string {
  const normalized = subPath.replace(/^\/+/, '') || 'dashboard';
  const params =
    typeof searchParams === 'string'
      ? new URLSearchParams(searchParams.startsWith('?') ? searchParams.slice(1) : searchParams)
      : new URLSearchParams(searchParams ? Array.from(searchParams.entries()) : []);
  params.set('embedded', '1');
  const query = params.toString();
  return `${VULN_OPS_APP_PREFIX}/${normalized}${query ? `?${query}` : ''}`;
}

export function extractVulnOpsSubPath(hostPathname: string): string {
  if (!hostPathname.startsWith(VULN_OPS_ROUTE_PREFIX)) {
    return 'dashboard';
  }
  const rest = hostPathname.slice(VULN_OPS_ROUTE_PREFIX.length).replace(/^\/+/, '');
  return rest || 'dashboard';
}

export function buildVulnOpsContextQuery(input: {
  projectId?: string | null;
  projectName?: string | null;
  systemId?: string | null;
  systemName?: string | null;
  taskId?: string | null;
}): URLSearchParams {
  const params = new URLSearchParams();
  if (input.projectId) params.set('sastProjectId', input.projectId);
  if (input.projectName) params.set('sastProjectName', input.projectName);
  if (input.systemId) params.set('sastSystemId', input.systemId);
  if (input.systemName) params.set('sastSystemName', input.systemName);
  if (input.taskId) params.set('sastTaskId', input.taskId);
  return params;
}
