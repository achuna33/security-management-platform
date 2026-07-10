import {
  buildVulnOpsContextQuery,
  toVulnOpsHostPath,
  VULN_OPS_ROUTE_PREFIX,
} from '../config/vulnOps';

export type VulnOpsNavigationContext = {
  projectId?: string | null;
  projectName?: string | null;
  systemId?: string | null;
  systemName?: string | null;
  taskId?: string | null;
  /** 子系统内目标页，如 /vulnerabilities */
  targetPath?: string;
};

export function buildVulnOpsUrl(context: VulnOpsNavigationContext = {}): string {
  const targetPath = (context.targetPath || '/vulnerabilities').replace(/^\/+/, '');
  const params = buildVulnOpsContextQuery(context);
  const query = params.toString();
  return `${toVulnOpsHostPath(targetPath)}${query ? `?${query}` : ''}`;
}

export function isVulnOpsRoute(pathname: string): boolean {
  return pathname === VULN_OPS_ROUTE_PREFIX || pathname.startsWith(`${VULN_OPS_ROUTE_PREFIX}/`);
}

export function resolveVulnOpsMenuSelectedKey(pathname: string): string {
  if (!isVulnOpsRoute(pathname)) {
    return pathname;
  }
  const rest = pathname.slice(VULN_OPS_ROUTE_PREFIX.length).replace(/^\/+/, '') || 'dashboard';
  const firstSegment = rest.split('/')[0];
  const mapping: Record<string, string> = {
    dashboard: `${VULN_OPS_ROUTE_PREFIX}/dashboard`,
    vulnerabilities: `${VULN_OPS_ROUTE_PREFIX}/vulnerabilities`,
    'vulnerability-approvals': `${VULN_OPS_ROUTE_PREFIX}/vulnerability-approvals`,
    projects: `${VULN_OPS_ROUTE_PREFIX}/projects`,
    systems: `${VULN_OPS_ROUTE_PREFIX}/systems`,
    system: `${VULN_OPS_ROUTE_PREFIX}/system/sla-policies`,
  };
  if (rest.startsWith('system/')) {
    return `${VULN_OPS_ROUTE_PREFIX}/system/sla-policies`;
  }
  if (rest.startsWith('vulnerabilities/my')) {
    return `${VULN_OPS_ROUTE_PREFIX}/vulnerabilities/my`;
  }
  if (rest.startsWith('vulnerabilities/')) {
    return `${VULN_OPS_ROUTE_PREFIX}/vulnerabilities`;
  }
  return mapping[firstSegment] || `${VULN_OPS_ROUTE_PREFIX}/${rest}`;
}
