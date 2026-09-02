export const VULNERABILITY_VIEW_ALL_PERMISSION = 'vulnerabilities-view-all';

export const DISCOVERY_TYPES = [
  { value: '代码审计', label: '代码审计', permission: 'vulnerabilities-view-code-audit' },
  { value: '渗透测试', label: '渗透测试', permission: 'vulnerabilities-view-penetration-test' },
  { value: '监控分析', label: '监控分析', permission: 'vulnerabilities-view-monitoring' },
  { value: '漏洞扫描', label: '漏洞扫描', permission: 'vulnerabilities-view-scan' },
  { value: 'SCA 组件漏洞', label: 'SCA 组件漏洞', permission: 'vulnerabilities-view-sca' },
  { value: '其他', label: '其他', permission: 'vulnerabilities-view-other' },
] as const;

export const ALL_DISCOVERY_TYPE = '__all__';

export const ALL_DISCOVERY_TYPE_TAB = {
  value: ALL_DISCOVERY_TYPE,
  label: '全部来源',
  permission: VULNERABILITY_VIEW_ALL_PERMISSION,
} as const;

export const DISCOVERY_TYPE_TABS = [
  ALL_DISCOVERY_TYPE_TAB,
  ...DISCOVERY_TYPES,
] as const;

export const DISCOVERY_TYPE_TAB_PERMISSIONS = [
  VULNERABILITY_VIEW_ALL_PERMISSION,
  ...DISCOVERY_TYPES.map((item) => item.permission),
] as const;

export type DiscoveryTypeTab = typeof DISCOVERY_TYPE_TABS[number];

export const DEFAULT_DISCOVERY_TYPE = DISCOVERY_TYPES[0].value;
export const DEFAULT_DISCOVERY_TYPE_TAB = ALL_DISCOVERY_TYPE;

export function hasAnyDiscoveryTypeTabPermission(
  can: (code: string) => boolean,
  isSuperAdmin = false,
): boolean {
  if (isSuperAdmin) return true;
  return DISCOVERY_TYPE_TAB_PERMISSIONS.some((permission) => can(permission));
}

export function canViewDiscoveryTypeTab(
  tabValue: string,
  can: (code: string) => boolean,
  isSuperAdmin = false,
): boolean {
  if (isSuperAdmin) return true;
  if (tabValue === ALL_DISCOVERY_TYPE) {
    return can(VULNERABILITY_VIEW_ALL_PERMISSION) || !hasAnyDiscoveryTypeTabPermission(can, false);
  }
  const tab = DISCOVERY_TYPES.find((item) => item.value === tabValue);
  if (!tab) return false;
  if (!hasAnyDiscoveryTypeTabPermission(can, false)) {
    return true;
  }
  return can(tab.permission);
}

export function getVisibleDiscoveryTypeTabs(
  can: (code: string) => boolean,
  isSuperAdmin = false,
): DiscoveryTypeTab[] {
  if (isSuperAdmin || !hasAnyDiscoveryTypeTabPermission(can, false)) {
    return [...DISCOVERY_TYPE_TABS];
  }
  const tabs = DISCOVERY_TYPES.filter((item) => can(item.permission));
  if (can(VULNERABILITY_VIEW_ALL_PERMISSION)) {
    return [ALL_DISCOVERY_TYPE_TAB, ...tabs];
  }
  return tabs;
}

export function resolveDefaultDiscoveryTypeTab(
  can: (code: string) => boolean,
  isSuperAdmin = false,
  preferred?: string,
): string {
  const visibleTabs = getVisibleDiscoveryTypeTabs(can, isSuperAdmin);
  if (visibleTabs.length === 0) {
    return DEFAULT_DISCOVERY_TYPE_TAB;
  }
  if (preferred && visibleTabs.some((tab) => tab.value === preferred)) {
    return preferred;
  }
  return visibleTabs[0].value;
}
