/**
 * 侧边栏菜单配置 — menuKey 须与后端 RBAC menus 表保持一致。
 * 显示顺序由此文件控制；权限由登录返回的 menus[] 过滤。
 *
 * 以下菜单仅作路由权限控制，不在侧边栏展示（由工作流内跳转访问）：
 * projects、audit_tasks、defect_audit、taint_tracking、cpg_visualization
 */
import {
  VULN_OPS_NAV_ITEMS,
  toVulnOpsHostNavPath,
  toVulnOpsMenuKey,
} from './vulnOps';

export type AppMenuIconKey =
  | 'DashboardOutlined'
  | 'ThunderboltOutlined'
  | 'SecurityScanOutlined'
  | 'BlockOutlined'
  | 'CodeOutlined'
  | 'DatabaseOutlined'
  | 'SettingOutlined'
  | 'UserOutlined'
  | 'AuditOutlined'
  | 'ProfileOutlined'
  | 'ApartmentOutlined'
  | 'MonitorOutlined'
  | 'ApiOutlined'
  | 'FileProtectOutlined';

export type AppMenuConfigItem = {
  path: string;
  menuKey: string;
  label: string;
  icon: AppMenuIconKey;
  children?: AppMenuConfigItem[];
};

export type AppMenuSection = {
  title: string;
  items: AppMenuConfigItem[];
};

const VULN_OPS_MENU_CHILDREN: AppMenuConfigItem[] = VULN_OPS_NAV_ITEMS.map((item) => ({
  path: toVulnOpsHostNavPath(item),
  menuKey: toVulnOpsMenuKey(item.key),
  label: item.label,
  icon: 'ProfileOutlined' as AppMenuIconKey,
}));

export const APP_MENU_SECTIONS: AppMenuSection[] = [
  {
    title: '总览',
    items: [
      { path: '/', menuKey: 'dashboard', label: '仪表盘', icon: 'DashboardOutlined' },
      { path: '/ai-audit', menuKey: 'ai_audit', label: 'AI 审计', icon: 'ThunderboltOutlined' },
    ],
  },
  {
    title: '审计与扫描',
    items: [
      { path: '/vulnerabilities', menuKey: 'vulnerabilities', label: '扫描漏洞', icon: 'SecurityScanOutlined' },
      {
        path: toVulnOpsHostNavPath(VULN_OPS_NAV_ITEMS[0]),
        menuKey: 'vuln_ops',
        label: '漏洞运营',
        icon: 'FileProtectOutlined',
        children: VULN_OPS_MENU_CHILDREN,
      },
      { path: '/components', menuKey: 'component_risk', label: '组件风险', icon: 'BlockOutlined' },
    ],
  },
  {
    title: '研发资产',
    items: [
      { path: '/repositories', menuKey: 'repositories', label: '代码仓库', icon: 'CodeOutlined' },
      { path: '/relation-graph-query', menuKey: 'relation_graph_query', label: '关系图查询', icon: 'DatabaseOutlined' },
      { path: '/sast-rules', menuKey: 'sast_rules', label: 'SAST规则配置', icon: 'SecurityScanOutlined' },
      { path: '/env-variables', menuKey: 'env_variables', label: '环境变量', icon: 'SettingOutlined' },
    ],
  },
  {
    title: '管理中心',
    items: [
      { path: '/user-management', menuKey: 'user_management', label: '用户管理', icon: 'UserOutlined' },
      { path: '/role-permissions', menuKey: 'rbac_management', label: '角色权限', icon: 'AuditOutlined' },
      {
        path: '/system-management',
        menuKey: 'system_management',
        label: '系统管理',
        icon: 'SettingOutlined',
        children: [
          { path: '/system-management', menuKey: 'system_management_systems', label: '系统列表', icon: 'ProfileOutlined' },
          { path: '/system-management/business-lines', menuKey: 'business_line_management', label: '战队管理', icon: 'ApartmentOutlined' },
        ],
      },
      {
        path: '/system-monitor',
        menuKey: 'system_monitor',
        label: '系统监控',
        icon: 'MonitorOutlined',
        children: [
          { path: '/system-monitor/task-monitor', menuKey: 'system_monitor_task', label: '任务监控', icon: 'AuditOutlined' },
          { path: '/system-monitor/resource-monitor', menuKey: 'system_monitor_resource', label: '系统资源监控', icon: 'DatabaseOutlined' },
          { path: '/system-monitor/host-resource', menuKey: 'system_monitor_host', label: '主机资源', icon: 'DashboardOutlined' },
          { path: '/system-monitor/connection-status', menuKey: 'system_monitor_connection', label: '连接状态监控', icon: 'ApiOutlined' },
        ],
      },
      { path: '/settings', menuKey: 'settings', label: '系统设置', icon: 'SettingOutlined' },
    ],
  },
];

export const APP_MENU_CONFIG: AppMenuConfigItem[] = APP_MENU_SECTIONS.flatMap((section) => section.items);

/** 所有叶子菜单 menuKey，用于校验与 RBAC 配置对齐 */
export const ALL_APP_MENU_KEYS = APP_MENU_CONFIG.flatMap((item) =>
  item.children ? item.children.map((c) => c.menuKey).concat(item.menuKey) : [item.menuKey]
);
