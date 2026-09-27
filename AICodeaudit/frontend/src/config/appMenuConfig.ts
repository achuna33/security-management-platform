/**
 * 侧边栏菜单配置 — menuKey 须与后端 RBAC menus 表保持一致。
 * 显示顺序由此文件控制；权限由登录返回的 menus[] 过滤。
 *
 * 以下菜单仅作路由权限控制，不在侧边栏展示（由工作流内跳转访问）：
 * projects、audit_tasks、defect_audit、cpg_visualization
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
  | 'FileProtectOutlined'
  | 'EnvironmentOutlined';

export type AppMenuConfigItem = {
  path: string;
  menuKey: string;
  label: string;
  icon: AppMenuIconKey;
  /** 侧栏可见性：任一 menuKey 命中即展示（用于合并后的复合入口） */
  anyMenuKeys?: string[];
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
      { path: '/batch-audit', menuKey: 'ai_audit', label: '全量审计', icon: 'ThunderboltOutlined' },
    ],
  },
  {
    title: '审计与扫描',
    items: [
      { path: '/vulnerabilities', menuKey: 'vulnerabilities', label: '扫描漏洞', icon: 'SecurityScanOutlined' },
      { path: '/agent-records', menuKey: 'agent_records', label: 'Agent 记录', icon: 'ProfileOutlined' },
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
      { path: '/sast-rules', menuKey: 'sast_rules', label: 'SAST 规则中心', icon: 'SecurityScanOutlined' },
    ],
  },
  // 原「管理中心」拆为三段：谁能进 / 管哪些应用 / 平台怎么跑
  {
    title: '身份与权限',
    items: [
      {
        path: '/identity-access',
        menuKey: 'user_management',
        anyMenuKeys: ['user_management', 'rbac_management'],
        label: '用户与权限',
        icon: 'UserOutlined',
      },
    ],
  },
  {
    // 扁平化：分区标题已表达「应用组织」，不再套一层「应用管理」
    title: '应用组织',
    items: [
      { path: '/system-management', menuKey: 'system_management_systems', label: '应用列表', icon: 'ProfileOutlined' },
      { path: '/system-management/business-lines', menuKey: 'business_line_management', label: '业务线管理', icon: 'ApartmentOutlined' },
    ],
  },
  {
    title: '运维与配置',
    items: [
      {
        // 侧栏扁平：一个入口进遥测工作台；子权限仍由 RBAC 勾选
        path: '/system-monitor',
        menuKey: 'system_monitor',
        anyMenuKeys: [
          'system_monitor',
          'system_monitor_task',
          'system_monitor_resource',
          'system_monitor_host',
          'system_monitor_connection',
        ],
        label: '运维监控',
        icon: 'MonitorOutlined',
      },
      { path: '/settings', menuKey: 'settings', label: '平台设置', icon: 'SettingOutlined' },
      { path: '/env-variables', menuKey: 'env_variables', label: '环境变量', icon: 'EnvironmentOutlined' },
    ],
  },
];

export const APP_MENU_CONFIG: AppMenuConfigItem[] = APP_MENU_SECTIONS.flatMap((section) => section.items);

/**
 * 侧栏不展示、但仍参与后端 RBAC 树的父级 menuKey。
 * system_management：历史父节点，角色仍可能勾选；侧栏已改为直接展示其子项。
 */
export const RBAC_PARENT_MENU_KEYS = ['system_management'] as const;

/** 侧栏已合并、RBAC 仍单独勾选的 menuKey */
export const RBAC_SIDEBAR_ONLY_MENU_KEYS = [
  'rbac_management',
  'system_monitor_task',
  'system_monitor_resource',
  'system_monitor_host',
  'system_monitor_connection',
] as const;

/** 所有菜单 menuKey，用于校验与 RBAC 配置对齐 */
export const ALL_APP_MENU_KEYS = [
  ...APP_MENU_CONFIG.flatMap((item) =>
    item.children ? item.children.map((c) => c.menuKey).concat(item.menuKey) : [item.menuKey]
  ),
  ...RBAC_PARENT_MENU_KEYS,
  ...RBAC_SIDEBAR_ONLY_MENU_KEYS,
];
