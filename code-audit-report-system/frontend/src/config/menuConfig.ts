import {
  VULNERABILITY_APPROVAL_ANY_PERMISSIONS,
  VULNERABILITY_LIST_ANY_PERMISSIONS,
} from './vulnerabilityPermissions';

export interface MenuItem {
  text: string;
  icon: string;
  path?: string;
  permission?: string;
  /** Backend action permission required before showing/calling management pages. */
  actionPermission?: string;
  /** Show the item when the user owns at least one of these permissions. */
  anyPermissions?: string[];
  roles?: string[];
  /** 为 true 时菜单项可见但不可点击 */
  disabled?: boolean;
  children?: MenuItem[];
}

export interface MenuGroup {
  title: string;
  items: MenuItem[];
}

// 分组菜单配置
export const menuGroups: MenuGroup[] = [
  {
    title: '工作台',
    items: [
      { text: '仪表盘', icon: 'Dashboard', path: '/dashboard', permission: 'dashboard' },
    ],
  },
  {
    title: '安全人员工作区',
    items: [
      {
        text: '漏洞管理',
        icon: 'Security',
        path: '/vulnerabilities',
        permission: 'vulnerabilities',
        anyPermissions: [...VULNERABILITY_LIST_ANY_PERMISSIONS],
      },
      {
        text: '漏洞审批',
        icon: 'Approval',
        path: '/vulnerability-approvals',
        permission: 'vulnerability-approvals',
        anyPermissions: [...VULNERABILITY_APPROVAL_ANY_PERMISSIONS],
      },
      { text: '审计项目', icon: 'Task', path: '/projects', permission: 'projects' },
      {
        text: '安全审计任务',
        icon: 'Assignment',
        path: '/security-audit-tasks',
        permission: 'security-audit-tasks',
      },
      {
        text: '弱口令检测',
        icon: 'Key',
        path: '/password-audits',
        permission: 'password-audits',
        anyPermissions: [
          'password-audits',
          'password-audits-create',
          'password-audits-cancel',
          'password-audits-export',
        ],
      },
      { text: '审计报告', icon: 'FileCopy', path: '/reports', permission: 'reports' },
    ],
  },
  {
    title: '需求人员工作区',
    items: [
      { text: '需求评审', icon: 'Description', path: '/requirements', permission: 'requirements' },
      { text: '数据分类分级知识库', icon: 'Article', path: '/requirements/data-classification', permission: 'requirements' },
      {
        text: '资产管理',
        icon: 'Domain',
        permission: 'systems',
        children: [
          {
            text: '应用系统列表',
            icon: 'Domain',
            path: '/systems',
            permission: 'systems-list',
          },
          {
            text: '主机资产',
            icon: 'Database',
            path: '/assets/hosts',
            permission: 'host-assets-list',
          },
          {
            text: '业务线管理',
            icon: 'Business',
            path: '/systems/business-lines',
            permission: 'business-lines',
            roles: ['super_admin'],
          },
        ],
      },
    ],
  },
  {
    title: '开发人员工作区',
    items: [
      { text: '我的漏洞', icon: 'Assignment', path: '/vulnerabilities/my', permission: 'vulnerabilities-my' },
    ],
  },
  {
    title: '公共协作',
    items: [
      { text: '事项管理', icon: 'Task', path: '/tasks', permission: 'tasks' },
      { text: '个人文件夹', icon: 'Folder', path: '/files', permission: 'files' },
      { text: 'AI 助手', icon: 'SmartToy', path: '/ai-assistant', permission: 'ai-assistant', disabled: true },
    ],
  },
  {
    title: '平台管理',
    items: [
      {
        text: '用户管理',
        icon: 'People',
        path: '/users',
        permission: 'users',
        actionPermission: 'users-manage',
      },
      {
        text: '角色管理',
        icon: 'AdminPanelSettings',
        path: '/roles',
        permission: 'roles',
        actionPermission: 'roles-manage',
      },
      {
        text: '平台设置',
        icon: 'Settings',
        permission: 'system',
        children: [
          {
            text: '安全规则库',
            icon: 'Security',
            path: '/system/security-rules',
            anyPermissions: ['security-designs', 'password-dictionary-manage'],
          },
          {
            text: '业务规则配置',
            icon: 'Schedule',
            path: '/system/business-rules',
            anyPermissions: ['sla-policies-manage', 'vuln-tags-manage', 'templates-manage'],
          },
          {
            text: '集成与通知',
            icon: 'Settings',
            path: '/system/integrations',
            anyPermissions: ['sast-integration-config-manage', 'mail-config-manage'],
          },
          {
            text: '操作日志',
            icon: 'Article',
            path: '/logs',
            permission: 'logs',
            actionPermission: 'logs-view',
          },
        ],
      },
    ],
  },
];

// 扁平化菜单，供权限提取与兼容引用
export const menuItems: MenuItem[] = menuGroups.flatMap((group) => group.items);

export const extractPermissionsFromMenu = (
  items: MenuItem[]
): {
  id: number;
  name: string;
  code: string;
  path: string;
  parentCode: string;
  orderNum: number;
  icon: string;
}[] => {
  const permissions: {
    id: number;
    name: string;
    code: string;
    path: string;
    parentCode: string;
    orderNum: number;
    icon: string;
  }[] = [];
  let id = 1;

  const traverse = (menuItems: MenuItem[], parentCode: string = 'root', orderNum: number = 0) => {
    menuItems.forEach((item, index) => {
      if (item.permission) {
        permissions.push({
          id: id++,
          name: item.text,
          code: item.permission,
          path: item.path || '',
          parentCode,
          orderNum: orderNum * 100 + index,
          icon: item.icon,
        });

        if (item.children && item.children.length > 0) {
          traverse(item.children, item.permission, orderNum * 100 + index);
        }
      }
    });
  };

  traverse(items);
  return permissions;
};

export const permissionList = extractPermissionsFromMenu(menuItems);
