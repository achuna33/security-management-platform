export interface MenuItem {
  text: string;
  icon: string;
  path?: string;
  permission?: string;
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
    title: '漏洞中心',
    items: [
      { text: '我的漏洞', icon: 'Assignment', path: '/vulnerabilities/my', roles: ['developer'] },
      { text: '仪表盘', icon: 'Dashboard', path: '/dashboard', permission: 'dashboard' },
      { text: '漏洞管理', icon: 'Security', path: '/vulnerabilities', permission: 'vulnerabilities' },
      { text: '漏洞审批', icon: 'Approval', path: '/vulnerability-approvals', permission: 'vulnerabilities' },
    ],
  },
  {
    title: '资产与项目',
    items: [
      { text: '审计项目', icon: 'Task', path: '/projects', permission: 'projects' },
      {
        text: '应用系统',
        icon: 'Domain',
        permission: 'systems',
        children: [
          {
            text: '应用系统列表',
            icon: 'Domain',
            path: '/systems',
            permission: 'systems',
          },
          {
            text: '业务线管理',
            icon: 'Business',
            path: '/systems/business-lines',
            permission: 'systems',
          },
        ],
      },
    ],
  },
  {
    title: '安全左移',
    items: [
      { text: '需求评审', icon: 'Description', path: '/requirements', permission: 'requirements' },
      {
        text: '安全设计模板',
        icon: 'Security',
        path: '/security-designs',
        permission: 'security-designs',
      },
      {
        text: '安全审计任务',
        icon: 'Assignment',
        path: '/security-audit-tasks',
        permission: 'security-audit-tasks',
      },
    ],
  },
  {
    title: '工具与协作',
    items: [
      { text: '事项管理', icon: 'Task', path: '/tasks', permission: 'tasks' },
      { text: '审计报告', icon: 'FileCopy', path: '/reports/create', permission: 'reports' },
      { text: 'AI 助手', icon: 'SmartToy', path: '/ai-assistant', permission: 'ai-assistant', disabled: true },
      { text: '个人文件夹', icon: 'Folder', path: '/files', permission: 'files' },
    ],
  },
  {
    title: '平台管理',
    items: [
      { text: '用户管理', icon: 'People', path: '/users', permission: 'users' },
      { text: '角色管理', icon: 'AdminPanelSettings', path: '/roles', permission: 'roles' },
      {
        text: '平台设置',
        icon: 'Settings',
        permission: 'system',
        children: [
          {
            text: 'OWASP Top 10',
            icon: 'BugReport',
            path: '/system/owasp-top10',
            permission: 'owasp-top10',
          },
          {
            text: 'SLA 策略',
            icon: 'Schedule',
            path: '/system/sla-policies',
            permission: 'system',
          },
          {
            text: '报告模板',
            icon: 'Description',
            path: '/system/templates',
            permission: 'templates',
          },
          {
            text: 'Coding 集成',
            icon: 'Settings',
            path: '/system/coding-config',
            permission: 'coding-config',
          },
          {
            text: '邮件通知',
            icon: 'Email',
            path: '/system/mail-config',
            permission: 'mail-config',
          },
          {
            text: '操作日志',
            icon: 'Article',
            path: '/logs',
            permission: 'logs',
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
