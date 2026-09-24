export type UserAuthContext = {
  userId?: number;
  username?: string;
  role?: string;
  menus?: string[];
  permissions?: string[];
};

export const getStoredUser = (): UserAuthContext => {
  try {
    const raw = localStorage.getItem('user');
    if (!raw) return {};
    return JSON.parse(raw);
  } catch {
    return {};
  }
};

export const saveStoredUser = (user: UserAuthContext) => {
  localStorage.setItem('user', JSON.stringify(user));
};

export const clearAuthContext = () => {
  localStorage.removeItem('token');
  localStorage.removeItem('user');
};

export const getMenus = (): string[] => {
  const user = getStoredUser();
  return Array.isArray(user.menus) ? user.menus : [];
};

export const getPermissions = (): string[] => {
  const user = getStoredUser();
  return Array.isArray(user.permissions) ? user.permissions : [];
};

export const hasMenu = (menuKey?: string): boolean => {
  if (!menuKey) return true;
  return getMenus().includes(menuKey);
};

export const hasAnyMenu = (menuKeys: string[]): boolean => {
  if (!Array.isArray(menuKeys) || menuKeys.length === 0) return true;
  const menus = getMenus();
  return menuKeys.some((menuKey) => menus.includes(menuKey));
};

export const hasPermission = (permissionCode?: string): boolean => {
  if (!permissionCode) return true;
  return getPermissions().includes(permissionCode);
};

/** Agent 记录包含模型输入输出，沿用日志查看权限并要求对应菜单授权。 */
export const canViewAgentRecords = (): boolean => hasMenu('agent_records') && (
  getStoredUser().role?.toUpperCase() === 'SUPER_ADMIN'
  || getStoredUser().role?.toUpperCase() === 'ROLE_SUPER_ADMIN'
  || hasPermission('system:ai-logs:view')
  || hasPermission('system:logs:view')
);
