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
  const user = getStoredUser();
  const role = (user.role || '').toLowerCase();
  if (role === 'super_admin' || role === 'admin') return true;
  return getMenus().includes(menuKey);
};

export const hasPermission = (permissionCode?: string): boolean => {
  if (!permissionCode) return true;
  const user = getStoredUser();
  const role = (user.role || '').toLowerCase();
  if (role === 'super_admin' || role === 'admin') return true;
  return getPermissions().includes(permissionCode);
};
