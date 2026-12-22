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
  localStorage.removeItem('tokenExpiresAt');
};

/** Token 到期时间戳（ms）：登录响应 expiresInSeconds 换算，供到期预判/展示。 */
export const saveTokenExpiry = (expiresInSeconds?: number | null) => {
  if (typeof expiresInSeconds === 'number' && expiresInSeconds > 0) {
    localStorage.setItem('tokenExpiresAt', String(Date.now() + expiresInSeconds * 1000));
  } else {
    localStorage.removeItem('tokenExpiresAt');
  }
};

export const getTokenExpiresAt = (): number | null => {
  const raw = localStorage.getItem('tokenExpiresAt');
  if (!raw) return null;
  const value = Number(raw);
  return Number.isFinite(value) ? value : null;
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

/** 是否超级管理员（按登录态里的角色判断；与后端 ROLE_SUPER_ADMIN 对应）。 */
export const isSuperAdmin = (): boolean => {
  const role = getStoredUser().role?.toUpperCase();
  return role === 'SUPER_ADMIN' || role === 'ROLE_SUPER_ADMIN';
};

/** 系统日志（/api/system/logs）查看权限，与后端 SystemLogController 的 @PreAuthorize 对齐。 */
export const canViewSystemLogs = (): boolean =>
  isSuperAdmin() || hasPermission('system:logs:view');

/** AI 审计日志含运维细节（操作者/模型/错误），与系统日志同查看权限。 */
export const canViewAiAuditLogs = (): boolean =>
  isSuperAdmin() || hasPermission('system:ai-logs:view') || hasPermission('system:logs:view');

/** Agent 记录包含模型输入输出，沿用日志查看权限并要求对应菜单授权。 */
export const canViewAgentRecords = (): boolean => hasMenu('agent_records') && canViewAiAuditLogs();

/** 模型供应商密钥明文查看通道仅 SUPER_ADMIN（与后端 /ai-providers/{id}/key 的 @PreAuthorize 对齐）。 */
export const canRevealAiProviderKey = (): boolean => isSuperAdmin();

/** 清空系统数据（任务/阶段事件/漏洞等）通道（与后端 ClearDataController 类级 @PreAuthorize 对齐）。 */
export const canClearSystemData = (): boolean =>
  isSuperAdmin() || hasPermission('perm:system:data:clear');
