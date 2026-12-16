/**
 * 权限的用户可见名称：与后端权限目录的 permission_name 一致
 * （install/docker/sql/seed-rbac.sql、DataInitializer.seedPermission）。
 * 界面文案统一从这里取，避免同一个权限出现多种叫法——
 * `vulnerability:update_status` 此前同时被写成「更新漏洞状态 / 漏洞状态更新 / 漏洞状态修改」。
 */
export const UPDATE_STATUS_PERMISSION_NAME = '修改漏洞状态';
