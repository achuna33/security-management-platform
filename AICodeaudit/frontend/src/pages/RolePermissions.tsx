import React, { useEffect, useMemo, useState } from 'react';
import {
  Card, Col, Divider, message, Row, Tree, Checkbox, Button, Spin, Typography, Tooltip,
} from 'antd';
import {
  SaveOutlined, ReloadOutlined, LockOutlined, AppstoreOutlined, SafetyOutlined,
} from '@ant-design/icons';
import { get, post, put } from '../utils/api';
import { hasPermission } from '../utils/authz';
import { usePageStyles } from '../hooks/usePageStyles';
import { useBadgeStyles } from '../hooks/useBadgeStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Title, Text } = Typography;

type RoleItem       = { roleCode: string; roleName: string };
type MenuItem       = { menuKey: string; menuName: string; parentKey?: string; path: string };
type PermissionItem = { permissionCode: string; permissionName: string };
type RoleAuth       = { roleCode: string; menus: string[]; permissions: string[] };
type MenuTreeNode   = { key: string; title: React.ReactNode; children: MenuTreeNode[] };

const getGroup = (code: string) => {
  const prefix = code.split(':')[0] ?? 'other';
  const MAP: Record<string, string> = {
    user: '用户管理', role: '角色权限', project: '项目管理',
    task: '审计任务', vuln: '漏洞管理', sast: 'SAST 规则',
    system: '系统设置', repo: '代码仓库',
  };
  return MAP[prefix] ?? '其他';
};

const RolePermissions: React.FC = () => {
  const ps = usePageStyles();
  const bs = useBadgeStyles();
  const tokens = useThemeTokens();
  const [roles, setRoles]               = useState<RoleItem[]>([]);
  const [menus, setMenus]               = useState<MenuItem[]>([]);
  const [permissions, setPermissions]   = useState<PermissionItem[]>([]);
  const [selectedRole, setSelectedRole] = useState<string>('');
  const [checkedMenus, setCheckedMenus] = useState<string[]>([]);
  const [checkedPerms, setCheckedPerms] = useState<string[]>([]);
  const [loading, setLoading]           = useState(false);
  const [savingMenu, setSavingMenu]     = useState(false);
  const [savingPerm, setSavingPerm]     = useState(false);
  const canAssign = hasPermission('role:assign');

  const treeData = useMemo((): MenuTreeNode[] => {
    const map = new Map<string, MenuTreeNode>();
    menus.forEach((m) =>
      map.set(m.menuKey, {
        key: m.menuKey,
        title: (
          <span style={{ fontSize: 13 }}>
            <span style={{ fontWeight: 500, color: tokens.color.text.primary }}>{m.menuName}</span>
            <span style={{ color: tokens.color.text.tertiary, fontSize: 11, marginLeft: 6 }}>{m.path}</span>
          </span>
        ),
        children: [],
      })
    );
    const roots: MenuTreeNode[] = [];
    menus.forEach((m) => {
      const node = map.get(m.menuKey)!;
      if (m.parentKey && map.has(m.parentKey)) map.get(m.parentKey)!.children.push(node);
      else roots.push(node);
    });
    return roots;
  }, [menus, tokens]);

  const permGroups = useMemo(() => {
    const groups: Record<string, PermissionItem[]> = {};
    permissions.forEach((p) => {
      const g = getGroup(p.permissionCode);
      (groups[g] ??= []).push(p);
    });
    return groups;
  }, [permissions]);

  const loadBaseData = async () => {
    setLoading(true);
    try {
      const [roleData, menuData, permData] = await Promise.all([
        get<RoleItem[]>('/api/rbac/roles'),
        get<MenuItem[]>('/api/rbac/menus'),
        get<PermissionItem[]>('/api/rbac/permissions'),
      ]);
      setRoles(roleData);
      setMenus(menuData);
      setPermissions(permData);
      if (roleData.length > 0) setSelectedRole(roleData[0].roleCode);
    } catch {
      message.error('加载角色权限基础数据失败');
    } finally {
      setLoading(false);
    }
  };

  const loadRoleAuth = async (code: string) => {
    if (!code) return;
    setLoading(true);
    try {
      const auth = await get<RoleAuth>(`/api/rbac/roles/${encodeURIComponent(code)}/authorizations`);
      setCheckedMenus(auth.menus ?? []);
      setCheckedPerms(auth.permissions ?? []);
    } catch {
      message.error('加载角色授权失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadBaseData(); }, []);
  useEffect(() => { loadRoleAuth(selectedRole); }, [selectedRole]);

  const saveMenus = async () => {
    if (!selectedRole) return;
    setSavingMenu(true);
    try {
      await put(`/api/rbac/roles/${encodeURIComponent(selectedRole)}/menus`, { items: checkedMenus });
      message.success('菜单权限已保存');
    } catch { message.error('菜单权限保存失败'); }
    finally { setSavingMenu(false); }
  };

  const savePerms = async () => {
    if (!selectedRole) return;
    setSavingPerm(true);
    try {
      await put(`/api/rbac/roles/${encodeURIComponent(selectedRole)}/permissions`, { items: checkedPerms });
      message.success('操作权限已保存');
    } catch { message.error('操作权限保存失败'); }
    finally { setSavingPerm(false); }
  };

  const resetDefaults = async () => {
    if (!selectedRole) return;
    try {
      const auth = await post<RoleAuth>(
        `/api/rbac/roles/${encodeURIComponent(selectedRole)}/reset-defaults`, {}
      );
      setCheckedMenus(auth.menus ?? []);
      setCheckedPerms(auth.permissions ?? []);
      message.success('已恢复默认授权');
    } catch { message.error('恢复默认授权失败'); }
  };

  const currentRole = roles.find((r) => r.roleCode === selectedRole);

  return (
    <div style={{ padding: '24px' }}>

      {/* 页头 — 与 Projects.tsx / UserManagement.tsx 一致 */}
      <div style={{ marginBottom: 20 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={ps.pageHeaderIcon}>
              <LockOutlined style={{ fontSize: 20, color: tokens.color.primary }} />
            </div>
            <div>
              <Title level={4} style={{ fontWeight: 600, margin: 0, color: tokens.color.text.primary, lineHeight: 1.4 }}>
                角色权限配置
              </Title>
              <Text type="secondary" style={{ fontSize: 12 }}>
                为每个角色分配菜单访问权限与操作权限
              </Text>
            </div>
          </div>
        </div>
      </div>

      {/* 统计条 — 与 Projects.tsx 一致 */}
      <div style={{ display: 'flex', gap: 10, marginBottom: 16 }}>
        <div style={bs.statChip}>
          <span style={{ fontWeight: 600, color: tokens.color.primary }}>{checkedMenus.length}</span>
          <span>已授菜单</span>
        </div>
        <div style={bs.statChipSuccess}>
          <span style={{ fontWeight: 600, color: tokens.color.status.success }}>{checkedPerms.length}</span>
          <span>已授权限</span>
        </div>
      </div>

      <Card style={{ ...ps.card, marginBottom: 16 }}>
        <div style={{ fontSize: 12, color: tokens.color.text.tertiary, marginBottom: 10, fontWeight: 500 }}>当前角色</div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          {roles.map((role) => {
            const active = role.roleCode === selectedRole;
            return (
              <div
                key={role.roleCode}
                onClick={() => setSelectedRole(role.roleCode)}
                style={{
                  display: 'flex', alignItems: 'center', gap: 8,
                  padding: '7px 16px', borderRadius: 8, cursor: 'pointer',
                  border: active ? `1.5px solid ${tokens.color.primary}` : `1.5px solid ${tokens.color.border.subtle}`,
                  background: active ? tokens.color.interactive.selectedBg : tokens.color.bg.surface,
                  transition: 'border-color 0.15s, background 0.15s',
                }}
              >
                <span style={{ fontWeight: active ? 600 : 400, fontSize: 13, color: active ? tokens.color.primary : tokens.color.text.primary }}>
                  {role.roleName}
                </span>
                <span style={{ fontSize: 11, color: tokens.color.text.tertiary }}>{role.roleCode}</span>
              </div>
            );
          })}
          <Tooltip title={canAssign ? `恢复 ${currentRole?.roleName ?? ''} 的默认授权` : '无操作权限'}>
            <Button
              icon={<ReloadOutlined />}
              disabled={!canAssign || !selectedRole}
              onClick={resetDefaults}
              style={{ borderRadius: 8, marginLeft: 2 }}
            >
              恢复默认
            </Button>
          </Tooltip>
        </div>
      </Card>

      {/* 两栏主体 */}
      <Spin spinning={loading}>
        <Row gutter={16}>

          {/* 菜单权限 */}
          <Col xs={24} lg={12} style={{ marginBottom: 16 }}>
            <Card
              style={ps.card}
              styles={{ body: { padding: 0 } }}
              title={
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <AppstoreOutlined style={{ color: tokens.color.primary }} />
                  <span style={{ fontWeight: 600, fontSize: 14, color: tokens.color.text.primary }}>菜单权限</span>
                </div>
              }
              extra={
                <Button
                  type="primary"
                  icon={<SaveOutlined />}
                  size="small"
                  disabled={!canAssign}
                  loading={savingMenu}
                  onClick={saveMenus}
                  style={{ borderRadius: 6 }}
                >
                  保存
                </Button>
              }
            >
              <div style={{ padding: '12px 16px', minHeight: 320, maxHeight: 520, overflowY: 'auto' }}>
                {treeData.length > 0 ? (
                  <Tree
                    checkable
                    checkedKeys={checkedMenus}
                    treeData={treeData}
                    onCheck={(keys) => canAssign && setCheckedMenus(keys as string[])}
                    style={{ fontSize: 13 }}
                    defaultExpandAll
                  />
                ) : (
                  <div style={{ textAlign: 'center', color: tokens.color.text.tertiary, padding: '40px 0', fontSize: 13 }}>
                    暂无菜单数据
                  </div>
                )}
              </div>
            </Card>
          </Col>

          {/* 操作权限 */}
          <Col xs={24} lg={12} style={{ marginBottom: 16 }}>
            <Card
              style={ps.card}
              styles={{ body: { padding: 0 } }}
              title={
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <SafetyOutlined style={{ color: tokens.color.status.success }} />
                  <span style={{ fontWeight: 600, fontSize: 14, color: tokens.color.text.primary }}>操作权限</span>
                </div>
              }
              extra={
                <Button
                  type="primary"
                  icon={<SaveOutlined />}
                  size="small"
                  disabled={!canAssign}
                  loading={savingPerm}
                  onClick={savePerms}
                  style={{ borderRadius: 6 }}
                >
                  保存
                </Button>
              }
            >
              <div style={{ padding: '12px 16px', minHeight: 320, maxHeight: 520, overflowY: 'auto' }}>
                {Object.keys(permGroups).length > 0 ? (
                  Object.entries(permGroups).map(([group, items]) => (
                    <div key={group}>
                      <Divider orientation="left" orientationMargin={0} style={{ fontSize: 12, color: tokens.color.text.tertiary, margin: '8px 0' }}>
                        {group}
                      </Divider>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '4px 8px', marginBottom: 4 }}>
                        {items.map((perm) => {
                          const checked = checkedPerms.includes(perm.permissionCode);
                          return (
                            <div
                              key={perm.permissionCode}
                              onClick={() => {
                                if (!canAssign) return;
                                setCheckedPerms((prev) =>
                                  checked
                                    ? prev.filter((c) => c !== perm.permissionCode)
                                    : [...prev, perm.permissionCode]
                                );
                              }}
                              style={{
                                display: 'flex', alignItems: 'flex-start', gap: 6,
                                padding: '6px 8px', borderRadius: 6,
                                cursor: canAssign ? 'pointer' : 'not-allowed',
                                border: `1px solid ${checked ? tokens.color.interactive.selectedBorder : tokens.color.border.default}`,
                                background: checked ? tokens.color.interactive.selectedBg : tokens.color.bg.muted,
                                transition: 'border-color 0.15s, background 0.15s',
                              }}
                            >
                              <Checkbox
                                checked={checked}
                                disabled={!canAssign}
                                style={{ pointerEvents: 'none', flexShrink: 0, marginTop: 2 }}
                              />
                              <div style={{ minWidth: 0 }}>
                                <div style={{
                                  fontSize: 12, fontWeight: checked ? 500 : 400,
                                  color: checked ? tokens.color.primary : tokens.color.text.secondary,
                                  whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis',
                                }}>
                                  {perm.permissionName}
                                </div>
                                <div style={{ fontSize: 11, color: tokens.color.text.tertiary, fontFamily: 'monospace' }}>
                                  {perm.permissionCode}
                                </div>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  ))
                ) : (
                  <div style={{ textAlign: 'center', color: tokens.color.text.tertiary, padding: '40px 0', fontSize: 13 }}>
                    暂无权限数据
                  </div>
                )}
              </div>
            </Card>
          </Col>

        </Row>
      </Spin>
    </div>
  );
};

export default RolePermissions;
