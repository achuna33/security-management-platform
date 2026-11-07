import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Button,
  Checkbox,
  Divider,
  Form,
  Input,
  message,
  Modal,
  Popconfirm,
  Select,
  Space,
  Spin,
  Tooltip,
  Tree,
  Typography,
} from 'antd';
import {
  AppstoreOutlined,
  DeleteOutlined,
  EditOutlined,
  LockOutlined,
  PlusOutlined,
  ReloadOutlined,
  SafetyOutlined,
  SaveOutlined,
} from '@ant-design/icons';
import { del, get, post, put } from '../utils/api';
import { hasPermission } from '../utils/authz';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Title, Text } = Typography;

type RoleItem = {
  roleCode: string;
  roleName: string;
  builtIn?: boolean;
  userCount?: number;
};
type MenuItem = { menuKey: string; menuName: string; parentKey?: string; path: string };
type PermissionItem = { permissionCode: string; permissionName: string };
type RoleAuth = { roleCode: string; menus: string[]; permissions: string[] };
type MenuTreeNode = { key: string; title: React.ReactNode; children: MenuTreeNode[] };
type RoleFormValues = { roleCode: string; roleName: string; copyFromRoleCode?: string };

const getErrorMessage = (error: unknown, fallback: string) =>
  error instanceof Error && error.message ? error.message : fallback;

const getGroup = (code: string) => {
  const prefix = code.split(':')[0] ?? 'other';
  const MAP: Record<string, string> = {
    user: '用户',
    role: '角色与授权',
    project: '项目管理',
    task: '审计任务',
    vuln: '漏洞管理',
    sast: 'SAST 规则',
    system: '平台设置',
    repo: '代码仓库',
  };
  return MAP[prefix] ?? '其他';
};

/**
 * 后端存储的菜单授权含补全的父节点；级联模式的受控 checkedKeys 若直接含父节点，
 * 会把其下未授权的子菜单也级联显示为选中。因此回显时只保留"整棵子树全选"的父节点，
 * 部分选中的父节点交给 antd 自动推导为半选状态。
 */
const toDisplayCheckedMenus = (storedKeys: string[], menus: MenuItem[]): string[] => {
  const stored = new Set(storedKeys);
  const childrenOf = new Map<string, MenuItem[]>();
  menus.forEach((m) => {
    if (!m.parentKey) return;
    const siblings = childrenOf.get(m.parentKey) ?? [];
    siblings.push(m);
    childrenOf.set(m.parentKey, siblings);
  });
  const isSubtreeChecked = (key: string): boolean => {
    const children = childrenOf.get(key) ?? [];
    if (children.length === 0) return true;
    return children.every((child) => stored.has(child.menuKey) && isSubtreeChecked(child.menuKey));
  };
  return storedKeys.filter((key) => isSubtreeChecked(key));
};

type RolePermissionsProps = {
  /** 嵌入「用户与权限」统一页，不渲染独立页头 */
  embedded?: boolean;
};

const RolePermissions: React.FC<RolePermissionsProps> = ({ embedded = false }) => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const [roleForm] = Form.useForm<RoleFormValues>();
  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [menus, setMenus] = useState<MenuItem[]>([]);
  const [permissions, setPermissions] = useState<PermissionItem[]>([]);
  const [selectedRole, setSelectedRole] = useState<string>('');
  const [checkedMenus, setCheckedMenus] = useState<string[]>([]);
  const [checkedPerms, setCheckedPerms] = useState<string[]>([]);
  const [baseLoading, setBaseLoading] = useState(false);
  const [authLoading, setAuthLoading] = useState(false);
  const [savingMenu, setSavingMenu] = useState(false);
  const [savingPerm, setSavingPerm] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [roleModalOpen, setRoleModalOpen] = useState(false);
  const [editingRole, setEditingRole] = useState<RoleItem | null>(null);
  const [roleSaving, setRoleSaving] = useState(false);
  const [expandedMenus, setExpandedMenus] = useState<string[]>([]);
  const authRequestId = useRef(0);
  /** 异步保存/加载响应回来时校验角色未被切换，防止把 A 角色的授权写到 B 角色。 */
  const selectedRoleRef = useRef(selectedRole);
  useEffect(() => {
    selectedRoleRef.current = selectedRole;
  }, [selectedRole]);
  const canAssign = hasPermission('role:assign');
  const currentRole = roles.find((r) => r.roleCode === selectedRole);
  const isSuperAdmin = selectedRole === 'SUPER_ADMIN';
  const canEditAuth = canAssign && !isSuperAdmin && Boolean(selectedRole);
  const canDeleteCurrent =
    canAssign && Boolean(currentRole) && !currentRole?.builtIn && (currentRole?.userCount ?? 0) === 0;
  /** 保存/重置进行中锁定角色切换，避免响应回来时面板已切到其他角色。 */
  const roleSwitchLocked = savingMenu || savingPerm || resetting;

  const treeData = useMemo((): MenuTreeNode[] => {
    const map = new Map<string, MenuTreeNode>();
    menus.forEach((m) =>
      map.set(m.menuKey, {
        key: m.menuKey,
        title: (
          <span style={{ fontSize: 13 }}>
            <span style={{ fontWeight: 500, color: tokens.color.text.primary }}>{m.menuName}</span>
            <span style={{ color: tokens.color.text.tertiary, fontSize: 11, marginLeft: 6 }}>
              {m.path}
            </span>
          </span>
        ),
        children: [],
      }),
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

  const loadBaseData = useCallback(async (preferredRoleCode?: string) => {
    setBaseLoading(true);
    try {
      const [roleData, menuData, permData] = await Promise.all([
        get<RoleItem[]>('/api/rbac/roles'),
        get<MenuItem[]>('/api/rbac/menus'),
        get<PermissionItem[]>('/api/rbac/permissions'),
      ]);
      setRoles(roleData);
      setMenus(menuData);
      setPermissions(permData);
      setSelectedRole((previousRole) =>
        preferredRoleCode && roleData.some((role) => role.roleCode === preferredRoleCode)
          ? preferredRoleCode
          : roleData.find((role) => role.roleCode === previousRole)?.roleCode || roleData[0]?.roleCode || '',
      );
    } catch (error) {
      message.error(getErrorMessage(error, '加载角色权限基础数据失败'));
    } finally {
      setBaseLoading(false);
    }
  }, []);

  const loadRoleAuth = useCallback(async (code: string) => {
    if (!code) {
      setCheckedMenus([]);
      setCheckedPerms([]);
      return;
    }
    const requestId = ++authRequestId.current;
    setAuthLoading(true);
    // 先清空：请求失败时不能残留上一个角色的勾选，否则会把旧授权保存到当前角色
    setCheckedMenus([]);
    setCheckedPerms([]);
    try {
      const auth = await get<RoleAuth>(`/api/rbac/roles/${encodeURIComponent(code)}/authorizations`);
      if (requestId !== authRequestId.current) return;
      setCheckedMenus(toDisplayCheckedMenus(auth.menus ?? [], menus));
      setCheckedPerms(auth.permissions ?? []);
    } catch (error) {
      if (requestId === authRequestId.current) {
        message.error(getErrorMessage(error, '加载角色授权失败'));
      }
    } finally {
      if (requestId === authRequestId.current) setAuthLoading(false);
    }
  }, [menus]);

  useEffect(() => {
    loadBaseData();
  }, [loadBaseData]);

  useEffect(() => {
    loadRoleAuth(selectedRole);
  }, [selectedRole, loadRoleAuth]);

  // defaultExpandAll 对异步加载的 treeData 不生效，改用受控 expandedKeys：数据到位后默认全展开
  useEffect(() => {
    setExpandedMenus(menus.map((m) => m.menuKey));
  }, [menus]);

  const openCreateRole = () => {
    setEditingRole(null);
    roleForm.setFieldsValue({ roleCode: '', roleName: '', copyFromRoleCode: selectedRole || undefined });
    setRoleModalOpen(true);
  };

  const openEditRole = () => {
    if (!currentRole) return;
    setEditingRole(currentRole);
    roleForm.setFieldsValue({ roleCode: currentRole.roleCode, roleName: currentRole.roleName });
    setRoleModalOpen(true);
  };

  const saveRole = async () => {
    try {
      const values = await roleForm.validateFields();
      setRoleSaving(true);
      if (editingRole) {
        await put<RoleItem>(`/api/rbac/roles/${encodeURIComponent(editingRole.roleCode)}`, {
          roleName: values.roleName,
        });
        message.success('角色已更新');
        setRoleModalOpen(false);
        await loadBaseData(editingRole.roleCode);
      } else {
        const created = await post<RoleItem>('/api/rbac/roles', {
          roleCode: values.roleCode,
          roleName: values.roleName,
          copyFromRoleCode: values.copyFromRoleCode,
        });
        message.success('角色已创建');
        setRoleModalOpen(false);
        await loadBaseData(created.roleCode);
      }
    } catch (error) {
      // 表单校验失败已由字段级提示呈现，不再弹全局错误
      if (error && typeof error === 'object' && 'errorFields' in error) return;
      message.error(getErrorMessage(error, editingRole ? '更新角色失败' : '创建角色失败'));
    } finally {
      setRoleSaving(false);
    }
  };

  const deleteCurrentRole = async () => {
    if (!currentRole) return;
    try {
      await del(`/api/rbac/roles/${encodeURIComponent(currentRole.roleCode)}`);
      message.success('角色已删除');
      await loadBaseData();
    } catch (error) {
      message.error(getErrorMessage(error, '删除角色失败'));
    }
  };

  const saveMenus = async () => {
    if (!selectedRole) return;
    const roleCode = selectedRole;
    setSavingMenu(true);
    try {
      const auth = await put<RoleAuth>(
        `/api/rbac/roles/${encodeURIComponent(roleCode)}/menus`,
        { items: checkedMenus },
      );
      if (selectedRoleRef.current !== roleCode) return;
      setCheckedMenus(toDisplayCheckedMenus(auth.menus ?? [], menus));
      setCheckedPerms(auth.permissions ?? []);
      message.success('菜单权限已保存');
    } catch (error) {
      message.error(getErrorMessage(error, '菜单权限保存失败'));
    } finally {
      setSavingMenu(false);
    }
  };

  const savePerms = async () => {
    if (!selectedRole) return;
    const roleCode = selectedRole;
    setSavingPerm(true);
    try {
      const auth = await put<RoleAuth>(
        `/api/rbac/roles/${encodeURIComponent(roleCode)}/permissions`,
        { items: checkedPerms },
      );
      if (selectedRoleRef.current !== roleCode) return;
      setCheckedMenus(toDisplayCheckedMenus(auth.menus ?? [], menus));
      setCheckedPerms(auth.permissions ?? []);
      message.success('操作权限已保存');
    } catch (error) {
      message.error(getErrorMessage(error, '操作权限保存失败'));
    } finally {
      setSavingPerm(false);
    }
  };

  const resetDefaults = async () => {
    if (!selectedRole) return;
    const roleCode = selectedRole;
    setResetting(true);
    try {
      const auth = await post<RoleAuth>(
        `/api/rbac/roles/${encodeURIComponent(roleCode)}/reset-defaults`,
        {},
      );
      if (selectedRoleRef.current !== roleCode) return;
      setCheckedMenus(toDisplayCheckedMenus(auth.menus ?? [], menus));
      setCheckedPerms(auth.permissions ?? []);
      message.success(currentRole?.builtIn ? '已恢复默认授权' : '已清空自定义角色授权');
    } catch (error) {
      message.error(getErrorMessage(error, '恢复默认授权失败'));
    } finally {
      setResetting(false);
    }
  };

  const roleBank = (
    <div
      className={embedded ? 'identity-role-bank identity-role-bank--flush' : 'identity-role-bank'}
      style={{
        border: embedded ? 'none' : `1px solid ${tokens.color.border.default}`,
        borderRight: embedded ? `1px solid ${tokens.color.border.default}` : undefined,
        borderRadius: embedded ? 0 : tokens.radius.lg,
        background: tokens.color.bg.muted,
        overflow: 'hidden',
        display: 'flex',
        flexDirection: 'column',
        minHeight: embedded ? 440 : 420,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 8,
          padding: '10px 12px',
          borderBottom: `1px solid ${tokens.color.border.subtle}`,
          background: tokens.color.bg.surface,
        }}
      >
        <span
          style={{
            fontSize: 11,
            fontWeight: 600,
            letterSpacing: '0.08em',
            color: tokens.color.text.tertiary,
            fontFamily: 'var(--font-mono)',
          }}
        >
          ROLES
        </span>
        {canAssign && (
          <Button
            type="primary"
            size="small"
            icon={<PlusOutlined />}
            onClick={openCreateRole}
            style={{ borderRadius: 6, height: 28 }}
          >
            新增
          </Button>
        )}
      </div>
      <div style={{ flex: 1, overflowY: 'auto', padding: 6 }}>
        {roles.map((role) => {
          const active = role.roleCode === selectedRole;
          return (
            <button
              key={role.roleCode}
              type="button"
              onClick={() => {
                if (roleSwitchLocked) return;
                setSelectedRole(role.roleCode);
              }}
              style={{
                position: 'relative',
                width: '100%',
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'flex-start',
                gap: 4,
                padding: '10px 12px 10px 14px',
                marginBottom: 2,
                border: 'none',
                borderRadius: tokens.radius.sm,
                cursor: roleSwitchLocked ? 'wait' : 'pointer',
                textAlign: 'left',
                background: active ? tokens.color.interactive.selectedBg : 'transparent',
                transition: 'background 0.12s ease',
              }}
            >
              <span
                aria-hidden
                style={{
                  position: 'absolute',
                  left: 0,
                  top: 8,
                  bottom: 8,
                  width: 2,
                  borderRadius: 1,
                  background: active ? tokens.color.primary : 'transparent',
                }}
              />
              <span style={{ display: 'flex', alignItems: 'center', gap: 6, width: '100%' }}>
                <span
                  style={{
                    flex: 1,
                    fontSize: 13,
                    fontWeight: active ? 600 : 500,
                    color: active ? tokens.color.primary : tokens.color.text.primary,
                    lineHeight: 1.3,
                  }}
                >
                  {role.roleName}
                </span>
                {(role.userCount ?? 0) > 0 && (
                  <span
                    style={{
                      fontFamily: 'var(--font-mono)',
                      fontSize: 11,
                      color: tokens.color.text.tertiary,
                      fontVariantNumeric: 'tabular-nums',
                    }}
                  >
                    {role.userCount}
                  </span>
                )}
              </span>
              <span style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <span
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: 10,
                    letterSpacing: '0.02em',
                    color: tokens.color.text.tertiary,
                  }}
                >
                  {role.roleCode}
                </span>
                {role.builtIn && (
                  <span
                    className="risk-pill"
                    style={{
                      color: tokens.color.primary,
                      background: tokens.color.interactive.selectedBg,
                      borderColor: tokens.color.interactive.selectedBorder,
                      padding: '0 6px',
                      fontSize: 10,
                      lineHeight: '16px',
                    }}
                  >
                    内置
                  </span>
                )}
              </span>
            </button>
          );
        })}
        {roles.length === 0 && (
          <div
            className="scope-grid"
            style={{
              margin: 8,
              padding: '36px 12px',
              textAlign: 'center',
              color: tokens.color.text.tertiary,
              fontSize: 12,
              borderRadius: tokens.radius.sm,
            }}
          >
            暂无角色
          </div>
        )}
      </div>
    </div>
  );

  const authToolbar = (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: 12,
        flexWrap: 'wrap',
        marginBottom: 12,
      }}
    >
      <div style={{ minWidth: 0 }}>
        <div style={{ fontSize: 14, fontWeight: 600, color: tokens.color.text.primary, lineHeight: 1.3 }}>
          {currentRole?.roleName ?? '选择角色'}
        </div>
        {currentRole && (
          <div
            style={{
              marginTop: 2,
              fontFamily: 'var(--font-mono)',
              fontSize: 11,
              color: tokens.color.text.tertiary,
            }}
          >
            {currentRole.roleCode}
            <span style={{ margin: '0 6px', opacity: 0.4 }}>·</span>
            <span style={{ fontVariantNumeric: 'tabular-nums' }}>{checkedMenus.length}</span> 菜单
            <span style={{ margin: '0 6px', opacity: 0.4 }}>·</span>
            <span style={{ fontVariantNumeric: 'tabular-nums' }}>{checkedPerms.length}</span> 权限
          </div>
        )}
      </div>
      <Space wrap size={6}>
        <Tooltip title={!currentRole ? '请选择角色' : '修改角色名称'}>
          <Button size="small" icon={<EditOutlined />} disabled={!canAssign || !currentRole} onClick={openEditRole}>
            编辑
          </Button>
        </Tooltip>
        <Tooltip
          title={
            currentRole?.builtIn
              ? '内置角色不能删除'
              : (currentRole?.userCount ?? 0) > 0
                ? '该角色仍有用户使用'
                : '删除当前自定义角色'
          }
        >
          <Popconfirm
            title="确定删除这个角色吗？"
            description="删除后会同时移除该角色的菜单和操作授权。"
            onConfirm={deleteCurrentRole}
            okText="删除"
            cancelText="取消"
            disabled={!canDeleteCurrent}
          >
            <Button size="small" danger icon={<DeleteOutlined />} disabled={!canDeleteCurrent}>
              删除
            </Button>
          </Popconfirm>
        </Tooltip>
        <Tooltip
          title={
            isSuperAdmin
              ? '超级管理员始终拥有全部权限'
              : canAssign
                ? currentRole?.builtIn
                  ? `恢复 ${currentRole?.roleName ?? ''} 的默认授权`
                  : '清空自定义角色授权'
                : '无角色权限分配权限'
          }
        >
          <Button
            size="small"
            icon={<ReloadOutlined />}
            disabled={!canEditAuth}
            loading={resetting}
            onClick={resetDefaults}
          >
            {currentRole?.builtIn ? '默认' : '清空'}
          </Button>
        </Tooltip>
      </Space>
    </div>
  );

  const menuPanel = (
    <div
      style={{
        border: `1px solid ${tokens.color.border.default}`,
        borderRadius: tokens.radius.lg,
        background: tokens.color.bg.surface,
        overflow: 'hidden',
        height: '100%',
        display: 'flex',
        flexDirection: 'column',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '10px 14px',
          borderBottom: `1px solid ${tokens.color.border.subtle}`,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <AppstoreOutlined style={{ color: tokens.color.primary, fontSize: 13 }} />
          <span style={{ fontWeight: 600, fontSize: 13, color: tokens.color.text.primary }}>菜单权限</span>
        </div>
        <Button
          type="primary"
          icon={<SaveOutlined />}
          size="small"
          disabled={!canEditAuth}
          loading={savingMenu}
          onClick={saveMenus}
          style={{ borderRadius: 6 }}
        >
          保存
        </Button>
      </div>
      <div style={{ padding: '10px 14px', minHeight: 280, maxHeight: 480, overflowY: 'auto', flex: 1 }}>
        {treeData.length > 0 ? (
          <Tree
            checkable
            disabled={!canEditAuth}
            checkedKeys={checkedMenus}
            treeData={treeData}
            onCheck={(keys) => canEditAuth && setCheckedMenus(keys as string[])}
            onExpand={(keys) => setExpandedMenus(keys as string[])}
            expandedKeys={expandedMenus}
            style={{ fontSize: 13 }}
          />
        ) : (
          <div style={{ textAlign: 'center', color: tokens.color.text.tertiary, padding: '40px 0', fontSize: 13 }}>
            暂无菜单数据
          </div>
        )}
      </div>
    </div>
  );

  const permPanel = (
    <div
      style={{
        border: `1px solid ${tokens.color.border.default}`,
        borderRadius: tokens.radius.lg,
        background: tokens.color.bg.surface,
        overflow: 'hidden',
        height: '100%',
        display: 'flex',
        flexDirection: 'column',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '10px 14px',
          borderBottom: `1px solid ${tokens.color.border.subtle}`,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <SafetyOutlined style={{ color: tokens.color.status.success, fontSize: 13 }} />
          <span style={{ fontWeight: 600, fontSize: 13, color: tokens.color.text.primary }}>操作权限</span>
        </div>
        <Button
          type="primary"
          icon={<SaveOutlined />}
          size="small"
          disabled={!canEditAuth}
          loading={savingPerm}
          onClick={savePerms}
          style={{ borderRadius: 6 }}
        >
          保存
        </Button>
      </div>
      <div style={{ padding: '10px 14px', minHeight: 280, maxHeight: 480, overflowY: 'auto', flex: 1 }}>
        {Object.keys(permGroups).length > 0 ? (
          Object.entries(permGroups).map(([group, items]) => (
            <div key={group}>
              <Divider
                titlePlacement="left"
                orientationMargin={0}
                style={{ fontSize: 11, color: tokens.color.text.tertiary, margin: '8px 0', letterSpacing: '0.04em' }}
              >
                {group}
              </Divider>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
                  gap: '4px 6px',
                  marginBottom: 4,
                }}
              >
                {items.map((perm) => {
                  const checked = checkedPerms.includes(perm.permissionCode);
                  return (
                    <div
                      key={perm.permissionCode}
                      onClick={() => {
                        if (!canEditAuth) return;
                        setCheckedPerms((prev) =>
                          checked
                            ? prev.filter((c) => c !== perm.permissionCode)
                            : [...prev, perm.permissionCode],
                        );
                      }}
                      style={{
                        display: 'flex',
                        alignItems: 'flex-start',
                        gap: 6,
                        padding: '6px 8px',
                        borderRadius: 6,
                        cursor: canEditAuth ? 'pointer' : 'not-allowed',
                        border: `1px solid ${checked ? tokens.color.interactive.selectedBorder : tokens.color.border.default}`,
                        background: checked ? tokens.color.interactive.selectedBg : tokens.color.bg.muted,
                        transition: 'border-color 0.12s, background 0.12s',
                      }}
                    >
                      <Checkbox
                        checked={checked}
                        disabled={!canEditAuth}
                        style={{ pointerEvents: 'none', flexShrink: 0, marginTop: 2 }}
                      />
                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            fontSize: 12,
                            fontWeight: checked ? 500 : 400,
                            color: checked ? tokens.color.primary : tokens.color.text.secondary,
                            whiteSpace: 'nowrap',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                        >
                          {perm.permissionName}
                        </div>
                        <div style={{ fontSize: 10, color: tokens.color.text.tertiary, fontFamily: 'var(--font-mono)' }}>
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
    </div>
  );

  return (
    <div style={{ padding: 0 }}>
      {!embedded && (
        <div style={{ marginBottom: 20 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={ps.pageHeaderIcon}>
              <LockOutlined style={{ fontSize: 20, color: tokens.color.primary }} />
            </div>
            <div>
              <Title level={4} style={{ fontWeight: 600, margin: 0, color: tokens.color.text.primary, lineHeight: 1.4 }}>
                角色权限配置
              </Title>
              <Text type="secondary" style={{ fontSize: 12 }}>
                创建角色，并为角色分配菜单访问权限与操作权限
              </Text>
            </div>
          </div>
        </div>
      )}

      <Spin spinning={baseLoading || authLoading}>
        <div
          className={embedded ? 'identity-role-layout identity-role-layout--flush' : 'identity-role-layout'}
          style={{
            display: 'grid',
            gridTemplateColumns: 'minmax(200px, 232px) minmax(0, 1fr)',
            gap: embedded ? 0 : 14,
            alignItems: 'stretch',
          }}
        >
          {roleBank}
          <div
            style={{
              minWidth: 0,
              display: 'flex',
              flexDirection: 'column',
              padding: embedded ? 16 : 0,
            }}
          >
            {authToolbar}
            {selectedRole ? (
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))',
                  gap: 12,
                  flex: 1,
                }}
              >
                {menuPanel}
                {permPanel}
              </div>
            ) : (
              <div
                className="scope-grid"
                style={{
                  flex: 1,
                  minHeight: 280,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  borderRadius: tokens.radius.sm,
                  color: tokens.color.text.tertiary,
                  fontSize: 13,
                }}
              >
                从左侧选择角色以编辑授权
              </div>
            )}
          </div>
        </div>
      </Spin>

      <Modal
        title={editingRole ? '编辑角色' : '新增角色'}
        open={roleModalOpen}
        onOk={saveRole}
        onCancel={() => setRoleModalOpen(false)}
        confirmLoading={roleSaving}
        width={520}
        destroyOnHidden
      >
        <Form form={roleForm} layout="vertical">
          <Form.Item
            name="roleCode"
            label="角色编码"
            rules={[
              { required: true, message: '请输入角色编码' },
              {
                pattern: /^[A-Za-z][A-Za-z0-9_]{0,49}$/,
                message: '只能包含字母、数字和下划线，且必须以字母开头',
              },
            ]}
          >
            <Input
              disabled={Boolean(editingRole)}
              placeholder="例如 SECURITY_REVIEWER"
              onChange={(event) => {
                roleForm.setFieldValue('roleCode', event.target.value.toUpperCase());
              }}
            />
          </Form.Item>
          <Form.Item
            name="roleName"
            label="角色名称"
            rules={[
              { required: true, message: '请输入角色名称' },
              { max: 100, message: '角色名称不能超过100个字符' },
            ]}
          >
            <Input placeholder="例如 安全审计员" />
          </Form.Item>
          {!editingRole && (
            <Form.Item name="copyFromRoleCode" label="复制授权">
              <Select allowClear placeholder="不复制，创建空白角色">
                {roles.map((role) => (
                  <Select.Option key={role.roleCode} value={role.roleCode}>
                    {role.roleName}（{role.roleCode}）
                  </Select.Option>
                ))}
              </Select>
            </Form.Item>
          )}
        </Form>
      </Modal>
    </div>
  );
};

export default RolePermissions;
