import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Button,
  Card,
  Checkbox,
  Col,
  Divider,
  Form,
  Input,
  message,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Spin,
  Tag,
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
import { useBadgeStyles } from '../hooks/useBadgeStyles';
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
    user: '用户管理',
    role: '角色权限',
    project: '项目管理',
    task: '审计任务',
    vuln: '漏洞管理',
    sast: 'SAST 规则',
    system: '系统设置',
    repo: '代码仓库',
  };
  return MAP[prefix] ?? '其他';
};

const RolePermissions: React.FC = () => {
  const ps = usePageStyles();
  const bs = useBadgeStyles();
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
  const authRequestId = useRef(0);
  const canAssign = hasPermission('role:assign');
  const currentRole = roles.find((r) => r.roleCode === selectedRole);
  const isSuperAdmin = selectedRole === 'SUPER_ADMIN';
  const canEditAuth = canAssign && !isSuperAdmin && Boolean(selectedRole);
  const canDeleteCurrent =
    canAssign && Boolean(currentRole) && !currentRole?.builtIn && (currentRole?.userCount ?? 0) === 0;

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

  const loadRoleAuth = async (code: string) => {
    if (!code) {
      setCheckedMenus([]);
      setCheckedPerms([]);
      return;
    }
    const requestId = ++authRequestId.current;
    setAuthLoading(true);
    try {
      const auth = await get<RoleAuth>(`/api/rbac/roles/${encodeURIComponent(code)}/authorizations`);
      if (requestId !== authRequestId.current) return;
      setCheckedMenus(auth.menus ?? []);
      setCheckedPerms(auth.permissions ?? []);
    } catch (error) {
      if (requestId === authRequestId.current) {
        message.error(getErrorMessage(error, '加载角色授权失败'));
      }
    } finally {
      if (requestId === authRequestId.current) setAuthLoading(false);
    }
  };

  useEffect(() => {
    loadBaseData();
  }, [loadBaseData]);

  useEffect(() => {
    loadRoleAuth(selectedRole);
  }, [selectedRole]);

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
    setSavingMenu(true);
    try {
      const auth = await put<RoleAuth>(
        `/api/rbac/roles/${encodeURIComponent(selectedRole)}/menus`,
        { items: checkedMenus },
      );
      setCheckedMenus(auth.menus ?? []);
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
    setSavingPerm(true);
    try {
      const auth = await put<RoleAuth>(
        `/api/rbac/roles/${encodeURIComponent(selectedRole)}/permissions`,
        { items: checkedPerms },
      );
      setCheckedMenus(auth.menus ?? []);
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
    setResetting(true);
    try {
      const auth = await post<RoleAuth>(
        `/api/rbac/roles/${encodeURIComponent(selectedRole)}/reset-defaults`,
        {},
      );
      setCheckedMenus(auth.menus ?? []);
      setCheckedPerms(auth.permissions ?? []);
      message.success(currentRole?.builtIn ? '已恢复默认授权' : '已清空自定义角色授权');
    } catch (error) {
      message.error(getErrorMessage(error, '恢复默认授权失败'));
    } finally {
      setResetting(false);
    }
  };

  return (
    <div style={{ padding: '24px' }}>
      <div style={{ marginBottom: 20 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16 }}>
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
          {canAssign && (
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreateRole}>
              新增角色
            </Button>
          )}
        </div>
      </div>

      <div style={{ display: 'flex', gap: 10, marginBottom: 16, flexWrap: 'wrap' }}>
        <div style={bs.statChip}>
          <span style={{ fontWeight: 600, color: tokens.color.primary }}>{roles.length}</span>
          <span>角色数量</span>
        </div>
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
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, marginBottom: 10 }}>
          <div style={{ fontSize: 12, color: tokens.color.text.tertiary, fontWeight: 500 }}>当前角色</div>
          <Space wrap size={8}>
            <Tooltip title={!currentRole ? '请选择角色' : '修改角色名称'}>
              <Button icon={<EditOutlined />} disabled={!canAssign || !currentRole} onClick={openEditRole}>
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
                <Button danger icon={<DeleteOutlined />} disabled={!canDeleteCurrent}>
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
                icon={<ReloadOutlined />}
                disabled={!canEditAuth}
                loading={resetting}
                onClick={resetDefaults}
              >
                {currentRole?.builtIn === false ? '清空授权' : '恢复默认'}
              </Button>
            </Tooltip>
          </Space>
        </div>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          {roles.map((role) => {
            const active = role.roleCode === selectedRole;
            return (
              <div
                key={role.roleCode}
                onClick={() => setSelectedRole(role.roleCode)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    setSelectedRole(role.roleCode);
                  }
                }}
                role="button"
                tabIndex={0}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 8,
                  padding: '7px 12px',
                  borderRadius: 8,
                  cursor: 'pointer',
                  border: active ? `1.5px solid ${tokens.color.primary}` : `1.5px solid ${tokens.color.border.subtle}`,
                  background: active ? tokens.color.interactive.selectedBg : tokens.color.bg.surface,
                  transition: 'border-color 0.15s, background 0.15s',
                }}
              >
                <span style={{ fontWeight: active ? 600 : 400, fontSize: 13, color: active ? tokens.color.primary : tokens.color.text.primary }}>
                  {role.roleName}
                </span>
                <span style={{ fontSize: 11, color: tokens.color.text.tertiary }}>{role.roleCode}</span>
                {role.builtIn && <Tag color="blue" style={{ marginInlineEnd: 0 }}>内置</Tag>}
                {(role.userCount ?? 0) > 0 && (
                  <Tag style={{ marginInlineEnd: 0 }}>{role.userCount} 人</Tag>
                )}
              </div>
            );
          })}
          {roles.length === 0 && (
            <Text type="secondary" style={{ fontSize: 13 }}>暂无角色数据</Text>
          )}
        </div>
      </Card>

      <Spin spinning={baseLoading || authLoading}>
        <Row gutter={16}>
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
                  disabled={!canEditAuth}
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
                    disabled={!canEditAuth}
                    checkedKeys={checkedMenus}
                    treeData={treeData}
                    onCheck={(keys) => canEditAuth && setCheckedMenus(keys as string[])}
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
                  disabled={!canEditAuth}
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
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '4px 8px', marginBottom: 4 }}>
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
                                transition: 'border-color 0.15s, background 0.15s',
                              }}
                            >
                              <Checkbox
                                checked={checked}
                                disabled={!canEditAuth}
                                style={{ pointerEvents: 'none', flexShrink: 0, marginTop: 2 }}
                              />
                              <div style={{ minWidth: 0 }}>
                                <div style={{
                                  fontSize: 12,
                                  fontWeight: checked ? 500 : 400,
                                  color: checked ? tokens.color.primary : tokens.color.text.secondary,
                                  whiteSpace: 'nowrap',
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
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
