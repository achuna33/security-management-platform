import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Empty,
  Form,
  Input,
  List,
  Modal,
  Row,
  Select,
  Space,
  Spin,
  Tag,
  Tooltip,
  Tree,
  Typography,
  message,
} from 'antd';
import {
  CheckSquareOutlined,
  ClearOutlined,
  DeleteOutlined,
  EditOutlined,
  LockOutlined,
  PlusOutlined,
  ReloadOutlined,
  SaveOutlined,
  SearchOutlined,
  SyncOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { permissionApi, roleApi } from '../services/api';
import { CAPABILITY_OPTIONS, capabilityLabel } from '../utils/roleCapability';
import './RoleManagement.css';

const { Title, Text, Paragraph } = Typography;

interface RoleItem {
  roleCode: string;
  roleName: string;
  description?: string;
  capability?: string;
  builtin?: boolean;
  deletable?: boolean;
  userCount: number;
  permissionCount: number;
  editable: boolean;
}

interface PermissionItem {
  id: number;
  name: string;
  code: string;
  path: string;
  parentCode: string | null;
  orderNum: number;
  icon: string;
  hasPermission: boolean;
}

interface PermissionTreeNode {
  title: React.ReactNode;
  key: number;
  searchText: string;
  children?: PermissionTreeNode[];
}

interface PermissionBundleItem {
  id: string;
  name: string;
  description: string;
  module: string;
  permissionCodes: string[];
}

interface ExpansionPreview {
  requestedCodes: string[];
  expandedCodes: string[];
  autoAddedCodes: string[];
}

function sameKeys(left: number[], right: number[]): boolean {
  if (left.length !== right.length) return false;
  const rightSet = new Set(right);
  return left.every((key) => rightSet.has(key));
}

function sortPermissions(items: PermissionItem[]): PermissionItem[] {
  return [...items].sort((left, right) => {
    const orderCompare = (left.orderNum ?? Number.MAX_SAFE_INTEGER)
      - (right.orderNum ?? Number.MAX_SAFE_INTEGER);
    return orderCompare || left.id - right.id;
  });
}

function buildPermissionTree(items: PermissionItem[]): PermissionTreeNode[] {
  const childrenByParent = new Map<string, PermissionItem[]>();
  const availableCodes = new Set(items.map((item) => item.code).filter(Boolean));

  items.forEach((permission) => {
    const parentCode = permission.parentCode || 'root';
    const children = childrenByParent.get(parentCode) || [];
    children.push(permission);
    childrenByParent.set(parentCode, children);
  });

  const roots = items.filter((item) => {
    const parentCode = item.parentCode;
    return !parentCode
      || parentCode === 'root'
      || parentCode === item.code
      || !availableCodes.has(parentCode);
  });

  const buildNode = (permission: PermissionItem, ancestors: Set<number>): PermissionTreeNode => {
    const nextAncestors = new Set(ancestors);
    nextAncestors.add(permission.id);
    const children = sortPermissions(childrenByParent.get(permission.code) || [])
      .filter((child) => child.id !== permission.id && !nextAncestors.has(child.id))
      .map((child) => buildNode(child, nextAncestors));
    const detail = [permission.code, permission.path].filter(Boolean).join(' · ');

    return {
      key: permission.id,
      searchText: `${permission.name} ${permission.code} ${permission.path || ''}`.toLowerCase(),
      title: (
        <span>
          <Text>{permission.name}</Text>
          {detail && (
            <Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>
              {detail}
            </Text>
          )}
        </span>
      ),
      children: children.length ? children : undefined,
    };
  };

  return sortPermissions(roots).map((permission) => buildNode(permission, new Set()));
}

function filterPermissionTree(
  nodes: PermissionTreeNode[],
  keyword: string,
): PermissionTreeNode[] {
  const normalized = keyword.trim().toLowerCase();
  if (!normalized) return nodes;

  return nodes.flatMap((node) => {
    if (node.searchText.includes(normalized)) {
      return [node];
    }
    const children = node.children
      ? filterPermissionTree(node.children, normalized)
      : [];
    return children.length ? [{ ...node, children }] : [];
  });
}

function collectTreeKeys(nodes: PermissionTreeNode[]): Set<number> {
  const keys = new Set<number>();
  const visit = (items: PermissionTreeNode[]) => {
    items.forEach((item) => {
      keys.add(item.key);
      if (item.children) visit(item.children);
    });
  };
  visit(nodes);
  return keys;
}

const RoleManagement: React.FC = () => {
  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [selectedRole, setSelectedRole] = useState('');
  const [permissions, setPermissions] = useState<PermissionItem[]>([]);
  const [checkedKeys, setCheckedKeys] = useState<number[]>([]);
  const [savedKeys, setSavedKeys] = useState<number[]>([]);
  const [searchText, setSearchText] = useState('');
  const [loadingRoles, setLoadingRoles] = useState(false);
  const [loadingPermissions, setLoadingPermissions] = useState(false);
  const [saving, setSaving] = useState(false);
  const [applying, setApplying] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [updating, setUpdating] = useState(false);
  const [bundles, setBundles] = useState<PermissionBundleItem[]>([]);
  const [expansionPreview, setExpansionPreview] = useState<ExpansionPreview | null>(null);
  const [createForm] = Form.useForm();
  const [editForm] = Form.useForm();
  const permissionRequestId = useRef(0);
  const suppressTreeCheckRef = useRef(false);

  const selectedRoleInfo = useMemo(
    () => roles.find((role) => role.roleCode === selectedRole),
    [roles, selectedRole],
  );
  const dirty = selectedRoleInfo?.editable
    ? !sameKeys(checkedKeys, savedKeys)
    : false;
  const allPermissionIds = useMemo(
    () => permissions.map((permission) => permission.id),
    [permissions],
  );
  const permissionTree = useMemo(
    () => buildPermissionTree(permissions),
    [permissions],
  );
  const filteredPermissionTree = useMemo(
    () => filterPermissionTree(permissionTree, searchText),
    [permissionTree, searchText],
  );
  const visiblePermissionIds = useMemo(
    () => collectTreeKeys(filteredPermissionTree),
    [filteredPermissionTree],
  );
  const checkedKeySet = useMemo(
    () => new Set(checkedKeys),
    [checkedKeys],
  );
  const hasSearch = Boolean(searchText.trim());
  const bulkTargetIds = useMemo(
    () => (hasSearch ? [...visiblePermissionIds] : allPermissionIds),
    [allPermissionIds, hasSearch, visiblePermissionIds],
  );
  const allBulkTargetsChecked = bulkTargetIds.length > 0
    && bulkTargetIds.every((key) => checkedKeySet.has(key));
  const hasCheckedBulkTarget = bulkTargetIds.some((key) => checkedKeySet.has(key));

  const permissionIdByCode = useMemo(() => {
    const map = new Map<string, number>();
    permissions.forEach((permission) => {
      if (permission.code) {
        map.set(permission.code.toLowerCase(), permission.id);
      }
    });
    return map;
  }, [permissions]);

  const vulnerabilityBundles = useMemo(
    () => bundles.filter((bundle) => bundle.module === 'vulnerability'),
    [bundles],
  );

  const bundlePermissionIds = useCallback(
    (bundle: PermissionBundleItem) =>
      bundle.permissionCodes
        .map((code) => permissionIdByCode.get(code.toLowerCase()))
        .filter((id): id is number => id != null),
    [permissionIdByCode],
  );

  const isBundleFullySelected = useCallback(
    (bundle: PermissionBundleItem) => {
      const ids = bundlePermissionIds(bundle);
      return ids.length > 0 && ids.every((id) => checkedKeySet.has(id));
    },
    [bundlePermissionIds, checkedKeySet],
  );

  const isBundlePartiallySelected = useCallback(
    (bundle: PermissionBundleItem) => {
      const ids = bundlePermissionIds(bundle);
      if (ids.length === 0) return false;
      const selectedCount = ids.filter((id) => checkedKeySet.has(id)).length;
      return selectedCount > 0 && selectedCount < ids.length;
    },
    [bundlePermissionIds, checkedKeySet],
  );

  const applyCheckedKeys = useCallback((nextKeys: number[]) => {
    const normalized = [...new Set(nextKeys)].sort((a, b) => a - b);
    suppressTreeCheckRef.current = true;
    setCheckedKeys(normalized);
    window.requestAnimationFrame(() => {
      suppressTreeCheckRef.current = false;
    });
  }, []);

  const toggleBundle = (bundle: PermissionBundleItem) => {
    const ids = bundlePermissionIds(bundle);
    if (ids.length === 0) {
      message.warning('权限包中的部分权限尚未在系统中注册');
      return;
    }
    const fullySelected = ids.every((id) => checkedKeySet.has(id));
    if (fullySelected) {
      applyCheckedKeys(checkedKeys.filter((key) => !ids.includes(key)));
      return;
    }
    applyCheckedKeys([...checkedKeys, ...ids]);
  };

  const updateRolePermissionCount = (roleCode: string, permissionCount: number) => {
    setRoles((current) => current.map((role) => (
      role.roleCode === roleCode ? { ...role, permissionCount } : role
    )));
  };

  const loadRoles = async () => {
    setLoadingRoles(true);
    try {
      const data: RoleItem[] = await roleApi.listRoles();
      setRoles(data || []);
      setSelectedRole((current) => current || data?.[0]?.roleCode || '');
    } catch (error) {
      console.error(error);
      message.error('加载角色列表失败');
    } finally {
      setLoadingRoles(false);
    }
  };

  const loadRolePermissions = async (roleCode: string) => {
    if (!roleCode) return;
    const requestId = ++permissionRequestId.current;
    setLoadingPermissions(true);
    setSearchText('');
    try {
      const data: PermissionItem[] = await roleApi.getRolePermissions(roleCode);
      if (requestId !== permissionRequestId.current) return;
      const nextPermissions = data || [];
      const nextCheckedKeys = nextPermissions
        .filter((item) => item.hasPermission)
        .map((item) => item.id);
      setPermissions(nextPermissions);
      setCheckedKeys(nextCheckedKeys);
      setSavedKeys(nextCheckedKeys);
      updateRolePermissionCount(roleCode, nextCheckedKeys.length);
    } catch (error) {
      if (requestId !== permissionRequestId.current) return;
      console.error(error);
      message.error('加载角色权限失败');
      setPermissions([]);
      setCheckedKeys([]);
      setSavedKeys([]);
    } finally {
      if (requestId === permissionRequestId.current) {
        setLoadingPermissions(false);
      }
    }
  };

  useEffect(() => {
    loadRoles();
    permissionApi.getPermissionBundles()
      .then((data: PermissionBundleItem[]) => setBundles(data || []))
      .catch(() => setBundles([]));
  }, []);

  useEffect(() => {
    if (!dirty || checkedKeys.length === 0) {
      setExpansionPreview(null);
      return undefined;
    }
    const timer = window.setTimeout(() => {
      permissionApi.previewPermissionExpansion(checkedKeys)
        .then((preview: ExpansionPreview) => setExpansionPreview(preview))
        .catch(() => setExpansionPreview(null));
    }, 300);
    return () => window.clearTimeout(timer);
  }, [checkedKeys, dirty]);

  useEffect(() => {
    if (selectedRole) {
      loadRolePermissions(selectedRole);
    }
  }, [selectedRole]);

  const selectRole = (roleCode: string) => {
    if (!roleCode || roleCode === selectedRole) return;
    const commitSelection = () => setSelectedRole(roleCode);
    if (!dirty) {
      commitSelection();
      return;
    }
    Modal.confirm({
      title: '放弃未保存修改？',
      content: '切换角色后，当前勾选但尚未保存的权限会被丢弃。',
      okText: '放弃并切换',
      cancelText: '继续编辑',
      onOk: commitSelection,
    });
  };

  const handleSave = async () => {
    if (!selectedRole || !selectedRoleInfo?.editable || !dirty) return;
    setSaving(true);
    try {
      const normalizedKeys = [...new Set(checkedKeys)].sort((a, b) => a - b);
      const preview: ExpansionPreview = await permissionApi.previewPermissionExpansion(normalizedKeys);
      await roleApi.assignRolePermissions(selectedRole, normalizedKeys);
      if (preview?.autoAddedCodes?.length) {
        message.success(`角色权限已保存，已自动附带：${preview.autoAddedCodes.join('、')}`);
      } else {
        message.success('角色权限已保存');
      }
      await loadRolePermissions(selectedRole);
    } catch (error) {
      console.error(error);
      message.error(error instanceof Error ? error.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleResetDefaults = () => {
    if (!selectedRole || !selectedRoleInfo?.editable) return;
    Modal.confirm({
      title: '恢复默认权限',
      content: `确定将「${selectedRoleInfo.roleName}」恢复为系统预设菜单权限吗？`,
      okText: '恢复',
      cancelText: '取消',
      onOk: async () => {
        setSaving(true);
        try {
          const data: PermissionItem[] = await roleApi.resetRoleDefaults(selectedRole);
          const nextPermissions = data || [];
          const nextCheckedKeys = nextPermissions
            .filter((item) => item.hasPermission)
            .map((item) => item.id);
          setPermissions(nextPermissions);
          setCheckedKeys(nextCheckedKeys);
          setSavedKeys(nextCheckedKeys);
          updateRolePermissionCount(selectedRole, nextCheckedKeys.length);
          message.success('已恢复默认权限');
        } catch (error) {
          console.error(error);
          message.error('恢复默认权限失败');
        } finally {
          setSaving(false);
        }
      },
    });
  };

  const handleApplyToUsers = () => {
    if (!selectedRole || !selectedRoleInfo?.editable) return;
    if (dirty) {
      message.warning('请先保存当前权限配置，再同步到用户');
      return;
    }
    Modal.confirm({
      title: '同步到用户',
      content: `将把「${selectedRoleInfo.roleName}」当前菜单权限覆盖同步到该角色下的全部用户（共 ${selectedRoleInfo.userCount} 人），是否继续？`,
      okText: '同步',
      cancelText: '取消',
      onOk: async () => {
        setApplying(true);
        try {
          const result = await roleApi.applyRoleToUsers(selectedRole);
          message.success(result.message || `已同步 ${result.updatedUsers} 个用户`);
        } catch (error) {
          console.error(error);
          message.error('同步用户权限失败');
        } finally {
          setApplying(false);
        }
      },
    });
  };

  const openCreateModal = () => {
    createForm.resetFields();
    createForm.setFieldsValue({ capability: 'auditor' });
    setCreateOpen(true);
  };

  const openEditModal = (role: RoleItem, event?: React.MouseEvent) => {
    event?.stopPropagation();
    editForm.setFieldsValue({
      roleName: role.roleName,
      description: role.description,
      capability: role.capability,
    });
    setSelectedRole(role.roleCode);
    setEditOpen(true);
  };

  const handleCreateRole = async () => {
    try {
      const values = await createForm.validateFields();
      setCreating(true);
      const created = await roleApi.createRole({
        roleCode: values.roleCode,
        roleName: values.roleName,
        description: values.description,
        capability: values.capability,
        copyFromRole: values.copyFromRole || undefined,
      });
      message.success('角色已创建');
      setCreateOpen(false);
      await loadRoles();
      if (created?.roleCode) {
        setSelectedRole(created.roleCode);
      }
    } catch (error: any) {
      if (error?.errorFields) return;
      console.error(error);
      message.error(error?.message || '创建角色失败');
    } finally {
      setCreating(false);
    }
  };

  const handleUpdateRole = async () => {
    if (!selectedRoleInfo) return;
    try {
      const values = await editForm.validateFields();
      setUpdating(true);
      await roleApi.updateRole(selectedRoleInfo.roleCode, {
        roleName: values.roleName,
        description: values.description,
        capability: selectedRoleInfo.builtin ? undefined : values.capability,
      });
      message.success('角色已更新');
      setEditOpen(false);
      await loadRoles();
    } catch (error: any) {
      if (error?.errorFields) return;
      console.error(error);
      message.error(error?.message || '更新角色失败');
    } finally {
      setUpdating(false);
    }
  };

  const handleDeleteRole = (role: RoleItem, event?: React.MouseEvent) => {
    event?.stopPropagation();
    if (!role.deletable) {
      message.warning(role.builtin ? '内置角色不可删除' : '请先迁移该角色下的用户');
      return;
    }
    Modal.confirm({
      title: '删除角色',
      content: `确认删除角色「${role.roleName}」（${role.roleCode}）？此操作不可恢复。`,
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          await roleApi.deleteRole(role.roleCode);
          message.success('角色已删除');
          if (selectedRole === role.roleCode) {
            setSelectedRole('');
          }
          await loadRoles();
        } catch (error: any) {
          console.error(error);
          message.error(error?.message || '删除角色失败');
        }
      },
    });
  };

  const handleSelectBulkTargets = () => {
    if (!hasSearch) {
      applyCheckedKeys(allPermissionIds);
      return;
    }
    applyCheckedKeys([...new Set([...checkedKeys, ...bulkTargetIds])]);
  };

  const handleClearBulkTargets = () => {
    if (!hasSearch) {
      applyCheckedKeys([]);
      return;
    }
    const targetSet = new Set(bulkTargetIds);
    applyCheckedKeys(checkedKeys.filter((key) => !targetSet.has(key)));
  };

  return (
    <div className="role-management">
      <div className="role-management__header">
        <Title level={2} style={{ marginBottom: 8 }}>
          <LockOutlined style={{ marginRight: 8 }} />
          角色管理
        </Title>
        <Paragraph type="secondary" style={{ marginBottom: 0 }}>
          管理内置与自定义角色：配置能力基线、菜单权限，并按需同步到用户。
        </Paragraph>
      </div>

      <Row gutter={[16, 16]}>
        <Col xs={24} xl={7}>
          <Card
            title="角色列表"
            size="small"
            className="role-management__roles-card"
            extra={
              <Button type="primary" size="small" icon={<PlusOutlined />} onClick={openCreateModal}>
                新建
              </Button>
            }
          >
            <Spin spinning={loadingRoles}>
              <List
                dataSource={roles}
                locale={{ emptyText: '暂无角色' }}
                renderItem={(item) => (
                  <List.Item
                    onClick={() => selectRole(item.roleCode)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault();
                        selectRole(item.roleCode);
                      }
                    }}
                    role="button"
                    tabIndex={0}
                    aria-pressed={selectedRole === item.roleCode}
                    style={{
                      cursor: 'pointer',
                      borderRadius: 8,
                      padding: 12,
                      background: selectedRole === item.roleCode ? '#f0f5ff' : 'transparent',
                    }}
                  >
                    <div style={{ width: '100%' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                        <Text strong>{item.roleName}</Text>
                        <Space size={4}>
                          {item.builtin && <Tag color="blue">内置</Tag>}
                          {!item.builtin && <Tag>自定义</Tag>}
                        </Space>
                      </div>
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        {item.roleCode}
                        {item.description ? ` · ${item.description}` : ''}
                      </Text>
                      <div style={{ marginTop: 8, display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                        <Tag>{capabilityLabel(item.capability)}</Tag>
                        <Tag icon={<TeamOutlined />}>{item.userCount} 用户</Tag>
                        <Tag>{item.permissionCount} 权限</Tag>
                        <Button
                          type="link"
                          size="small"
                          icon={<EditOutlined />}
                          onClick={(e) => openEditModal(item, e)}
                          style={{ paddingInline: 0 }}
                        >
                          编辑
                        </Button>
                        {!item.builtin && (
                          <Button
                            type="link"
                            size="small"
                            danger
                            icon={<DeleteOutlined />}
                            disabled={!item.deletable}
                            onClick={(e) => handleDeleteRole(item, e)}
                            style={{ paddingInline: 0 }}
                          >
                            删除
                          </Button>
                        )}
                      </div>
                    </div>
                  </List.Item>
                )}
              />
            </Spin>
          </Card>
        </Col>

        <Col xs={24} xl={17}>
          <Card
            className="role-management__permission-card"
            title={
              <Space size={8}>
                <span>{selectedRoleInfo ? `${selectedRoleInfo.roleName} · 菜单权限` : '菜单权限'}</span>
                {dirty && <Tag color="warning">未保存</Tag>}
              </Space>
            }
            size="small"
            extra={
              selectedRoleInfo?.editable ? (
                <Space wrap>
                  <Button
                    htmlType="button"
                    icon={<ReloadOutlined />}
                    onClick={handleResetDefaults}
                    disabled={saving || applying || loadingPermissions}
                  >
                    恢复默认
                  </Button>
                  <Tooltip title={dirty ? '请先保存当前权限配置' : ''}>
                    <span>
                      <Button
                        htmlType="button"
                        icon={<SyncOutlined />}
                        onClick={handleApplyToUsers}
                        loading={applying}
                        disabled={dirty || saving || loadingPermissions}
                      >
                        同步到用户
                      </Button>
                    </span>
                  </Tooltip>
                  <Button
                    type="primary"
                    htmlType="button"
                    icon={<SaveOutlined />}
                    onClick={handleSave}
                    loading={saving}
                    disabled={!dirty || applying || loadingPermissions}
                  >
                    保存
                  </Button>
                </Space>
              ) : (
                <Tag color="processing">超级管理员拥有全部菜单</Tag>
              )
            }
          >
            <Spin spinning={loadingPermissions}>
              {selectedRoleInfo?.editable ? (
                <>
                  {vulnerabilityBundles.length > 0 && (
                    <div className="role-management__bundles">
                      <Text strong style={{ display: 'block', marginBottom: 8 }}>
                        漏洞权限包
                      </Text>
                      <Space wrap size={[8, 8]}>
                        {vulnerabilityBundles.map((bundle) => {
                          const fullySelected = isBundleFullySelected(bundle);
                          const partiallySelected = isBundlePartiallySelected(bundle);
                          return (
                            <Tooltip key={bundle.id} title={bundle.description}>
                              <Tag.CheckableTag
                                checked={fullySelected}
                                onChange={() => toggleBundle(bundle)}
                                onClick={(event) => event.stopPropagation()}
                                style={{
                                  padding: '4px 10px',
                                  borderStyle: partiallySelected ? 'dashed' : undefined,
                                }}
                              >
                                {bundle.name}
                              </Tag.CheckableTag>
                            </Tooltip>
                          );
                        })}
                      </Space>
                      <Text type="secondary" style={{ display: 'block', marginTop: 8, fontSize: 12 }}>
                        勾选权限包可快速授权；仅授予动作权限时，保存将自动附带对应菜单入口。
                      </Text>
                    </div>
                  )}

                  {(expansionPreview?.autoAddedCodes?.length ?? 0) > 0 && dirty && (
                    <Alert
                      type="info"
                      showIcon
                      style={{ marginBottom: 16 }}
                      message="保存时将自动附带以下权限"
                      description={(expansionPreview?.autoAddedCodes || []).join('、')}
                    />
                  )}

                  <div className="role-management__permission-toolbar">
                    <Input
                      allowClear
                      value={searchText}
                      onChange={(event) => setSearchText(event.target.value)}
                      prefix={<SearchOutlined />}
                      placeholder="搜索权限名称、编码或路径"
                      className="role-management__search"
                    />
                    <Space wrap>
                      <Button
                        htmlType="button"
                        icon={<CheckSquareOutlined />}
                        onClick={handleSelectBulkTargets}
                        disabled={bulkTargetIds.length === 0 || allBulkTargetsChecked}
                      >
                        {hasSearch ? '选择结果' : '全选'}
                      </Button>
                      <Button
                        htmlType="button"
                        icon={<ClearOutlined />}
                        onClick={handleClearBulkTargets}
                        disabled={!hasCheckedBulkTarget}
                      >
                        {hasSearch ? '清除结果' : '清空'}
                      </Button>
                      <Text type="secondary">
                        已选 {checkedKeys.length} / {permissions.length}
                        {hasSearch && ` · 显示 ${visiblePermissionIds.size}`}
                      </Text>
                    </Space>
                  </div>

                  {filteredPermissionTree.length ? (
                    <div className="role-management__tree">
                      <Tree
                        key={`${selectedRole}:${searchText}`}
                        checkable
                        checkStrictly
                        blockNode
                        selectable={false}
                        defaultExpandAll
                        checkedKeys={checkedKeys}
                        onCheck={(checked) => {
                          if (suppressTreeCheckRef.current) {
                            return;
                          }
                          const value = Array.isArray(checked) ? checked : checked.checked;
                          const visibleCheckedKeys = value
                            .map((key) => Number(key))
                            .filter((key) => Number.isFinite(key));
                          if (!searchText.trim()) {
                            applyCheckedKeys(visibleCheckedKeys);
                            return;
                          }
                          applyCheckedKeys([
                            ...checkedKeys.filter((key) => !visiblePermissionIds.has(key)),
                            ...visibleCheckedKeys,
                          ]);
                        }}
                        treeData={filteredPermissionTree}
                      />
                    </div>
                  ) : (
                    <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="未找到匹配权限" />
                  )}
                </>
              ) : (
                <Text type="secondary">超级管理员无需配置菜单权限。</Text>
              )}
            </Spin>
          </Card>
        </Col>
      </Row>

      <Modal
        title="新建角色"
        open={createOpen}
        onCancel={() => setCreateOpen(false)}
        onOk={() => void handleCreateRole()}
        confirmLoading={creating}
        destroyOnClose
        okText="创建"
      >
        <Form form={createForm} layout="vertical">
          <Form.Item
            name="roleCode"
            label="角色编码"
            rules={[
              { required: true, message: '请输入角色编码' },
              {
                pattern: /^[a-z][a-z0-9_]{1,49}$/,
                message: '小写字母开头，仅含小写字母/数字/下划线，长度 2-50',
              },
            ]}
          >
            <Input placeholder="例如 security_ops" />
          </Form.Item>
          <Form.Item
            name="roleName"
            label="显示名称"
            rules={[{ required: true, message: '请输入显示名称' }]}
          >
            <Input placeholder="例如 安全运营" />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <Input.TextArea rows={2} placeholder="可选" />
          </Form.Item>
          <Form.Item
            name="capability"
            label="能力基线"
            rules={[{ required: true, message: '请选择能力基线' }]}
            extra="决定能否管理漏洞、审批、指派等，与菜单权限相互独立。"
          >
            <Select options={CAPABILITY_OPTIONS} />
          </Form.Item>
          <Form.Item name="copyFromRole" label="复制权限自" extra="不选则按能力基线套用默认菜单权限">
            <Select
              allowClear
              placeholder="可选"
              options={roles
                .filter((role) => role.roleCode !== 'super_admin')
                .map((role) => ({ value: role.roleCode, label: `${role.roleName} (${role.roleCode})` }))}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={`编辑角色 · ${selectedRoleInfo?.roleCode || ''}`}
        open={editOpen}
        onCancel={() => setEditOpen(false)}
        onOk={() => void handleUpdateRole()}
        confirmLoading={updating}
        destroyOnClose
        okText="保存"
      >
        <Form form={editForm} layout="vertical">
          <Form.Item
            name="roleName"
            label="显示名称"
            rules={[{ required: true, message: '请输入显示名称' }]}
          >
            <Input />
          </Form.Item>
          <Form.Item name="description" label="描述">
            <Input.TextArea rows={2} />
          </Form.Item>
          <Form.Item
            name="capability"
            label="能力基线"
            extra={selectedRoleInfo?.builtin ? '内置角色能力基线不可修改' : undefined}
          >
            <Select
              disabled={Boolean(selectedRoleInfo?.builtin)}
              options={
                selectedRoleInfo?.capability === 'admin'
                  ? [{ value: 'admin', label: '管理员' }, ...CAPABILITY_OPTIONS]
                  : CAPABILITY_OPTIONS
              }
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default RoleManagement;
