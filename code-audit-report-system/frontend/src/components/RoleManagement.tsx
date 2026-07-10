import React, { useEffect, useMemo, useState } from 'react';
import {
  Button,
  Card,
  Col,
  List,
  Modal,
  Row,
  Spin,
  Tag,
  Tree,
  Typography,
  message,
} from 'antd';
import {
  LockOutlined,
  ReloadOutlined,
  SaveOutlined,
  SyncOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { roleApi } from '../services/api';

const { Title, Text, Paragraph } = Typography;

interface RoleItem {
  roleCode: string;
  roleName: string;
  description?: string;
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

interface TreeNode {
  title: string;
  value: number;
  key: number;
  children?: TreeNode[];
}

const RoleManagement: React.FC = () => {
  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [selectedRole, setSelectedRole] = useState<string>('');
  const [permissions, setPermissions] = useState<PermissionItem[]>([]);
  const [checkedKeys, setCheckedKeys] = useState<number[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [applying, setApplying] = useState(false);

  const selectedRoleInfo = useMemo(
    () => roles.find((r) => r.roleCode === selectedRole),
    [roles, selectedRole],
  );

  const loadRoles = async () => {
    setLoading(true);
    try {
      const data = await roleApi.listRoles();
      setRoles(data || []);
      if (!selectedRole && data?.length) {
        setSelectedRole(data[0].roleCode);
      }
    } catch (error) {
      console.error(error);
      message.error('加载角色列表失败');
    } finally {
      setLoading(false);
    }
  };

  const loadRolePermissions = async (roleCode: string) => {
    if (!roleCode) return;
    setLoading(true);
    try {
      const data: PermissionItem[] = await roleApi.getRolePermissions(roleCode);
      setPermissions(data || []);
      setCheckedKeys(
        (data || [])
          .filter((item) => item.hasPermission)
          .map((item) => item.id),
      );
    } catch (error) {
      console.error(error);
      message.error('加载角色权限失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadRoles();
  }, []);

  useEffect(() => {
    if (selectedRole) {
      loadRolePermissions(selectedRole);
    }
  }, [selectedRole]);

  const buildPermissionTree = (items: PermissionItem[]): TreeNode[] => {
    const permissionMap = new Map<string, PermissionItem[]>();
    items.forEach((permission) => {
      const parentCode = permission.parentCode || 'root';
      if (!permissionMap.has(parentCode)) {
        permissionMap.set(parentCode, []);
      }
      permissionMap.get(parentCode)?.push(permission);
    });

    const buildTree = (parentCode: string, ancestorCodes: Set<string> = new Set()): TreeNode[] => {
      if (ancestorCodes.has(parentCode)) {
        return [];
      }
      const nextAncestors = new Set(ancestorCodes);
      nextAncestors.add(parentCode);

      return (permissionMap.get(parentCode) || [])
        .sort((a, b) => a.orderNum - b.orderNum)
        .map((permission) => {
          const childNodes = permission.code === parentCode
            ? []
            : buildTree(permission.code, nextAncestors);
          return {
            title: permission.name,
            value: permission.id,
            key: permission.id,
            children: childNodes.length > 0 ? childNodes : undefined,
          };
        });
    };

    return buildTree('root');
  };

  const handleSave = async () => {
    if (!selectedRole || !selectedRoleInfo?.editable) return;
    setSaving(true);
    try {
      await roleApi.assignRolePermissions(selectedRole, checkedKeys);
      message.success('角色权限已保存');
      await loadRoles();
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
          const data = await roleApi.resetRoleDefaults(selectedRole);
          setPermissions(data || []);
          setCheckedKeys((data || []).filter((item: PermissionItem) => item.hasPermission).map((item: PermissionItem) => item.id));
          message.success('已恢复默认权限');
          await loadRoles();
        } catch (error) {
          message.error('恢复默认权限失败');
        } finally {
          setSaving(false);
        }
      },
    });
  };

  const handleApplyToUsers = () => {
    if (!selectedRole || !selectedRoleInfo?.editable) return;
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
          message.error('同步用户权限失败');
        } finally {
          setApplying(false);
        }
      },
    });
  };

  return (
    <div style={{ padding: 24 }}>
      <div style={{ marginBottom: 24 }}>
        <Title level={2} style={{ marginBottom: 8 }}>
          <LockOutlined style={{ marginRight: 8 }} />
          角色管理
        </Title>
        <Paragraph type="secondary" style={{ marginBottom: 0 }}>
          为各角色配置默认菜单权限。新建用户将自动继承所属角色的权限；也可手动同步到已有用户。
        </Paragraph>
      </div>

      <Row gutter={16}>
        <Col xs={24} md={8} lg={7}>
          <Card title="角色列表" size="small">
            <Spin spinning={loading && roles.length === 0}>
              <List
                dataSource={roles}
                renderItem={(item) => (
                  <List.Item
                    onClick={() => setSelectedRole(item.roleCode)}
                    style={{
                      cursor: 'pointer',
                      borderRadius: 8,
                      padding: '12px 12px',
                      background: selectedRole === item.roleCode ? '#f0f5ff' : 'transparent',
                    }}
                  >
                    <div style={{ width: '100%' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <Text strong>{item.roleName}</Text>
                        {!item.editable && <Tag color="blue">内置</Tag>}
                      </div>
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        {item.description}
                      </Text>
                      <div style={{ marginTop: 8, display: 'flex', gap: 8 }}>
                        <Tag icon={<TeamOutlined />}>{item.userCount} 用户</Tag>
                        <Tag>{item.permissionCount} 权限</Tag>
                      </div>
                    </div>
                  </List.Item>
                )}
              />
            </Spin>
          </Card>
        </Col>

        <Col xs={24} md={16} lg={17}>
          <Card
            title={selectedRoleInfo ? `${selectedRoleInfo.roleName} · 菜单权限` : '菜单权限'}
            size="small"
            extra={
              selectedRoleInfo?.editable ? (
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <Button icon={<ReloadOutlined />} onClick={handleResetDefaults} disabled={saving || applying}>
                    恢复默认
                  </Button>
                  <Button icon={<SyncOutlined />} onClick={handleApplyToUsers} loading={applying}>
                    同步到用户
                  </Button>
                  <Button type="primary" icon={<SaveOutlined />} onClick={handleSave} loading={saving}>
                    保存
                  </Button>
                </div>
              ) : (
                <Tag color="processing">超级管理员默认拥有全部菜单</Tag>
              )
            }
          >
            <Spin spinning={loading}>
              {selectedRoleInfo?.editable ? (
                <Tree
                  checkable
                  selectable={false}
                  defaultExpandAll
                  checkedKeys={checkedKeys}
                  onCheck={(checked) => {
                    const value = Array.isArray(checked) ? checked : checked.checked;
                    setCheckedKeys(value as number[]);
                  }}
                  treeData={buildPermissionTree(permissions)}
                />
              ) : (
                <Text type="secondary">超级管理员无需配置菜单权限，登录后可见全部功能模块。</Text>
              )}
            </Spin>
          </Card>
        </Col>
      </Row>
    </div>
  );
};

export default RoleManagement;
