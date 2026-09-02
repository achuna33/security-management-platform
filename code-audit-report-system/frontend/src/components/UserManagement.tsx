import React, { useState, useEffect, useMemo } from 'react';
import { Button, Table, Modal, Card, message, Typography, Tree, Tag, Popconfirm, Input } from 'antd';
const { Title } = Typography;
import { EditOutlined, DeleteOutlined, PlusOutlined, KeyOutlined, UploadOutlined, LockOutlined, UnlockOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { userApi, permissionApi, roleApi } from '../services/api';
import { capabilityColor } from '../utils/roleCapability';
import UserImportModal from './UserImportModal';

const SUPER_ADMIN_ROLE = 'super_admin';

interface RoleOption {
  roleCode: string;
  roleName: string;
  capability?: string;
}

// 用户接口定义
interface User {
  id: number;
  username: string;
  employeeNo?: string;
  email: string;
  role: string;
  status: string;
  createdAt: string;
  updatedAt: string;
}

// 权限接口定义
interface Permission {
  id: number;
  name: string;
  code: string;
  path: string;
  parentCode: string | null;
  orderNum: number;
  icon: string;
  hasPermission: boolean;
}

// 权限树节点接口
interface TreeNode {
  title: React.ReactNode;
  value: number;
  key: number;
  children?: TreeNode[];
}

const UserManagement: React.FC = () => {
  const [users, setUsers] = useState<User[]>([]);
  const [userSearchText, setUserSearchText] = useState('');
  const [roleMap, setRoleMap] = useState<Record<string, RoleOption>>({});
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isPermissionModalVisible, setIsPermissionModalVisible] = useState<boolean>(false);
  const [selectedUser, setSelectedUser] = useState<User | null>(null);
  const [permissions, setPermissions] = useState<Permission[]>([]);
  const [checkedKeys, setCheckedKeys] = useState<number[]>([]);
  const [isPermissionLoading, setIsPermissionLoading] = useState<boolean>(false);
  const [isImportModalVisible, setIsImportModalVisible] = useState<boolean>(false);
  const navigate = useNavigate();

  // 初始化加载所有用户
  useEffect(() => {
    fetchUsers();
    roleApi
      .listRoles()
      .then((roles: RoleOption[]) => {
        const next: Record<string, RoleOption> = {};
        (roles || []).forEach((role) => {
          if (role?.roleCode) next[role.roleCode] = role;
        });
        setRoleMap(next);
      })
      .catch((error) => console.error('加载角色列表失败', error));
  }, []);

  // 获取所有用户
  const fetchUsers = async () => {
    console.log('开始获取用户列表...');
    setIsLoading(true);
    try {
      console.log('调用userApi.getAllUsers()...');
      const response = await userApi.getAllUsers();
      console.log('获取用户列表成功:', response);
      setUsers(response);
      message.success('用户列表加载成功');
    } catch (error) {
      console.error('加载用户列表失败:', error);
      message.error('加载用户列表失败');
    } finally {
      setIsLoading(false);
      console.log('获取用户列表完成');
    }
  };

  // 显示创建用户模态框 - 内联实现，不再需要单独的函数
  /* const showCreateModal = () => {
    console.log('添加用户按钮被点击');
    setIsEditMode(false);
    setSelectedUser(null);
    form.resetFields();
    setIsModalVisible(true);
  }; */





  const handleDelete = async (userId: number) => {
    try {
      await userApi.deleteUser(userId.toString());
      message.success('用户删除成功');
      fetchUsers();
    } catch (error) {
      console.error('删除用户失败:', error);
      message.error('删除用户失败');
    }
  };

  const handleActivate = async (userId: number) => {
    try {
      await userApi.activateUser(userId.toString());
      message.success('用户已启用');
      fetchUsers();
    } catch (error) {
      console.error('启用用户失败:', error);
      message.error('启用用户失败');
    }
  };

  const handleDeactivate = (userId: number) => {
    Modal.confirm({
      title: '确认禁用',
      content: '禁用后该用户将无法登录系统，确定继续吗？',
      okText: '禁用',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          await userApi.deactivateUser(userId.toString());
          message.success('用户已禁用');
          fetchUsers();
        } catch (error: unknown) {
          console.error('禁用用户失败:', error);
          const errMsg = error instanceof Error ? error.message : '禁用用户失败';
          message.error(errMsg);
        }
      },
    });
  };
  
  // 显示权限分配模态框
  const showPermissionModal = async (user: User) => {
    setSelectedUser(user);
    setIsPermissionLoading(true);
    try {
      const response: Permission[] = await permissionApi.getPermissionsByUserId(user.id.toString());
      setPermissions(response);

      const userPermissionIds = response
        .filter((permission) => permission.hasPermission)
        .map((permission) => permission.id);
      setCheckedKeys(userPermissionIds);

      setIsPermissionModalVisible(true);
    } catch (error) {
      console.error('获取用户权限失败:', error);
      message.error('获取用户权限失败');
    } finally {
      setIsPermissionLoading(false);
    }
  };
  
  // 构建权限树
  const buildPermissionTree = (permissions: Permission[]): TreeNode[] => {
    // 先按parentCode分组
    const permissionMap = new Map<string, Permission[]>();
    permissions.forEach(permission => {
      const parentCode = permission.parentCode || 'root';
      if (!permissionMap.has(parentCode)) {
        permissionMap.set(parentCode, []);
      }
      permissionMap.get(parentCode)?.push(permission);
    });
    
    // 递归构建树（parentCode 与 code 相同时停止向下递归，避免环）
    const buildTree = (parentCode: string, ancestorCodes: Set<string> = new Set()): TreeNode[] => {
      if (ancestorCodes.has(parentCode)) {
        return [];
      }
      const nextAncestors = new Set(ancestorCodes);
      nextAncestors.add(parentCode);

      const children = permissionMap.get(parentCode) || [];
      return children
        .sort((a, b) => a.orderNum - b.orderNum)
        .map(permission => {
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
  
  // 处理权限选择变化
  const handleCheck = (checked: React.Key[] | { checked: React.Key[] }) => {
    // 提取checkedKeys值
    const checkedKeysValue = Array.isArray(checked) ? checked : checked.checked;
    setCheckedKeys(checkedKeysValue.map((key) => Number(key)));
  };
  
  // 提交权限分配
  const handlePermissionSubmit = async () => {
    if (!selectedUser) return;
    
    setIsPermissionLoading(true);
    try {
      await permissionApi.assignPermissionsToUser(selectedUser.id.toString(), checkedKeys);
      message.success('权限分配成功');
      setIsPermissionModalVisible(false);
    } catch (error) {
      console.error('权限分配失败:', error);
      message.error('权限分配失败');
    } finally {
      setIsPermissionLoading(false);
    }
  };
  
  // 取消权限分配
  const handlePermissionCancel = () => {
    setIsPermissionModalVisible(false);
    setSelectedUser(null);
    setPermissions([]);
    setCheckedKeys([]);
  };

  const filteredUsers = useMemo(() => {
    const keyword = userSearchText.trim().toLowerCase();
    if (!keyword) return users;

    return users.filter((user) => {
      const roleName = roleMap[user.role]?.roleName || user.role;
      const isActive = !user.status || user.status === 'active';
      const statusLabel = isActive ? '启用' : '禁用';
      return [
        String(user.id),
        user.username,
        user.employeeNo,
        user.email,
        user.role,
        roleName,
        user.status,
        statusLabel,
      ]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(keyword));
    });
  }, [users, userSearchText, roleMap]);

  // 表格列配置
  const columns = [
    {
      title: '用户名',
      dataIndex: 'username',
      key: 'username',
    },
    {
      title: '工号',
      dataIndex: 'employeeNo',
      key: 'employeeNo',
      render: (employeeNo?: string) => employeeNo || '-',
    },
    {
      title: '邮箱',
      dataIndex: 'email',
      key: 'email',
      render: (email?: string) => email || '-',
    },
    {      title: '角色',
      dataIndex: 'role',
      key: 'role',
      render: (role: string) => {
        const info = roleMap[role];
        const label = info?.roleName || role;
        const color = capabilityColor(info?.capability);
        return (
          <span style={{ color }}>
            {label}
          </span>
        );
      },
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (status: string) => {
        const isActive = !status || status === 'active';
        return (
          <Tag color={isActive ? 'green' : 'red'}>
            {isActive ? '启用' : '禁用'}
          </Tag>
        );
      },
    },
    {
      title: '创建时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      render: (createdAt: string) => {
        const date = new Date(createdAt);
        return date.toLocaleString();
      },
    },
    {
      title: '操作',
      key: 'action',
      render: (_text: unknown, record: User) => (
        <div>
          <Button
            type="primary"
            icon={<EditOutlined />}
            size="small"
            style={{ marginRight: 8 }}
            onClick={() => navigate(`/users/edit/${record.id}`)}
          >
            编辑
          </Button>
          <Button
            type="default"
            icon={<KeyOutlined />}
            size="small"
            style={{ marginRight: 8 }}
            onClick={() => showPermissionModal(record)}
          >
            分配权限
          </Button>
          {(!record.status || record.status === 'active') ? (
            <Button
              icon={<LockOutlined />}
              size="small"
              style={{ marginRight: 8 }}
              onClick={() => handleDeactivate(record.id)}
            >
              禁用
            </Button>
          ) : (
            <Button
              icon={<UnlockOutlined />}
              size="small"
              style={{ marginRight: 8 }}
              onClick={() => handleActivate(record.id)}
            >
              启用
            </Button>
          )}
          <Popconfirm
            title="确定要删除这个用户吗？"
            onConfirm={() => handleDelete(record.id)}
            okText="确定"
            cancelText="取消"
          >
            <Button
              danger
              icon={<DeleteOutlined />}
              size="small"
            >
              删除
            </Button>
          </Popconfirm>
        </div>
      ),
    },
  ];

  return (
    <div style={{ padding: '24px' }}>
      {/* 页面标题和操作按钮 */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <Title level={2}>用户管理</Title>
        <div style={{ display: 'flex', gap: 12 }}>
          <Button
            icon={<UploadOutlined />}
            onClick={() => setIsImportModalVisible(true)}
          >
            批量导入
          </Button>
          <Button
            type="primary"
            icon={<PlusOutlined />}
            onClick={() => {
              console.log('添加用户按钮被点击，导航到添加用户页面');
              navigate('/users/create');
            }}
            style={{ backgroundColor: '#6f42c1', borderColor: '#6f42c1' }}
            id="add-user-button"
          >
            添加用户
          </Button>
        </div>
      </div>

      {/* 用户列表表格 */}
      <Card style={{ padding: '16px', boxShadow: '0 2px 8px rgba(0,0,0,0.1)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', marginBottom: 16 }}>
          <Input.Search
            placeholder="搜索用户名、工号、邮箱、角色或状态"
            value={userSearchText}
            onChange={(e) => setUserSearchText(e.target.value)}
            onSearch={setUserSearchText}
            allowClear
            style={{ width: 360, maxWidth: '100%' }}
          />
        </div>
        <Table
          columns={columns}
          dataSource={filteredUsers}
          rowKey="id"
          loading={isLoading}
          pagination={{
            pageSize: 10,
            showTotal: (total) => `共 ${total} 条`,
          }}
          style={{ marginBottom: '16px' }}
        />
      </Card>

      {/* 权限分配模态框 */}
      <Modal
        title={
          selectedUser?.role === SUPER_ADMIN_ROLE
            ? `为用户 "${selectedUser?.username}" 分配权限（超级管理员默认拥有全部权限）`
            : `为用户 "${selectedUser?.username}" 分配权限`
        }
        open={isPermissionModalVisible}
        onOk={handlePermissionSubmit}
        onCancel={handlePermissionCancel}
        okText="确定"
        cancelText="取消"
        confirmLoading={isPermissionLoading}
        okButtonProps={{ disabled: selectedUser?.role === SUPER_ADMIN_ROLE }}
        width={600}
      >
        <div style={{ maxHeight: 400, overflowY: 'auto' }}>
          {isPermissionLoading ? (
            <div style={{ textAlign: 'center', padding: '40px' }}>加载权限中...</div>
          ) : (
            <Tree
              checkable
              treeData={buildPermissionTree(permissions)}
              checkedKeys={checkedKeys}
              onCheck={handleCheck}
              checkStrictly={false}
            />
          )}
        </div>
      </Modal>

      <UserImportModal
        open={isImportModalVisible}
        onClose={() => setIsImportModalVisible(false)}
        onSuccess={fetchUsers}
      />

    </div>
  );
};

export default UserManagement;
