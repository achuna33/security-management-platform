import React, { useState, useEffect, useCallback } from 'react';
import {
  Layout,
  Typography,
  Button,
  Table,
  Form,
  Input,
  Select,
  message,
  Modal,
  Popconfirm,
  Tabs,
  Tag,
  Tooltip,
  Space,
  DatePicker,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import type { Dayjs } from 'dayjs';
import { UserOutlined, PlusOutlined, EditOutlined, DeleteOutlined, LockOutlined, UnlockOutlined, SearchOutlined, ReloadOutlined } from '@ant-design/icons';
import { get, post, put, del } from '../utils/api';
import { formatDateTime } from '../utils/dateTime';
import { hasPermission } from '../utils/authz';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Content } = Layout;
const { Title } = Typography;
const { Option } = Select;
const { RangePicker } = DatePicker;

interface User {
  id: number;
  username: string;
  email: string;
  role: string;
  roleCode?: string;
  status: string;
  createTime: string;
  updateTime: string;
}

interface RoleItem {
  roleCode: string;
  roleName: string;
  builtIn?: boolean;
  userCount?: number;
}

interface LoginLog {
  id: number;
  username: string;
  userId: number | null;
  result: string;
  failureReason: string | null;
  clientIp: string | null;
  userAgent: string | null;
  loginTime: string;
}

interface LoginLogPageResult {
  content: LoginLog[];
  totalElements: number;
  totalPages: number;
  currentPage: number;
  size: number;
}

const FAILURE_REASON_LABEL: Record<string, string> = {
  USER_NOT_FOUND: '用户不存在',
  INVALID_PASSWORD: '密码错误',
  ACCOUNT_INACTIVE: '账号未启用',
  UNKNOWN: '未知',
};

type UserManagementProps = {
  /** 嵌入「用户与权限」统一页，不渲染独立页头与 Tab */
  embedded?: boolean;
  /** embedded 模式下展示的面板 */
  view?: 'users' | 'login-logs';
};

const UserManagement: React.FC<UserManagementProps> = ({ embedded = false, view = 'users' }) => {
  const tokens = useThemeTokens();
  const [activeTab, setActiveTab] = useState<string>(view);
  const [users, setUsers] = useState<User[]>([]);
  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [open, setOpen] = useState<boolean>(false);
  const [editingUser, setEditingUser] = useState<User | null>(null);
  const [form] = Form.useForm();
  const [confirmLoading, setConfirmLoading] = useState<boolean>(false);

  const [logLoading, setLogLoading] = useState(false);
  const [loginLogs, setLoginLogs] = useState<LoginLog[]>([]);
  const [logTotal, setLogTotal] = useState(0);
  const [logPage, setLogPage] = useState(0);
  const [logPageSize, setLogPageSize] = useState(20);
  const [logUsername, setLogUsername] = useState('');
  const [logResult, setLogResult] = useState<string | undefined>(undefined);
  const [logFailureReason, setLogFailureReason] = useState<string | undefined>(undefined);
  const [logDateRange, setLogDateRange] = useState<[Dayjs, Dayjs] | null>(null);
  const [logsLoaded, setLogsLoaded] = useState(false);

  const fetchUsers = async () => {
    try {
      setLoading(true);
      const data = await get<User[] | null>('/api/users');
      setUsers(data ?? []);
    } catch {
      message.error('获取用户列表失败');
    } finally {
      setLoading(false);
    }
  };

  const fetchRoles = async () => {
    try {
      const data = await get<RoleItem[]>('/api/rbac/roles');
      setRoles(data || []);
    } catch {
      message.error('获取角色列表失败');
    }
  };

  const fetchLoginLogs = useCallback(
    async (
      page = logPage,
      size = logPageSize,
      overrides?: {
        username?: string;
        result?: string;
        failureReason?: string;
        dateRange?: [Dayjs, Dayjs] | null;
      },
    ) => {
      try {
        setLogLoading(true);
        const username = overrides?.username ?? logUsername;
        const result = overrides?.result ?? logResult;
        const failureReason = overrides?.failureReason ?? logFailureReason;
        const dateRange = overrides ? (overrides.dateRange ?? null) : logDateRange;
        const params = new URLSearchParams({
          page: String(page),
          size: String(size),
          sortBy: 'loginTime',
          sortDir: 'desc',
        });
        if (username.trim()) {
          params.set('username', username.trim());
        }
        if (result) {
          params.set('result', result);
        }
        if (failureReason) {
          params.set('failureReason', failureReason);
        }
        if (dateRange && dateRange[0]) {
          params.set('startTime', dateRange[0].startOf('day').format('YYYY-MM-DDTHH:mm:ss'));
        }
        if (dateRange && dateRange[1]) {
          params.set('endTime', dateRange[1].endOf('day').format('YYYY-MM-DDTHH:mm:ss'));
        }
        const data: LoginLogPageResult = await get(`/api/login-logs?${params.toString()}`);
        setLoginLogs(data.content || []);
        setLogTotal(data.totalElements || 0);
        setLogPage(data.currentPage ?? page);
        setLogsLoaded(true);
      } catch {
        message.error('获取登录日志失败');
      } finally {
        setLogLoading(false);
      }
    },
    [logPage, logPageSize, logUsername, logResult, logFailureReason, logDateRange],
  );

  useEffect(() => {
    fetchUsers();
    fetchRoles();
  }, []);

  useEffect(() => {
    if (activeTab === 'login-logs' && !logsLoaded) {
      fetchLoginLogs(0, logPageSize);
    }
  }, [activeTab, logsLoaded, fetchLoginLogs, logPageSize]);

  const handleAdd = () => {
    setEditingUser(null);
    form.resetFields();
    form.setFieldsValue({ roleCode: 'USER', status: 'active' });
    setOpen(true);
  };

  const handleEdit = (user: User) => {
    setEditingUser(user);
    form.resetFields();
    form.setFieldsValue({
      username: user.username,
      email: user.email,
      password: undefined,
      roleCode: getUserRoleCode(user),
      status: user.status,
    });
    setOpen(true);
  };

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      setConfirmLoading(true);
      const payload = {
        ...values,
        username: values.username.trim(),
        email: values.email.trim(),
      };

      if (editingUser) {
        await put(`/api/users/${editingUser.id}`, payload);
      } else {
        await post('/api/users', payload);
      }

      message.success(editingUser ? '更新成功' : '创建成功');
      setOpen(false);
      fetchUsers();
    } catch (error) {
      if (error && typeof error === 'object' && 'errorFields' in error) {
        return;
      }
      const fallback = editingUser ? '更新失败' : '创建失败';
      message.error(error instanceof Error && error.message ? error.message : fallback);
    } finally {
      setConfirmLoading(false);
    }
  };

  const handleDelete = async (id: number) => {
    try {
      await del(`/api/users/${id}`);
      message.success('删除成功');
      fetchUsers();
    } catch {
      message.error('删除失败');
    }
  };

  const handleActivate = async (id: number) => {
    try {
      await put(`/api/users/${id}/activate`, {});
      message.success('激活成功');
      fetchUsers();
    } catch {
      message.error('激活失败');
    }
  };

  const handleDeactivate = async (id: number) => {
    try {
      await put(`/api/users/${id}/deactivate`, {});
      message.success('禁用成功');
      fetchUsers();
    } catch {
      message.error('禁用失败');
    }
  };

  const handleLogSearch = () => {
    setLogPage(0);
    fetchLoginLogs(0, logPageSize);
  };

  const handleLogReset = () => {
    setLogUsername('');
    setLogResult(undefined);
    setLogFailureReason(undefined);
    setLogDateRange(null);
    setLogPage(0);
    fetchLoginLogs(0, logPageSize, {
      username: '',
      result: undefined,
      failureReason: undefined,
      dateRange: null,
    });
  };

  /** 兼容 ROLE_ 前缀的权限风格（如 ROLE_USER），统一归一为裸角色码，便于匹配角色选项。 */
  const normalizeRoleCode = (raw: string) => {
    const normalized = raw.toUpperCase();
    return normalized.startsWith('ROLE_') ? normalized.slice(5) : normalized;
  };

  const getUserRoleCode = (user: User) => normalizeRoleCode(user.roleCode || user.role || '');

  const getRoleLabel = (roleCode: string) => {
    const normalized = normalizeRoleCode(roleCode);
    const role = roles.find((item) => item.roleCode.toUpperCase() === normalized);
    if (role) return role.roleName;
    if (normalized === 'SUPER_ADMIN') return '超级管理员';
    if (normalized === 'ADMIN') return '管理员';
    if (normalized === 'USER') return '普通用户';
    return roleCode || '-';
  };

  const loginLogColumns: ColumnsType<LoginLog> = [
    {
      title: '登录时间',
      dataIndex: 'loginTime',
      key: 'loginTime',
      width: 180,
      render: (t: string) => (t ? new Date(t).toLocaleString() : '-'),
    },
    {
      title: '用户名',
      dataIndex: 'username',
      key: 'username',
      width: 120,
    },
    {
      title: '登录 IP',
      dataIndex: 'clientIp',
      key: 'clientIp',
      width: 140,
      render: (_: string | null, record: LoginLog) => {
        const ip = record.clientIp ?? (record as LoginLog & { client_ip?: string }).client_ip;
        return ip && ip.trim() ? ip : '-';
      },
    },
    {
      title: '结果',
      dataIndex: 'result',
      key: 'result',
      width: 90,
      render: (result: string) =>
        result === 'SUCCESS' ? (
          <Tag color="success">成功</Tag>
        ) : (
          <Tag color="error">失败</Tag>
        ),
    },
    {
      title: '失败原因',
      dataIndex: 'failureReason',
      key: 'failureReason',
      width: 120,
      render: (reason: string | null) =>
        reason ? FAILURE_REASON_LABEL[reason] || reason : '-',
    },
    {
      title: '用户 ID',
      dataIndex: 'userId',
      key: 'userId',
      width: 80,
      render: (id: number | null) => (id != null ? id : '-'),
    },
    {
      title: 'User-Agent',
      dataIndex: 'userAgent',
      key: 'userAgent',
      ellipsis: true,
      render: (ua: string | null) =>
        ua ? (
          <Tooltip title={ua}>
            <span>{ua}</span>
          </Tooltip>
        ) : (
          '-'
        ),
    },
  ];

  const userListTab = (
    <Table
      dataSource={users}
      loading={loading}
      rowKey="id"
      pagination={{ pageSize: 10 }}
      columns={[
        { title: 'ID', dataIndex: 'id', key: 'id' },
        { title: '用户名', dataIndex: 'username', key: 'username' },
        { title: '邮箱', dataIndex: 'email', key: 'email' },
        {
          title: '角色',
          dataIndex: 'roleCode',
          key: 'role',
          render: (_: string, user: User) => {
            const roleCode = getUserRoleCode(user);
            return (
              <Space size={6}>
                <span>{getRoleLabel(roleCode)}</span>
                {roleCode && <Tag>{roleCode.toUpperCase()}</Tag>}
              </Space>
            );
          },
        },
        {
          title: '状态',
          dataIndex: 'status',
          key: 'status',
          render: (status: string) => (
            <span
              style={{
                color: status === 'active' ? tokens.color.status.success : tokens.color.status.error,
                fontWeight: 'bold',
              }}
            >
              {status === 'active' ? '活跃' : '禁用'}
            </span>
          ),
        },
        {
          title: '创建时间',
          dataIndex: 'createTime',
          key: 'createTime',
          render: (v: string) => formatDateTime(v),
        },
        {
          title: '操作',
          key: 'action',
          render: (_: unknown, user: User) => (
            <div style={{ display: 'flex', gap: '8px' }}>
              <Button
                type="primary"
                icon={<EditOutlined />}
                size="small"
                disabled={!hasPermission('user:update')}
                onClick={() => handleEdit(user)}
              >
                编辑
              </Button>
              {user.status === 'active' ? (
                // TODO-241（运维验收 OPS-27）：禁用是即刻生效的状态变更，先确认并说明影响
                <Popconfirm
                  title={`禁用账号「${user.username}」？`}
                  description="禁用后该账号立即无法登录，已登录的会话也会失效；之后可再激活。"
                  okText="禁用"
                  okButtonProps={{ danger: true }}
                  cancelText="取消"
                  onConfirm={() => handleDeactivate(user.id)}
                >
                  <Button
                    icon={<LockOutlined />}
                    size="small"
                    disabled={!hasPermission('user:status')}
                  >
                    禁用
                  </Button>
                </Popconfirm>
              ) : (
                <Button
                  icon={<UnlockOutlined />}
                  size="small"
                  disabled={!hasPermission('user:status')}
                  onClick={() => handleActivate(user.id)}
                >
                  激活
                </Button>
              )}
              {hasPermission('user:delete') && (
                <Popconfirm
                  title={`删除用户「${user.username}」？`}
                  description="删除后不可恢复，该账号无法再登录。"
                  okButtonProps={{ danger: true }}
                  onConfirm={() => handleDelete(user.id)}
                  okText="确定"
                  cancelText="取消"
                >
                  <Button danger icon={<DeleteOutlined />} size="small">
                    删除
                  </Button>
                </Popconfirm>
              )}
            </div>
          ),
        },
      ]}
    />
  );

  const loginLogsTab = (
    <>
      <Space wrap style={{ marginBottom: 16 }}>
        <Input
          placeholder="用户名"
          value={logUsername}
          onChange={(e) => setLogUsername(e.target.value)}
          style={{ width: 160 }}
          allowClear
        />
        <Select
          placeholder="结果"
          value={logResult}
          onChange={(v) => {
            setLogResult(v);
            if (v !== 'FAILURE') {
              setLogFailureReason(undefined);
            }
          }}
          allowClear
          style={{ width: 120 }}
        >
          <Option value="SUCCESS">成功</Option>
          <Option value="FAILURE">失败</Option>
        </Select>
        <Select
          placeholder="失败原因"
          value={logFailureReason}
          onChange={setLogFailureReason}
          allowClear
          disabled={logResult !== 'FAILURE'}
          style={{ width: 140 }}
        >
          <Option value="USER_NOT_FOUND">用户不存在</Option>
          <Option value="INVALID_PASSWORD">密码错误</Option>
          <Option value="ACCOUNT_INACTIVE">账号未启用</Option>
          <Option value="UNKNOWN">未知</Option>
        </Select>
        <RangePicker
          value={logDateRange}
          onChange={(dates) => setLogDateRange(dates as [Dayjs, Dayjs] | null)}
        />
        <Button type="primary" icon={<SearchOutlined />} onClick={handleLogSearch}>
          查询
        </Button>
        <Button icon={<ReloadOutlined />} onClick={handleLogReset}>
          重置
        </Button>
      </Space>
      <Table
        dataSource={loginLogs}
        loading={logLoading}
        rowKey="id"
        columns={loginLogColumns}
        pagination={{
          current: logPage + 1,
          pageSize: logPageSize,
          total: logTotal,
          showSizeChanger: true,
          showTotal: (total) => `共 ${total} 条`,
          onChange: (page, size) => {
            const newPage = page - 1;
            setLogPage(newPage);
            setLogPageSize(size);
            fetchLoginLogs(newPage, size);
          },
        }}
      />
    </>
  );

  const userModal = (
    <Modal
          title={editingUser ? '编辑用户' : '添加用户'}
          open={open}
          onOk={handleSave}
          confirmLoading={confirmLoading}
          onCancel={() => setOpen(false)}
          width={600}
        >
          <Form
            form={form}
            layout="vertical"
            initialValues={{ roleCode: 'USER', status: 'active' }}
          >
            <Form.Item
              name="username"
              label="用户名"
              rules={[
                { required: true, whitespace: true, message: '请输入用户名' },
                { max: 255, message: '用户名不能超过 255 个字符' },
              ]}
            >
              <Input placeholder="请输入用户名" />
            </Form.Item>

            <Form.Item
              name="email"
              label="邮箱"
              rules={[
                { required: true, whitespace: true, message: '请输入邮箱' },
                { type: 'email', message: '请输入有效的邮箱地址' },
                { max: 255, message: '邮箱不能超过 255 个字符' },
              ]}
            >
              <Input placeholder="请输入邮箱" />
            </Form.Item>

            <Form.Item
              name="password"
              label="密码"
              rules={[
                ...(editingUser ? [] : [{ required: true, message: '请输入密码' }]),
                { min: 6, message: '密码至少需要 6 个字符' },
              ]}
            >
              <Input.Password placeholder={editingUser ? '留空表示不修改密码' : '请输入密码'} />
            </Form.Item>

            <Form.Item
              name="roleCode"
              label="角色"
              rules={[{ required: true, message: '请选择角色' }]}
            >
              <Select placeholder="请选择角色">
                {roles.map((role) => (
                  <Option key={role.roleCode} value={role.roleCode}>
                    {role.roleName}（{role.roleCode}）
                  </Option>
                ))}
              </Select>
            </Form.Item>

            <Form.Item
              name="status"
              label="状态"
              rules={[{ required: true, message: '请选择状态' }]}
            >
              <Select placeholder="请选择状态">
                <Option value="active">活跃</Option>
                <Option value="inactive">禁用</Option>
              </Select>
            </Form.Item>
          </Form>
    </Modal>
  );

  // 嵌入「用户与权限」统一页：不渲染独立页头与内层 Tab，由 view 指定面板
  if (embedded) {
    return (
      <div>
        {activeTab === 'users' && hasPermission('user:create') && (
          <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 16 }}>
            <Button type="primary" icon={<PlusOutlined />} onClick={handleAdd}>
              添加用户
            </Button>
          </div>
        )}
        {activeTab === 'users' ? userListTab : loginLogsTab}
        {userModal}
      </div>
    );
  }

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Content style={{ padding: 0 }}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: '24px',
          }}
        >
          <Title level={2} style={{ margin: 0 }}>
            <UserOutlined /> 用户管理
          </Title>
          {activeTab === 'users' && hasPermission('user:create') && (
            <Button type="primary" icon={<PlusOutlined />} onClick={handleAdd}>
              添加用户
            </Button>
          )}
        </div>

        <Tabs
          activeKey={activeTab}
          onChange={(key) => {
            setActiveTab(key);
            if (key === 'login-logs') {
              setLogsLoaded(false);
            }
          }}
          items={[
            { key: 'users', label: '用户列表', children: userListTab },
            { key: 'login-logs', label: '登录日志', children: loginLogsTab },
          ]}
        />
        {userModal}
      </Content>
    </Layout>
  );
};

export default UserManagement;
