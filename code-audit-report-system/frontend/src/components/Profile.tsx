import React, { useState, useEffect } from 'react';
import { Card, Button, Form, Input, message, Typography, Divider, Descriptions, Space, Tag } from 'antd';
import { LockOutlined, KeyOutlined } from '@ant-design/icons';
import { authApi } from '../services/api';

const { Title, Text } = Typography;

interface CurrentUser {
  id?: number;
  username?: string;
  employeeNo?: string;
  email?: string;
  role?: string;
  roles?: { code?: string; name?: string; roleCode?: string; roleName?: string }[];
  status?: string;
  allowedBusinessLines?: string[];
  allBusinessLineAccess?: boolean;
}

const BUILTIN_ROLE_LABELS: Record<string, string> = {
  super_admin: '超级管理员',
  code_auditor: '安全审计人员',
  penetration_tester: '安全测试人员',
  developer: '开发人员',
  user: '需求人员',
  ADMIN: '管理员',
  USER: '需求人员',
};

const Profile: React.FC = () => {
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [loading, setLoading] = useState(false);
  const [passwordForm] = Form.useForm();

  // 获取当前用户信息
  useEffect(() => {
    let mounted = true;

    const fetchCurrentUser = async () => {
      try {
        const userData = await authApi.getCurrentUser();
        if (mounted) {
          setUser(userData);
        }
      } catch (error) {
        message.error('获取用户信息失败');
        console.error('获取用户信息失败:', error);
      }
    };

    fetchCurrentUser();

    return () => {
      mounted = false;
    };
  }, []);

  // 处理密码修改
  const handlePasswordChange = async (values: any) => {
    setLoading(true);
    try {
      await authApi.changePassword({
        oldPassword: values.oldPassword,
        newPassword: values.newPassword,
      });

      message.success('密码修改成功');
      passwordForm.resetFields();
      window.dispatchEvent(new CustomEvent('passwordRequirementChange', {
        detail: { forcePasswordChange: false },
      }));
    } catch (error) {
      message.error('密码修改失败，请检查输入');
      console.error('密码修改失败:', error);
    } finally {
      setLoading(false);
    }
  };

  if (!user) {
    return <div>加载中...</div>;
  }

  const roleLabel = (() => {
    if (user.role) {
      return BUILTIN_ROLE_LABELS[user.role] || user.role;
    }

    const legacyRoleLabels = (user.roles || [])
      .map((role) => {
        const roleCode = role.roleCode || role.code;
        return role.roleName || role.name || (roleCode ? BUILTIN_ROLE_LABELS[roleCode] || roleCode : '');
      })
      .filter(Boolean);

    return legacyRoleLabels.join(', ') || '未设置';
  })();

  const allowedBusinessLines = (user.allowedBusinessLines || []).filter((line) => line?.trim());

  const renderBusinessLines = () => {
    if (allowedBusinessLines.length === 0) {
      return <Text type="secondary">未分配</Text>;
    }

    return (
      <Space size={[4, 4]} wrap>
        {user.allBusinessLineAccess && <Tag color="gold">全部业务线权限</Tag>}
        {allowedBusinessLines.map((line) => (
          <Tag key={line} color="blue">
            {line}
          </Tag>
        ))}
      </Space>
    );
  };

  return (
    <div style={{ maxWidth: 800 }}>
      <Title level={2}>个人信息</Title>
      
      {/* 用户信息卡片 */}
      <Card title="基本信息" style={{ marginBottom: 24 }}>
        <Descriptions column={{ xs: 1, sm: 2 }} size="small" bordered>
          <Descriptions.Item label="用户名">{user.username || '未设置'}</Descriptions.Item>
          <Descriptions.Item label="工号">{user.employeeNo || '未设置'}</Descriptions.Item>
          <Descriptions.Item label="邮箱">{user.email || '未设置'}</Descriptions.Item>
          <Descriptions.Item label="角色">
            <Tag color="geekblue">{roleLabel}</Tag>
          </Descriptions.Item>
          <Descriptions.Item label="可访问业务线" span={2}>
            {renderBusinessLines()}
          </Descriptions.Item>
        </Descriptions>
      </Card>

      <Divider />

      {/* 修改密码卡片 */}
      <Card title="修改密码">
        <Form
          form={passwordForm}
          layout="vertical"
          onFinish={handlePasswordChange}
        >
          <Form.Item
            name="oldPassword"
            label="当前密码"
            rules={[
              { required: true, message: '请输入当前密码' },
              { min: 6, message: '密码长度不能少于6位' }
            ]}
          >
            <Input.Password
              placeholder="请输入当前密码"
              prefix={<LockOutlined />}
            />
          </Form.Item>

          <Form.Item
            name="newPassword"
            label="新密码"
            rules={[
              { required: true, message: '请输入新密码' },
              { min: 6, message: '密码长度不能少于6位' }
            ]}
          >
            <Input.Password
              placeholder="请输入新密码"
              prefix={<KeyOutlined />}
            />
          </Form.Item>

          <Form.Item
            name="confirmPassword"
            label="确认新密码"
            dependencies={['newPassword']}
            rules={[
              { required: true, message: '请确认新密码' },
              ({ getFieldValue }) => ({
                validator(_, value) {
                  if (!value || getFieldValue('newPassword') === value) {
                    return Promise.resolve();
                  }
                  return Promise.reject(new Error('两次输入的密码不一致'));
                },
              }),
            ]}
          >
            <Input.Password
              placeholder="请确认新密码"
              prefix={<KeyOutlined />}
            />
          </Form.Item>

          <Form.Item>
            <Button type="primary" htmlType="submit" loading={loading}>
              确认修改
            </Button>
          </Form.Item>
        </Form>
      </Card>
    </div>
  );
};

export default Profile;
