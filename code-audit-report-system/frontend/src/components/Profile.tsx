// @ts-nocheck
import React, { useState, useEffect } from 'react';
import { Card, Button, Form, Input, message, Typography, Divider, Space } from 'antd';
import { UserOutlined, LockOutlined, KeyOutlined } from '@ant-design/icons';
import { authApi } from '../services/api';
import { getAccessToken } from '../utils/authStorage';
import { getApiBaseUrl } from '../config/embedConfig';

const { Title, Text } = Typography;

const Profile: React.FC = () => {
  const [user, setUser] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [passwordForm] = Form.useForm();

  // 获取当前用户信息
  useEffect(() => {
    const fetchCurrentUser = async () => {
      try {
        const userData = await authApi.getCurrentUser();
        setUser(userData);
      } catch (error) {
        message.error('获取用户信息失败');
        console.error('获取用户信息失败:', error);
      }
    };

    fetchCurrentUser();
  }, []);

  // 处理密码修改
  const handlePasswordChange = async (values: any) => {
    setLoading(true);
    try {
      // 这里假设后端有修改密码的API端点
      // 由于当前api.ts中没有定义，我们先模拟实现
      const response = await fetch(`${getApiBaseUrl()}/auth/change-password`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${getAccessToken()}`,
        },
        body: JSON.stringify(values),
      });

      if (!response.ok) {
        throw new Error('密码修改失败');
      }

      message.success('密码修改成功');
      passwordForm.resetFields();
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

  return (
    <div style={{ maxWidth: 800 }}>
      <Title level={2}>个人信息</Title>
      
      {/* 用户信息卡片 */}
      <Card title="基本信息" style={{ marginBottom: 24 }}>
        <Space direction="vertical" size="large" style={{ width: '100%' }}>
          <div>
            <Text strong>用户名: </Text>
            <Text>{user.username}</Text>
          </div>
          <div>
            <Text strong>邮箱: </Text>
            <Text>{user.email || '未设置'}</Text>
          </div>
          <div>
            <Text strong>角色: </Text>
            <Text>{user.roles?.map((role: any) => role.name).join(', ') || '普通用户'}</Text>
          </div>
        </Space>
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