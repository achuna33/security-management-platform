import React, { useState } from 'react';
import { Button, Card, Form, Input, Typography, message } from 'antd';
import { KeyOutlined, LockOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { authApi } from '../services/api';
import { appendEmbeddedQuery } from '../config/embedConfig';

const { Title, Paragraph } = Typography;

const ForcePasswordChange: React.FC = () => {
  const [loading, setLoading] = useState(false);
  const [form] = Form.useForm();
  const navigate = useNavigate();

  const handleSubmit = async (values: { oldPassword: string; newPassword: string }) => {
    setLoading(true);
    try {
      await authApi.changePassword({
        oldPassword: values.oldPassword,
        newPassword: values.newPassword,
      });
      message.success('密码修改成功，请继续使用系统');
      form.resetFields();
      window.dispatchEvent(new CustomEvent('passwordRequirementChange', {
        detail: { forcePasswordChange: false },
      }));
      navigate(appendEmbeddedQuery('/'), { replace: true });
    } catch (error: any) {
      message.error(error?.message || '密码修改失败，请检查输入');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{
      minHeight: '100vh',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      padding: 24,
      background: 'linear-gradient(180deg, #f7f9fc 0%, #eef6f3 100%)',
    }}>
      <Card
        style={{
          width: '100%',
          maxWidth: 460,
          borderRadius: 12,
          boxShadow: '0 18px 48px rgba(31, 36, 48, 0.12)',
          border: '1px solid #e8edf5',
        }}
      >
        <div style={{ textAlign: 'center', marginBottom: 24 }}>
          <SafetyCertificateOutlined style={{ fontSize: 42, color: '#0f766e', marginBottom: 12 }} />
          <Title level={3} style={{ marginBottom: 8 }}>首次登录修改密码</Title>
          <Paragraph type="secondary" style={{ marginBottom: 0 }}>
            为保护账号安全，请设置一个新的登录密码后继续使用平台。
          </Paragraph>
        </div>

        <Form form={form} layout="vertical" onFinish={handleSubmit}>
          <Form.Item
            name="oldPassword"
            label="当前密码"
            rules={[
              { required: true, message: '请输入当前密码' },
              { min: 6, message: '密码长度不能少于6位' },
            ]}
          >
            <Input.Password prefix={<LockOutlined />} placeholder="请输入当前密码" autoComplete="current-password" />
          </Form.Item>

          <Form.Item
            name="newPassword"
            label="新密码"
            rules={[
              { required: true, message: '请输入新密码' },
              { min: 6, message: '密码长度不能少于6位' },
            ]}
          >
            <Input.Password prefix={<KeyOutlined />} placeholder="请输入新密码" autoComplete="new-password" />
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
            <Input.Password prefix={<KeyOutlined />} placeholder="请再次输入新密码" autoComplete="new-password" />
          </Form.Item>

          <Button type="primary" htmlType="submit" loading={loading} block>
            确认修改
          </Button>
        </Form>
      </Card>
    </div>
  );
};

export default ForcePasswordChange;
