import React, { useState } from 'react';
import { Card, Form, Input, Button, Space, Typography, message, Spin } from 'antd';
import { LockOutlined, UserOutlined, SecurityScanOutlined, FileTextOutlined, BarChartOutlined } from '@ant-design/icons';
import { authApi } from '../services/api';
import { saveAuthTokens } from '../utils/authStorage';
import { appendEmbeddedQuery, isEmbeddedMode, resolveEmbeddedRedirectTarget } from '../config/embedConfig';
import { useHostSso } from '../hooks/useHostSso';
import { useNavigate } from 'react-router-dom';

const { Title } = Typography;

const Login: React.FC = () => {
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();
  const ssoStatus = useHostSso();

  const handleLogin = async (values: { username: string; password: string }) => {
    setLoading(true);
    try {
      // 使用用户名登录
      const response = await authApi.login({
        username: values.username,
        password: values.password,
      });

      saveAuthTokens({
        token: response.token,
        refreshToken: response.refreshToken,
        expiresIn: response.expiresIn ?? 604800,
      });
      message.success('登录成功');

      if (response.forcePasswordChange) {
        navigate(appendEmbeddedQuery('/force-password-change'), { replace: true });
        return;
      }

      try {
        const user = await authApi.getCurrentUser();
        if (user?.forcePasswordChange) {
          navigate(appendEmbeddedQuery('/force-password-change'), { replace: true });
          return;
        }
        const canViewMyVulnerabilities = user?.role !== 'super_admin'
          && (user?.permissions || []).some(
            (permission: { code?: string }) => permission?.code === 'vulnerabilities-my',
          );
        const fallback = canViewMyVulnerabilities ? '/vulnerabilities/my' : '/dashboard';
        navigate(appendEmbeddedQuery(resolveEmbeddedRedirectTarget(fallback)));
      } catch {
        navigate(appendEmbeddedQuery(resolveEmbeddedRedirectTarget('/dashboard')));
      }
    } catch (error: any) {
      message.error(error.message || '登录失败，请检查用户名和密码');
    } finally {
      setLoading(false);
    }
  };

  if (isEmbeddedMode()) {
    if (ssoStatus === 'pending') {
      return (
        <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24, background: '#f6f8fc' }}>
          <Spin tip="正在使用主系统账号登录..." />
        </div>
      );
    }

    return (
      <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 24, background: '#f6f8fc' }}>
        <Card style={{ width: '100%', maxWidth: 420 }} title="漏洞管理平台登录">
          {ssoStatus === 'failed' && (
            <Typography.Paragraph type="secondary" style={{ marginBottom: 16 }}>
              主系统 SSO 未成功，请使用漏洞管理平台账号登录。
            </Typography.Paragraph>
          )}
          <Form layout="vertical" onFinish={handleLogin}>
            <Form.Item name="username" label="用户名" rules={[{ required: true, message: '请输入用户名' }]}>
              <Input prefix={<UserOutlined />} placeholder="用户名" />
            </Form.Item>
            <Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入密码' }]}>
              <Input.Password prefix={<LockOutlined />} placeholder="密码" />
            </Form.Item>
            <Button type="primary" htmlType="submit" loading={loading} block>
              登录
            </Button>
          </Form>
        </Card>
      </div>
    );
  }

  return (
    <div style={{
      display: 'flex',
      minHeight: '100vh',
      overflow: 'hidden'
    }}>
      {/* 左侧装饰区域 */}
      <div style={{
        width: '40%',
        background: 'linear-gradient(145deg, #1e3a8a 0%, #2563eb 45%, #0f766e 120%)',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        alignItems: 'center',
        padding: '40px',
        color: 'white',
        position: 'relative',
        overflow: 'hidden'
      }}>
        <div style={{
          position: 'absolute',
          width: 320,
          height: 320,
          borderRadius: '50%',
          background: 'rgba(255,255,255,0.12)',
          top: -120,
          right: -80
        }} />
        <div style={{
          position: 'absolute',
          width: 220,
          height: 220,
          borderRadius: '50%',
          background: 'rgba(255,255,255,0.1)',
          bottom: -70,
          left: -60
        }} />
        <div style={{ fontSize: '64px', marginBottom: '24px' }}>
          <SecurityScanOutlined />
        </div>
        <Title level={2} style={{ color: 'white', marginBottom: '16px', textAlign: 'center' }}>
          漏洞管理平台
        </Title>
        <Typography.Paragraph style={{ color: 'rgba(255, 255, 255, 0.9)', fontSize: '18px', textAlign: 'center', marginBottom: '40px' }}>
          专业的漏洞管理与安全审计平台
        </Typography.Paragraph>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px', width: '80%' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
            <div style={{
              width: 50,
              height: 50,
              borderRadius: '50%',
              background: 'rgba(255, 255, 255, 0.2)',
              display: 'flex',
              justifyContent: 'center',
              alignItems: 'center',
              fontSize: '24px'
            }}>
              <FileTextOutlined />
            </div>
            <div>
              <Typography.Title level={5} style={{ color: 'white', margin: 0 }}>智能审计报告</Typography.Title>
              <Typography.Paragraph style={{ color: 'rgba(255, 255, 255, 0.8)', margin: '4px 0 0 0' }}>自动化生成专业审计报告</Typography.Paragraph>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
            <div style={{
              width: 50,
              height: 50,
              borderRadius: '50%',
              background: 'rgba(255, 255, 255, 0.2)',
              display: 'flex',
              justifyContent: 'center',
              alignItems: 'center',
              fontSize: '24px'
            }}>
              <BarChartOutlined />
            </div>
            <div>
              <Typography.Title level={5} style={{ color: 'white', margin: 0 }}>数据可视化</Typography.Title>
              <Typography.Paragraph style={{ color: 'rgba(255, 255, 255, 0.8)', margin: '4px 0 0 0' }}>实时监控漏洞统计数据</Typography.Paragraph>
            </div>
          </div>
        </div>
      </div>

      {/* 右侧登录区域 */}
      <div style={{
        width: '60%',
        display: 'flex',
        justifyContent: 'center',
        alignItems: 'center',
        padding: '40px',
        background: 'linear-gradient(180deg, #f8faff 0%, #ffffff 100%)'
      }}>
        {/* 添加装饰元素 */}
        <div style={{
          position: 'absolute',
          top: -100,
          right: -100,
          width: 300,
          height: 300,
          borderRadius: '50%',
          background: 'rgba(111, 66, 193, 0.05)',
          zIndex: 0
        }} />
        <div style={{
          position: 'absolute',
          bottom: -50,
          left: -50,
          width: 200,
          height: 200,
          borderRadius: '50%',
          background: 'rgba(111, 66, 193, 0.05)',
          zIndex: 0
        }} />

        <Card
          style={{
            width: '100%',
            maxWidth: 600,
            borderRadius: 20,
            boxShadow: '0 18px 56px rgba(31, 36, 48, 0.12)',
            border: '1px solid #eef1f8',
            padding: '32px'
          }}
        >
          <div style={{ textAlign: 'center', marginBottom: 32 }}>
            <Title level={2} style={{ color: '#1e3a8a', marginBottom: 8 }}>欢迎回来</Title>
            <Typography.Paragraph style={{ color: '#666', margin: 0 }}>请登录您的账户</Typography.Paragraph>
          </div>

          <Form
            name="login"
            initialValues={{ remember: true }}
            onFinish={handleLogin}
            layout="vertical"
          >
            <Form.Item
              name="username"
              rules={[{ required: true, message: '请输入用户名!' }]}
              label="用户名"
              labelCol={{ span: 24 }}
            >
              <Input
                prefix={<UserOutlined style={{ color: '#2563eb' }} />}
                placeholder="请输入用户名"
                autoComplete="username"
                size="large"
                style={{ borderRadius: 10 }}
              />
            </Form.Item>

            <Form.Item
              name="password"
              rules={[{ required: true, message: '请输入密码!' }]}
              label="密码"
              labelCol={{ span: 24 }}
            >
              <Input
                prefix={<LockOutlined style={{ color: '#2563eb' }} />}
                type="password"
                placeholder="请输入密码"
                autoComplete="current-password"
                size="large"
                style={{ borderRadius: 10 }}
              />
            </Form.Item>

            <Form.Item>
              <Button
                type="primary"
                htmlType="submit"
                loading={loading}
                style={{
                  width: '100%',
                  height: 48,
                  borderRadius: 10,
                  background: 'linear-gradient(135deg, #3b82f6 0%, #0f766e 100%)',
                  border: 'none',
                  boxShadow: '0 10px 20px rgba(37, 99, 235, 0.3)'
                }}
                size="large"
              >
                登录
              </Button>
            </Form.Item>

            <Space direction="vertical" style={{ width: '100%' }}>
              <div style={{ textAlign: 'center', color: '#999', fontSize: '14px' }}>
                内置测试用户: <strong>admin</strong> / <strong>123456</strong>
              </div>
            </Space>
          </Form>
        </Card>
      </div>
    </div>
  );
};

export default Login;
