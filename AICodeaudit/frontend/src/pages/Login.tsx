import React, { useRef, useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Form, Input, Button, Alert } from 'antd';
import { EyeInvisibleOutlined, EyeTwoTone } from '@ant-design/icons';
import { saveStoredUser, saveTokenExpiry, clearAuthContext } from '../utils/authz';
import { redirectToLicenseIfRequired } from '../utils/licenseGuard';
import { consumeSessionExpiredNotice, popLoginRedirect } from '../utils/authRedirect';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { useUiBranding } from '../contexts/UiBrandingContext';
import SkinSwitcher from '../components/SkinSwitcher';

interface LoginProps {
  onLoginSuccess?: () => void;
}

const Login: React.FC<LoginProps> = ({ onLoginSuccess }) => {
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState('');
  // 会话被 401 清除后退回这里时说明原因；放在 effect 里消费，StrictMode 双执行时状态不会被第二次（已读不到标记）覆盖
  const [sessionExpired, setSessionExpired] = useState(false);
  const navigate = useNavigate();
  const [form] = Form.useForm();
  const tokens = useThemeTokens();
  const { systemTitle, systemIconUrl } = useUiBranding();
  // 回跳目标挂载时一次性捕获（闭包固化）——React 双执行 effect / 异步回调竞态下
  // 不随后续地址变化重读，避免「第一次跳对、第二次读到空 search 又跳回首页」
  const redirectToRef = useRef(popLoginRedirect());
  useEffect(() => {
    if (consumeSessionExpiredNotice()) {
      setSessionExpired(true);
    }
  }, []);
  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) return;
    fetch('/api/users/me', { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => {
        if (res.ok) {
          navigate(redirectToRef.current);
        } else {
          clearAuthContext();
        }
      })
      .catch(() => clearAuthContext());
  }, [navigate]);

  const handleSubmit = async (values: { username: string; password: string }) => {
    setIsLoading(true);
    setError('');
    setSessionExpired(false);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(values),
      });
      if (res.ok) {
        const data = await res.json();
        localStorage.setItem('token', data.token);
        saveTokenExpiry(data.expiresInSeconds);
        saveStoredUser(data);
        window.dispatchEvent(new Event('auth-login'));
        onLoginSuccess?.();
        navigate(redirectToRef.current);
      } else {
        const body = await res.json().catch(() => ({}));
        if (res.status === 403 && redirectToLicenseIfRequired(body)) {
          return;
        }
        setError('用户名或密码错误，请重试');
      }
    } catch {
      setError('网络异常，请检查连接后重试');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <main className="workbench-login">
      <div className="workbench-login__grid scope-grid" aria-hidden="true" />
      <div className="workbench-login__theme"><SkinSwitcher /></div>
      <section className="workbench-login__card" aria-labelledby="workbench-login-title">
        <img className="workbench-login__icon" src={systemIconUrl} alt="" width={64} height={64} />
        <h1 id="workbench-login-title" className="workbench-login__title">{systemTitle}</h1>
        <p className="workbench-login__subtitle">登录以继续你的代码安全审计。</p>
        <Form className="workbench-login__form" form={form} onFinish={handleSubmit} layout="vertical" requiredMark={false}>
          {sessionExpired && (
            <Alert
              type="warning"
              showIcon
              title="登录状态已失效，请重新登录"
              description={redirectToRef.current !== '/' ? '重新登录后会回到之前的页面。' : undefined}
            />
          )}
          <Form.Item label="用户名" name="username" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input placeholder="请输入用户名" autoComplete="username" autoFocus />
          </Form.Item>
          <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password placeholder="请输入密码" autoComplete="current-password"
              iconRender={(visible) => visible ? <EyeTwoTone twoToneColor={tokens.color.primary} /> : <EyeInvisibleOutlined />} />
          </Form.Item>
          {error && <Alert type="error" showIcon title={error} />}
          <Button className="workbench-login__submit" type="primary" htmlType="submit" block loading={isLoading}>
            {isLoading ? '登录中…' : '进入工作台'}
          </Button>
        </Form>
        <p className="workbench-login__help">如需开通账号或重置密码，请联系管理员。</p>
      </section>
    </main>
  );
};

export default Login;
