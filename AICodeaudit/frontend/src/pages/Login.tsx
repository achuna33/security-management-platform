import React, { useRef, useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Form, Input, Button, Typography, Alert } from 'antd';
import { UserOutlined, LockOutlined, EyeInvisibleOutlined, EyeTwoTone, UploadOutlined, ScanOutlined, BugOutlined, ArrowRightOutlined, SafetyCertificateOutlined } from '@ant-design/icons';
import { saveStoredUser, saveTokenExpiry, clearAuthContext } from '../utils/authz';
import { redirectToLicenseIfRequired } from '../utils/licenseGuard';
import { consumeSessionExpiredNotice, popLoginRedirect } from '../utils/authRedirect';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { useUiBranding } from '../contexts/UiBrandingContext';
import SkinSwitcher from '../components/SkinSwitcher';

const { Text } = Typography;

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
      <div className="workbench-login__theme"><SkinSwitcher /></div>
      <section className="workbench-login__story">
        <div className="workbench-login__brand"><img src={systemIconUrl} alt="" width={40} height={40} /><strong>{systemTitle}</strong></div>
        <div className="workbench-login__intro">
          <div className="workbench-eyebrow">CODE. INSIGHT. EVIDENCE.</div>
          <h1>深入代码，<br />让风险浮出水面。</h1>
          <p>从源码扫描到漏洞研判，<br />在一个工作台里完成安全审计。</p>
          <div className="workbench-login__flow" aria-label="审计流程">
            {[{ icon: <UploadOutlined />, title: '上传源码', caption: '建立审计项目' }, { icon: <ScanOutlined />, title: '执行审计', caption: '选择扫描引擎' }, { icon: <BugOutlined />, title: '审阅发现', caption: '追溯每条证据' }].map((step, index) => <React.Fragment key={step.title}>
              {index > 0 && <ArrowRightOutlined className="workbench-login__arrow" />}
              <div><span className="workbench-login__step-icon">{step.icon}</span><strong>{step.title}</strong><small>{step.caption}</small></div>
            </React.Fragment>)}
          </div>
        </div>
        <span className="workbench-login__footnote"><SafetyCertificateOutlined /> SECURITY WORKSPACE</span>
      </section>
      <section className="workbench-login__form-area">
        <div className="workbench-login__form">
          <img className="workbench-login__mobile-logo" src={systemIconUrl} alt={systemTitle} width={44} height={44} />
          <div className="workbench-eyebrow">WELCOME BACK</div>
          <h2>登录工作台</h2>
          <p>继续你的代码安全审计。</p>
          <Form form={form} onFinish={handleSubmit} layout="vertical" requiredMark={false}>
            {sessionExpired && (
              <Alert
                type="warning"
                showIcon
                title="登录状态已失效，请重新登录"
                description={redirectToRef.current !== '/' ? '重新登录后会回到之前的页面。' : undefined}
                style={{ marginBottom: 20 }}
              />
            )}
            <Form.Item label="用户名" name="username" rules={[{ required: true, message: '请输入用户名' }]}>
              <Input prefix={<UserOutlined />} placeholder="请输入用户名" autoComplete="username" autoFocus size="large" />
            </Form.Item>
            <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
              <Input.Password prefix={<LockOutlined />} placeholder="请输入密码" autoComplete="current-password" size="large"
                iconRender={(visible) => visible ? <EyeTwoTone twoToneColor={tokens.color.primary} /> : <EyeInvisibleOutlined />} />
            </Form.Item>
            {error && <Alert type="error" showIcon title={error} style={{ marginBottom: 20 }} />}
            <Button type="primary" htmlType="submit" block loading={isLoading} size="large">{isLoading ? '登录中…' : '进入工作台'} {!isLoading && <ArrowRightOutlined />}</Button>
          </Form>
          <Text type="secondary" className="workbench-login__help">如需开通账号或重置密码，请联系管理员。</Text>
        </div>
      </section>
    </main>
  );
};

export default Login;
