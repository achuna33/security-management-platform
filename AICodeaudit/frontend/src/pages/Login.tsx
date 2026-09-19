import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Form, Input, Button, Checkbox, Typography, Alert } from 'antd';
import { UserOutlined, LockOutlined, EyeInvisibleOutlined, EyeTwoTone } from '@ant-design/icons';
import { saveStoredUser, clearAuthContext } from '../utils/authz';
import { redirectToLicenseIfRequired } from '../utils/licenseGuard';
import { buildLoginStyles } from '../themes/loginStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { useUiBranding } from '../contexts/UiBrandingContext';
import SkinSwitcher from '../components/SkinSwitcher';
import TechBackground from '../components/TechBackground';

const { Text } = Typography;

interface LoginProps {
  onLoginSuccess?: () => void;
}

/* ─── 左侧能力清单（仪器面板式：编号 + 名称 + 一句话） ─── */
const capabilities = [
  { no: '01', title: 'SAST 规则扫描', desc: 'CPG 驱动的多语言静态分析' },
  { no: '02', title: '跨函数污点追踪', desc: 'Source → Sink 传播链定位' },
  { no: '03', title: 'AI 漏洞研判', desc: '命中漏洞自动送入 AI 复核' },
  { no: '04', title: '调用图可视化', desc: 'Neo4j 全局方法关系图谱' },
];

const Login: React.FC<LoginProps> = ({ onLoginSuccess }) => {
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState('');
  const navigate = useNavigate();
  const [form] = Form.useForm();
  const tokens = useThemeTokens();
  const { systemTitle, systemIconUrl } = useUiBranding();
  const isDark = tokens.mode === 'dark';
  const loginStyles = useMemo(() => buildLoginStyles(tokens), [tokens]);

  // 左侧品牌板：浅色皮肤下呈深钢面板，深色皮肤下融入石墨底
  const panelBg = isDark ? '#10161F' : '#132635';
  const panelText = 'rgba(235, 242, 248, 0.92)';
  const panelTextSub = 'rgba(235, 242, 248, 0.62)';
  const panelTextMuted = 'rgba(235, 242, 248, 0.42)';
  const panelGrid = 'rgba(140, 186, 224, 0.07)';

  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) return;
    fetch('/api/users/me', { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => {
        if (res.ok) {
          navigate('/');
        } else {
          clearAuthContext();
        }
      })
      .catch(() => clearAuthContext());
  }, [navigate]);

  const handleSubmit = async (values: { username: string; password: string }) => {
    setIsLoading(true);
    setError('');
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(values),
      });
      if (res.ok) {
        const data = await res.json();
        localStorage.setItem('token', data.token);
        saveStoredUser(data);
        window.dispatchEvent(new Event('auth-login'));
        onLoginSuccess?.();
        navigate('/');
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
    <>
      <style>{loginStyles}</style>
      <TechBackground />

      <div style={{ minHeight: '100vh', display: 'flex', position: 'relative' }}>
        {/* 皮肤切换 */}
        <div style={{ position: 'fixed', top: 16, right: 16, zIndex: 10 }}>
          <SkinSwitcher />
        </div>

        <div style={{ display: 'flex', width: '100%' }}>
          {/* ── 左侧品牌面板（仪器面板 + 示波器网格签名） ── */}
          <div
            className="login-left-panel"
            style={{
              flex: '0 0 52%',
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
              padding: '48px 56px',
              background: panelBg,
              backgroundImage: `linear-gradient(to right, ${panelGrid} 1px, transparent 1px), linear-gradient(to bottom, ${panelGrid} 1px, transparent 1px)`,
              backgroundSize: '28px 28px',
              borderRight: `1px solid ${isDark ? 'rgba(255,255,255,0.06)' : 'rgba(140, 186, 224, 0.14)'}`,
            }}
          >
            {/* 品牌行 */}
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <img
                src={systemIconUrl}
                alt=""
                style={{ width: 34, height: 34, borderRadius: 7, objectFit: 'cover' }}
              />
              <span style={{ fontSize: 15, fontWeight: 600, color: panelText, letterSpacing: 0.2 }}>
                {systemTitle}
              </span>
              <span
                className="data-mono"
                style={{
                  fontSize: 10.5,
                  color: panelTextMuted,
                  border: '1px solid rgba(140, 186, 224, 0.22)',
                  borderRadius: 4,
                  padding: '1px 7px',
                  marginLeft: 4,
                }}
              >
                v3.20
              </span>
            </div>

            {/* 定位语 + 能力清单 */}
            <div>
              <div style={{ fontSize: 21, fontWeight: 600, color: panelText, lineHeight: 1.4, marginBottom: 8 }}>
                企业级代码安全审计工作台
              </div>
              <div style={{ fontSize: 13, color: panelTextSub, lineHeight: 1.7, maxWidth: 420, marginBottom: 36 }}>
                基于程序分析技术的代码安全审计系统：多语言、多规则、跨函数污点追踪与漏洞可视化。
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
                {capabilities.map((c) => (
                  <div key={c.no} style={{ display: 'flex', alignItems: 'baseline', gap: 14 }}>
                    <span className="data-mono" style={{ fontSize: 11, color: 'rgba(140, 186, 224, 0.8)', width: 20 }}>
                      {c.no}
                    </span>
                    <span style={{ fontSize: 13.5, fontWeight: 600, color: panelText, width: 132 }}>
                      {c.title}
                    </span>
                    <span style={{ fontSize: 12, color: panelTextMuted }}>{c.desc}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* 底部版权 */}
            <div className="data-mono" style={{ fontSize: 10.5, color: panelTextMuted, letterSpacing: 0.5 }}>
              © 2025 AI CODE AUDIT PLATFORM
            </div>
          </div>

          {/* ── 右侧登录表单 ── */}
          <div
            style={{
              flex: '0 0 48%',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              padding: '40px 48px',
            }}
          >
            <div
              style={{
                width: '100%',
                maxWidth: 380,
                background: tokens.color.bg.surface,
                border: `1px solid ${tokens.color.border.default}`,
                borderRadius: tokens.radius.lg,
                padding: '36px 32px 28px',
                boxShadow: tokens.effect.shadowMd,
              }}
            >
              <div style={{ marginBottom: 28 }}>
                <div style={{ fontSize: 19, fontWeight: 600, color: tokens.color.text.primary }}>
                  登录
                </div>
                <div style={{ fontSize: 12.5, color: tokens.color.text.tertiary, marginTop: 4 }}>
                  使用账号进入审计工作台
                </div>
              </div>

              <Form
                form={form}
                onFinish={handleSubmit}
                layout="vertical"
                className="login-form-label"
                requiredMark={false}
              >
                <Form.Item
                  label="用户名"
                  name="username"
                  rules={[{ required: true, message: '请输入用户名' }]}
                  style={{ marginBottom: 14 }}
                >
                  <Input
                    prefix={<UserOutlined />}
                    placeholder="请输入用户名"
                    autoFocus
                    size="large"
                    className="login-input"
                    style={{ height: 40, borderRadius: 6 }}
                  />
                </Form.Item>

                <Form.Item
                  label="密码"
                  name="password"
                  rules={[{ required: true, message: '请输入密码' }]}
                  style={{ marginBottom: 12 }}
                >
                  <Input.Password
                    prefix={<LockOutlined />}
                    placeholder="请输入密码"
                    size="large"
                    className="login-input"
                    style={{ height: 40, borderRadius: 6 }}
                    iconRender={(visible) =>
                      visible
                        ? <EyeTwoTone twoToneColor={tokens.color.primary} />
                        : <EyeInvisibleOutlined />
                    }
                  />
                </Form.Item>

                <div style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 18,
                }}>
                  <Checkbox className="login-checkbox">记住我</Checkbox>
                  <Text style={{ color: tokens.color.text.tertiary, fontSize: 12.5, cursor: 'pointer' }}>
                    忘记密码？
                  </Text>
                </div>

                {error && (
                  <Alert
                    type="error"
                    showIcon
                    message={error}
                    style={{ marginBottom: 16, fontSize: 12.5 }}
                  />
                )}

                <Button
                  type="primary"
                  htmlType="submit"
                  block
                  loading={isLoading}
                  style={{ height: 40, fontWeight: 600, fontSize: 14 }}
                >
                  {isLoading ? '登录中…' : '登录'}
                </Button>
              </Form>

              <div style={{
                textAlign: 'center',
                marginTop: 20,
                color: tokens.color.text.tertiary,
                fontSize: 11.5,
                lineHeight: 1.7,
              }}>
                注册功能已关闭 · 如需账号请联系管理员开通
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  );
};

export default Login;
