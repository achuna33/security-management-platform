import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { Form, Input, Button, Checkbox, Typography, message } from 'antd';
import {
  UserOutlined, LockOutlined, EyeInvisibleOutlined, EyeTwoTone,
  SafetyOutlined, CodeOutlined, BugOutlined, ApartmentOutlined,
} from '@ant-design/icons';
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

/* ─── 动态粒子背景 ─── */
const PARTICLE_COUNT = 36;
type Particle = {
  x: number; y: number; r: number;
  dx: number; dy: number; opacity: number;
};

const makeParticles = (): Particle[] =>
  Array.from({ length: PARTICLE_COUNT }, () => ({
    x: Math.random() * 100,
    y: Math.random() * 100,
    r: Math.random() * 2 + 1,
    dx: (Math.random() - 0.5) * 0.04,
    dy: (Math.random() - 0.5) * 0.04,
    opacity: Math.random() * 0.5 + 0.15,
  }));

const ParticleCanvas: React.FC<{ color: string }> = ({ color }) => {
  const [particles] = useState<Particle[]>(makeParticles);

  return (
    <svg
      style={{ position: 'absolute', inset: 0, width: '100%', height: '100%', pointerEvents: 'none' }}
      preserveAspectRatio="none"
    >
      {particles.map((p, i) => (
        <circle
          key={i}
          cx={`${p.x}%`}
          cy={`${p.y}%`}
          r={p.r}
          fill={color}
          opacity={p.opacity}
        >
          <animateMotion
            dur={`${18 + Math.random() * 20}s`}
            repeatCount="indefinite"
            path={`M0,0 Q${(Math.random() - 0.5) * 120},${(Math.random() - 0.5) * 120} 0,0`}
          />
        </circle>
      ))}
      {/* 连接线（稀疏） */}
      {particles.slice(0, 12).map((p, i) =>
        particles.slice(i + 1, i + 3).map((q, j) => (
          <line
            key={`l-${i}-${j}`}
            x1={`${p.x}%`} y1={`${p.y}%`}
            x2={`${q.x}%`} y2={`${q.y}%`}
            stroke={color} strokeWidth="0.4" opacity="0.1"
          />
        ))
      )}
    </svg>
  );
};

/* ─── 左侧特性条目 ─── */
const features = [
  { icon: <CodeOutlined />, title: '智能代码审计', desc: '基于 CPG 与 SAST 规则的深度源码分析' },
  { icon: <BugOutlined />, title: '污点追踪引擎', desc: '跨函数多跳污点传播，精准定位漏洞路径' },
  { icon: <ApartmentOutlined />, title: '调用图可视化', desc: '全局方法调用关系图谱，Neo4j 图数据库支持' },
  { icon: <SafetyOutlined />, title: '多语言支持', desc: 'Java / Python / Go 等主流语言一键扫描' },
];

/* ─── Login 组件 ─── */
const Login: React.FC<LoginProps> = ({ onLoginSuccess }) => {
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState('');
  const [mounted, setMounted] = useState(false);
  const navigate = useNavigate();
  const [form] = Form.useForm();
  const tokens = useThemeTokens();
  const { systemTitle, systemIconUrl } = useUiBranding();
  const isDark = tokens.mode === 'dark';
  const loginStyles = useMemo(() => buildLoginStyles(tokens), [tokens]);

  const headingColor = isDark ? '#fff' : tokens.color.text.primary;
  const mutedColor = isDark ? 'rgba(255,255,255,0.45)' : tokens.color.text.secondary;
  const faintColor = isDark ? 'rgba(255,255,255,0.38)' : tokens.color.text.secondary;
  const cardBg = isDark ? 'rgba(255,255,255,0.035)' : tokens.color.bg.surface;
  const cardShadow = isDark
    ? '0 24px 80px rgba(0,0,0,0.6), inset 0 1px 0 rgba(255,255,255,0.07)'
    : tokens.effect.shadowMd;

  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) {
      setTimeout(() => setMounted(true), 60);
      return;
    }
    fetch('/api/users/me', { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => {
        if (res.ok) {
          navigate('/');
        } else {
          clearAuthContext();
        }
      })
      .catch(() => clearAuthContext())
      .finally(() => setTimeout(() => setMounted(true), 60));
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
        message.success('登录成功');
        window.dispatchEvent(new Event('auth-login'));
        onLoginSuccess?.();
        navigate('/');
      } else {
        const body = await res.json().catch(() => ({}));
        if (res.status === 403 && redirectToLicenseIfRequired(body)) {
          message.warning('请先完成系统授权');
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

      <div style={{
        minHeight: '100vh', display: 'flex',
        position: 'relative', overflow: 'hidden',
      }}>
        <ParticleCanvas color={tokens.color.primary} />

        {/* 皮肤切换 */}
        <div style={{ position: 'fixed', top: 16, right: 16, zIndex: 10 }}>
          <SkinSwitcher />
        </div>

        {/* 大光晕 */}
        <div style={{
          position: 'absolute', top: '15%', left: '22%',
          width: 500, height: 500, borderRadius: '50%',
          background: `radial-gradient(circle,${tokens.color.primary}12 0%,transparent 70%)`,
          pointerEvents: 'none',
        }} />
        <div style={{
          position: 'absolute', bottom: '10%', right: '18%',
          width: 380, height: 380, borderRadius: '50%',
          background: `radial-gradient(circle,${tokens.color.secondary}16 0%,transparent 70%)`,
          pointerEvents: 'none', animation: 'glow-pulse 6s ease-in-out infinite',
        }} />

        {/* 扫描线 */}
        <div style={{
          position: 'absolute', left: 0, right: 0, height: 2,
          background: `linear-gradient(90deg,transparent,${tokens.color.primary}2e,transparent)`,
          animation: 'scanline 9s linear infinite',
          pointerEvents: 'none',
        }} />

        {/* 网格纹理 */}
        <div style={{
          position: 'absolute', inset: 0, pointerEvents: 'none',
          backgroundImage: `linear-gradient(${tokens.color.primary}08 1px,transparent 1px),` +
            `linear-gradient(90deg,${tokens.color.primary}08 1px,transparent 1px)`,
          backgroundSize: '48px 48px',
        }} />

        {/* ── 主体两栏布局 ── */}
        <div style={{
          display: 'flex', width: '100%', position: 'relative', zIndex: 2,
        }}>

          {/* ── 左侧品牌区（大屏显示） ── */}
          <div style={{
            flex: '0 0 52%', display: 'flex', flexDirection: 'column',
            justifyContent: 'center', padding: '60px 64px',
            animation: mounted ? 'float-up 0.7s ease both' : 'none',
          }}
            className="login-left-panel"
          >
            {/* Logo & 标题 */}
            <div style={{ marginBottom: 56 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 16, marginBottom: 24 }}>
                {/* Logo 图标 */}
                <div style={{
                  width: 52, height: 52, borderRadius: 14,
                  background: tokens.effect.gradientPrimary,
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  boxShadow: `0 0 24px ${tokens.color.primary}66`,
                  overflow: 'hidden',
                }}>
                  <img
                    src={systemIconUrl}
                    alt=""
                    style={{ width: '100%', height: '100%', objectFit: 'cover' }}
                  />
                </div>
                <div>
                  <div style={{
                    fontSize: 13, letterSpacing: 4, color: tokens.color.primary,
                    textTransform: 'uppercase', fontWeight: 600, opacity: 0.8,
                  }}>
                    AI · Code · Audit
                  </div>
                  <div style={{
                    fontSize: 22, fontWeight: 800, color: headingColor, lineHeight: 1.2,
                  }}>
                    {systemTitle}
                  </div>
                </div>
              </div>

              <div style={{
                fontSize: 40, fontWeight: 800, lineHeight: 1.25,
                letterSpacing: -0.5,
              }}>
                <span style={{ color: headingColor }}>守护代码安全，</span><br />
                <span style={{
                  background: tokens.effect.gradientPrimary,
                  WebkitBackgroundClip: 'text', WebkitTextFillColor: 'transparent',
                }}>
                  从第一行开始。
                </span>
              </div>

              <div style={{
                marginTop: 16, fontSize: 15, color: mutedColor,
                lineHeight: 1.8, maxWidth: 420,
              }}>
                基于程序分析技术的企业级代码安全审计系统，支持多语言、多规则、
                跨函数污点追踪与漏洞可视化。
              </div>
            </div>

            {/* 特性列表 */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              {features.map((f, i) => (
                <div
                  key={i}
                  style={{
                    display: 'flex', alignItems: 'flex-start', gap: 16,
                    animation: mounted ? `float-up ${0.5 + i * 0.12}s ease both` : 'none',
                  }}
                >
                  <div style={{
                    width: 40, height: 40, borderRadius: 10, flexShrink: 0,
                    background: `${tokens.color.primary}14`,
                    border: `1px solid ${tokens.color.primary}2e`,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    color: tokens.color.primary, fontSize: 18,
                  }}>
                    {f.icon}
                  </div>
                  <div>
                    <div style={{ color: isDark ? 'rgba(255,255,255,0.88)' : tokens.color.text.primary, fontWeight: 600, fontSize: 14 }}>
                      {f.title}
                    </div>
                    <div style={{ color: faintColor, fontSize: 12.5, marginTop: 2, lineHeight: 1.6 }}>
                      {f.desc}
                    </div>
                  </div>
                </div>
              ))}
            </div>

            {/* 底部版本 */}
            <div style={{ marginTop: 52, color: faintColor, fontSize: 12, letterSpacing: 1 }}>
              © 2025 AI Code Audit Platform · v3.20
            </div>
          </div>

          {/* ── 右侧登录卡片 ── */}
          <div style={{
            flex: '0 0 48%', display: 'flex', alignItems: 'center',
            justifyContent: 'center', padding: '40px 48px',
          }}>
            <div style={{
              width: '100%', maxWidth: 420,
              background: cardBg,
              backdropFilter: tokens.effect.glassBlur,
              border: `1px solid ${tokens.color.border.subtle}`,
              borderRadius: tokens.radius.lg + 12,
              padding: '44px 40px 36px',
              boxShadow: cardShadow,
              animation: mounted ? 'float-up 0.6s ease both' : 'none',
              position: 'relative',
              overflow: 'hidden',
            }}>
              {/* 卡片顶部光边 */}
              <div style={{
                position: 'absolute', top: 0, left: '10%', right: '10%', height: 1,
                background: `linear-gradient(90deg,transparent,${tokens.color.primary}80,transparent)`,
              }} />

              {/* 卡片内光晕 */}
              <div style={{
                position: 'absolute', top: -60, right: -60,
                width: 180, height: 180, borderRadius: '50%',
                background: `radial-gradient(circle,${tokens.color.secondary}1a,transparent 70%)`,
                pointerEvents: 'none',
              }} />

              {/* 标题 */}
              <div style={{ textAlign: 'center', marginBottom: 36 }}>
                <div style={{
                  display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
                  width: 56, height: 56, borderRadius: 16,
                  background: `linear-gradient(135deg,${tokens.color.primary}26,${tokens.color.secondary}26)`,
                  border: `1px solid ${tokens.color.primary}40`,
                  marginBottom: 16, fontSize: 26, color: tokens.color.primary,
                  boxShadow: `0 0 20px ${tokens.color.primary}33`,
                }}>
                  <SafetyOutlined />
                </div>
                <div style={{ fontSize: 22, fontWeight: 700, color: headingColor, letterSpacing: 0.5 }}>
                  欢迎回来
                </div>
                <div style={{ fontSize: 13, color: faintColor, marginTop: 5 }}>
                  请登录您的账号以继续操作
                </div>
              </div>

              {/* 表单 */}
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
                  style={{ marginBottom: 16 }}
                >
                  <Input
                    prefix={<UserOutlined />}
                    placeholder="请输入用户名"
                    autoFocus
                    size="large"
                    className="login-input"
                    style={{ height: 46, borderRadius: 10 }}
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
                    style={{ height: 46, borderRadius: 10 }}
                    iconRender={(visible) =>
                      visible
                        ? <EyeTwoTone twoToneColor={tokens.color.primary} />
                        : <EyeInvisibleOutlined style={{ color: faintColor }} />
                    }
                  />
                </Form.Item>

                <div style={{
                  display: 'flex', justifyContent: 'space-between',
                  alignItems: 'center', marginBottom: 24,
                }}>
                  <Checkbox className="login-checkbox">记住我</Checkbox>
                  <Text style={{ color: `${tokens.color.primary}99`, fontSize: 13, cursor: 'pointer' }}>
                    忘记密码？
                  </Text>
                </div>

                {/* 错误提示 */}
                {error && (
                  <div style={{
                    background: `${tokens.color.status.error}1a`,
                    border: `1px solid ${tokens.color.status.error}4d`,
                    borderRadius: 8, padding: '10px 14px',
                    marginBottom: 16, display: 'flex', alignItems: 'center', gap: 8,
                  }}>
                    <SafetyOutlined style={{ color: tokens.color.status.error, flexShrink: 0 }} />
                    <Text style={{ color: tokens.color.status.error, fontSize: 13 }}>{error}</Text>
                  </div>
                )}

                {/* 登录按钮 */}
                <Button
                  type="primary"
                  htmlType="submit"
                  block
                  loading={isLoading}
                  style={{
                    height: 48, borderRadius: 10, border: 'none', fontWeight: 700,
                    fontSize: 15, letterSpacing: 1,
                    background: tokens.effect.gradientPrimary,
                    boxShadow: `0 4px 20px ${tokens.color.primary}59`,
                    transition: 'opacity 0.2s, box-shadow 0.2s',
                  }}
                >
                  {isLoading ? '登录中…' : '登 录'}
                </Button>
              </Form>

              {/* 底部提示 */}
              <div style={{
                textAlign: 'center', marginTop: 24,
                color: faintColor, fontSize: 12, lineHeight: 1.7,
              }}>
                注册功能已关闭<br />
                如需账号请联系管理员开通
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  );
};

export default Login;
