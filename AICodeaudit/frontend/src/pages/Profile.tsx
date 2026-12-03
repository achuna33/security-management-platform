import React, { useEffect, useState } from 'react';
import {
  Alert,
  Avatar,
  Button,
  Card,
  Col,
  Descriptions,
  Form,
  Input,
  Row,
  Space,
  Tag,
  Typography,
  message,
} from 'antd';
import {
  UserOutlined,
  MailOutlined,
  LockOutlined,
  SafetyOutlined,
  EditOutlined,
  CheckCircleOutlined,
  KeyOutlined,
  BellOutlined,
} from '@ant-design/icons';
import { get, put } from '../utils/api';
import UserWebhookSettings from './settings/UserWebhookSettings';
import AppearanceSettings from '../components/AppearanceSettings';
import { usePageStyles } from '../hooks/usePageStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Title, Text } = Typography;

type UserProfile = {
  id: number;
  username: string;
  email: string;
  role: string;
  status: string;
};

const cardStyle: React.CSSProperties = {
  borderRadius: 12,
  border: '1px solid var(--color-border-default)',
  boxShadow: 'var(--effect-shadow-sm)',
};

const roleLabel: Record<string, string> = {
  super_admin: '超级管理员',
  admin: '管理员',
  user: '普通用户',
};

const statusLabel: Record<string, string> = {
  active: '正常',
  inactive: '未激活',
  locked: '已锁定',
};

const roleColor: Record<string, string> = {
  super_admin: 'purple',
  admin: 'blue',
  user: 'default',
};

const statusColor: Record<string, string> = {
  active: 'success',
  inactive: 'warning',
  locked: 'error',
};

const Profile: React.FC = () => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const inputPrefixStyle = { color: tokens.color.text.tertiary };
  const [profileLoading, setProfileLoading] = useState(false);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [profileData, setProfileData] = useState<UserProfile | null>(null);
  const [profileForm] = Form.useForm();
  const [passwordForm] = Form.useForm();

  const loadProfile = async () => {
    setProfileLoading(true);
    try {
      const profile = await get<UserProfile>('/api/users/me');
      setProfileData(profile);
      profileForm.setFieldsValue({ username: profile.username, email: profile.email });
    } catch {
      message.error('加载个人资料失败');
    } finally {
      setProfileLoading(false);
    }
  };

  useEffect(() => { loadProfile(); }, []);

  const handleSaveProfile = async () => {
    try {
      const values = await profileForm.validateFields();
      setSavingProfile(true);
      await put('/api/users/me', { username: values.username, email: values.email });
      message.success('个人资料已更新');
      await loadProfile();
    } catch {
      message.error('更新个人资料失败');
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async () => {
    try {
      const values = await passwordForm.validateFields();
      setSavingPassword(true);
      await put('/api/users/me/password', {
        currentPassword: values.currentPassword,
        newPassword: values.newPassword,
      });
      message.success('密码修改成功，请重新登录');
      passwordForm.resetFields();
    } catch (error) {
      message.error(error instanceof Error ? error.message : '密码修改失败');
    } finally {
      setSavingPassword(false);
    }
  };

  const initials = profileData?.username
    ? profileData.username.slice(0, 2).toUpperCase()
    : '—';

  return (
    <div style={{ padding: '24px' }}>
      {/* 页头 — 与 Projects / RolePermissions 一致 */}
      <div style={{ marginBottom: 20 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={ps.pageHeaderIcon}>
            <UserOutlined style={{ fontSize: 20, color: tokens.color.primary }} />
          </div>
          <div>
            <Title level={4} style={{ fontWeight: 600, margin: 0, color: tokens.color.text.primary, lineHeight: 1.4 }}>
              个人信息管理
            </Title>
            <Text type="secondary" style={{ fontSize: 12 }}>
              查看和修改您的账户资料、登录密码及通知 Webhook
            </Text>
          </div>
        </div>
      </div>

      {/* 账户概览 */}
      <Card
        loading={profileLoading}
        style={{ ...cardStyle, marginBottom: 16 }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 16, marginBottom: 20 }}>
          <Avatar
            size={56}
            style={{
              background: tokens.effect.gradientPrimary,
              fontSize: 20,
              fontWeight: 600,
              flexShrink: 0,
            }}
          >
            {initials}
          </Avatar>
          <div>
            <div style={{ fontSize: 18, fontWeight: 600, color: tokens.color.text.primary, marginBottom: 6 }}>
              {profileData?.username ?? '—'}
            </div>
            <Space size={8} wrap>
              <Tag color={roleColor[profileData?.role ?? ''] ?? 'default'}>
                {roleLabel[profileData?.role ?? ''] ?? profileData?.role ?? '—'}
              </Tag>
              <Tag color={statusColor[profileData?.status ?? ''] ?? 'default'}>
                {statusLabel[profileData?.status ?? ''] ?? profileData?.status ?? '—'}
              </Tag>
            </Space>
          </div>
        </div>

        <Descriptions
          column={{ xs: 1, sm: 2, md: 3 }}
          size="small"
          styles={{ label: { color: tokens.color.text.secondary } }}
        >
          <Descriptions.Item label="用户 ID">#{profileData?.id ?? '—'}</Descriptions.Item>
          <Descriptions.Item label="邮箱">
            <MailOutlined style={{ marginRight: 4, color: tokens.color.text.secondary }} />
            {profileData?.email ?? '—'}
          </Descriptions.Item>
          <Descriptions.Item label="角色">
            {roleLabel[profileData?.role ?? ''] ?? profileData?.role ?? '—'}
          </Descriptions.Item>
        </Descriptions>
      </Card>

      {/* 编辑区域 */}
      <Row gutter={[16, 16]}>
        <Col xs={24} lg={14}>
          <Card
            title={<Text strong><EditOutlined style={{ marginRight: 6 }} />编辑资料</Text>}
            loading={profileLoading}
            style={cardStyle}
          >
            <Form form={profileForm} layout="vertical" requiredMark={false}>
              <Row gutter={16}>
                <Col xs={24} sm={12}>
                  <Form.Item
                    name="username"
                    label="用户名"
                    rules={[{ required: true, message: '请输入用户名' }]}
                  >
                    <Input
                      prefix={<UserOutlined style={inputPrefixStyle} />}
                      placeholder="请输入用户名"
                    />
                  </Form.Item>
                </Col>
                <Col xs={24} sm={12}>
                  <Form.Item
                    name="email"
                    label="邮箱地址"
                    rules={[
                      { required: true, message: '请输入邮箱' },
                      { type: 'email', message: '请输入有效邮箱' },
                    ]}
                  >
                    <Input
                      prefix={<MailOutlined style={inputPrefixStyle} />}
                      placeholder="请输入邮箱"
                    />
                  </Form.Item>
                </Col>
              </Row>

              <Form.Item style={{ marginBottom: 0 }}>
                <Button
                  type="primary"
                  loading={savingProfile}
                  onClick={handleSaveProfile}
                  icon={<CheckCircleOutlined />}
                  style={{ borderRadius: 8 }}
                >
                  保存修改
                </Button>
              </Form.Item>
            </Form>
          </Card>
        </Col>

        <Col xs={24} lg={10}>
          <Card
            title={<Text strong><LockOutlined style={{ marginRight: 6 }} />安全设置</Text>}
            style={{ ...cardStyle, height: '100%' }}
          >
            <Alert
              type="info"
              showIcon
              icon={<SafetyOutlined />}
              message="密码至少 6 位；建议 8 位以上，并包含大小写字母、数字和符号。"
              style={{ marginBottom: 20 }}
            />

            <Form form={passwordForm} layout="vertical" requiredMark={false}>
              <Form.Item
                name="currentPassword"
                label="当前密码"
                rules={[{ required: true, message: '请输入当前密码' }]}
              >
                <Input.Password
                  prefix={<KeyOutlined style={inputPrefixStyle} />}
                  placeholder="请输入当前密码"
                />
              </Form.Item>

              <Form.Item
                name="newPassword"
                label="新密码"
                rules={[
                  { required: true, message: '请输入新密码' },
                  { min: 6, message: '新密码至少 6 位' },
                ]}
              >
                <Input.Password
                  prefix={<LockOutlined style={inputPrefixStyle} />}
                  placeholder="请设置新密码（至少 6 位）"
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
                  prefix={<LockOutlined style={inputPrefixStyle} />}
                  placeholder="再次输入新密码"
                />
              </Form.Item>

              <Form.Item style={{ marginBottom: 0 }}>
                <Button
                  type="primary"
                  loading={savingPassword}
                  onClick={handleChangePassword}
                  icon={<LockOutlined />}
                  style={{ borderRadius: 8 }}
                >
                  确认修改密码
                </Button>
              </Form.Item>
            </Form>
          </Card>
        </Col>
      </Row>

      <AppearanceSettings />

      <Card
        title={<Text strong><BellOutlined style={{ marginRight: 6 }} />通知 Webhook</Text>}
        style={{ ...cardStyle, marginTop: 16 }}
      >
        <UserWebhookSettings />
      </Card>
    </div>
  );
};

export default Profile;
