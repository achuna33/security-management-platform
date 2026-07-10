import React, { useEffect, useState } from 'react';
import {
  Button,
  Card,
  Form,
  Input,
  InputNumber,
  Switch,
  Typography,
  Space,
  message,
  Alert,
} from 'antd';
import { MailOutlined, SendOutlined } from '@ant-design/icons';
import { mailConfigApi } from '../services/api';

const { Title, Text, Paragraph } = Typography;

interface MailConfig {
  id?: number;
  enabled?: boolean;
  host?: string;
  port?: number;
  username?: string;
  password?: string;
  passwordConfigured?: boolean;
  sslEnabled?: boolean;
  starttlsEnabled?: boolean;
  overdueReminderCron?: string;
}

const SMTP_PRESETS: Record<string, { host: string; port: number; ssl: boolean; starttls: boolean }> = {
  '163': { host: 'smtp.163.com', port: 465, ssl: true, starttls: false },
  '126': { host: 'smtp.126.com', port: 465, ssl: true, starttls: false },
  'yeah': { host: 'smtp.yeah.net', port: 465, ssl: true, starttls: false },
};

const MailConfigSettings: React.FC = () => {
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);
  const [testing, setTesting] = useState(false);
  const [configId, setConfigId] = useState<number | undefined>();
  const [passwordConfigured, setPasswordConfigured] = useState(false);

  const loadConfig = async () => {
    setLoading(true);
    try {
      const data: MailConfig = await mailConfigApi.getConfig();
      setConfigId(data.id);
      setPasswordConfigured(!!data.passwordConfigured);
      form.setFieldsValue({
        enabled: data.enabled ?? false,
        host: data.host ?? 'smtp.163.com',
        port: data.port ?? 465,
        username: data.username ?? '',
        password: '',
        sslEnabled: data.sslEnabled ?? true,
        starttlsEnabled: data.starttlsEnabled ?? false,
        overdueReminderCron: data.overdueReminderCron ?? '0 0 9 * * ?',
      });
    } catch (error: any) {
      message.error(error.message || '加载邮件配置失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadConfig();
  }, []);

  const applyPreset = (key: string) => {
    const preset = SMTP_PRESETS[key];
    if (!preset) return;
    form.setFieldsValue({
      host: preset.host,
      port: preset.port,
      sslEnabled: preset.ssl,
      starttlsEnabled: preset.starttls,
    });
  };

  const handleSave = async () => {
    const values = await form.validateFields();
    setLoading(true);
    try {
      const payload: MailConfig = {
        id: configId,
        enabled: values.enabled,
        host: values.host,
        port: values.port,
        username: values.username,
        sslEnabled: values.sslEnabled,
        starttlsEnabled: values.starttlsEnabled,
        overdueReminderCron: values.overdueReminderCron,
      };
      if (values.password) {
        payload.password = values.password;
      }
      const saved = await mailConfigApi.saveConfig(payload);
      setConfigId(saved.id);
      setPasswordConfigured(!!saved.passwordConfigured);
      form.setFieldValue('password', '');
      message.success('邮件配置已保存');
    } catch (error: any) {
      message.error(error.message || '保存失败');
    } finally {
      setLoading(false);
    }
  };

  const handleTest = async () => {
    setTesting(true);
    try {
      await mailConfigApi.sendTestEmail();
      message.success('测试邮件已发送，请查收当前登录用户邮箱');
    } catch (error: any) {
      message.error(error.message || '测试邮件发送失败');
    } finally {
      setTesting(false);
    }
  };

  return (
    <div style={{ padding: 24, maxWidth: 720 }}>
      <Title level={4} style={{ marginBottom: 8 }}>
        <MailOutlined style={{ marginRight: 8 }} />
        邮件通知配置
      </Title>
      <Paragraph type="secondary">
        配置 SLA 超时提醒等系统邮件的发送账号。密码请使用邮箱服务商提供的<strong>客户端授权码</strong>，不是登录密码。
      </Paragraph>

      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="常用网易邮箱 SMTP"
        description={
          <Space wrap>
            <Button size="small" onClick={() => applyPreset('163')}>163 邮箱</Button>
            <Button size="small" onClick={() => applyPreset('126')}>126 邮箱</Button>
            <Button size="small" onClick={() => applyPreset('yeah')}>Yeah 邮箱</Button>
          </Space>
        }
      />

      <Card loading={loading}>
        <Form form={form} layout="vertical" onFinish={handleSave}>
          <Form.Item name="enabled" label="启用邮件通知" valuePropName="checked">
            <Switch />
          </Form.Item>

          <Form.Item name="host" label="SMTP 服务器" rules={[{ required: true, message: '请输入 SMTP 服务器' }]}>
            <Input placeholder="smtp.163.com" />
          </Form.Item>

          <Form.Item name="port" label="端口" rules={[{ required: true, message: '请输入端口' }]}>
            <InputNumber min={1} max={65535} style={{ width: '100%' }} />
          </Form.Item>

          <Form.Item name="username" label="发件邮箱账号" rules={[{ required: true, message: '请输入发件邮箱' }]}>
            <Input placeholder="your_name@163.com" />
          </Form.Item>

          <Form.Item
            name="password"
            label="SMTP 授权码/密码"
            extra={passwordConfigured ? '已配置授权码；留空则不修改' : '首次保存请填写授权码'}
          >
            <Input.Password placeholder={passwordConfigured ? '留空则不修改' : '请输入客户端授权码'} />
          </Form.Item>

          <Space size="large">
            <Form.Item name="sslEnabled" label="SSL" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Switch />
            </Form.Item>
            <Form.Item name="starttlsEnabled" label="STARTTLS" valuePropName="checked" style={{ marginBottom: 0 }}>
              <Switch />
            </Form.Item>
          </Space>

          <Form.Item
            name="overdueReminderCron"
            label="SLA 提醒 Cron 表达式"
            rules={[{ required: true, message: '请输入 Cron 表达式' }]}
            extra="默认每天 9:00 执行，修改后即时生效"
            style={{ marginTop: 16 }}
          >
            <Input placeholder="0 0 9 * * ?" />
          </Form.Item>

          <Form.Item style={{ marginTop: 24 }}>
            <Space>
              <Button type="primary" htmlType="submit" loading={loading}>
                保存配置
              </Button>
              <Button icon={<SendOutlined />} onClick={handleTest} loading={testing}>
                发送测试邮件
              </Button>
              <Button onClick={loadConfig}>刷新</Button>
            </Space>
          </Form.Item>
        </Form>
      </Card>

      <Text type="secondary" style={{ display: 'block', marginTop: 16 }}>
        测试邮件将发送到当前登录管理员账号绑定的邮箱。
      </Text>
    </div>
  );
};

export default MailConfigSettings;
