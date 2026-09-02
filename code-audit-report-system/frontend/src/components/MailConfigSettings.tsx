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
  Divider,
} from 'antd';
import { MailOutlined, NotificationOutlined, SendOutlined } from '@ant-design/icons';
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
  dingtalkEnabled?: boolean;
  dingtalkWebhookUrl?: string;
  dingtalkSecret?: string;
  dingtalkSecretConfigured?: boolean;
  dingtalkAtAll?: boolean;
  dingtalkAtMobiles?: string;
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
  const [testingDingTalk, setTestingDingTalk] = useState(false);
  const [configId, setConfigId] = useState<number | undefined>();
  const [passwordConfigured, setPasswordConfigured] = useState(false);
  const [dingtalkSecretConfigured, setDingtalkSecretConfigured] = useState(false);

  const loadConfig = async () => {
    setLoading(true);
    try {
      const data: MailConfig = await mailConfigApi.getConfig();
      setConfigId(data.id);
      setPasswordConfigured(!!data.passwordConfigured);
      setDingtalkSecretConfigured(!!data.dingtalkSecretConfigured);
      form.setFieldsValue({
        enabled: data.enabled ?? false,
        host: data.host ?? 'smtp.163.com',
        port: data.port ?? 465,
        username: data.username ?? '',
        password: '',
        sslEnabled: data.sslEnabled ?? true,
        starttlsEnabled: data.starttlsEnabled ?? false,
        overdueReminderCron: data.overdueReminderCron ?? '0 0 9 * * ?',
        dingtalkEnabled: data.dingtalkEnabled ?? false,
        dingtalkWebhookUrl: data.dingtalkWebhookUrl ?? '',
        dingtalkSecret: '',
        dingtalkAtAll: data.dingtalkAtAll ?? false,
        dingtalkAtMobiles: data.dingtalkAtMobiles ?? '',
      });
    } catch (error: any) {
      message.error(error.message || '加载通知配置失败');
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
        dingtalkEnabled: values.dingtalkEnabled,
        dingtalkWebhookUrl: values.dingtalkWebhookUrl,
        dingtalkAtAll: values.dingtalkAtAll,
        dingtalkAtMobiles: values.dingtalkAtMobiles,
      };
      if (values.password) {
        payload.password = values.password;
      }
      if (values.dingtalkSecret) {
        payload.dingtalkSecret = values.dingtalkSecret;
      }
      const saved = await mailConfigApi.saveConfig(payload);
      setConfigId(saved.id);
      setPasswordConfigured(!!saved.passwordConfigured);
      setDingtalkSecretConfigured(!!saved.dingtalkSecretConfigured);
      form.setFieldValue('password', '');
      form.setFieldValue('dingtalkSecret', '');
      message.success('通知配置已保存');
    } catch (error: any) {
      message.error(error.message || '保存失败');
    } finally {
      setLoading(false);
    }
  };

  const handleDingTalkTest = async () => {
    setTestingDingTalk(true);
    try {
      await mailConfigApi.sendTestDingTalk();
      message.success('测试钉钉通知已发送');
    } catch (error: any) {
      message.error(error.message || '测试钉钉通知发送失败');
    } finally {
      setTestingDingTalk(false);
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
    <div style={{ padding: 24, maxWidth: 820 }}>
      <Title level={4} style={{ marginBottom: 8 }}>
        <NotificationOutlined style={{ marginRight: 8 }} />
        通知配置
      </Title>
      <Paragraph type="secondary">
        配置 SLA 超时提醒等外部通知通道。站内通知始终保留，邮件和钉钉可按需启用。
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
          <Title level={5} style={{ marginTop: 0 }}>
            <MailOutlined style={{ marginRight: 8 }} />
            邮件 SMTP
          </Title>
          <Form.Item name="enabled" label="启用邮件通知" valuePropName="checked">
            <Switch />
          </Form.Item>

          <Form.Item name="host" label="SMTP 服务器" rules={[{ required: true, message: '请输入 SMTP 服务器' }]}>
            <Input placeholder="smtp.163.com" />
          </Form.Item>

          <Form.Item name="port" label="端口" rules={[{ required: true, message: '请输入端口' }]}>
            <InputNumber min={1} max={65535} style={{ width: '100%' }} />
          </Form.Item>

          <Form.Item name="username" label="发件邮箱账号">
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

          <Divider />

          <Title level={5}>
            <NotificationOutlined style={{ marginRight: 8 }} />
            钉钉机器人
          </Title>

          <Alert
            type="info"
            showIcon
            style={{ marginBottom: 16 }}
            message="钉钉机器人接入说明"
            description="在钉钉群添加自定义机器人后，将 Webhook 粘贴到这里；如果机器人开启了加签，请填写签名密钥。机器人关键词安全策略建议包含“漏洞管理平台”。"
          />

          <Form.Item name="dingtalkEnabled" label="启用钉钉通知" valuePropName="checked">
            <Switch />
          </Form.Item>

          <Form.Item name="dingtalkWebhookUrl" label="机器人 Webhook">
            <Input.Password placeholder="https://oapi.dingtalk.com/robot/send?access_token=..." />
          </Form.Item>

          <Form.Item
            name="dingtalkSecret"
            label="机器人加签密钥"
            extra={dingtalkSecretConfigured ? '已配置加签密钥；留空则不修改' : '机器人未开启加签时可留空'}
          >
            <Input.Password placeholder={dingtalkSecretConfigured ? '留空则不修改' : 'SEC 开头的加签密钥'} />
          </Form.Item>

          <Form.Item name="dingtalkAtMobiles" label="@ 手机号">
            <Input placeholder="多个手机号用英文逗号分隔，例如 13800138000,13900139000" />
          </Form.Item>

          <Form.Item name="dingtalkAtAll" label="@ 所有人" valuePropName="checked">
            <Switch />
          </Form.Item>

          <Divider />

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
              <Button icon={<SendOutlined />} onClick={handleDingTalkTest} loading={testingDingTalk}>
                发送测试钉钉
              </Button>
              <Button onClick={loadConfig}>刷新</Button>
            </Space>
          </Form.Item>
        </Form>
      </Card>

      <Text type="secondary" style={{ display: 'block', marginTop: 16 }}>
        邮件测试会发送到当前登录管理员邮箱；钉钉测试会发送到已配置的机器人群。
      </Text>
    </div>
  );
};

export default MailConfigSettings;
