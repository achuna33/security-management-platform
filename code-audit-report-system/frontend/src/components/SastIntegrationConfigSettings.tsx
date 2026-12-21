import React, { useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  Space,
  Switch,
  Typography,
  message,
} from 'antd';
import { KeyOutlined, ReloadOutlined, SafetyCertificateOutlined, SaveOutlined } from '@ant-design/icons';
import { sastIntegrationConfigApi } from '../services/api';

const { Title, Text, Paragraph } = Typography;

interface SastIntegrationConfig {
  id?: number;
  enabled?: boolean;
  syncToken?: string;
  apiBaseUrl?: string;
  syncTokenConfigured?: boolean;
}

const randomToken = () => {
  const bytes = new Uint8Array(48);
  window.crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
};

const SastIntegrationConfigSettings: React.FC = () => {
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);
  const [configId, setConfigId] = useState<number | undefined>();
  const [tokenConfigured, setTokenConfigured] = useState(false);

  const loadConfig = async () => {
    setLoading(true);
    try {
      const data: SastIntegrationConfig = await sastIntegrationConfigApi.getConfig();
      setConfigId(data.id);
      setTokenConfigured(!!data.syncTokenConfigured);
      form.setFieldsValue({
        enabled: data.enabled ?? false,
        apiBaseUrl: data.apiBaseUrl || '',
        syncToken: '',
      });
    } catch (error: any) {
      message.error(error.message || '加载代码审计集成配置失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadConfig();
  }, []);

  const handleSave = async () => {
    const values = await form.validateFields();
    setLoading(true);
    try {
      const payload: SastIntegrationConfig = {
        id: configId,
        enabled: values.enabled,
        apiBaseUrl: values.apiBaseUrl || '',
      };
      if (values.syncToken) {
        payload.syncToken = values.syncToken;
      }
      const saved = await sastIntegrationConfigApi.saveConfig(payload);
      setConfigId(saved.id);
      setTokenConfigured(!!saved.syncTokenConfigured);
      form.setFieldValue('syncToken', '');
      message.success('代码审计集成配置已保存');
    } catch (error: any) {
      message.error(error.message || '保存失败');
    } finally {
      setLoading(false);
    }
  };

  const handleGenerateToken = () => {
    form.setFieldValue('syncToken', randomToken());
  };

  return (
    <div style={{ padding: 24, maxWidth: 820 }}>
      <Title level={4} style={{ marginBottom: 8 }}>
        <SafetyCertificateOutlined style={{ marginRight: 8 }} />
        代码审计集成
      </Title>
      <Paragraph type="secondary">
        配置漏洞平台与随影·代码审计系统互通时使用的目标地址和共享接入密钥。
      </Paragraph>

      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="请求头名称：X-Integration-Token"
        description="这里保存的 Token 需要与随影·代码审计系统漏洞运营集成配置中的 Token 保持一致；API 地址用于从漏洞平台主动推送应用系统信息。"
      />

      <Card loading={loading}>
        <Form form={form} layout="vertical" onFinish={handleSave}>
          <Form.Item name="enabled" label="启用代码审计同步接入" valuePropName="checked">
            <Switch />
          </Form.Item>

          <Form.Item
            name="apiBaseUrl"
            label="随影·代码审计系统 API 地址"
            extra="可填写根地址或 /api 地址，例如 http://127.0.0.1:8080 或 http://127.0.0.1:8080/api"
          >
            <Input placeholder="请输入随影·代码审计系统地址" />
          </Form.Item>

          <Form.Item
            name="syncToken"
            label="X-Integration-Token"
            extra={tokenConfigured ? '已配置 Token；留空则不修改' : '首次启用前请填写 Token'}
          >
            <Input.Password
              prefix={<KeyOutlined />}
              placeholder={tokenConfigured ? '留空则不修改' : '请输入两系统共享 Token'}
              autoComplete="new-password"
            />
          </Form.Item>

          <Form.Item style={{ marginTop: 24 }}>
            <Space>
              <Button type="primary" htmlType="submit" icon={<SaveOutlined />} loading={loading}>
                保存配置
              </Button>
              <Button onClick={handleGenerateToken} icon={<KeyOutlined />}>
                生成 Token
              </Button>
              <Button onClick={loadConfig} icon={<ReloadOutlined />}>
                刷新
              </Button>
            </Space>
          </Form.Item>
        </Form>
      </Card>

      <Text type="secondary" style={{ display: 'block', marginTop: 16 }}>
        Token 不会在接口返回中回显；轮换 Token 时，请同步更新随影·代码审计系统侧配置。
      </Text>
    </div>
  );
};

export default SastIntegrationConfigSettings;
