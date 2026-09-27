import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  Select,
  Space,
  Typography,
  message,
} from 'antd';
import { CloudServerOutlined, DatabaseOutlined, ReloadOutlined, SaveOutlined } from '@ant-design/icons';
import { get, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import { toastSettingsError, toastSettingsSuccess } from '../../utils/settingsUsage';

const { Paragraph, Text } = Typography;

/** 补码内容库正文层开关(docs/supplement-code-store-design.md §17)。
 *  生效链:system_settings(本页)→ application.properties;工厂 3s 缓存,保存后 ≤3 秒生效,免重启。 */
const SETTING_KEYS = {
  backend: 'ai.audit.code-store-blob-backend',
  endpoint: 'ai.audit.code-store-blob-endpoint',
  bucket: 'ai.audit.code-store-blob-bucket',
  accessKey: 'ai.audit.code-store-blob-access-key',
  secretKey: 'ai.audit.code-store-blob-secret-key',
} as const;

interface CodeStoreFormValues {
  backend: 'file' | 'object';
  endpoint: string;
  bucket: string;
  accessKey: string;
  secretKey: string;
}

const DEFAULTS: CodeStoreFormValues = {
  backend: 'file',
  endpoint: 'http://localhost:9000',
  bucket: 'aicodeaudit-derived',
  accessKey: '',
  secretKey: '',
};

interface SettingRow {
  settingKey: string;
  settingValue: string;
  enabled?: boolean;
}

const CodeStoreSettingsPanel: React.FC = () => {
  const [form] = Form.useForm<CodeStoreFormValues>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const tokens = useThemeTokens();

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const values: CodeStoreFormValues = { ...DEFAULTS };
      await Promise.all(
        (Object.keys(SETTING_KEYS) as Array<keyof typeof SETTING_KEYS>).map(async (field) => {
          const row = await get<SettingRow>(`/api/system-settings/key/${SETTING_KEYS[field]}`);
          const value = row?.settingValue?.trim();
          if (value) {
            (values as unknown as Record<string, string>)[field] = value;
          }
        }),
      );
      form.setFieldsValue(values);
    } catch (error) {
      message.error('读取补码内容库设置失败');
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSave = useCallback(
    async (values: CodeStoreFormValues) => {
      setSaving(true);
      try {
        await put('/api/system-settings/batch', {
          [SETTING_KEYS.backend]: values.backend,
          [SETTING_KEYS.endpoint]: values.endpoint.trim(),
          [SETTING_KEYS.bucket]: values.bucket.trim(),
          [SETTING_KEYS.accessKey]: values.accessKey.trim(),
          [SETTING_KEYS.secretKey]: values.secretKey.trim(),
        });
        toastSettingsSuccess('code-store', 'save', '已保存');
      } catch (error) {
        toastSettingsError('code-store', 'save', '保存失败,请检查后端服务状态');
      } finally {
        setSaving(false);
      }
    },
    [],
  );

  return (
    <Card
      title={
        <Space>
          <DatabaseOutlined />
          <span>补码内容库存储</span>
        </Space>
      }
      extra={
        <Space>
          <Button icon={<ReloadOutlined />} onClick={() => void loadSettings()} loading={loading}>
            刷新
          </Button>
          <Button
            type="primary"
            icon={<SaveOutlined />}
            onClick={() => form.submit()}
            loading={saving}
          >
            保存
          </Button>
        </Space>
      }
      style={{ background: tokens.color.bg.muted }}
    >
      <Paragraph type="secondary">
        AI 审计补码取码的正文存储后端。切换仅影响之后的导入与读取来源;正文为纯派生物,可随时重建。
        对象存储桶保持私有,后端以 SigV4 签名访问,不使用匿名读写。
      </Paragraph>
      <Form form={form} layout="vertical" onFinish={(values) => void handleSave(values)}
        initialValues={DEFAULTS}>
        <Form.Item
          name="backend"
          label="存储后端"
          rules={[{ required: true, message: '请选择存储后端' }]}
          extra="file = 本地内容寻址文件(离线兜底);object = 对象存储(MinIO/S3,推荐)"
        >
          <Select
            options={[
              { value: 'file', label: '本地文件(file)' },
              { value: 'object', label: '对象存储(object / MinIO)' },
            ]}
          />
        </Form.Item>
        <Form.Item noStyle shouldUpdate={(prev, cur) => prev.backend !== cur.backend}>
          {({ getFieldValue }) =>
            getFieldValue('backend') === 'object' ? (
              <>
                <Form.Item
                  name="endpoint"
                  label="对象存储地址(path-style)"
                  rules={[{ required: true, message: '请输入对象存储地址' }]}
                >
                  <Input placeholder="http://localhost:9000" />
                </Form.Item>
                <Form.Item
                  name="bucket"
                  label="桶名(保持私有)"
                  rules={[{ required: true, message: '请输入桶名' }]}
                >
                  <Input placeholder="aicodeaudit-derived" />
                </Form.Item>
                <Form.Item
                  name="accessKey"
                  label="AccessKey(SigV4 签名)"
                  rules={[{ required: true, message: '私有桶需要 AccessKey' }]}
                >
                  <Input placeholder="aicodeaudit" autoComplete="off" />
                </Form.Item>
                <Form.Item
                  name="secretKey"
                  label="SecretKey(SigV4 签名)"
                  rules={[{ required: true, message: '私有桶需要 SecretKey' }]}
                >
                  <Input.Password placeholder="••••••" autoComplete="new-password" />
                </Form.Item>
              </>
            ) : (
              <Alert
                type="info"
                showIcon
                icon={<CloudServerOutlined />}
                message="本地文件后端"
                description={`正文存放于服务器上传目录的 code-store/ 下;切换到 object 后此处历史数据不会自动迁移,重新导入即可重建。`}
              />
            )
          }
        </Form.Item>
      </Form>
      <Paragraph type="secondary" style={{ marginBottom: 0 }}>
        <Text type="secondary">
          验证入口:{' '}
          <Text code>GET /api/ai-audit/code-store/status?projectId=&lt;id&gt;</Text>{' '}
          的 blobStore 字段显示当前生效后端与打码凭据。
        </Text>
      </Paragraph>
    </Card>
  );
};

export default CodeStoreSettingsPanel;
