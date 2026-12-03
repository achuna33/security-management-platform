import React, { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  Form,
  Input,
  Select,
  Space,
  Tag,
  Typography,
  message,
} from 'antd';
import { DatabaseOutlined, ReloadOutlined, SaveOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { isMaskedValue } from '../../constants/sensitiveValue';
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

/** TODO-128：endpoint 默认留空——空值回落部署环境配置（容器 minio:9000 / 本机 localhost:9000），
 *  杜绝把本机语义地址固化进 DB（曾致容器内导入 Connection refused 潜伏一个月）。 */
const DEFAULTS: CodeStoreFormValues = {
  backend: 'file',
  endpoint: '',
  bucket: 'aicodeaudit-derived',
  accessKey: '',
  secretKey: '',
};

interface SettingRow {
  settingKey: string;
  settingValue: string;
  enabled?: boolean;
}

interface BlobProbe {
  reachable?: boolean;
  httpStatus?: number;
  error?: string | null;
  latencyMs?: number;
}

interface BlobStatus {
  blobStore?: {
    backend?: string;
    endpoint?: string;
    probe?: BlobProbe;
  };
}

const CodeStoreSettingsPanel: React.FC = () => {
  const [form] = Form.useForm<CodeStoreFormValues>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [probe, setProbe] = useState<BlobProbe | null>(null);
  const [effectiveEndpoint, setEffectiveEndpoint] = useState<string>('');
  // SecretKey 不回显（TODO-241 / OPS-28）：读到占位符即视为已配置，表单留空 = 保持原值
  const [secretConfigured, setSecretConfigured] = useState(false);
  const tokens = useThemeTokens();

  const loadSettings = useCallback(async () => {
    setLoading(true);
    setSecretConfigured(false);
    try {
      const values: CodeStoreFormValues = { ...DEFAULTS };
      await Promise.all(
        (Object.keys(SETTING_KEYS) as Array<keyof typeof SETTING_KEYS>).map(async (field) => {
          const row = await get<SettingRow>(`/api/system-settings/key/${SETTING_KEYS[field]}`);
          const value = row?.settingValue?.trim();
          if (isMaskedValue(value)) {
            if (field === 'secretKey') {
              setSecretConfigured(true);
            }
            return;
          }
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

  /** TODO-128 L1：实时连通性（当前生效 endpoint 的健康探测）。 */
  const loadProbe = useCallback(async () => {
    try {
      const status = await get<BlobStatus>('/api/ai-audit/code-store/blob-status');
      setProbe(status?.blobStore?.probe ?? null);
      setEffectiveEndpoint(status?.blobStore?.endpoint ?? '');
    } catch {
      setProbe(null);
      setEffectiveEndpoint('');
    }
  }, []);

  useEffect(() => {
    void loadSettings();
    void loadProbe();
  }, [loadSettings, loadProbe]);

  const handleSave = useCallback(
    async (values: CodeStoreFormValues) => {
      setSaving(true);
      try {
        const result = await put<Record<string, boolean>>('/api/system-settings/batch', {
          [SETTING_KEYS.backend]: values.backend,
          [SETTING_KEYS.endpoint]: values.endpoint.trim(),
          [SETTING_KEYS.bucket]: values.bucket.trim(),
          [SETTING_KEYS.accessKey]: values.accessKey.trim(),
          [SETTING_KEYS.secretKey]: values.secretKey.trim(),
        });
        const failed = Object.entries(result ?? {}).filter(([, ok]) => !ok).map(([k]) => k);
        if (failed.length > 0) {
          toastSettingsError(
            'code-store',
            'save',
            failed.includes(SETTING_KEYS.endpoint)
              ? '对象存储地址探测不可达已拒绝保存，请修正地址或留空跟随部署环境配置'
              : '部分设置保存失败: ' + failed.join(', '),
          );
        } else {
          toastSettingsSuccess('code-store', 'save', '已保存');
        }
        void loadProbe();
        // 重新读取：新保存的 SecretKey 回到「已配置、不回显」状态
        void loadSettings();
      } catch (error) {
        toastSettingsError('code-store', 'save', '保存失败,请检查后端服务状态');
      } finally {
        setSaving(false);
      }
    },
    [loadProbe, loadSettings],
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
          <Button
            icon={<ReloadOutlined />}
            onClick={() => {
              void loadSettings();
              void loadProbe();
            }}
            loading={loading}
          >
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
                  extra="留空 = 跟随部署环境配置(容器内 minio:9000 / 本机 localhost:9000)；填写的地址保存前会做连通性探测,不可达将拒绝保存"
                  rules={[
                    {
                      validator: (_, value) =>
                        !value || value.trim() === '' || /^https?:\/\//.test(value.trim())
                          ? Promise.resolve()
                          : Promise.reject(new Error('地址需以 http:// 或 https:// 开头')),
                    },
                  ]}
                >
                  <Input placeholder="留空跟随部署环境；或如 http://minio:9000" />
                </Form.Item>
                {probe !== null && (
                  <Paragraph style={{ marginBottom: 16 }}>
                    <Tag color={probe.reachable ? 'success' : 'error'}>
                      {probe.reachable ? '对象存储可达' : '对象存储不可达'}
                    </Tag>
                    <Text type="secondary">
                      生效地址 {effectiveEndpoint || '(未配置)'}
                      {probe.reachable
                        ? ` · ${probe.latencyMs ?? '-'}ms`
                        : probe.error
                          ? ` · ${probe.error}`
                          : ''}
                    </Text>
                  </Paragraph>
                )}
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
                  extra={secretConfigured ? '已配置。出于安全考虑不回显，留空保持不变；输入新值即替换' : undefined}
                  rules={[{ required: !secretConfigured, message: '私有桶需要 SecretKey' }]}
                >
                  <Input.Password
                    placeholder={secretConfigured ? '已配置，留空保持不变' : '••••••'}
                    autoComplete="new-password"
                  />
                </Form.Item>
              </>
            ) : (
              <HoverExpandAlert
                type="info"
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
          <Text code>GET /api/ai-audit/code-store/blob-status</Text>{' '}
          显示当前生效后端/地址与实时连通性；
          <Text code>GET /api/ai-audit/code-store/status?projectId=&lt;id&gt;</Text>{' '}
          另含项目导入状态与查询命中计数。
        </Text>
      </Paragraph>
    </Card>
  );
};

export default CodeStoreSettingsPanel;
