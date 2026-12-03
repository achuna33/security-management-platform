import React, { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  Checkbox,
  Form,
  Input,
  Space,
  Switch,
  Typography,
  message,
  notification,
} from 'antd';
import { ApiOutlined, LinkOutlined, SaveOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { get, post, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import { VULNERABILITY_STATUS_OPTIONS, vulnerabilityStatusLabel } from '../../utils/vulnerabilityStatus';

const { Text, Paragraph } = Typography;

interface VulnOpsSettings {
  apiBaseUrl: string;
  enabled: boolean;
  autoSyncOnChange: boolean;
  autoSyncFindingsOnScan: boolean;
  syncFindingStatuses: string[];
  syncTokenConfigured: boolean;
  configured: boolean;
}

interface VulnOpsSettingsForm {
  apiBaseUrl: string;
  enabled: boolean;
  autoSyncOnChange: boolean;
  autoSyncFindingsOnScan: boolean;
  syncFindingStatuses: string[];
  syncToken?: string;
}

const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8881';

const VulnOpsSettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm<VulnOpsSettingsForm>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [syncTokenConfigured, setSyncTokenConfigured] = useState(false);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<VulnOpsSettings>('/api/system/vuln-ops/settings');
      setConfigured(data.configured);
      setSyncTokenConfigured(!!data.syncTokenConfigured);
      form.setFieldsValue({
        apiBaseUrl: data.apiBaseUrl || DEFAULT_API_BASE_URL,
        enabled: data.enabled,
        autoSyncOnChange: data.autoSyncOnChange,
        autoSyncFindingsOnScan: data.autoSyncFindingsOnScan,
        syncFindingStatuses: data.syncFindingStatuses?.length ? data.syncFindingStatuses : ['confirmed'],
        syncToken: '',
      });
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载漏洞运营集成设置失败');
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  useEffect(() => {
    if (!configured || loading) return;
    notification.success({
      key: 'vuln-ops-configured',
      message: '集成已配置',
      description: '可在应用列表页使用「同步到漏洞运营」功能。',
      placement: 'topRight',
      duration: 4.5,
    });
  }, [configured, loading]);

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      setSaving(true);
      const data = await put<VulnOpsSettings>('/api/system/vuln-ops/settings', {
        apiBaseUrl: values.apiBaseUrl?.trim(),
        enabled: values.enabled,
        autoSyncOnChange: values.autoSyncOnChange,
        autoSyncFindingsOnScan: values.autoSyncFindingsOnScan,
        syncFindingStatuses: values.syncFindingStatuses,
        syncToken: values.syncToken?.trim() || undefined,
      });
      setConfigured(data.configured);
      setSyncTokenConfigured(!!data.syncTokenConfigured);
      form.setFieldValue('syncToken', '');
      window.dispatchEvent(new CustomEvent('vuln-ops-integration-updated'));
      message.success('漏洞运营集成设置已保存');
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleTestConnection = async () => {
    setTesting(true);
    try {
      const result = await post<{ success: boolean; message: string }>(
        '/api/system/vuln-ops/settings/test',
        {}
      );
      if (result.success) {
        message.success(result.message || '连接成功');
      } else {
        // 失败原因通常较长（连到了哪里、哪一步失败），停留久一些让人看完
        message.open({ type: 'error', content: result.message || '连接失败', duration: 10 });
      }
    } catch (err) {
      message.open({ type: 'error', content: err instanceof Error ? err.message : '测试连接失败', duration: 10 });
    } finally {
      setTesting(false);
    }
  };

  return (
    <Card
      loading={loading}
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
      }}
      title={
        <Text strong>
          <LinkOutlined style={{ marginRight: 8 }} />
          漏洞运营集成
        </Text>
      }
    >
      <Paragraph type="secondary">
        配置与漏洞运营系统的档案同步与漏洞台账推送。同步令牌须与漏洞运营平台
        <Text code>integration.sast.sync-token</Text> 一致，两侧均需显式配置（已取消内置默认密钥）。
      </Paragraph>

      {!configured && (
        <HoverExpandAlert
          type="warning"
          style={{ marginBottom: 16 }}
          message="集成尚未就绪"
          description="请填写 API 地址与同步令牌并启用保存；同时确保漏洞运营后端已启动并可访问。"
        />
      )}

      <Form
        form={form}
        layout="vertical"
        disabled={loading}
        initialValues={{
          apiBaseUrl: DEFAULT_API_BASE_URL,
          enabled: true,
          autoSyncOnChange: true,
          autoSyncFindingsOnScan: true,
          syncFindingStatuses: ['confirmed'],
          syncToken: '',
        }}
      >
        <Form.Item name="enabled" label="启用集成" valuePropName="checked">
          <Switch checkedChildren="启用" unCheckedChildren="关闭" />
        </Form.Item>

        <Form.Item
          name="apiBaseUrl"
          label="漏洞运营 API 地址"
          rules={[{ required: true, message: '请填写 API 地址' }]}
          extra="直连后端根地址，不含 /api 后缀。Docker 内网示例：http://vuln-ops-backend:8881"
        >
          <Input placeholder={DEFAULT_API_BASE_URL} prefix={<ApiOutlined />} />
        </Form.Item>

        <Form.Item
          name="syncToken"
          label="同步令牌（X-Integration-Token）"
          extra={
            syncTokenConfigured
              ? '已配置令牌。留空保存表示不修改；填写新值将覆盖。'
              : '启用集成前必须配置，需与漏洞运营平台侧令牌完全一致。'
          }
          rules={[
            {
              validator: async (_, value: string | undefined) => {
                if (form.getFieldValue('enabled') && !syncTokenConfigured && !value?.trim()) {
                  throw new Error('启用集成时请填写同步令牌');
                }
              },
            },
          ]}
        >
          <Input.Password placeholder={syncTokenConfigured ? '••••••••（已配置，留空不修改）' : '请输入同步令牌'} />
        </Form.Item>

        <Form.Item
          name="autoSyncOnChange"
          label="系统档案变更后自动同步"
          valuePropName="checked"
          extra="创建或更新应用系统档案时，自动推送到漏洞运营"
        >
          <Switch />
        </Form.Item>

        <Form.Item
          name="autoSyncFindingsOnScan"
          label="扫描完成后自动同步漏洞"
          valuePropName="checked"
          extra="扫描任务合并漏洞后，自动推送已确认漏洞到漏洞运营台账"
        >
          <Switch />
        </Form.Item>

        <Form.Item
          noStyle
          shouldUpdate={(prev, curr) => prev.autoSyncFindingsOnScan !== curr.autoSyncFindingsOnScan}
        >
          {({ getFieldValue }) => (
            <Form.Item
              name="syncFindingStatuses"
              label="允许同步的漏洞状态"
              extra="仅选中的状态会推送到漏洞运营。建议至少保留“已确认”。"
              rules={[
                {
                  validator: async (_, value: string[] | undefined) => {
                    if (!getFieldValue('autoSyncFindingsOnScan')) {
                      return;
                    }
                    if (value && value.length > 0) {
                      return;
                    }
                    throw new Error('请至少选择一个允许同步的漏洞状态');
                  },
                },
              ]}
            >
              <Checkbox.Group
                options={VULNERABILITY_STATUS_OPTIONS.map((item) => ({
                  label: vulnerabilityStatusLabel(item.key),
                  value: item.key,
                }))}
              />
            </Form.Item>
          )}
        </Form.Item>

        <Space wrap>
          <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={() => void handleSave()}>
            保存设置
          </Button>
          <Button loading={testing} onClick={() => void handleTestConnection()}>
            测试连接
          </Button>
          <Button onClick={() => void loadSettings()} disabled={loading || saving}>
            重新加载
          </Button>
        </Space>
        <Paragraph type="secondary" style={{ marginTop: 8, marginBottom: 0 }}>
          「测试连接」使用<b>已保存</b>的 API 地址与同步令牌，不是表单当前填写的值；修改后请先保存再测试。
        </Paragraph>
      </Form>
    </Card>
  );
};

export default VulnOpsSettingsPanel;
