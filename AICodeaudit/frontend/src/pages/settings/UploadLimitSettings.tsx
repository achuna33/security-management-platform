import React, { useCallback, useEffect, useState } from 'react';
import { Button, Card, Form, InputNumber, message, Popconfirm, Space, Typography } from 'antd';
import { CloudUploadOutlined, ReloadOutlined, SaveOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { fetchUploadLimit, type UploadLimitResponse } from '../../services/uploadLimit';
import { invalidateUploadLimit } from '../../utils/scanUpload';
import { put } from '../../utils/api';
import { toastSettingsError, toastSettingsSuccess } from '../../utils/settingsUsage';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { Paragraph, Text } = Typography;

/** 与 settingsNavigation 的 tab key 一致：埋点 scene 与生效文案都按它取 */
const PANEL_KEY = 'upload-limit';
/** 接口不可用时仍能保存的缺省设置键（与后端 UploadLimitResolver.SETTING_KEY 一致） */
const DEFAULT_SETTING_KEY = 'upload.max-size-mb';

interface UploadLimitFormValues {
  maxSizeMb: number;
}

/**
 * 平台设置 → 扫描 → 上传限制：代码包大小上限（MB）。
 * 读当前生效值与可调范围（GET /api/system/upload-limit），保存走通用设置通道
 * PUT /api/system-settings/batch；服务端按 1..硬上限 校验，越界时该键返回 false。
 */
const UploadLimitSettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm<UploadLimitFormValues>();
  const [limit, setLimit] = useState<UploadLimitResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const loadLimit = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchUploadLimit();
      setLimit(data);
      form.setFieldsValue({ maxSizeMb: data.maxSizeMb });
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载上传限制失败');
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    void loadLimit();
  }, [loadLimit]);

  const saveLimit = async (maxSizeMb: number) => {
    const settingKey = limit?.settingKey || DEFAULT_SETTING_KEY;
    const hardLimitMb = limit?.hardLimitMb;
    setSaving(true);
    try {
      const result = await put<Record<string, boolean>>('/api/system-settings/batch', {
        [settingKey]: String(maxSizeMb),
      });
      if (result?.[settingKey] !== true) {
        toastSettingsError(
          PANEL_KEY,
          'save',
          `保存失败：上限须为 1–${hardLimitMb ?? '?'} MB 之间的整数，或当前账号无修改权限`,
        );
        return;
      }
      // 让上传页的预检立即用新值，并按服务端生效值回显
      invalidateUploadLimit();
      await loadLimit();
      toastSettingsSuccess(PANEL_KEY, 'save', `代码包大小上限已设为 ${maxSizeMb}MB`);
    } catch (err) {
      toastSettingsError(PANEL_KEY, 'save', err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      await saveLimit(values.maxSizeMb);
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      toastSettingsError(PANEL_KEY, 'save', err instanceof Error ? err.message : '保存失败');
    }
  };

  const hardLimitMb = limit?.hardLimitMb;

  return (
    <Card
      loading={loading}
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
      }}
      title={
        <Text strong>
          <CloudUploadOutlined style={{ marginRight: 8 }} />
          代码包上传限制
        </Text>
      }
    >
      <Paragraph type="secondary">
        控制本地上传、CI 接入与 URL 直链导入的代码包大小。超过上限的包：浏览器端选中文件即提示、不再上传；
        绕过页面的请求由服务端拒绝（HTTP 413）。URL 直链导入另外还受部署配置的下载上限约束，取两者较小值。
      </Paragraph>

      <HoverExpandAlert
        type="info"
        style={{ marginBottom: 16 }}
        message="保存后约 3 秒内生效，无需重启"
        description={`可设范围 1–${hardLimitMb ?? '…'} MB。${hardLimitMb ?? '…'} MB 是本部署的硬上限，来自启动期的上传配置，调整它需要改配置并重启后端。`}
      />

      <Form form={form} layout="vertical" disabled={loading}>
        <Form.Item
          name="maxSizeMb"
          label="代码包大小上限（MB）"
          rules={[
            { required: true, message: '请填写代码包大小上限' },
            { type: 'number', min: 1, max: hardLimitMb, message: `上限须为 1–${hardLimitMb ?? '…'} MB 之间的整数` },
          ]}
          extra="按代码包本身的大小计算；调低前请确认没有正在进行的大包上传"
        >
          <InputNumber
            min={1}
            max={hardLimitMb}
            precision={0}
            step={256}
            style={{ width: 200 }}
            addonAfter="MB"
          />
        </Form.Item>

        <Space wrap style={{ marginTop: 16 }}>
          <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={() => void handleSave()}>
            保存设置
          </Button>
          <Popconfirm
            title={`恢复默认（${hardLimitMb ?? '…'} MB）？`}
            description="把上限恢复为硬上限，等同关闭平台层的额外限制。"
            onConfirm={() => void saveLimit(hardLimitMb ?? 1)}
            okText="恢复"
            cancelText="取消"
            disabled={loading || saving || !hardLimitMb}
          >
            <Button icon={<ReloadOutlined />} disabled={loading || saving || !hardLimitMb}>
              恢复默认
            </Button>
          </Popconfirm>
          <Button onClick={() => void loadLimit()} disabled={loading || saving}>
            重新加载
          </Button>
        </Space>
      </Form>
    </Card>
  );
};

export default UploadLimitSettingsPanel;
