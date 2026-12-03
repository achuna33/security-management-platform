import React, { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  InputNumber,
  Popconfirm,
  Select,
  Space,
  Typography,
  message,
} from 'antd';
import { LockOutlined, ReloadOutlined, SaveOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { get, post, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { Text, Paragraph } = Typography;

interface AuthSettings {
  tokenExpirationMinutes: number;
  defaultMinutes: number;
  minMinutes: number;
  maxMinutes: number;
}

/** 常用预设（分钟）：提交前仍按后端允许范围校验。 */
const PRESET_OPTIONS: { value: number; label: string }[] = [
  { value: 30, label: '30 分钟' },
  { value: 60, label: '1 小时' },
  { value: 4 * 60, label: '4 小时' },
  { value: 8 * 60, label: '8 小时' },
  { value: 24 * 60, label: '24 小时（默认）' },
  { value: 3 * 24 * 60, label: '3 天' },
  { value: 7 * 24 * 60, label: '7 天' },
  { value: 30 * 24 * 60, label: '30 天' },
];

const formatMinutes = (minutes?: number): string => {
  if (minutes == null) return '-';
  if (minutes < 60) return `${minutes} 分钟`;
  if (minutes < 24 * 60) {
    const hours = minutes / 60;
    return Number.isInteger(hours) ? `${hours} 小时` : `${hours.toFixed(1)} 小时`;
  }
  const days = minutes / (24 * 60);
  return Number.isInteger(days) ? `${days} 天` : `${days.toFixed(1)} 天`;
};

const AuthSettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [settings, setSettings] = useState<AuthSettings | null>(null);
  const [minutes, setMinutes] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);

  const applySettings = (data: AuthSettings) => {
    setSettings(data);
    setMinutes(data.tokenExpirationMinutes);
  };

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      applySettings(await get<AuthSettings>('/api/system/auth/settings'));
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载认证设置失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSave = async () => {
    if (minutes == null) {
      message.warning('请填写 Token 有效期');
      return;
    }
    setSaving(true);
    try {
      applySettings(await put<AuthSettings>('/api/system/auth/settings', { tokenExpirationMinutes: minutes }));
      message.success('认证设置已保存，之后登录签发的 Token 将按新有效期生效');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    setResetting(true);
    try {
      applySettings(await post<AuthSettings>('/api/system/auth/settings/reset', {}));
      message.success('已恢复为出厂默认有效期');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '恢复默认失败');
    } finally {
      setResetting(false);
    }
  };

  const rangeHint = settings
    ? `允许范围 ${formatMinutes(settings.minMinutes)} ~ ${formatMinutes(settings.maxMinutes)}`
    : '';

  return (
    <Card
      loading={loading}
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
      }}
      title={
        <Text strong>
          <LockOutlined style={{ marginRight: 8 }} />
          认证与安全
        </Text>
      }
    >
      <Paragraph type="secondary">
        登录采用无状态 JWT：有效期在签发时写入 Token，保存后立即对后续登录生效，无需重启服务。
      </Paragraph>

      <HoverExpandAlert
        type="info"
        style={{ marginBottom: 16 }}
        message="生效说明"
        description="新有效期仅对之后登录签发的会话生效；已登录用户的 Token 将在原有效期结束时自动退出。配置持久化于数据库，重启后保持。"
      />

      <Space direction="vertical" size={16} style={{ width: '100%' }}>
        <div>
          <Text type="secondary">当前有效期：</Text>
          <Text strong>{formatMinutes(settings?.tokenExpirationMinutes)}</Text>
          <Text type="secondary" style={{ marginLeft: 16 }}>
            出厂默认：
          </Text>
          <Text>{formatMinutes(settings?.defaultMinutes)}</Text>
        </div>

        <Space wrap>
          <InputNumber
            min={settings?.minMinutes ?? 5}
            max={settings?.maxMinutes ?? 30 * 24 * 60}
            value={minutes}
            onChange={(value) => setMinutes(typeof value === 'number' ? value : null)}
            addonAfter="分钟"
            style={{ width: 220 }}
          />
          <Select
            value={PRESET_OPTIONS.some((opt) => opt.value === minutes) ? minutes : undefined}
            placeholder="常用预设"
            style={{ width: 180 }}
            options={PRESET_OPTIONS}
            onChange={(value) => setMinutes(value)}
            onClear={() => setMinutes(null)}
            allowClear
          />
          <Text type="secondary">{rangeHint}</Text>
        </Space>

        <Space wrap>
          <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={() => void handleSave()}>
            保存设置
          </Button>
          <Popconfirm
            title="恢复出厂默认？"
            description={`将 Token 有效期恢复为 ${formatMinutes(settings?.defaultMinutes)} 并立即生效。`}
            onConfirm={() => void handleReset()}
            okText="恢复"
            cancelText="取消"
          >
            <Button icon={<ReloadOutlined />} loading={resetting} disabled={loading || saving}>
              恢复默认
            </Button>
          </Popconfirm>
          <Button onClick={() => void loadSettings()} disabled={loading || saving || resetting}>
            重新加载
          </Button>
        </Space>
      </Space>
    </Card>
  );
};

export default AuthSettingsPanel;
