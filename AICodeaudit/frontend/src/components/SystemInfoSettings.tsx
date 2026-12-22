import React, { useEffect, useState } from 'react';
import {
  Avatar,
  Button,
  Card,
  Divider,
  Form,
  Input,
  Space,
  Typography,
  Upload,
  message,
} from 'antd';
import { InfoCircleOutlined, UploadOutlined } from '@ant-design/icons';
import type { UploadProps } from 'antd';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { useUiBranding } from '../contexts/UiBrandingContext';
import { resetSystemIcon, updateSystemTitle, uploadSystemIcon } from '../services/themePreferences';

const { Text, Paragraph } = Typography;

const ACCEPTED_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/svg+xml'];

const SystemInfoSettings: React.FC = () => {
  const tokens = useThemeTokens();
  const { systemTitle, systemIconUrl, applyBranding, refreshBranding } = useUiBranding();
  const [title, setTitle] = useState(systemTitle);
  const [previewUrl, setPreviewUrl] = useState(systemIconUrl);
  const [savingTitle, setSavingTitle] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [resetting, setResetting] = useState(false);

  useEffect(() => {
    setTitle(systemTitle);
  }, [systemTitle]);

  useEffect(() => {
    setPreviewUrl(systemIconUrl);
  }, [systemIconUrl]);

  const handleSaveTitle = async () => {
    const trimmed = title.trim();
    if (!trimmed) {
      message.error('系统标题不能为空');
      return;
    }
    if (trimmed.length > 50) {
      message.error('系统标题不能超过 50 个字符');
      return;
    }
    setSavingTitle(true);
    try {
      await updateSystemTitle(trimmed);
      applyBranding(trimmed, systemIconUrl);
      await refreshBranding();
      message.success('系统标题已保存');
    } catch {
      message.error('保存失败，请稍后重试');
    } finally {
      setSavingTitle(false);
    }
  };

  const handleUpload: UploadProps['customRequest'] = async (options) => {
    const file = options.file as File;
    if (!ACCEPTED_TYPES.includes(file.type)) {
      message.error('仅支持 PNG、JPG、GIF、WebP 或 SVG 格式');
      options.onError?.(new Error('invalid type'));
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      message.error('图标文件不能超过 2MB');
      options.onError?.(new Error('too large'));
      return;
    }
    setUploading(true);
    try {
      const iconUrl = await uploadSystemIcon(file);
      setPreviewUrl(iconUrl);
      await refreshBranding();
      message.success('系统图标已更新');
      options.onSuccess?.({});
    } catch (err) {
      message.error(err instanceof Error ? err.message : '上传失败，请稍后重试');
      options.onError?.(err as Error);
    } finally {
      setUploading(false);
    }
  };

  const handleResetIcon = async () => {
    setResetting(true);
    try {
      const iconUrl = await resetSystemIcon();
      setPreviewUrl(iconUrl);
      await refreshBranding();
      message.success('已恢复默认图标');
    } catch {
      message.error('恢复失败，请稍后重试');
    } finally {
      setResetting(false);
    }
  };

  return (
    <Card
      title={
        <Text strong>
          <InfoCircleOutlined style={{ marginRight: 6 }} />
          系统名称与图标
        </Text>
      }
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
        boxShadow: tokens.effect.shadowSm,
      }}
    >
      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        自定义系统名称与图标，将显示在侧边栏、顶部导航、登录页及浏览器标签页中。
      </Paragraph>

      <Form layout="vertical" onFinish={handleSaveTitle}>
        <Form.Item label="系统标题" required>
          <Input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="例如：随影·代码审计系统"
            maxLength={50}
            showCount
            style={{ maxWidth: 480 }}
          />
        </Form.Item>
        <Button type="primary" htmlType="submit" loading={savingTitle}>
          保存标题
        </Button>
      </Form>

      <Divider />

      <Paragraph type="secondary" style={{ marginBottom: 16 }}>
        建议图标尺寸 64×64 或更高，支持 PNG/JPG/GIF/WebP/SVG，最大 2MB。
      </Paragraph>
      <Space direction="vertical" size={16}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
          <Avatar src={previewUrl} size={64} shape="square" style={{ borderRadius: tokens.radius.md }} />
          <Text type="secondary" style={{ fontSize: 12 }}>当前图标预览</Text>
        </div>
        <Space wrap>
          <Upload
            accept=".png,.jpg,.jpeg,.gif,.webp,.svg"
            showUploadList={false}
            customRequest={handleUpload}
          >
            <Button type="primary" icon={<UploadOutlined />} loading={uploading}>
              上传图标
            </Button>
          </Upload>
          <Button onClick={handleResetIcon} loading={resetting}>
            恢复默认图标
          </Button>
        </Space>
      </Space>
    </Card>
  );
};

export default SystemInfoSettings;
