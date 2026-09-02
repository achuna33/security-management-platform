import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Alert, Button, Card, Typography, message } from 'antd';
import { SafetyCertificateOutlined, UploadOutlined } from '@ant-design/icons';
import {
  fetchLicenseStatus,
  formatLicenseUploadError,
  invalidateLicenseStatusCache,
  uploadLicenseFile,
  type LicenseStatus,
} from '../utils/license';
import { useThemeTokens } from '../hooks/useThemeTokens';
import TechBackground from '../components/TechBackground';

const { Text, Paragraph } = Typography;
const LICENSE_FILE_ACCEPT = '.lic,.json,application/json,text/plain';

const LicenseActivation: React.FC = () => {
  const navigate = useNavigate();
  const tokens = useThemeTokens();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [status, setStatus] = useState<LicenseStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [uploading, setUploading] = useState(false);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    try {
      invalidateLicenseStatusCache();
      const s = await fetchLicenseStatus();
      setStatus(s);
      if (s.valid) {
        message.success('系统已授权，请登录');
        navigate('/login', { replace: true });
      }
    } finally {
      setLoading(false);
    }
  }, [navigate]);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const handleFileChange = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    setUploading(true);
    try {
      const { ok, body } = await uploadLicenseFile(file);
      if (ok) {
        message.success('授权文件已激活');
        invalidateLicenseStatusCache();
        await loadStatus();
      } else {
        message.error(formatLicenseUploadError(body));
      }
    } catch {
      message.error('网络异常');
    } finally {
      setUploading(false);
    }
  };

  const reasonText = () => {
    if (!status) return '正在检查授权状态…';
    if (status.valid) return '已授权';
    switch (status.reason) {
      case 'NOT_INSTALLED':
        return '尚未安装授权文件';
      case 'EXPIRED':
        return '授权已过期';
      case 'INVALID_SIGNATURE':
        return '授权签名无效';
      case 'CLOCK_ROLLBACK':
        return '系统时钟异常，授权已暂停';
      default:
        return status.message || '系统未授权';
    }
  };

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: tokens.effect.gradientBg,
        padding: 24,
        position: 'relative',
      }}
    >
      <TechBackground />
      <Card
        style={{
          maxWidth: 520,
          width: '100%',
          position: 'relative',
          zIndex: 1,
          borderRadius: tokens.radius.lg,
          border: `1px solid ${tokens.color.border.subtle}`,
          boxShadow: tokens.effect.shadowMd,
        }}
        loading={loading}
        title={
          <span>
            <SafetyCertificateOutlined style={{ marginRight: 8, color: tokens.color.primary }} />
            系统授权激活
          </span>
        }
      >
        <Alert type="warning" showIcon message={reasonText()} style={{ marginBottom: 16 }} />
        <Paragraph type="secondary">
          请上传厂商提供的 <Text code>.lic</Text> 授权文件以激活系统。
        </Paragraph>
        <input
          ref={fileInputRef}
          type="file"
          accept={LICENSE_FILE_ACCEPT}
          style={{ display: 'none' }}
          onChange={(e) => {
            void handleFileChange(e);
          }}
        />
        <Button
          type="primary"
          icon={<UploadOutlined />}
          loading={uploading}
          block
          size="large"
          onClick={() => fileInputRef.current?.click()}
        >
          上传授权文件 (.lic)
        </Button>
        <div style={{ marginTop: 16, textAlign: 'center' }}>
          <Button type="link" onClick={() => navigate('/login')} disabled={!status?.valid}>
            前往登录
          </Button>
        </div>
        {status?.customer && status.valid && (
          <Text type="secondary" style={{ display: 'block', marginTop: 12 }}>
            客户：{status.customer}，到期：{status.expiresAt}
          </Text>
        )}
      </Card>
    </div>
  );
};

export default LicenseActivation;
